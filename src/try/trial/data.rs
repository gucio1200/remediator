use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim, Pod, PodSpec, Volume};
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::api::storage::v1::{CSIDriver, StorageClass};
use kube::ResourceExt;
use kube::api::{Api, ListParams};
use kube::core::request;
use serde::de::DeserializeOwned;
use tracing::warn;

use crate::api::{TrialSpec, TrialVolume, VolumeData};
use crate::context::Context;
use crate::tools::events::seen;
use crate::tools::probes::{self, FailedProbe};
use crate::tools::trial::copies::{self, Copied, Refusal, Scope, State, Watch};
use crate::tools::trial::volumes::{self, Plan, Source};
use crate::tools::trial::{self, Wait, seal};

pub struct Prepared {
    pub control: BTreeMap<String, Volume>,
    pub candidate: BTreeMap<String, Volume>,
    pub volumes: Vec<TrialVolume>,
}

impl Prepared {
    pub fn copies(&self) -> bool {
        self.volumes.iter().any(|volume| volume.data == VolumeData::Copy)
    }
}

pub async fn prepare(ctx: &Context, spec: &TrialSpec, pods: [&PodSpec; 2], denied: Option<&str>, earlier: &[TrialVolume]) -> Result<Prepared> {
    let plans = pods.map(|pod| volumes::plan(pod, &spec.workload, denied));
    let claims: BTreeSet<String> = plans.iter().flat_map(BTreeMap::values).filter_map(Plan::claim).map(String::from).collect();
    let mut sources = BTreeMap::new();
    for claim in claims {
        let refused = earlier.iter().find(|volume| volume.data == VolumeData::Empty && volume.claim.as_ref() == Some(&claim)).and_then(|volume| volume.reason.clone());
        let found = match refused {
            Some(reason) => Err(reason),
            None => find(ctx, spec, &claim).await?,
        };
        sources.insert(claim, found);
    }
    let [(control, other), (candidate, mut volumes)] = plans.map(|plans| volumes::mounts(plans, &sources));
    for volume in other {
        if !volumes.iter().any(|known| (&known.name, &known.claim) == (&volume.name, &volume.claim)) {
            volumes.push(volume);
        }
    }
    Ok(Prepared { control, candidate, volumes })
}

async fn find(ctx: &Context, spec: &TrialSpec, claim: &str) -> Result<Result<Source, String>> {
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let found = read(claims, "claim", claim).await?.and_then(|found| volumes::source(&found, spec.copy_limit_gi, &spec.storage_class_copy_limits_gi));
    let source = match found {
        Ok(source) => source,
        Err(reason) => return Ok(Err(reason)),
    };
    if let Some(reason) = ctx.refusals.recall(&spec.workload.namespace, claim, &source.class) {
        return Ok(Err(reason));
    }
    let uncopied = |reason: String| format!("{reason}, so the claim {claim} cannot be copied");
    if let Err(reason) = read(Api::<CSIDriver>::all(ctx.client.clone()), "CSI driver", &source.driver).await? {
        return Ok(Err(uncopied(reason)));
    }
    let class = read(Api::<StorageClass>::all(ctx.client.clone()), "storage class", &source.class).await?;
    if let Err(reason) = class.map_err(uncopied).and_then(|class| source.unfit(&class).map_or(Ok(()), Err)) {
        return Ok(Err(reason));
    }
    Ok(match Api::<PersistentVolume>::all(ctx.client.clone()).list(&ListParams::default()).await {
        Ok(volumes) => source.diverted(&volumes.items).map_or(Ok(source), Err),
        Err(kube::Error::Api(response)) if response.is_forbidden() => Err(uncopied("the volumes of the cluster cannot be listed".into())),
        Err(error) => return Err(error).context("list the volumes of the cluster"),
    })
}

async fn read<K>(api: Api<K>, kind: &str, name: &str) -> Result<Result<K, String>>
where
    K: Clone + DeserializeOwned + Debug,
{
    match api.get_opt(name).await {
        Ok(Some(found)) => Ok(Ok(found)),
        Ok(None) | Err(kube::Error::BuildRequest(request::Error::Validation(_))) => Ok(Err(format!("the {kind} {name} does not exist"))),
        Err(kube::Error::Api(response)) if response.is_forbidden() => Ok(Err(format!("the {kind} {name} cannot be read"))),
        Err(error) => Err(error).with_context(|| format!("read the {kind} {name}")),
    }
}

#[derive(Default)]
pub struct Progress {
    pub copying: BTreeSet<String>,
    pub ready: Option<i64>,
    pub refused: Vec<(Copied, Refusal)>,
    pub seal: seal::State,
    pub launched: Option<i64>,
    pub waiting: Option<String>,
}

impl Progress {
    pub fn held(&self) -> Option<String> {
        if !self.copying.is_empty() {
            return Some(format!("a copy of {}", volumes::listed(&self.copying.iter().cloned().collect::<Vec<_>>())));
        }
        if matches!(self.seal, seal::State::Checking(_)) {
            return Some("the check that it is cut off".into());
        }
        self.waiting.clone()
    }
}

pub async fn follow(ctx: &Context, pod: Option<&Pod>, now: i64, changed: &BTreeSet<String>, timeout_seconds: u32) -> Result<Progress> {
    let watch = Watch { since: ctx.started.timestamp(), now };
    let mut progress = Progress::default();
    let Some(pod) = pod else {
        return Ok(progress);
    };
    for copied in copies::of(pod) {
        match state(ctx, pod, &copied, watch).await? {
            State::Idle => {}
            State::Copying => {
                progress.copying.insert(copied.source);
            }
            State::Ready(since) => progress.ready = progress.ready.max(Some(since)),
            State::Refused(refusal) => progress.refused.push((copied, refusal)),
        }
    }
    progress.seal = seal::State::of(pod, ctx.settings.seal.as_ref(), ctx.started.timestamp());
    if let seal::State::Sealed(since) = progress.seal {
        progress.ready = progress.ready.max(Some(since));
    }
    progress.launched = trial::launched(pod);
    progress.waiting = match trial::waiting(pod, changed, timeout_seconds) {
        Some(Wait::Volumes) if copies::unmountable(&events(ctx, pod).await?, pod) => None,
        waiting => waiting.map(|wait| wait.to_string()),
    };
    Ok(progress)
}

async fn state(ctx: &Context, pod: &Pod, copied: &Copied, watch: Watch) -> Result<State> {
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(ctx.client.clone(), &pod.namespace().unwrap_or_default());
    let claim = match read(claims, "claim", &copied.claim).await? {
        Ok(claim) if copies::owned(&claim, pod) => claim,
        found => {
            let problem = found.err().unwrap_or_else(|| format!("the claim {} belongs to another pod", copied.claim));
            return Ok(copies::missing(copied, pod, &problem, &events(ctx, pod).await?, watch));
        }
    };
    let Some(volume) = copies::bound(&claim) else {
        return Ok(copies::pending(copied, &claim, &events(ctx, &claim).await?, watch));
    };
    let made = match read(Api::<PersistentVolume>::all(ctx.client.clone()), "volume", volume).await? {
        Ok(volume) => copies::made(copied, &claim, &volume),
        Err(reason) => Err(Refusal { scope: Scope::Trial, reason }),
    };
    Ok(match (made, copies::mounted(pod)) {
        (Err(refusal), _) => State::Refused(refusal),
        (Ok(made), Some(mounted)) => State::Ready(made.max(mounted)),
        (Ok(made), None) => copies::mounting(copied, &claim, made, &events(ctx, pod).await?, watch),
    })
}

pub async fn failed_probes(ctx: &Context, pod: &Pod) -> Result<Vec<FailedProbe>> {
    match events(ctx, pod).await {
        Err(error) if matches!(error.downcast_ref::<kube::Error>(), Some(kube::Error::Api(response)) if response.is_forbidden()) => {
            warn!(pod = %pod.name_any(), "judging the pod without its events: {error:#}");
            Ok(Vec::new())
        }
        events => Ok(probes::failed(&events?.iter().filter_map(seen).collect::<Vec<_>>())),
    }
}

async fn events(ctx: &Context, about: &impl ResourceExt) -> Result<Vec<Event>> {
    let api: Api<Event> = Api::namespaced(ctx.client.clone(), &about.namespace().unwrap_or_default());
    let wanted = ListParams::default().fields(&format!("regarding.uid={}", about.uid().unwrap_or_default()));
    Ok(api.list(&wanted).await.with_context(|| format!("list the events of {}", about.name_any()))?.items)
}
