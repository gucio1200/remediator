use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, PodSpec, Volume};
use k8s_openapi::api::storage::v1::{CSIDriver, StorageClass};
use kube::api::Api;
use kube::core::request;
use serde::de::DeserializeOwned;

use crate::api::{TrialSpec, TrialVolume};
use crate::context::Context;
use crate::tools::trial::volumes::{self, Plan, Source};

pub struct Prepared {
    pub control: BTreeMap<String, Volume>,
    pub candidate: BTreeMap<String, Volume>,
    pub volumes: Vec<TrialVolume>,
}

pub async fn prepare(ctx: &Context, spec: &TrialSpec, control: &PodSpec, candidate: &PodSpec) -> Result<Prepared> {
    let plans = [control, candidate].map(|pod| volumes::plan(pod, &spec.workload, spec.copy_volumes));
    let claims: BTreeSet<String> = plans.iter().flat_map(BTreeMap::values).filter_map(Plan::claim).map(String::from).collect();
    let mut sources = BTreeMap::new();
    for claim in claims {
        let found = find(ctx, spec, &claim).await?;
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
    let uncopied = |reason: String| format!("{reason}, so the claim {claim} cannot be copied");
    if let Err(reason) = read(Api::<CSIDriver>::all(ctx.client.clone()), "CSI driver", &source.driver).await? {
        return Ok(Err(uncopied(reason)));
    }
    Ok(match read(Api::<StorageClass>::all(ctx.client.clone()), "storage class", &source.class).await? {
        Ok(class) => source.unfit(&class).map_or(Ok(source), Err),
        Err(reason) => Err(uncopied(reason)),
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
