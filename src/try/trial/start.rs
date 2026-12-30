use std::time::Duration;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use kube::ResourceExt;
use kube::api::{Api, ListParams, PostParams};
use kube::runtime::controller::Action;

use super::cleanup::{remove_pods, stuck};
use super::{CLEANUP_WAIT, POLL, conclude, data, network, unsealed};
use crate::api::{Trial, TrialPhase, TrialPod, TrialPort, TrialSpec, TrialStatus};
use crate::base::now;
use crate::context::Context;
use crate::decide::evidence::exposure;
use crate::r#try::log;
use crate::tools::process;
use crate::tools::trial::copies::Subject;
use crate::tools::trial::look::image;
use crate::tools::trial::network::Isolation;
use crate::tools::trial::{self, Role, volumes};

const SLOT_WAIT: Duration = Duration::from_secs(30);
const WAITING: &str = "Waiting for a free trial slot";

enum Halt {
    Later(Duration),
    Ended(TrialPhase, String),
    Error(anyhow::Error),
}

impl From<anyhow::Error> for Halt {
    fn from(error: anyhow::Error) -> Halt {
        Halt::Error(error)
    }
}

pub async fn start(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    match launch(ctx, trial, &status).await {
        Ok(running) => {
            ctx.apply_status::<Trial, _>(&trial.name_any(), &running).await?;
            announce(ctx, trial).await;
            Ok(Action::requeue(POLL))
        }
        Err(Halt::Later(wait)) => Ok(Action::requeue(wait)),
        Err(Halt::Ended(phase, reason)) => conclude(ctx, trial, status, phase, reason, 0).await,
        Err(Halt::Error(error)) => Err(error),
    }
}

async fn launch(ctx: &Context, trial: &Trial, status: &TrialStatus) -> Result<TrialStatus, Halt> {
    let (control, candidate) = templates(&trial.spec)?;
    clear(ctx, trial).await?;
    take_slot(ctx, trial, status).await?;
    let open = cut_off(ctx, trial).await?;
    create_pods(ctx, trial, status, control, candidate, open).await
}

fn templates(spec: &TrialSpec) -> Result<(PodSpec, PodSpec), Halt> {
    if let Some(problem) = trial::added_problems(&spec.control_pod, &spec.candidate_pod) {
        return Err(Halt::Ended(TrialPhase::Failed, format!("the candidate: {problem}")));
    }
    let parsed = trial::pod_spec(&spec.control_pod).and_then(|control| Ok((control, trial::pod_spec(&spec.candidate_pod)?)));
    let (control, candidate) = parsed.map_err(|error| Halt::Ended(TrialPhase::Inconclusive, format!("{error:#}")))?;
    match trial::untrialable(&control).or_else(|| trial::untrialable(&candidate)) {
        Some(reason) => Err(Halt::Ended(TrialPhase::Inconclusive, format!("the pod cannot be tried safely: {reason}"))),
        None => Ok((control, candidate)),
    }
}

async fn clear(ctx: &Context, trial: &Trial) -> Result<(), Halt> {
    let left = remove_pods(ctx, trial).await?;
    if let Some(pod) = left.iter().find(|pod| stuck(pod)) {
        return Err(Halt::Ended(TrialPhase::Inconclusive, format!("the pod {} of an earlier start could not be removed", pod.name_any())));
    }
    if left.is_empty() { Ok(()) } else { Err(Halt::Later(CLEANUP_WAIT)) }
}

async fn take_slot(ctx: &Context, trial: &Trial, status: &TrialStatus) -> Result<(), Halt> {
    let name = trial.name_any();
    let policy = ctx.policy().await?;
    let running = ctx.api::<Trial>().list(&ListParams::default()).await.context("list the trials")?.items;
    let busy = running.iter().filter(|other| other.name_any() != name && other.status.as_ref().is_some_and(|status| status.phase == TrialPhase::Running)).count();
    if busy < usize::try_from(policy.spec.trial.max_concurrent.max(1)).unwrap_or(1) {
        return Ok(());
    }
    if status.reason.as_deref() != Some(WAITING) {
        ctx.apply_status::<Trial, _>(&name, &TrialStatus { reason: Some(WAITING.into()), ..status.clone() }).await?;
    }
    Err(Halt::Later(SLOT_WAIT))
}

async fn cut_off(ctx: &Context, trial: &Trial) -> Result<Option<String>, Halt> {
    let isolation = if ctx.settings.trial_policies { network::isolation(ctx, trial).await? } else { Isolation::Closed };
    match isolation {
        Isolation::Missing => match network::create(ctx, trial).await? {
            Ok(_) => Err(Halt::Later(CLEANUP_WAIT)),
            Err(problem) => Err(Halt::Ended(TrialPhase::Inconclusive, format!("the network policy of the trial could not be created: {problem}"))),
        },
        Isolation::Fresh => Err(Halt::Later(CLEANUP_WAIT)),
        Isolation::Open(policy) => Ok(Some(format!("the network policy {policy} lets traffic through to trial pods"))),
        Isolation::Closed => Ok(ctx.refusals.noted(&[Subject::Network, unsealed(trial)])),
    }
}

async fn create_pods(ctx: &Context, trial: &Trial, status: &TrialStatus, mut control: PodSpec, mut candidate: PodSpec, open: Option<String>) -> Result<TrialStatus, Halt> {
    let (spec, name) = (&trial.spec, trial.name_any());
    let seal = ctx.settings.seal.as_ref().filter(|_| open.is_none());
    let denied = if spec.copy_volumes && ctx.settings.volume_copies { open.as_deref() } else { Some(volumes::COPIES_OFF) };
    let services = exposure::services(ctx, &spec.workload).await?;
    let watched = |role: Role, ports: Vec<TrialPort>| Some(TrialPod { name: trial::pod_name(&name, role), ports, ..TrialPod::default() });
    let control_pod = watched(Role::Control, trial::ports::add(&mut control, &services));
    let candidate_pod = watched(Role::Candidate, trial::ports::add(&mut candidate, &services));
    let data = data::prepare(ctx, spec, [&control, &candidate], denied, &status.volumes).await?;
    if let Some(image) = ctx.settings.trial_looks.as_deref().filter(|_| spec.prove_root) {
        image::add(&mut candidate, &control, image);
    }
    let lifetime = trial::lifetime(spec.timeout_seconds, data.copies() || seal.is_some());
    for (role, mut pod_spec, real) in [(Role::Control, control, &data.control), (Role::Candidate, candidate, &data.candidate)] {
        if let Some(seal) = seal {
            seal.add(&mut pod_spec);
        }
        create(ctx, trial, role, &trial::trial_pod(pod_spec, &name, role, &spec.workload.namespace, lifetime, real)).await?;
    }
    Ok(TrialStatus {
        observed_generation: trial.metadata.generation,
        phase: TrialPhase::Running,
        control: control_pod,
        candidate: candidate_pod,
        volumes: data.volumes,
        started_at: Some(now()),
        ..TrialStatus::default()
    })
}

async fn create(ctx: &Context, trial: &Trial, role: Role, pod: &Pod) -> Result<(), Halt> {
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &trial.spec.workload.namespace);
    match pods.create(&PostParams::default(), pod).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => {
            remove_pods(ctx, trial).await?;
            Err(Halt::Ended(TrialPhase::Inconclusive, format!("the trial pods could not be created: {}", process::redact(&response.message))))
        }
        Err(error) => Err(Halt::Error(anyhow::Error::new(error).context(format!("create the {} pod of trial {}", role.label(), trial.name_any())))),
    }
}

async fn announce(ctx: &Context, trial: &Trial) {
    let spec = &trial.spec;
    let target = ctx.target_of(&spec.remediation).await;
    log::trial_started(&target, trial);
    let note = format!("Trying candidate {} on {} {}/{}", spec.candidate, spec.workload.kind, spec.workload.namespace, spec.workload.name);
    ctx.event(trial, false, "Started", &note).await;
}
