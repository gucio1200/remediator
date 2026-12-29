use std::time::Duration;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::{Api, ListParams, PostParams};
use kube::runtime::controller::Action;

use super::cleanup::{remove_pods, stuck};
use super::{CLEANUP_WAIT, POLL, conclude, data, network, unsealed};
use crate::api::{Trial, TrialPhase, TrialPod, TrialPort, TrialStatus};
use crate::base::now;
use crate::context::Context;
use crate::decide::evidence::exposure;
use crate::r#try::log;
use crate::tools::process;
use crate::tools::trial::copies::Subject;
use crate::tools::trial::network::Isolation;
use crate::tools::trial::{self, Role, volumes};

const SLOT_WAIT: Duration = Duration::from_secs(30);
const WAITING: &str = "Waiting for a free trial slot";

pub async fn start(ctx: &Context, trial: &Trial, mut status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    if let Some(problem) = trial::added_problems(&spec.control_pod, &spec.candidate_pod) {
        return conclude(ctx, trial, status, TrialPhase::Failed, format!("the candidate: {problem}"), 0).await;
    }
    let parsed = trial::pod_spec(&spec.control_pod).and_then(|control| Ok((control, trial::pod_spec(&spec.candidate_pod)?)));
    let (mut control, mut candidate) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("{error:#}"), 0).await,
    };
    if let Some(reason) = trial::untrialable(&control).or_else(|| trial::untrialable(&candidate)) {
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("the pod cannot be tried safely: {reason}"), 0).await;
    }
    let left = remove_pods(ctx, trial).await?;
    if let Some(pod) = left.iter().find(|pod| stuck(pod)) {
        let reason = format!("the pod {} of an earlier start could not be removed", pod.name_any());
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
    }
    if !left.is_empty() {
        return Ok(Action::requeue(CLEANUP_WAIT));
    }
    let policy = ctx.policy().await?;
    let running = ctx.api::<Trial>().list(&ListParams::default()).await.context("list the trials")?.items;
    let busy = running.iter().filter(|other| other.name_any() != name && other.status.as_ref().is_some_and(|status| status.phase == TrialPhase::Running)).count();
    if busy >= usize::try_from(policy.spec.trial.max_concurrent.max(1)).unwrap_or(1) {
        if status.reason.as_deref() != Some(WAITING) {
            status.reason = Some(WAITING.into());
            ctx.apply_status::<Trial, _>(&name, &status).await?;
        }
        return Ok(Action::requeue(SLOT_WAIT));
    }
    let isolation = if ctx.settings.trial_policies { network::isolation(ctx, trial).await? } else { Isolation::Closed };
    let open = match isolation {
        Isolation::Missing => {
            if let Err(problem) = network::create(ctx, trial).await? {
                let reason = format!("the network policy of the trial could not be created: {problem}");
                return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
            }
            return Ok(Action::requeue(CLEANUP_WAIT));
        }
        Isolation::Fresh => return Ok(Action::requeue(CLEANUP_WAIT)),
        Isolation::Open(policy) => Some(format!("the network policy {policy} lets traffic through to trial pods")),
        Isolation::Closed => ctx.refusals.noted(&[Subject::Network, unsealed(trial)]),
    };
    let seal = ctx.settings.seal.as_ref().filter(|_| open.is_none());
    let denied = if spec.copy_volumes && ctx.settings.volume_copies { open.as_deref() } else { Some(volumes::COPIES_OFF) };
    let namespace = &spec.workload.namespace;
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), namespace);
    let services = exposure::services(ctx, &spec.workload).await?;
    let watched = |role: Role, ports: Vec<TrialPort>| Some(TrialPod { name: trial::pod_name(&name, role), ports, ..TrialPod::default() });
    let control_pod = watched(Role::Control, trial::ports::add(&mut control, &services));
    let candidate_pod = watched(Role::Candidate, trial::ports::add(&mut candidate, &services));
    let data = data::prepare(ctx, spec, [&control, &candidate], denied, &status.volumes).await?;
    let lifetime = trial::lifetime(spec.timeout_seconds, data.copies() || seal.is_some());
    for (role, mut pod_spec, real) in [(Role::Control, control, &data.control), (Role::Candidate, candidate, &data.candidate)] {
        if let Some(seal) = seal {
            seal.add(&mut pod_spec);
        }
        let pod = trial::trial_pod(pod_spec, &name, role, namespace, lifetime, real);
        match pods.create(&PostParams::default(), &pod).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => {
                remove_pods(ctx, trial).await?;
                let reason = format!("the trial pods could not be created: {}", process::redact(&response.message));
                return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
            }
            Err(error) => return Err(error).with_context(|| format!("create the {} pod of trial {name}", role.label())),
        }
    }
    status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase: TrialPhase::Running,
        control: control_pod,
        candidate: candidate_pod,
        volumes: data.volumes,
        started_at: Some(now()),
        ..TrialStatus::default()
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = ctx.target_of(&spec.remediation).await;
    log::trial_started(&target, trial);
    let note = format!("Trying candidate {} on {} {}/{}", spec.candidate, spec.workload.kind, spec.workload.namespace, spec.workload.name);
    ctx.event(trial, false, "Started", &note).await;
    Ok(Action::requeue(POLL))
}
