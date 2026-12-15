use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use serde_json::json;
use tracing::warn;

use crate::api::{LABEL_TRIAL, PodOutcome, Trial, TrialPhase, TrialPod, TrialStatus};
use crate::context::{Context, Error, now};
use crate::flow;
use crate::metrics::TrialLabels;
use crate::modules::analysts::prompt;
use crate::tools::process;
use crate::tools::trial::{self, Clock, DEADLINE_MARGIN, Role};
use crate::tools::work;

pub const FINALIZER: &str = "remediation.gucio1200.github.io/trial-pods";
const POLL: Duration = Duration::from_secs(15);
const SLOT_WAIT: Duration = Duration::from_secs(30);
const LOG_BYTES: i64 = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const REASON_LIMIT: usize = 400;
const WAITING: &str = "Waiting for a free trial slot";

pub async fn run(ctx: Arc<Context>) {
    sweep(&ctx).await;
    let namespace = ctx.settings.namespace.clone();
    let pods = Api::<Pod>::all(ctx.client.clone());
    Controller::new(ctx.api::<Trial>(), watcher::Config::default())
        .watches(pods, watcher::Config::default().labels(LABEL_TRIAL), move |pod: Pod| pod.labels().get(LABEL_TRIAL).map(|name| ObjectRef::new(name).within(&namespace)))
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, super::error_policy::<Trial>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(trial: Arc<Trial>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = step(&ctx, &trial).await;
    ctx.metrics.reconciled("trial", result.is_ok());
    if result.is_ok() {
        super::recovered(trial.as_ref());
    }
    Ok(result?)
}

async fn step(ctx: &Context, cached: &Trial) -> Result<Action> {
    let name = cached.name_any();
    let Some(trial) = ctx.api::<Trial>().get_opt(&name).await.with_context(|| format!("read trial {name}"))? else {
        return Ok(Action::await_change());
    };
    if trial.metadata.deletion_timestamp.is_some() {
        remove_pods(ctx, &trial).await?;
        release(ctx, &trial).await?;
        return Ok(Action::await_change());
    }
    let status = trial.status.clone().unwrap_or_default();
    match status.phase {
        phase if phase.settled() => {
            remove_pods(ctx, &trial).await?;
            Ok(Action::await_change())
        }
        TrialPhase::Pending => start(ctx, &trial, status).await,
        _ => watch(ctx, &trial, status).await,
    }
}

async fn start(ctx: &Context, trial: &Trial, mut status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    if let Some(problem) = trial::added_problems(&spec.control_pod, &spec.candidate_pod) {
        return conclude(ctx, trial, status, TrialPhase::Failed, format!("the candidate: {problem}"), 0).await;
    }
    let parsed = trial::pod_spec(&spec.control_pod).and_then(|control| Ok((control, trial::pod_spec(&spec.candidate_pod)?)));
    let (control, candidate) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("{error:#}"), 0).await,
    };
    if let Some(reason) = trial::untrialable(&control).or_else(|| trial::untrialable(&candidate)) {
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("the pod cannot be tried safely: {reason}"), 0).await;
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
    let namespace = &spec.workload.namespace;
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), namespace);
    let deadline = spec.timeout_seconds.saturating_add(DEADLINE_MARGIN);
    for (role, pod_spec) in [(Role::Control, control), (Role::Candidate, candidate)] {
        let pod = trial::trial_pod(pod_spec, &name, role, namespace, deadline);
        match pods.create(&PostParams::default(), &pod).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_already_exists() => {}
            Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => {
                remove_pods(ctx, trial).await?;
                let reason = format!("the trial pods could not be created: {}", process::redact(&response.message));
                return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
            }
            Err(error) => return Err(error).with_context(|| format!("create the {} pod of trial {name}", role.label())),
        }
    }
    status = TrialStatus { observed_generation: trial.metadata.generation, phase: TrialPhase::Running, started_at: Some(now()), ..TrialStatus::default() };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = super::target_of(ctx, &spec.remediation).await;
    flow::trial_started(&target, trial);
    let note = format!("Trying candidate {} on {} {}/{}", spec.candidate, spec.workload.kind, spec.workload.namespace, spec.workload.name);
    ctx.event(trial, false, "Started", &note).await;
    Ok(Action::requeue(POLL))
}

fn epoch(at: Option<&str>) -> Option<i64> {
    at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.timestamp())
}

async fn watch(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    let current = Utc::now().timestamp();
    let started = epoch(status.started_at.as_deref()).unwrap_or(current);
    let clock = Clock { now: current, deadline: started + i64::from(spec.timeout_seconds), ready_seconds: spec.ready_seconds };
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let control_name = trial::pod_name(&name, Role::Control);
    let candidate_name = trial::pod_name(&name, Role::Candidate);
    let control_pod = pods.get_opt(&control_name).await.with_context(|| format!("read pod {control_name}"))?;
    let candidate_pod = pods.get_opt(&candidate_name).await.with_context(|| format!("read pod {candidate_name}"))?;
    let (control, control_settled) = trial::observe(&control_name, control_pod.as_ref(), &clock);
    let (candidate, candidate_settled) = trial::observe(&candidate_name, candidate_pod.as_ref(), &clock);
    let hopeless = control_settled && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Completed);
    if !(control_settled && candidate_settled) && !hopeless {
        let observed = TrialStatus { control: Some(control), candidate: Some(candidate), ..status.clone() };
        if observed != status {
            ctx.apply_status::<Trial, _>(&name, &observed).await?;
        }
        return Ok(Action::requeue(POLL));
    }
    let control_lines = permission_lines(&pods, control_pod.as_ref()).await;
    let candidate_lines = permission_lines(&pods, candidate_pod.as_ref()).await;
    let new = trial::new_lines(&control_lines, &candidate_lines);
    let control = TrialPod { permission_errors: count(control_lines.len()), excerpts: trial::excerpts(&control_lines), ..control };
    let candidate = TrialPod { permission_errors: count(candidate_lines.len()), excerpts: trial::excerpts(new.iter().copied()), ..candidate };
    let (phase, reason) = trial::verdict(&control, &candidate, new.len());
    let finished = TrialStatus { control: Some(control), candidate: Some(candidate), ..status };
    let seconds = u64::try_from(current - started).unwrap_or(0);
    let action = conclude(ctx, trial, finished, phase, reason, seconds).await?;
    remove_pods(ctx, trial).await?;
    Ok(action)
}

fn count(lines: usize) -> u32 {
    u32::try_from(lines).unwrap_or(u32::MAX)
}

async fn permission_lines(pods: &Api<Pod>, pod: Option<&Pod>) -> Vec<String> {
    let Some(pod) = pod else {
        return Vec::new();
    };
    let Some(spec) = pod.spec.as_ref() else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for container in spec.init_containers.iter().flatten().chain(spec.containers.iter()) {
        let params = LogParams { container: Some(container.name.clone()), limit_bytes: Some(LOG_BYTES), tail_lines: Some(LOG_LINES), ..LogParams::default() };
        if let Ok(log) = pods.logs(&pod.name_any(), &params).await {
            lines.extend(work::heavy(move || trial::permission_lines(&log)).await.unwrap_or_default());
        }
    }
    lines
}

async fn conclude(ctx: &Context, trial: &Trial, status: TrialStatus, phase: TrialPhase, reason: String, seconds: u64) -> Result<Action> {
    let name = trial.name_any();
    let status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase,
        reason: Some(prompt::clip(&reason, REASON_LIMIT)),
        finished_at: Some(now()),
        ..status
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = super::target_of(ctx, &trial.spec.remediation).await;
    flow::trial_finished(&target, trial, &status, seconds);
    ctx.metrics.trials.get_or_create(&TrialLabels { result: format!("{phase:?}"), candidate: trial.spec.candidate.clone() }).inc();
    ctx.event(trial, phase == TrialPhase::Failed, &format!("{phase:?}"), status.reason.as_deref().unwrap_or_default()).await;
    Ok(Action::await_change())
}

async fn remove_pods(ctx: &Context, trial: &Trial) -> Result<()> {
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &trial.spec.workload.namespace);
    let selector = format!("{LABEL_TRIAL}={}", trial.name_any());
    let found = pods.list(&ListParams::default().labels(&selector)).await.context("list the trial pods")?;
    for pod in found.items.iter().filter(|pod| pod.metadata.deletion_timestamp.is_none()) {
        match pods.delete(&pod.name_any(), &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_not_found() => {}
            Err(error) => return Err(error).with_context(|| format!("delete pod {}", pod.name_any())),
        }
    }
    Ok(())
}

async fn release(ctx: &Context, trial: &Trial) -> Result<()> {
    if !trial.finalizers().iter().any(|finalizer| finalizer == FINALIZER) {
        return Ok(());
    }
    let kept: Vec<&String> = trial.finalizers().iter().filter(|finalizer| *finalizer != FINALIZER).collect();
    let patch = json!({"metadata": {"finalizers": kept, "resourceVersion": trial.resource_version()}});
    ctx.api::<Trial>().patch(&trial.name_any(), &PatchParams::default(), &Patch::Merge(&patch)).await.context("remove the trial finalizer")?;
    Ok(())
}

async fn sweep(ctx: &Context) {
    let pods = Api::<Pod>::all(ctx.client.clone());
    let found = match pods.list(&ListParams::default().labels(LABEL_TRIAL)).await {
        Ok(found) => found.items,
        Err(error) => {
            warn!(error = %error, "trial pods could not be listed");
            return;
        }
    };
    let names: BTreeSet<String> = found.iter().filter_map(|pod| pod.labels().get(LABEL_TRIAL).cloned()).collect();
    for name in names {
        let active = match ctx.api::<Trial>().get_opt(&name).await {
            Ok(trial) => trial.is_some_and(|trial| trial.metadata.deletion_timestamp.is_none() && !trial.status.is_some_and(|status| status.phase.settled())),
            Err(error) => {
                warn!(trial = %name, error = %error, "trial could not be read");
                continue;
            }
        };
        if active {
            continue;
        }
        for pod in found.iter().filter(|pod| pod.labels().get(LABEL_TRIAL) == Some(&name)) {
            let api: Api<Pod> = Api::namespaced(ctx.client.clone(), &pod.namespace().unwrap_or_default());
            if let Err(error) = api.delete(&pod.name_any(), &DeleteParams::default()).await {
                warn!(pod = %pod.name_any(), error = %error, "leftover trial pod could not be deleted");
            }
        }
    }
}
