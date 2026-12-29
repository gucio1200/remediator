use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::{Api, LogParams};
use kube::runtime::controller::Action;

use super::cleanup::remove_pods;
use super::data::{self, Progress};
use super::{CLEANUP_WAIT, POLL, REASON_LIMIT, conclude, network, unsealed};
use crate::api::{PodOutcome, Trial, TrialPhase, TrialPod, TrialSpec, TrialStatus, TrialVolume, VolumeData};
use crate::context::Context;
use crate::tools::text::clip;
use crate::tools::trial::copies::{Copied, Refusal, Subject};
use crate::tools::trial::network::Isolation;
use crate::tools::trial::volumes::{self, Exposure};
use crate::tools::trial::{self, Clock, Role, seal};
use crate::tools::work;

const LOG_BYTES: i64 = 256 * 1024;
const LOG_LINES: i64 = 2_000;

fn epoch(at: Option<&str>) -> Option<i64> {
    at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.timestamp())
}

fn clock(spec: &TrialSpec, started: i64, now: i64, progress: &Progress) -> Clock {
    let begun = [progress.ready, progress.launched].into_iter().flatten().fold(started, i64::max);
    let deadline = if progress.held().is_some() { i64::MAX } else { begun + i64::from(spec.timeout_seconds) };
    Clock { now, deadline, ready_seconds: spec.ready_seconds, copied: progress.ready }
}

pub async fn watch(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    let current = Utc::now().timestamp();
    let started = epoch(status.started_at.as_deref()).unwrap_or(current);
    let seconds = u64::try_from(current - started).unwrap_or(0);
    if let Some(reason) = exposed(ctx, trial, &status).await? {
        remove_pods(ctx, trial).await?;
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, seconds).await;
    }
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let control_name = trial::pod_name(&name, Role::Control);
    let candidate_name = trial::pod_name(&name, Role::Candidate);
    let control_pod = pods.get_opt(&control_name).await.with_context(|| format!("read pod {control_name}"))?;
    let candidate_pod = pods.get_opt(&candidate_name).await.with_context(|| format!("read pod {candidate_name}"))?;
    let templates = trial::pod_spec(&spec.control_pod).and_then(|before| Ok((before, trial::pod_spec(&spec.candidate_pod)?))).ok();
    let changed = templates.as_ref().map(|(before, after)| trial::changed_images(before, after)).unwrap_or_default();
    let control_data = data::follow(ctx, control_pod.as_ref(), current, &BTreeSet::new(), spec.timeout_seconds).await?;
    let candidate_data = data::follow(ctx, candidate_pod.as_ref(), current, &changed, spec.timeout_seconds).await?;
    if let Some(reason) = [&control_data.seal, &candidate_data.seal].into_iter().find_map(seal::State::stale) {
        remove_pods(ctx, trial).await?;
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason.into(), seconds).await;
    }
    let refused = [control_data.refused.as_slice(), &candidate_data.refused].concat();
    if !refused.is_empty() {
        return refuse(ctx, trial, status, &refused).await;
    }
    let [control_clock, candidate_clock] = [&control_data, &candidate_data].map(|data| clock(spec, started, current, data));
    for (seal, clock) in [(&control_data.seal, &control_clock), (&candidate_data.seal, &candidate_clock)] {
        if let Some(problem) = seal.problem(clock) {
            let how = format!("without data: {problem}");
            ctx.refusals.note(if *seal == seal::State::Open { Subject::Network } else { unsealed(trial) }, problem);
            return restart(ctx, trial, Vec::new(), &how).await;
        }
    }
    for (who, pod, data) in [("the current version", &control_pod, &control_data), ("the candidate", &candidate_pod, &candidate_data)] {
        if let Some(what) = data.held()
            && let Some(waited) = pod.as_ref().and_then(|pod| trial::waited_out(pod, spec.timeout_seconds, current))
        {
            remove_pods(ctx, trial).await?;
            let waited = if waited < 120 { format!("{waited} s") } else { format!("{} minutes", waited / 60) };
            let reason = format!("{who} still waited for {what} {waited} after its pod started");
            return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, seconds).await;
        }
    }
    let checks = |pod: Option<&TrialPod>| pod.map(|pod| pod.ports.clone()).unwrap_or_default();
    let (control, control_settled) = trial::observe(&control_name, control_pod.as_ref(), &control_clock, &checks(status.control.as_ref()));
    let (candidate, candidate_settled) = trial::observe(&candidate_name, candidate_pod.as_ref(), &candidate_clock, &checks(status.candidate.as_ref()));
    let hopeless = control_settled && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    if !(control_settled && candidate_settled) && !hopeless {
        let copying: Vec<String> = control_data.copying.union(&candidate_data.copying).cloned().collect();
        let reason = (!copying.is_empty()).then(|| clip(&format!("Copying {}", volumes::listed(&copying)), REASON_LIMIT));
        let observed = TrialStatus { reason, control: Some(control), candidate: Some(candidate), ..status.clone() };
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
    let exposure = match &templates {
        Some((before, after)) => volumes::exposure(before, after, &spec.workload, &status.volumes, &volumes::users(candidate_pod.as_ref())),
        None => Exposure::default(),
    };
    let (phase, reason) = match (trial::verdict(&control, &candidate, new.len()), exposure.problem) {
        ((TrialPhase::Passed, _), Some(problem)) => (TrialPhase::Untested, problem),
        (verdict, _) => verdict,
    };
    let start_only = Some(trial::start_only(&control));
    let finished = TrialStatus { control: Some(control), candidate: Some(candidate), untested: Some(exposure.untested), start_only, ..status };
    let action = conclude(ctx, trial, finished, phase, reason, seconds).await?;
    remove_pods(ctx, trial).await?;
    Ok(action)
}

async fn exposed(ctx: &Context, trial: &Trial, status: &TrialStatus) -> Result<Option<String>> {
    if !ctx.settings.trial_policies {
        return Ok(None);
    }
    let real = status.volumes.iter().any(|volume| volume.data != VolumeData::Empty);
    Ok(match network::isolation(ctx, trial).await? {
        Isolation::Missing => Some("the trial was stopped, because the network policy that cuts its pods off was removed or changed".into()),
        Isolation::Open(policy) if real => Some(format!("the trial was stopped, because the network policy {policy} lets traffic through to its pods")),
        _ => None,
    })
}

async fn refuse(ctx: &Context, trial: &Trial, status: TrialStatus, refused: &[(Copied, Refusal)]) -> Result<Action> {
    let mut volumes = status.volumes;
    for (copied, refusal) in refused {
        ctx.refusals.remember(&trial.spec.workload.namespace, copied, refusal);
        volumes.retain(|volume| volume.claim.as_ref() != Some(&copied.source));
        volumes.push(TrialVolume { name: copied.volume.clone(), claim: Some(copied.source.clone()), data: VolumeData::Empty, reason: Some(refusal.reason.clone()) });
    }
    let reasons: BTreeSet<&str> = refused.iter().map(|(_, refusal)| refusal.reason.as_str()).collect();
    restart(ctx, trial, volumes, &format!("with empty volumes: {}", reasons.into_iter().collect::<Vec<_>>().join("; "))).await
}

async fn restart(ctx: &Context, trial: &Trial, volumes: Vec<TrialVolume>, how: &str) -> Result<Action> {
    let reason = clip(&format!("Starting again {how}"), REASON_LIMIT);
    let status = TrialStatus { observed_generation: trial.metadata.generation, reason: Some(reason.clone()), volumes, ..TrialStatus::default() };
    ctx.apply_status::<Trial, _>(&trial.name_any(), &status).await?;
    remove_pods(ctx, trial).await?;
    ctx.event(trial, true, "Restarted", &reason).await;
    Ok(Action::requeue(CLEANUP_WAIT))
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
        let name = pod.name_any();
        if let Ok(log) = pods.logs(&name, &params).await {
            let found = work::heavy(move || trial::permission_lines(&log, &name)).await.unwrap_or_default();
            lines.extend(volumes::own_errors(spec, container, found));
        }
    }
    lines
}
