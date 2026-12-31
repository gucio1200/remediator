use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use kube::ResourceExt;
use kube::api::{Api, LogParams};
use kube::runtime::controller::Action;
use tracing::warn;

use super::cleanup::remove_pods;
use super::data::{self, Progress};
use super::look::{self, Looking};
use super::{CLEANUP_WAIT, POLL, REASON_LIMIT, conclude, network, unsealed};
use crate::api::{PodOutcome, Trial, TrialPhase, TrialPod, TrialSpec, TrialStatus, TrialVolume, VolumeData};
use crate::base;
use crate::context::Context;
use crate::decide::evidence::runtime;
use crate::tools::posture::ContainerEvidence;
use crate::tools::probes;
use crate::tools::text::clip;
use crate::tools::trial::copies::{Copied, Refusal, Subject};
use crate::tools::trial::look::image;
use crate::tools::trial::network::Isolation;
use crate::tools::trial::root::Judgement;
use crate::tools::trial::starts::{self, Starts};
use crate::tools::trial::volumes::{self, Exposure};
use crate::tools::trial::{self, Clock, Known, Role, root, seal};
use crate::tools::work;
use crate::tools::workload::ends;

const LOG_BYTES: usize = 256 * 1024;
const LOG_LINES: usize = 2_000;
pub const PATIENCE_SECONDS: i64 = 120;

fn epoch(at: Option<&str>) -> Option<i64> {
    at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.timestamp())
}

fn clock(spec: &TrialSpec, started: i64, now: i64, progress: &Progress) -> Clock {
    let begun = [progress.ready, progress.launched].into_iter().flatten().fold(started, i64::max);
    let deadline = if progress.held().is_some() { i64::MAX } else { begun + i64::from(spec.timeout_seconds) };
    Clock { now, deadline, ready_seconds: spec.ready_seconds, copied: progress.ready }
}

struct Side {
    who: &'static str,
    name: String,
    pod: Option<Pod>,
    data: Progress,
    clock: Clock,
}

pub async fn watch(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    let current = Utc::now().timestamp();
    let started = epoch(status.started_at.as_deref()).unwrap_or(current);
    let seconds = u64::try_from(current - started).unwrap_or(0);
    if let Some(reason) = exposed(ctx, trial, &status).await? {
        return give_up(ctx, trial, status, reason, seconds).await;
    }
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &trial.spec.workload.namespace);
    let templates = trial::pod_spec(&trial.spec.control_pod).and_then(|before| Ok((before, trial::pod_spec(&trial.spec.candidate_pod)?))).ok();
    let sides = sides(ctx, trial, &pods, templates.as_ref(), started, current).await?;
    if let Some(reason) = sides.iter().find_map(|side| side.data.seal.stale()) {
        return give_up(ctx, trial, status, reason.into(), seconds).await;
    }
    let refused: Vec<(Copied, Refusal)> = sides.iter().flat_map(|side| side.data.refused.iter().cloned()).collect();
    if !refused.is_empty() {
        return refuse(ctx, trial, status, &refused).await;
    }
    if let Some((seal, problem)) = sides.iter().find_map(|side| Some((&side.data.seal, side.data.seal.problem(&side.clock)?))) {
        let how = format!("without data: {problem}");
        ctx.refusals.note(if *seal == seal::State::Open { Subject::Network } else { unsealed(trial) }, problem);
        return restart(ctx, trial, Vec::new(), &how).await;
    }
    if let Some(reason) = sides.iter().find_map(|side| image::problem(side.pod.as_ref()?, &side.clock)) {
        remove_pods(ctx, trial).await?;
        return conclude(ctx, trial, status, TrialPhase::Untested, reason, seconds).await;
    }
    if let Some(reason) = sides.iter().find_map(|side| overdue(side, trial.spec.timeout_seconds, current)) {
        return give_up(ctx, trial, status, reason, seconds).await;
    }
    let [control, candidate] = &sides;
    let (control_seen, control_settled) = observed(ctx, trial, control, status.control.as_ref()).await?;
    let (candidate_seen, candidate_settled) = observed(ctx, trial, candidate, status.candidate.as_ref()).await?;
    let stopped = control_settled && !matches!(control_seen.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    let settled = match comparable(trial, templates.as_ref(), Some(&control_seen)) {
        Some(_) => candidate_settled && sides.iter().all(|side| starts::finished(side.pod.as_ref(), &side.clock)),
        None => stopped || (control_settled && candidate_settled && outlived(control, candidate)),
    };
    if !settled {
        let reason = copying(&sides);
        let latest = TrialStatus { reason, control: Some(control_seen), candidate: Some(candidate_seen), ..status.clone() };
        if latest != status {
            ctx.apply_status::<Trial, _>(&trial.name_any(), &latest).await?;
        }
        return Ok(Action::requeue(POLL));
    }
    let mut latest = TrialStatus { control: Some(control_seen), candidate: Some(candidate_seen), ..status.clone() };
    let rooted = templates.as_ref().filter(|_| trial.spec.prove_root);
    let turned = rooted.filter(|(before, after)| !root::turned(before, after).is_empty());
    let known = match turned.filter(|_| !stopped && latest.looked_at.is_none()) {
        Some(_) => recorded(ctx, trial, current - started < PATIENCE_SECONDS).await?,
        None => BTreeMap::new(),
    };
    let writes = turned.map(|(before, after)| root::uncovered(before, after, &known)).unwrap_or_default();
    if !stopped && !looked(ctx, trial, &pods, &sides, writes, &mut latest, current).await? {
        if latest != status {
            ctx.apply_status::<Trial, _>(&trial.name_any(), &latest).await?;
        }
        return Ok(Action::requeue(look::POLL));
    }
    let patient = epoch(latest.looked_at.as_deref()).is_some_and(|at| current - at < PATIENCE_SECONDS);
    let recorded = match turned {
        Some(_) => recorded(ctx, trial, patient).await?,
        None => BTreeMap::new(),
    };
    let hidden = match rooted.filter(|_| ctx.settings.trial_looks.is_some()) {
        Some(templates) => look::hidden(&pods, candidate.pod.as_ref(), templates, patient).await?,
        None => Judgement::default(),
    };
    let (phase, reason, finished) = compare(&pods, trial, &sides, templates.as_ref(), (&recorded, hidden), latest).await;
    let action = conclude(ctx, trial, finished, phase, reason, seconds).await?;
    remove_pods(ctx, trial).await?;
    Ok(action)
}

async fn looked(ctx: &Context, trial: &Trial, pods: &Api<Pod>, sides: &[Side; 2], writes: BTreeMap<String, Vec<String>>, latest: &mut TrialStatus, now: i64) -> Result<bool> {
    let waited = epoch(latest.looked_at.as_deref()).map(|at| now - at);
    let mut done = true;
    for (side, seen, writes) in [(&sides[0], &mut latest.control, writes), (&sides[1], &mut latest.candidate, BTreeMap::new())] {
        let Some(seen) = seen.as_mut() else {
            continue;
        };
        let state = look::follow(ctx, trial, pods, &look::Side { pod: side.pod.as_ref(), seen, writes }, waited).await?;
        match state {
            Looking::Started | Looking::Busy => done = false,
            Looking::Done(looks) => seen.looks = looks,
        }
    }
    if !done && latest.looked_at.is_none() {
        latest.looked_at = Some(base::now());
    }
    Ok(done)
}

async fn recorded(ctx: &Context, trial: &Trial, patient: bool) -> Result<BTreeMap<String, ContainerEvidence>> {
    let workload = &trial.spec.workload;
    let what = || format!("read what {} {} was recorded doing", workload.kind, workload.name);
    match runtime::container_evidence(&ctx.client, workload, None).await.with_context(what) {
        Err(error) if !patient => {
            warn!(trial = %trial.name_any(), "judging the root without a recording: {error:#}");
            Ok(BTreeMap::new())
        }
        found => found,
    }
}

async fn give_up(ctx: &Context, trial: &Trial, status: TrialStatus, reason: String, seconds: u64) -> Result<Action> {
    remove_pods(ctx, trial).await?;
    conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, seconds).await
}

async fn sides(ctx: &Context, trial: &Trial, pods: &Api<Pod>, templates: Option<&(PodSpec, PodSpec)>, started: i64, current: i64) -> Result<[Side; 2]> {
    let (spec, name) = (&trial.spec, trial.name_any());
    let control_name = trial::pod_name(&name, Role::Control);
    let candidate_name = trial::pod_name(&name, Role::Candidate);
    let control_pod = pods.get_opt(&control_name).await.with_context(|| format!("read pod {control_name}"))?;
    let candidate_pod = pods.get_opt(&candidate_name).await.with_context(|| format!("read pod {candidate_name}"))?;
    let changed = templates.map(|(before, after)| trial::changed_images(before, after)).unwrap_or_default();
    let control_data = data::follow(ctx, control_pod.as_ref(), current, &BTreeSet::new(), spec.timeout_seconds).await?;
    let candidate_data = data::follow(ctx, candidate_pod.as_ref(), current, &changed, spec.timeout_seconds).await?;
    let side = |who, name, pod, data: Progress| Side { who, name, pod, clock: clock(spec, started, current, &data), data };
    Ok([side("the current version", control_name, control_pod, control_data), side("the candidate", candidate_name, candidate_pod, candidate_data)])
}

fn overdue(side: &Side, timeout_seconds: u32, now: i64) -> Option<String> {
    let what = side.data.held()?;
    let waited = trial::waited_out(side.pod.as_ref()?, timeout_seconds, now)?;
    let waited = if waited < 120 { format!("{waited} s") } else { format!("{} minutes", waited / 60) };
    Some(format!("{} still waited for {what} {waited} after its pod started", side.who))
}

async fn observed(ctx: &Context, trial: &Trial, side: &Side, before: Option<&TrialPod>) -> Result<(TrialPod, bool)> {
    let ports = before.map(|pod| pod.ports.as_slice()).unwrap_or_default();
    let ends = ends(&trial.spec.workload.kind);
    let (seen, settled) = trial::observe(&side.name, side.pod.as_ref(), &side.clock, &Known { ports, ends, ..Known::default() });
    let failed = seen.restarts > 0 || matches!(seen.outcome, PodOutcome::Crashed | PodOutcome::NotReady | PodOutcome::Completed);
    Ok(match side.pod.as_ref().filter(|pod| settled && failed && pod.spec.as_ref().is_some_and(probes::declared)) {
        Some(pod) => trial::observe(&side.name, Some(pod), &side.clock, &Known { ports, ends, failed: &data::failed_probes(ctx, pod).await? }),
        None => (seen, settled),
    })
}

fn outlived(control: &Side, candidate: &Side) -> bool {
    control.pod.as_ref().zip(candidate.pod.as_ref()).is_none_or(|(before, after)| trial::outlived(before, after, &control.clock))
}

fn copying(sides: &[Side; 2]) -> Option<String> {
    let copying: BTreeSet<String> = sides.iter().flat_map(|side| side.data.copying.iter().cloned()).collect();
    let copying: Vec<String> = copying.into_iter().collect();
    (!copying.is_empty()).then(|| clip(&format!("Copying {}", volumes::listed(&copying)), REASON_LIMIT))
}

fn comparable<'a>(trial: &Trial, templates: Option<&'a (PodSpec, PodSpec)>, control: Option<&TrialPod>) -> Option<&'a (PodSpec, PodSpec)> {
    let ended = control.is_some_and(|control| matches!(control.outcome, PodOutcome::Crashed | PodOutcome::NotReady));
    templates.filter(|_| trial.spec.compare_starts && ended)
}

async fn compare(
    pods: &Api<Pod>,
    trial: &Trial,
    [control, candidate]: &[Side; 2],
    templates: Option<&(PodSpec, PodSpec)>,
    (recorded, hidden): (&BTreeMap<String, ContainerEvidence>, Judgement),
    status: TrialStatus,
) -> (TrialPhase, String, TrialStatus) {
    let sides = [(control.pod.as_ref(), status.control.as_ref()), (candidate.pod.as_ref(), status.candidate.as_ref())];
    let starts = comparable(trial, templates, status.control.as_ref()).map(|templates| Starts::of(templates, sides[0], sides[1], ends(&trial.spec.workload.kind)));
    let compared = starts.as_ref().map(Starts::changed).unwrap_or_default();
    let before = read(pods, control.pod.as_ref(), &compared).await;
    let after = read(pods, candidate.pod.as_ref(), &compared).await;
    let new = trial::new_lines(&before.denied, &after.denied);
    let seen_control = TrialPod { permission_errors: count(before.denied.len()), excerpts: trial::excerpts(&before.denied), ..status.control.unwrap_or_default() };
    let seen_candidate = TrialPod { permission_errors: count(after.denied.len()), excerpts: trial::excerpts(new.iter().copied()), ..status.candidate.unwrap_or_default() };
    let exposure = match templates {
        Some((before, after)) => volumes::exposure(before, after, &trial.spec.workload, &status.volumes, &volumes::users(candidate.pod.as_ref())),
        None => Exposure::default(),
    };
    let root = hidden.and(match templates {
        Some((before, after)) if trial.spec.prove_root => root::judge(before, after, &seen_control, &seen_candidate, recorded),
        _ => Judgement::default(),
    });
    let wanting = root.blocked.or_else(|| root::wanting(&root.directories));
    let (verdict, start_only) = match &starts {
        Some(starts) => (starts.verdict((&seen_control, &before.lines), (&seen_candidate, &after.lines), new.len()), starts.start_only()),
        None => (trial::verdict(&seen_control, &seen_candidate, new.len()), trial::start_only(&seen_control)),
    };
    let late = starts.is_none() && new.is_empty() && trial::late(candidate.pod.as_ref(), &seen_candidate);
    let (phase, reason) = match (verdict, wanting, exposure.problem.or(root.unproven)) {
        ((TrialPhase::Passed, _), Some(wanting), _) => (TrialPhase::Failed, wanting),
        ((TrialPhase::Failed, reason), Some(wanting), _) => (TrialPhase::Failed, clip(&format!("{reason}; {wanting}"), REASON_LIMIT)),
        ((TrialPhase::Failed, reason), None, _) if late => (TrialPhase::Inconclusive, format!("{reason}, which a busy node can cause too")),
        ((TrialPhase::Passed, _), None, Some(problem)) => (TrialPhase::Untested, problem),
        (verdict, ..) => verdict,
    };
    let directories = if phase == TrialPhase::Failed { root.directories } else { Vec::new() };
    let finished = TrialStatus { control: Some(seen_control), candidate: Some(seen_candidate), untested: Some(exposure.untested), start_only: Some(start_only), directories, ..status };
    (phase, reason, finished)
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

#[derive(Default)]
struct Said {
    denied: Vec<String>,
    lines: starts::Logs,
}

async fn read(pods: &Api<Pod>, pod: Option<&Pod>, compared: &BTreeSet<String>) -> Said {
    let mut said = Said::default();
    let Some((pod, spec)) = pod.and_then(|pod| Some((pod, pod.spec.as_ref()?))) else {
        return said;
    };
    for container in spec.init_containers.iter().flatten().chain(spec.containers.iter()) {
        let params = LogParams { container: Some(container.name.clone()), limit_bytes: i64::try_from(LOG_BYTES).ok(), tail_lines: i64::try_from(LOG_LINES).ok(), ..LogParams::default() };
        let name = pod.name_any();
        let Ok(log) = pods.logs(&name, &params).await else {
            continue;
        };
        let whole = compared.contains(&container.name) && log.len() < LOG_BYTES && log.lines().count() < LOG_LINES;
        let found = work::heavy(move || (trial::permission_lines(&log, &name), whole.then(|| starts::lines(&log, &name)))).await;
        let (denied, lines) = found.unwrap_or_default();
        said.denied.extend(volumes::own_errors(spec, container, denied));
        said.lines.extend(lines.map(|lines| (container.name.clone(), lines)));
    }
    said
}
