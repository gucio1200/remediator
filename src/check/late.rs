use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use kube::ResourceExt;
use tracing::{info, warn};

use super::expected::checked_workloads;
use super::facts::Fresh;
use super::inspect::others;
use super::live::{created_job, job_pods, jobs_of, load};
use super::logs::read_logs;
use super::observe::compare;
use super::signals::lines::READ_ONLY_CODE;
use super::signals::{parse_time, template};
use super::verdict::{LOGS_CHECK, new_errors};
use super::{LAG, label, plural, stamp};
use crate::api::{Baseline, ExpectedField, GateCheck, LateWatch, ProposalSpec, VerificationPhase, VerificationSpec, VerificationStatus, WorkloadRef};
use crate::context::Context;
use crate::tools::paths::{TMP, on_volume};
use crate::tools::workload::Schedule;

pub const PAUSE: Duration = Duration::from_secs(1800);
const CENTURY_DAYS: u32 = 36500;
const READ_ONLY_ROOT: &str = "readOnlyRootFilesystem";
const FAILS_LATE: [&str; 5] = [READ_ONLY_ROOT, "allowPrivilegeEscalation", "capabilities", "runAs", "seccomp"];
const TEMPORARY: [&str; 2] = [TMP, "/var/tmp"];
const NO_TEMPORARY: [&str; 2] = ["no usable temporary directory", "could not find a temporary directory"];
const NOT_WRITABLE: [&str; 2] = ["read-only file system", READ_ONLY_CODE];
const FOLLOWS: [&str; 3] = ["readonly database", "unable to open database file", "no such file or directory, mkdir"];
const AROUND_PATHS: &str = "'\"`‘’“”()[]{}<>,;:=|\\";

pub fn begin(judged: VerificationStatus, change: Option<&ProposalSpec>, days: u32, now: DateTime<Utc>) -> VerificationStatus {
    let hardened = change.is_none_or(|change| change.changes.iter().any(|change| fails_late(&change.key) || fails_late(&change.value)));
    if judged.phase != VerificationPhase::Passed || days == 0 || !hardened {
        return judged;
    }
    let phrases = judged.baseline.as_ref().map(|baseline| fitting(&baseline.phrases, &watched(baseline).collect::<Vec<_>>())).unwrap_or_default();
    let until = now + TimeDelta::days(i64::from(days.min(CENTURY_DAYS)));
    let watch = LateWatch { until: stamp(until), looked_at: stamp(now), phrases };
    VerificationStatus { watch: Some(watch).filter(|watch| !watch.phrases.is_empty()), ..judged }
}

pub async fn look(ctx: &Context, spec: &VerificationSpec, previous: VerificationStatus, days: u32, now: DateTime<Utc>) -> (VerificationStatus, Option<Duration>) {
    let watch = previous.watch.clone().unwrap_or_default();
    let applied = previous.applied_at.as_deref().and_then(parse_time).unwrap_or(now);
    let found = if days == 0 { Found::default() } else { read(ctx, spec, &previous, &watch, applied, now).await };
    if !found.lines.is_empty() {
        return (failed(previous, &found.lines, applied, now), None);
    }
    let over = parse_time(&watch.until).is_none_or(|until| now >= until);
    if over || !found.carried {
        info!(remediation = %spec.remediation, over, carried = found.carried, "the logs are no longer watched");
        return (VerificationStatus { watch: None, ..previous }, None);
    }
    let looked_at = if found.missed { watch.looked_at } else { stamp(now) };
    (VerificationStatus { watch: Some(LateWatch { looked_at, ..watch }), ..previous }, Some(PAUSE))
}

#[derive(Default)]
struct Found {
    lines: Vec<Fresh>,
    carried: bool,
    missed: bool,
}

async fn read(ctx: &Context, spec: &VerificationSpec, previous: &VerificationStatus, watch: &LateWatch, applied: DateTime<Utc>, now: DateTime<Utc>) -> Found {
    let unknown = Baseline::default();
    let baseline = previous.baseline.as_ref().unwrap_or(&unknown);
    let mut found = Found::default();
    for workload in checked_workloads(spec, baseline) {
        match read_workload(ctx, &workload, baseline, watch, applied, now).await {
            Ok(None) => {}
            Ok(Some((lines, missed))) => {
                found.carried = true;
                found.missed |= missed;
                found.lines.extend(lines);
            }
            Err(error) => {
                warn!(workload = %label(&workload), error = %format!("{error:#}"), "the logs could not be watched, the next look covers this time too");
                (found.carried, found.missed) = (true, true);
            }
        }
    }
    found
}

async fn read_workload(ctx: &Context, workload: &WorkloadRef, baseline: &Baseline, watch: &LateWatch, applied: DateTime<Utc>, now: DateTime<Utc>) -> anyhow::Result<Option<(Vec<Fresh>, bool)>> {
    let label = label(workload);
    let fields: Vec<&ExpectedField> = watched(baseline).filter(|field| field.workload == label).collect();
    if fields.is_empty() {
        return Ok(None);
    }
    let Ok((state, running)) = load(ctx, workload).await? else {
        return Ok(None);
    };
    let carried: Vec<&ExpectedField> = fields.into_iter().filter(|field| template::missing(&state.pod, &[field]).is_empty()).collect();
    if carried.is_empty() {
        return Ok(None);
    }
    let phrases = fitting(&watch.phrases, &carried);
    if phrases.is_empty() {
        return Ok(Some((Vec::new(), false)));
    }
    let pods = match &state.cron {
        Some(schedule) => pods_of_jobs(ctx, workload, schedule, applied).await,
        None => running,
    };
    let carries = |pod: &&Pod| template::missing(&serde_json::to_value(&pod.spec).unwrap_or_default(), &carried).is_empty();
    let names: Vec<String> = pods.iter().filter(carries).map(ResourceExt::name_any).collect();
    let since = now - parse_time(&watch.looked_at).unwrap_or(applied) + LAG;
    let touched = containers(&carried);
    let log = read_logs(ctx, &workload.namespace, &names, &touched, Some(since.num_seconds()), &phrases).await;
    let recent = baseline.leaves.iter().any(|entry| entry.workload == label && entry.recent.is_some());
    let alone = !recent && others(&state, baseline, &label, &BTreeSet::new(), &[]).is_empty();
    let (mounts, read_only) = (mounts(&state.template, &touched), carried.iter().any(|field| read_only_root(field)));
    let lines = compare(baseline, &label, log.lines).await.into_iter().filter(|found| counts(found, &mounts, read_only, alone)).collect();
    Ok(Some((lines, log.missed)))
}

async fn pods_of_jobs(ctx: &Context, workload: &WorkloadRef, schedule: &Schedule, applied: DateTime<Utc>) -> Vec<Pod> {
    let mut pods = Vec::new();
    for job in jobs_of(ctx, workload, schedule).await.iter().filter(|job| created_job(job).is_some_and(|at| at >= applied - LAG)) {
        pods.extend(job_pods(ctx, &workload.namespace, &job.name_any()).await);
    }
    pods
}

fn failed(previous: VerificationStatus, lines: &[Fresh], applied: DateTime<Utc>, now: DateTime<Utc>) -> VerificationStatus {
    let problem = new_errors(&lines.iter().collect::<Vec<_>>());
    let mut checks: Vec<GateCheck> = previous.checks.iter().filter(|check| check.name != LOGS_CHECK).cloned().collect();
    checks.push(GateCheck { name: LOGS_CHECK.into(), message: problem.clone(), ..GateCheck::default() });
    let message = format!("{} after the change: {LOGS_CHECK}: {problem}", lasted(now - applied));
    VerificationStatus { phase: VerificationPhase::Failed, message: Some(message), checks, completed_at: Some(stamp(now)), ..previous }
}

fn lasted(time: TimeDelta) -> String {
    let (count, one, many) = match time.num_hours() {
        ..2 => (time.num_minutes(), "minute", "minutes"),
        2..48 => (time.num_hours(), "hour", "hours"),
        48.. => (time.num_days(), "day", "days"),
    };
    plural(usize::try_from(count).unwrap_or_default(), one, many)
}

fn fails_late(text: &str) -> bool {
    FAILS_LATE.iter().any(|setting| text.contains(setting))
}

fn read_only_root(field: &ExpectedField) -> bool {
    field.path.ends_with(READ_ONLY_ROOT)
}

fn watched(baseline: &Baseline) -> impl Iterator<Item = &ExpectedField> {
    baseline.fields.iter().filter(|field| field.value.is_some() && fails_late(&field.path) && baseline.whole_logs.contains_key(&field.workload))
}

fn fitting(phrases: &[String], fields: &[&ExpectedField]) -> Vec<String> {
    let only_root = fields.iter().all(|field| read_only_root(field));
    let of_root = |phrase: &str| NO_TEMPORARY.iter().chain(&NOT_WRITABLE).chain(&FOLLOWS).any(|known| *known == phrase);
    phrases.iter().filter(|phrase| !fields.is_empty() && (!only_root || of_root(phrase))).cloned().collect()
}

fn containers(fields: &[&ExpectedField]) -> Vec<String> {
    let container = |field: &&ExpectedField| match field.path.split('/').collect::<Vec<_>>().as_slice() {
        ["", "containers" | "initContainers", name, ..] => Some(name.to_string()),
        _ => None,
    };
    fields.iter().map(container).collect::<Option<Vec<_>>>().unwrap_or_default()
}

fn mounts(pod: &PodSpec, only: &[String]) -> Vec<String> {
    let containers = pod.init_containers.iter().flatten().chain(&pod.containers).filter(|container| only.is_empty() || only.contains(&container.name));
    containers.flat_map(|container| container.volume_mounts.iter().flatten()).map(|mount| mount.mount_path.clone()).collect()
}

fn paths(line: &str) -> Vec<&str> {
    let parts = line.split(|character: char| character.is_whitespace() || AROUND_PATHS.contains(character));
    parts.filter(|part| part.len() > 1 && part.starts_with('/') && !part.starts_with("//")).collect()
}

fn counts(found: &Fresh, mounts: &[String], read_only: bool, alone: bool) -> bool {
    let line = found.line.to_ascii_lowercase();
    let says = |phrases: &[&str]| phrases.iter().any(|phrase| line.contains(phrase));
    let paths = paths(&found.line);
    let on_volumes = |paths: &[&str]| paths.iter().any(|path| on_volume(path, mounts));
    if (says(&NOT_WRITABLE) || says(&FOLLOWS)) && on_volumes(&paths) || says(&NO_TEMPORARY) && on_volumes(&TEMPORARY) {
        return false;
    }
    let proven = read_only && (says(&NO_TEMPORARY) || says(&NOT_WRITABLE) && !paths.is_empty());
    proven || alone && found.doubt.is_none()
}
