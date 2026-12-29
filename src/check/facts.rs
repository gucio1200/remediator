use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use kube::ResourceExt;
use serde_json::Value;
use tracing::warn;

use super::baseline::{checked_fields, checked_workloads, kinds_of, soak_of};
use super::live::{
    Events, Workload, container_errors, containers, crashed_again, created_job, deployed_as, job_pods, jobs_of, load, missing_images, pod_condition, pod_value, restarts,
    resumed, rolls_out, waiting,
};
use super::logs::read_logs;
use super::signals::{self, Consumer, Cron, FailedCalls, JobState, Line, parse_time};
use super::webhooks::{hook_problems, hooks};
use super::{LAG, deadline, label};
use crate::api::{Baseline, ExpectedField, ImageTarget, ProposalSpec, RemediationPolicy, Verification, VerificationSpec, VerificationStatus, WorkloadRef};
use crate::context::Context;
use crate::modules::platforms::{self, Rollout};
use crate::tools::dependents::{self, Dependent};
use crate::tools::image::ImageRef;
use crate::tools::text::fingerprint;
use crate::tools::{posture, trial, work};

pub const UNFIXABLE: [&str; 2] = ["CreateContainerConfigError", "InvalidImageName"];
const MARKER_MIN: usize = 6;
const ADDED_RESOURCE: &str = "resources[+]";
pub const UNSURVEYED: &str = "custom resources: not checked, because the baseline was recorded by an earlier version of the operator that did not look for them";

pub async fn compare(baseline: &Baseline, label: &str, lines: Vec<Line>) -> Vec<Fresh> {
    let known = baseline.permission_errors.clone();
    let whole = baseline.whole_logs.get(label).copied();
    let doubt = match whole {
        Some(_) => format!("only a part of the logs of {label} from before the change is known"),
        None => format!("no logs of {label} from before the change exist to compare with"),
    };
    let scan = work::heavy(move || {
        let sure = |repeats: bool| whole.is_some_and(|whole| whole || repeats);
        signals::fresh(&known, &lines).into_iter().map(|(line, repeats)| Fresh { line: line.text.clone(), doubt: (!sure(repeats)).then(|| doubt.clone()) }).collect()
    });
    scan.await.unwrap_or_else(|error| {
        warn!(error = %format!("{error:#}"), "the logs could not be compared");
        Vec::new()
    })
}

async fn new_errors(ctx: &Context, workloads: &[WorkloadRef], found: &[WorkloadFacts], baseline: &Baseline, since: i64) -> Logs {
    let touched = found.iter().any(|workload| workload.touches);
    let mut logs = Logs::default();
    for (workload, facts) in workloads.iter().zip(found).filter(|(_, facts)| facts.touches || !touched) {
        let pods: Vec<String> = facts.pods.iter().filter(|pod| pod.carries).map(|pod| pod.name.clone()).collect();
        let log = read_logs(ctx, &workload.namespace, &pods, (!facts.touches).then_some(since), &baseline.phrases).await;
        logs.read += log.read;
        logs.fresh.extend(compare(baseline, &facts.label, log.lines).await);
    }
    logs
}

#[derive(Debug, Default)]
pub struct Facts {
    pub watched_since: DateTime<Utc>,
    pub owners: Vec<(String, Rollout)>,
    pub involved: Option<(String, String)>,
    pub workloads: Vec<WorkloadFacts>,
    pub dependents: Vec<Dependent>,
    pub webhooks: Vec<String>,
    pub calls: BTreeMap<String, FailedCalls>,
    pub logs: Option<Logs>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Logs {
    pub read: usize,
    pub fresh: Vec<Fresh>,
}

#[derive(Clone, Debug)]
pub struct Fresh {
    pub line: String,
    pub doubt: Option<String>,
}

#[derive(Debug, Default)]
pub struct WorkloadFacts {
    pub label: String,
    pub skipped: Option<String>,
    pub problem: Option<String>,
    pub touches: bool,
    pub others: Vec<String>,
    pub recent: Option<String>,
    pub missing: Vec<String>,
    pub progress: Option<(bool, String)>,
    pub pods: Vec<PodFacts>,
    pub events: Vec<String>,
    pub job: Option<JobFacts>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PodFacts {
    pub name: String,
    pub uid: String,
    pub carries: bool,
    pub ready: bool,
    pub failing: bool,
    pub blocked: bool,
    pub restarts: i32,
    pub resumed: Option<DateTime<Utc>>,
    pub crashed_again: Option<DateTime<Utc>>,
    pub errors: Vec<String>,
}

impl PodFacts {
    pub fn state(&self) -> String {
        if self.errors.is_empty() { self.name.clone() } else { self.errors.join(", ") }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum JobFacts {
    Pending,
    Suspended,
    Waiting(Option<DateTime<Utc>>),
    Running(String),
    Finished(String, JobState),
}

pub fn deadline_of(status: &VerificationStatus, spec: &VerificationSpec, watched_since: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    let from = status.applied_at.as_deref().or(status.started_at.as_deref()).and_then(parse_time).unwrap_or(now);
    from.max(watched_since) + TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)))
}

pub async fn observe(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, change: Option<&ProposalSpec>, previous: &VerificationStatus, now: DateTime<Utc>) -> Facts {
    let spec = &verification.spec;
    let baseline = previous.baseline.clone().unwrap_or_default();
    let workloads = checked_workloads(spec, &baseline);
    let markers = change.map(markers).unwrap_or_default();
    let mut facts = Facts { watched_since: ctx.started, ..Facts::default() };
    let selected = platforms::select(ctx, policy).await;
    if selected.is_empty() {
        facts.notes.push("no GitOps platform detected, only the workloads are checked".into());
    }
    for platform in &selected {
        let name = format!("{} rollout", platform.name());
        let state = platform.rollout(ctx, &ctx.checkout, &spec.merged_sha, &workloads).await.unwrap_or_else(|error| Rollout::Pending(format!("{error:#}")));
        if let Rollout::Failed(message) = &state
            && involves(message, &markers)
        {
            facts.involved = Some((name.clone(), message.clone()));
        }
        facts.owners.push((name, state));
    }
    let applied_at = previous.applied_at.as_deref().and_then(parse_time);
    let live_since = previous.live_since.as_deref().and_then(parse_time);
    let mut events = Events::default();
    let mut consumers: Vec<Consumer> = Vec::new();
    for workload in &workloads {
        let (found, consumer) = inspect(ctx, workload, spec, previous, &markers, &mut events, now).await;
        consumers.extend(consumer);
        facts.workloads.push(found);
    }
    if live_since.is_some()
        && let Some(survey) = &baseline.survey
    {
        let look = dependents::look(&ctx.client, &kinds_of(survey, &baseline)).await;
        facts.dependents = look.states;
        let notes: BTreeSet<&str> = survey.notes.iter().chain(&baseline.unread).chain(&look.notes).map(String::as_str).collect();
        facts.notes.extend((!notes.is_empty()).then(|| format!("custom resources: {}", notes.into_iter().collect::<Vec<_>>().join("; "))));
    }
    if live_since.is_some() && baseline.survey.is_none() {
        facts.notes.push(UNSURVEYED.into());
    }
    if live_since.is_some() && !baseline.webhooks.is_empty() {
        for hook in hooks(ctx, &consumers).await.into_iter().filter(|hook| baseline.webhooks.contains(&hook.name)) {
            facts.webhooks.extend(hook_problems(ctx, &hook).await);
            let calls = signals::webhook_failures(&events.everywhere(ctx).await, &hook.name);
            facts.calls.insert(hook.name, calls);
        }
    }
    let soaked = live_since.is_some_and(|live| now - live.max(ctx.started) >= soak_of(spec));
    let pods = facts.workloads.iter().any(|workload| workload.skipped.is_none() && workload.problem.is_none() && workload.job.is_none());
    let jobs_settled = facts.workloads.iter().all(|workload| !matches!(workload.job, Some(JobFacts::Pending | JobFacts::Running(_) | JobFacts::Waiting(Some(_)))));
    if let Some(applied) = applied_at.filter(|_| live_since.is_some() && (soaked || !pods) && jobs_settled) {
        facts.logs = Some(new_errors(ctx, &workloads, &facts.workloads, &baseline, (now - applied + LAG).num_seconds()).await);
    }
    facts
}

pub async fn inspect(
    ctx: &Context,
    workload: &WorkloadRef,
    spec: &VerificationSpec,
    previous: &VerificationStatus,
    markers: &[Vec<String>],
    events: &mut Events,
    now: DateTime<Utc>,
) -> (WorkloadFacts, Option<Consumer>) {
    let label = label(workload);
    let mut facts = WorkloadFacts { label: label.clone(), ..WorkloadFacts::default() };
    let unknown = Baseline::default();
    let baseline = previous.baseline.as_ref().unwrap_or(&unknown);
    let (state, pods) = match load(ctx, workload).await {
        Ok(Ok(found)) => found,
        Ok(Err(reason)) if !rolls_out(workload) && baseline.leaves.iter().all(|entry| entry.workload != label) => {
            facts.skipped = Some(format!("not checked: {reason}"));
            return (facts, None);
        }
        Ok(Err(reason)) => {
            facts.problem = Some(reason);
            return (facts, None);
        }
        Err(error) => {
            facts.problem = Some(format!("could not be read: {error:#}"));
            return (facts, None);
        }
    };
    let applied_at = previous.applied_at.as_deref().and_then(parse_time);
    let consumer = Some(Consumer { namespace: workload.namespace.clone(), labels: state.labels.clone() });
    let fields = checked_fields(&baseline.fields, &label);
    let images = &spec.expected_images;
    facts.missing = signals::missing(&state.pod, &fields);
    facts.missing.extend(missing_images(Some(&state.template), images).into_iter().map(|image| format!("image {image} is not deployed")));
    let print = format!("{label}={}", fingerprint(&state.pod.to_string()));
    let moved = baseline.templates.iter().any(|entry| entry.split_once('=').is_some_and(|(known, _)| known == label) && *entry != print);
    let known = !fields.is_empty() || !images.is_empty();
    let spared = baseline.leaves.iter().any(|entry| entry.workload == label && entry.rendered) && baseline.fields.iter().all(|field| field.workload != label);
    facts.touches = known || (moved && !spared);
    let own_images = own_images(&state, &fields, images);
    facts.others = others(&state, baseline, &label, &own_images, markers);
    facts.recent = baseline.leaves.iter().find(|entry| entry.workload == label).and_then(|entry| entry.recent.clone());
    let carries = |pod_spec: &Value, spec: Option<&PodSpec>, name: &str| {
        if known {
            signals::missing(pod_spec, &fields).is_empty() && missing_images(spec, images).is_empty()
        } else if moved && baseline.before {
            !baseline.pods.contains(&format!("{}/{name}", workload.namespace))
        } else {
            true
        }
    };
    let mut objects = BTreeSet::from([(workload.kind.clone(), workload.name.clone())]);
    let seen = events.namespace(ctx, &workload.namespace).await;
    if let Some(schedule) = &state.cron {
        if schedule.suspended {
            facts.job = Some(JobFacts::Suspended);
            return (facts, consumer);
        }
        let Some(applied) = applied_at.filter(|_| facts.missing.is_empty()) else {
            facts.job = Some(JobFacts::Pending);
            return (facts, consumer);
        };
        let jobs = jobs_of(ctx, workload, schedule).await;
        let first = jobs.iter().find(|job| {
            let template = job.spec.as_ref().and_then(|spec| spec.template.spec.clone());
            let value = template.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null);
            created_job(job).is_some_and(|at| at >= applied - LAG) && carries(&value, template.as_ref(), "")
        });
        let Some(job) = first else {
            let next = Cron::parse(&schedule.schedule).and_then(|cron| cron.next(applied, deadline_of(previous, spec, ctx.started, now)));
            facts.job = Some(JobFacts::Waiting(next));
            return (facts, consumer);
        };
        let name = job.name_any();
        let pods = job_pods(ctx, &workload.namespace, &name).await;
        facts.pods = pods.iter().map(|pod| pod_facts(pod, true, &own_images)).collect();
        objects.insert(("Job".to_string(), name.clone()));
        facts.job = Some(match signals::job_state(job) {
            JobState::Running => JobFacts::Running(name),
            outcome => JobFacts::Finished(name, outcome),
        });
    } else {
        facts.progress = Some(state.progress.verdict());
        facts.pods = pods.iter().map(|pod| pod_facts(pod, carries(&pod_value(pod), pod.spec.as_ref(), &pod.name_any()), &own_images)).collect();
        objects.extend(seen.iter().filter(|event| event.kind == "ReplicaSet" && signals::replica_set(&workload.name, &event.name)).map(|event| (event.kind.clone(), event.name.clone())));
    }
    objects.extend(facts.pods.iter().filter(|pod| pod.carries).map(|pod| ("Pod".to_string(), pod.name.clone())));
    facts.events = applied_at.map(|applied| signals::failures(&seen, &objects, applied)).unwrap_or_default();
    (facts, consumer)
}

pub fn own_images(state: &Workload, fields: &[&ExpectedField], images: &[ImageTarget]) -> BTreeSet<String> {
    let expected = |image: &Value| image.as_str().and_then(ImageRef::parse).is_some_and(|image| images.iter().any(|wanted| deployed_as(wanted, &image)));
    let own = |path: &str, image: &Value| signals::image_path(path) && (fields.iter().any(|field| field.path == path) || expected(image));
    signals::leaves(&state.pod).into_iter().filter(|(path, image)| own(path, image)).map(|(path, _)| path).collect()
}

pub fn others(state: &Workload, baseline: &Baseline, label: &str, images: &BTreeSet<String>, markers: &[Vec<String>]) -> Vec<String> {
    let Some(before) = baseline.leaves.iter().find(|entry| entry.workload == label).filter(|_| baseline.before) else {
        return Vec::new();
    };
    let own: BTreeSet<&str> = baseline.fields.iter().filter(|field| field.workload == label).map(|field| field.path.as_str()).collect();
    let mut others = signals::others(&before.leaves, &state.prints(), &own);
    if !before.rendered {
        let named = |path: &str| markers.iter().any(|marker| marker.iter().all(|part| path.split('/').any(|segment| segment == part)));
        others.retain(|path| !images.contains(path) && !named(path));
    }
    others
}

pub fn pod_facts(pod: &Pod, carries: bool, own_images: &BTreeSet<String>) -> PodFacts {
    let own = |container: &str| own_images.iter().any(|path| path.split('/').nth(2) == Some(container));
    let pulls_other = containers(pod).any(|container| waiting(container).is_some_and(|reason| trial::PULLING.contains(&reason)) && !own(&container.name));
    PodFacts {
        name: pod.name_any(),
        uid: pod.uid().unwrap_or_default(),
        carries,
        ready: pod_condition(pod, "Ready"),
        failing: !pulls_other && containers(pod).any(|container| !container.ready),
        blocked: containers(pod).filter_map(waiting).any(|reason| UNFIXABLE.contains(&reason)),
        restarts: restarts(pod),
        resumed: resumed(pod),
        crashed_again: crashed_again(pod),
        errors: container_errors(pod),
    }
}

pub fn markers(spec: &ProposalSpec) -> Vec<Vec<String>> {
    let mut found: BTreeSet<Vec<String>> = BTreeSet::new();
    for change in &spec.changes {
        if change.key == ADDED_RESOURCE {
            found.insert(vec![change.value.clone()]);
            continue;
        }
        let mut parts = change.key.rsplit(['.', '[', ']', '"']).filter(|part| part.chars().any(|character| character.is_ascii_alphabetic()));
        if let Some(leaf) = parts.next() {
            let parent = parts.next().filter(|_| leaf.len() < MARKER_MIN);
            found.insert(parent.into_iter().chain([leaf]).map(String::from).collect());
        }
    }
    for file in &spec.files {
        for document in posture::documents(file.content.as_deref().unwrap_or_default()) {
            if let (Some(kind), Some(name)) = (document.get("kind").and_then(Value::as_str), document.pointer("/metadata/name").and_then(Value::as_str)) {
                found.insert(vec![format!("{kind}/"), name.to_string()]);
            }
        }
    }
    found.into_iter().collect()
}

pub fn involves(message: &str, markers: &[Vec<String>]) -> bool {
    let common = |part: &String| part.bytes().all(|byte| byte.is_ascii_lowercase());
    let in_path = |marker: &[String]| ['.', '/'].into_iter().any(|separator| message.contains(&format!("{separator}{}", marker.join(&separator.to_string()))));
    let named = |marker: &Vec<String>| if marker.iter().all(common) { in_path(marker) } else { marker.iter().all(|part| message.contains(part.as_str())) };
    !signals::transient(message) && markers.iter().any(named)
}
