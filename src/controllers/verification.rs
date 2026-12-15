mod signals;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use futures::StreamExt;
use k8s_openapi::api::admissionregistration::v1::{MutatingWebhookConfiguration, ValidatingWebhookConfiguration};
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, StatefulSet};
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{Pod, PodSpec, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::ResourceExt;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, LogParams};
use kube::core::Selector;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use serde_json::Value;
use tracing::{info, warn};

use self::signals::{Cron, JobState, STARTUP_GRACE, Seen};
use crate::api::{
    Baseline, ExpectedField, GateCheck, ImageTarget, Proposal, ProposalPhase, ProposalSpec, RemediationPolicy, Verification, VerificationPhase, VerificationSpec, VerificationStatus, WorkloadRef,
};
use crate::context::{Context, Error, current};
use crate::controllers::proposal::{self, trials::{self as rendering, Templates}};
use crate::flow;
use crate::metrics::ResultLabel;
use crate::modules::platforms::{self, Rollout};
use crate::tools::image::ImageRef;
use crate::tools::{posture, trial};

const POLL: Duration = Duration::from_secs(60);
const BASELINE_POLL: Duration = Duration::from_secs(300);
const PERSISTENT: TimeDelta = TimeDelta::seconds(60);
const RESTART_WINDOW: TimeDelta = TimeDelta::hours(1);
const DEFAULT_DEADLINE_MINUTES: u32 = 30;
const DEFAULT_SOAK_MINUTES: u32 = 10;
const CONTAINERS: &str = " containers";
const DEPENDENTS_CHECK: &str = "dependents";
const WEBHOOKS_CHECK: &str = "webhooks";
const LOGS_CHECK: &str = "permission errors";
const CONTAINER_ERRORS: [&str; 5] = ["CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError"];
const SUPPORTED_KINDS: [&str; 3] = ["Deployment", "StatefulSet", "DaemonSet"];
const LOG_BYTES: i64 = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const LOG_PODS: usize = 6;
const MARKER_MIN: usize = 6;
const EVIDENCE: usize = 8;
const NOT_RENDERED: &str = "not rendered";
const NO_BASELINE: &str = "no baseline from before the change exists to compare with";
const DEPENDENTS: [(&str, &str, &str, &str); 4] = [
    ("cert-manager.io", "v1", "Certificate", "certificates"),
    ("cert-manager.io", "v1", "Issuer", "issuers"),
    ("external-secrets.io", "v1", "ExternalSecret", "externalsecrets"),
    ("external-secrets.io", "v1", "SecretStore", "secretstores"),
];

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Verification>(), watcher::Config::default())
        .run(reconcile, super::error_policy::<Verification>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(verification: Arc<Verification>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = verify(&ctx, &verification).await;
    ctx.metrics.reconciled("verification", result.is_ok());
    if result.is_ok() {
        super::recovered(verification.as_ref());
    }
    Ok(result?)
}

async fn verify(ctx: &Context, verification: &Verification) -> anyhow::Result<Action> {
    let now = Utc::now();
    let Some(previous) = resume(verification, now) else {
        return Ok(Action::await_change());
    };
    if let Some(wait) = super::remaining(previous.retry_at.as_deref(), now) {
        return Ok(Action::requeue(wait));
    }
    let policy = ctx.policy().await?;
    let spec = &verification.spec;
    let (status, wait) = if spec.merged_sha.is_empty() {
        match closed(ctx, spec).await {
            Some(reason) => (VerificationStatus { message: Some(reason), ..previous }, None),
            None => {
                let baseline = record(ctx, &policy, verification, previous.baseline.as_ref(), now).await;
                let message = format!("waiting for the merge, baseline recorded at {}", baseline.at);
                (VerificationStatus { phase: VerificationPhase::Pending, message: Some(message), baseline: Some(baseline), ..previous }, Some(BASELINE_POLL))
            }
        }
    } else {
        let mut previous = previous;
        if previous.baseline.is_none() {
            previous.baseline = Some(record(ctx, &policy, verification, None, now).await);
        }
        let facts = observe(ctx, &policy, verification, &previous, now).await;
        let judged = judge(&previous, facts, spec, now);
        let wait = (judged.phase == VerificationPhase::Running).then_some(POLL);
        (judged, wait)
    };
    let status = VerificationStatus { observed_generation: verification.metadata.generation, ..status };
    if let Some(status) = scheduled(verification.status.as_ref(), status, wait, now) {
        ctx.apply_status::<Verification, _>(&verification.name_any(), &status).await?;
        report(ctx, verification, &status).await;
    }
    Ok(wait.map_or_else(Action::await_change, Action::requeue))
}

fn scheduled(previous: Option<&VerificationStatus>, status: VerificationStatus, wait: Option<Duration>, now: DateTime<Utc>) -> Option<VerificationStatus> {
    if previous == Some(&status) {
        return None;
    }
    Some(VerificationStatus { retry_at: wait.and_then(|wait| super::after(now, wait)), ..status })
}

async fn report(ctx: &Context, verification: &Verification, status: &VerificationStatus) {
    let earlier = verification.status.as_ref().filter(|earlier| current(verification, earlier.observed_generation));
    let checks: Vec<&GateCheck> =
        status.checks.iter().filter(|check| earlier.and_then(|earlier| earlier.checks.iter().find(|old| old.name == check.name)).map(|old| old.passed) != Some(check.passed)).collect();
    let from = earlier.map(|earlier| earlier.phase);
    if checks.is_empty() && from == Some(status.phase) {
        return;
    }
    let target = super::target_of(ctx, &verification.spec.remediation).await;
    for check in checks {
        flow::verification_check(&target, verification, check);
    }
    if from == Some(status.phase) {
        return;
    }
    let name = verification.name_any();
    let message = status.message.clone().unwrap_or_default();
    info!(verification = %name, phase = ?status.phase, %message, "verification changed phase");
    flow::verification_phase(&target, verification, from, status);
    let warning = matches!(status.phase, VerificationPhase::Failed | VerificationPhase::Inconclusive);
    ctx.event(verification, warning, &format!("{:?}", status.phase), &message).await;
    if status.phase.finished() {
        flow::verification_verdict(&target, verification, status);
        ctx.metrics.verifications.get_or_create(&ResultLabel { result: format!("{:?}", status.phase) }).inc();
    }
}

fn resume(verification: &Verification, now: DateTime<Utc>) -> Option<VerificationStatus> {
    let merged = !verification.spec.merged_sha.is_empty();
    match verification.status.clone().filter(|status| current(verification, status.observed_generation)) {
        Some(status) if status.phase.finished() => None,
        Some(status) if !merged => Some(status),
        Some(status) if status.phase == VerificationPhase::Running && status.started_at.as_deref().and_then(parse_time).is_some() => Some(status),
        _ => {
            let pull_request = verification.spec.pull_request;
            let baseline = verification.status.clone().and_then(|status| status.baseline).filter(|baseline| pull_request.is_some() && baseline.pull_request == pull_request);
            let (phase, started_at) = if merged { (VerificationPhase::Running, Some(stamp(now))) } else { (VerificationPhase::Pending, None) };
            Some(VerificationStatus { phase, started_at, baseline, ..VerificationStatus::default() })
        }
    }
}

async fn closed(ctx: &Context, spec: &VerificationSpec) -> Option<String> {
    let proposal = match ctx.api::<Proposal>().get_opt(&spec.proposal).await {
        Ok(found) => found,
        Err(error) => {
            warn!(proposal = %spec.proposal, error = %format!("{error:#}"), "the proposal could not be read");
            return None;
        }
    };
    let Some(proposal) = proposal else {
        return Some("the proposal is gone, no baseline is recorded".into());
    };
    let status = proposal.status.unwrap_or_default();
    let number = status.pull_request.as_ref().map(|pull| pull.number);
    if spec.pull_request.is_some() && number.is_some() && number != spec.pull_request {
        return Some("the proposal moved to another pull request, no baseline is recorded".into());
    }
    (status.phase == ProposalPhase::Closed).then(|| "the pull request was closed, no baseline is recorded".into())
}

struct Workload {
    progress: Progress,
    selector: LabelSelector,
    template: Option<PodSpec>,
    pod: Value,
    labels: BTreeMap<String, String>,
    cron: Option<Schedule>,
}

#[derive(Clone, Debug)]
struct Schedule {
    schedule: String,
    suspended: bool,
    uid: String,
}

#[derive(Debug, Default, PartialEq)]
struct Progress {
    generation: i64,
    observed: i64,
    desired: i32,
    updated: i32,
    ready: i32,
    available: i32,
}

fn template_parts(template: k8s_openapi::api::core::v1::PodTemplateSpec) -> (Option<PodSpec>, Value, BTreeMap<String, String>) {
    let pod = template.spec.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null);
    let labels = template.metadata.and_then(|metadata| metadata.labels).unwrap_or_default();
    (template.spec, pod, labels)
}

impl From<Deployment> for Workload {
    fn from(item: Deployment) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        let (template, pod, labels) = template_parts(spec.template);
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: spec.replicas.unwrap_or(1),
                updated: status.updated_replicas.unwrap_or_default(),
                ready: status.ready_replicas.unwrap_or_default(),
                available: status.available_replicas.unwrap_or_default(),
            },
            selector: spec.selector,
            template,
            pod,
            labels,
            cron: None,
        }
    }
}

impl From<StatefulSet> for Workload {
    fn from(item: StatefulSet) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        let (template, pod, labels) = template_parts(spec.template);
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: spec.replicas.unwrap_or(1),
                updated: status.updated_replicas.unwrap_or_default(),
                ready: status.ready_replicas.unwrap_or_default(),
                available: status.available_replicas.unwrap_or_default(),
            },
            selector: spec.selector,
            template,
            pod,
            labels,
            cron: None,
        }
    }
}

impl From<DaemonSet> for Workload {
    fn from(item: DaemonSet) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        let (template, pod, labels) = template_parts(spec.template);
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: status.desired_number_scheduled,
                updated: status.updated_number_scheduled.unwrap_or_default(),
                ready: status.number_ready,
                available: status.number_available.unwrap_or_default(),
            },
            selector: spec.selector,
            template,
            pod,
            labels,
            cron: None,
        }
    }
}

impl From<CronJob> for Workload {
    fn from(item: CronJob) -> Workload {
        let uid = item.metadata.uid.clone().unwrap_or_default();
        let spec = item.spec;
        let (template, pod, labels) = template_parts(spec.job_template.spec.map(|job| job.template).unwrap_or_default());
        Workload {
            progress: Progress::default(),
            selector: LabelSelector::default(),
            template,
            pod,
            labels,
            cron: Some(Schedule { schedule: spec.schedule, suspended: spec.suspend.unwrap_or(false), uid }),
        }
    }
}

impl Progress {
    fn verdict(&self) -> (bool, String) {
        if self.observed < self.generation {
            return (false, format!("generation {} is not observed yet", self.generation));
        }
        let rolled_out = [self.updated, self.ready, self.available].iter().all(|count| *count == self.desired);
        (rolled_out, format!("{}/{} updated, {} ready, {} available", self.updated, self.desired, self.ready, self.available))
    }
}

async fn load(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Option<(Workload, Vec<Pod>)>> {
    let (namespace, name) = (workload.namespace.as_str(), workload.name.as_str());
    let client = ctx.client.clone();
    let state = match workload.kind.as_str() {
        "Deployment" => Api::<Deployment>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        "StatefulSet" => Api::<StatefulSet>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        "DaemonSet" => Api::<DaemonSet>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        "CronJob" => Api::<CronJob>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        other => bail!("{other} is not a supported kind"),
    };
    let Some(state) = state else {
        return Ok(None);
    };
    if state.cron.is_some() {
        return Ok(Some((state, Vec::new())));
    }
    let selector = pod_selector(&state.selector)?;
    let pods = Api::<Pod>::namespaced(client, namespace).list(&ListParams::default().labels_from(&selector)).await.context("listing its pods")?;
    Ok(Some((state, pods.items.into_iter().filter(|pod| pod.metadata.deletion_timestamp.is_none()).collect())))
}

async fn jobs_of(ctx: &Context, workload: &WorkloadRef, schedule: &Schedule) -> Vec<Job> {
    let api = Api::<Job>::namespaced(ctx.client.clone(), &workload.namespace);
    match api.list(&ListParams::default()).await {
        Ok(list) => {
            let mut jobs: Vec<Job> = list.items.into_iter().filter(|job| job.owner_references().iter().any(|owner| owner.uid == schedule.uid)).collect();
            jobs.sort_by_key(created_job);
            jobs
        }
        Err(error) => {
            warn!(workload = %label(workload), error = %format!("{error:#}"), "the jobs could not be listed");
            Vec::new()
        }
    }
}

async fn job_pods(ctx: &Context, namespace: &str, job: &str) -> Vec<Pod> {
    let api = Api::<Pod>::namespaced(ctx.client.clone(), namespace);
    match api.list(&ListParams::default().labels(&format!("job-name={job}"))).await {
        Ok(list) => list.items,
        Err(_) => Vec::new(),
    }
}

fn created_job(job: &Job) -> Option<DateTime<Utc>> {
    job.metadata.creation_timestamp.as_ref().and_then(|time| DateTime::from_timestamp(time.0.as_second(), 0))
}

fn created(pod: &Pod) -> Option<DateTime<Utc>> {
    pod.metadata.creation_timestamp.as_ref().and_then(|time| DateTime::from_timestamp(time.0.as_second(), 0))
}

fn pod_condition(pod: &Pod, kind: &str) -> bool {
    pod.status.as_ref().and_then(|status| status.conditions.as_ref()).is_some_and(|conditions| conditions.iter().any(|condition| condition.type_ == kind && condition.status == "True"))
}

fn restarts(pod: &Pod) -> i32 {
    pod.status.as_ref().map_or(0, |status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()).map(|container| container.restart_count).sum())
}

fn restarted(pod: &Pod, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let status = pod.status.as_ref()?;
    status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(status.container_statuses.iter().flatten())
        .filter_map(|container| container.last_state.as_ref()?.terminated.as_ref()?.finished_at.as_ref())
        .filter_map(|time| DateTime::from_timestamp(time.0.as_second(), 0))
        .filter(|at| now - *at <= RESTART_WINDOW)
        .max()
}

fn pod_value(pod: &Pod) -> Value {
    pod.spec.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null)
}

fn fields_of<'a>(fields: &'a [ExpectedField], label: &str) -> Vec<&'a ExpectedField> {
    fields.iter().filter(|field| field.workload == label).collect()
}

fn checked_workloads(spec: &VerificationSpec, baseline: &Baseline) -> Vec<WorkloadRef> {
    let mut all = spec.workloads.clone();
    all.extend(baseline.workloads.iter().cloned());
    unique(&all)
}

#[derive(Default)]
struct Events {
    namespaces: BTreeMap<String, Vec<Seen>>,
    everywhere: Option<Vec<Seen>>,
}

impl Events {
    async fn namespace(&mut self, ctx: &Context, namespace: &str) -> Vec<Seen> {
        if let Some(found) = self.namespaces.get(namespace) {
            return found.clone();
        }
        let found = warnings(Api::<Event>::namespaced(ctx.client.clone(), namespace)).await;
        self.namespaces.insert(namespace.to_string(), found.clone());
        found
    }

    async fn everywhere(&mut self, ctx: &Context) -> Vec<Seen> {
        if let Some(found) = &self.everywhere {
            return found.clone();
        }
        let found = warnings(Api::<Event>::all(ctx.client.clone())).await;
        self.everywhere = Some(found.clone());
        found
    }
}

async fn warnings(api: Api<Event>) -> Vec<Seen> {
    match api.list(&ListParams::default().fields("type=Warning")).await {
        Ok(list) => list.items.iter().filter_map(signals::seen).collect(),
        Err(error) => {
            warn!(error = %format!("{error:#}"), "warning events could not be listed");
            Vec::new()
        }
    }
}

fn compare(known: &[String], lines: &[String], read: usize) -> Logs {
    let fresh = signals::fresh(known, lines);
    Logs { read, fresh: fresh.len(), excerpts: trial::excerpts(fresh) }
}

fn content(spec: &ProposalSpec) -> String {
    flow::fingerprint(&serde_json::to_string(&(&spec.replacements, &spec.changes, &spec.files)).unwrap_or_default())
}

async fn render(ctx: &Context, policy: &RemediationPolicy, remediation: &str, spec: &ProposalSpec) -> (Vec<ExpectedField>, Vec<WorkloadRef>, String) {
    let pairs = async {
        let snapshot = ctx.snapshot(policy).await?;
        let changed = proposal::changed_files(spec, &snapshot.files);
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        let mut files = snapshot.files.clone();
        files.extend(changed.iter().map(|(path, text)| (path.clone(), text.clone())));
        let templates = rendering::Cluster::new(ctx, remediation).await?;
        templates.renderings(&snapshot.files, &files, &changed).await.map(|renderings| rendering::pairs(&renderings))
    };
    match pairs.await {
        Ok(pairs) => {
            let mut fields: Vec<ExpectedField> = pairs.iter().flat_map(|pair| signals::changed_fields(&label(&pair.workload), &pair.control, &pair.candidate)).collect();
            let total = fields.len();
            fields.truncate(signals::FIELD_LIMIT);
            let workloads: Vec<WorkloadRef> = pairs.into_iter().map(|pair| pair.workload).collect();
            let checked = if total > signals::FIELD_LIMIT { format!(", the first {} are checked", signals::FIELD_LIMIT) } else { String::new() };
            (fields, workloads.clone(), format!("{total} changed pod template fields in {} workloads{checked}", workloads.len()))
        }
        Err(error) => (Vec::new(), Vec::new(), flow::text(&format!("{NOT_RENDERED}: {error:#}"), 300)),
    }
}

fn moved(earlier: &Baseline, templates: &[String]) -> bool {
    let split = |entry: &String| entry.split_once('=').map(|(label, print)| (label.to_string(), print.to_string()));
    let before: BTreeMap<String, String> = earlier.templates.iter().filter_map(split).collect();
    templates.iter().filter_map(split).any(|(label, print)| before.get(&label).is_some_and(|old| *old != print))
}

async fn record(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, earlier: Option<&Baseline>, now: DateTime<Utc>) -> Baseline {
    let spec = &verification.spec;
    let merged = !spec.merged_sha.is_empty();
    let proposal = ctx.api::<Proposal>().get_opt(&spec.proposal).await.ok().flatten();
    let change = proposal.as_ref().map(|proposal| content(&proposal.spec)).unwrap_or_default();
    let reusable = earlier.filter(|earlier| earlier.change == change && !earlier.rendered.is_empty() && !earlier.rendered.starts_with(NOT_RENDERED));
    let (fields, touched, rendered) = match (reusable, proposal.as_ref()) {
        (Some(earlier), _) => (earlier.fields.clone(), earlier.workloads.clone(), earlier.rendered.clone()),
        (None, _) if merged => (Vec::new(), Vec::new(), format!("{NOT_RENDERED}: the merge came before the baseline")),
        (None, Some(proposal)) => render(ctx, policy, &spec.remediation, &proposal.spec).await,
        (None, None) => (Vec::new(), Vec::new(), format!("{NOT_RENDERED}: the proposal is gone")),
    };
    let mut baseline = Baseline { at: stamp(now), pull_request: spec.pull_request, change, fields, workloads: touched, rendered, ..Baseline::default() };
    let workloads = checked_workloads(spec, &baseline);
    let (mut known, mut carried) = (false, false);
    let mut events = Events::default();
    let mut log_pods: Vec<(String, String)> = Vec::new();
    let mut served: Vec<(WorkloadRef, BTreeMap<String, String>)> = Vec::new();
    for workload in workloads.iter().filter(|workload| supported(workload)) {
        let label = label(workload);
        let Ok(Some((state, pods))) = load(ctx, workload).await else {
            continue;
        };
        let fields = fields_of(&baseline.fields, &label);
        if !fields.is_empty() || !spec.expected_images.is_empty() {
            known = true;
            carried |= signals::missing(&state.pod, &fields).is_empty() && missing_images(state.template.as_ref(), &spec.expected_images).is_empty();
        }
        baseline.templates.push(format!("{label}={}", flow::fingerprint(&state.pod.to_string())));
        served.push((workload.clone(), state.labels.clone()));
        if let Some(schedule) = &state.cron {
            let jobs = jobs_of(ctx, workload, schedule).await;
            if let Some(job) = jobs.iter().rev().find(|job| signals::job_state(job) != JobState::Running) {
                let outcome = match signals::job_state(job) {
                    JobState::Failed(reason) => format!("failed: {reason}"),
                    _ => "succeeded".to_string(),
                };
                baseline.jobs.push(format!("{label}: Job {} {outcome}", job.name_any()));
                let pods = job_pods(ctx, &workload.namespace, &job.name_any()).await;
                log_pods.extend(pods.iter().map(|pod| (workload.namespace.clone(), pod.name_any())));
            }
            continue;
        }
        for pod in &pods {
            baseline.pods.push(format!("{}/{}", workload.namespace, pod.name_any()));
            if !pod_condition(pod, "Ready") {
                baseline.problems.push(format!("{label}: pod {} is not ready", pod.name_any()));
            }
            if let Some(restarted) = restarted(pod, now) {
                baseline.problems.push(format!("{label}: pod {} restarted at {}, {} restarts", pod.name_any(), stamp(restarted), restarts(pod)));
            }
        }
        baseline.problems.extend(container_errors(&pods).into_iter().map(|error| format!("{label}: {error}")));
        let starts: BTreeMap<String, Option<DateTime<Utc>>> = pods.iter().map(|pod| (pod.name_any(), created(pod).map(|at| at + STARTUP_GRACE))).collect();
        let seen = events.namespace(ctx, &workload.namespace).await;
        baseline.events.extend(signals::failures(&seen, &starts, &BTreeSet::new(), None).into_iter().map(|failure| format!("{label}: {failure}")));
        log_pods.extend(pods.iter().map(|pod| (workload.namespace.clone(), pod.name_any())));
    }
    baseline.before = if known { !carried } else { !merged };
    if let Some(earlier) = earlier.filter(|earlier| earlier.before && if known { carried } else { moved(earlier, &baseline.templates) }) {
        return earlier.clone();
    }
    for platform in platforms::select(ctx, policy).await {
        match platform.health(ctx, &workloads).await {
            Ok(failing) => baseline.owners.extend(failing),
            Err(error) => warn!(platform = platform.name(), error = %format!("{error:#}"), "the owners could not be checked"),
        }
    }
    let namespaces: BTreeSet<String> = workloads.iter().map(|workload| workload.namespace.clone()).collect();
    baseline.ready = ready_states(ctx, &namespaces).await.into_iter().filter(|(_, ready, _)| *ready).map(|(label, _, _)| label).collect();
    for hook in hooks(ctx, &served).await {
        if hook_problems(ctx, &hook, None, &mut events).await.is_empty() {
            baseline.webhooks.push(hook.name);
        }
    }
    if !baseline.before {
        baseline.problems.clear();
        baseline.events.clear();
        baseline.owners.clear();
        return baseline;
    }
    match earlier.filter(|earlier| earlier.logs && earlier.pods == baseline.pods && earlier.jobs == baseline.jobs) {
        Some(earlier) => {
            baseline.logs = true;
            baseline.permission_errors = earlier.permission_errors.clone();
            baseline.excerpts = earlier.excerpts.clone();
        }
        None => {
            let (lines, read) = read_logs(ctx, &log_pods, None).await;
            baseline.logs = read > 0;
            baseline.permission_errors = signals::signatures(&lines);
            baseline.excerpts = trial::excerpts(lines.iter());
        }
    }
    baseline
}

async fn read_logs(ctx: &Context, pods: &[(String, String)], since: Option<i64>) -> (Vec<String>, usize) {
    let mut lines = Vec::new();
    let mut read = 0;
    for (namespace, name) in pods.iter().take(LOG_PODS) {
        let api = Api::<Pod>::namespaced(ctx.client.clone(), namespace);
        let Ok(Some(pod)) = api.get_opt(name).await else {
            continue;
        };
        let containers: Vec<String> = pod.spec.iter().flat_map(|spec| spec.init_containers.iter().flatten().chain(spec.containers.iter())).map(|container| container.name.clone()).collect();
        for container in containers {
            let tail = LogParams { container: Some(container.clone()), tail_lines: Some(LOG_LINES), limit_bytes: Some(LOG_BYTES), since_seconds: since, ..LogParams::default() };
            let head = LogParams { container: Some(container), limit_bytes: Some(LOG_BYTES), since_seconds: since, ..LogParams::default() };
            for params in [head, tail] {
                if let Ok(log) = api.logs(name, &params).await {
                    read += 1;
                    lines.extend(trial::permission_lines(&log));
                }
            }
        }
    }
    (lines, read)
}

async fn ready_states(ctx: &Context, namespaces: &BTreeSet<String>) -> Vec<(String, bool, String)> {
    let mut states = Vec::new();
    for (group, version, kind, plural) in DEPENDENTS {
        let resource = ApiResource { group: group.into(), version: version.into(), api_version: format!("{group}/{version}"), kind: kind.into(), plural: plural.into() };
        for namespace in namespaces {
            let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), namespace, &resource);
            let Ok(list) = api.list(&ListParams::default()).await else {
                continue;
            };
            states.extend(list.items.iter().filter_map(|item| serde_json::to_value(item).ok()).filter_map(|item| signals::ready_state(&item, kind)));
        }
    }
    states
}

async fn hooks(ctx: &Context, workloads: &[(WorkloadRef, BTreeMap<String, String>)]) -> Vec<signals::Hook> {
    if workloads.is_empty() {
        return Vec::new();
    }
    let mut configurations: Vec<Value> = Vec::new();
    match Api::<ValidatingWebhookConfiguration>::all(ctx.client.clone()).list(&ListParams::default()).await {
        Ok(list) => configurations.extend(list.items.iter().filter_map(|item| serde_json::to_value(item).ok())),
        Err(error) => warn!(error = %format!("{error:#}"), "validating webhooks could not be listed"),
    }
    match Api::<MutatingWebhookConfiguration>::all(ctx.client.clone()).list(&ListParams::default()).await {
        Ok(list) => configurations.extend(list.items.iter().filter_map(|item| serde_json::to_value(item).ok())),
        Err(error) => warn!(error = %format!("{error:#}"), "mutating webhooks could not be listed"),
    }
    let mut services: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut found = Vec::new();
    for hook in configurations.iter().flat_map(signals::hooks) {
        let owners: Vec<&BTreeMap<String, String>> = workloads.iter().filter(|(workload, _)| workload.namespace == hook.namespace).map(|(_, labels)| labels).collect();
        if owners.is_empty() {
            continue;
        }
        if !services.contains_key(&hook.namespace) {
            let listed = Api::<Service>::namespaced(ctx.client.clone(), &hook.namespace).list(&ListParams::default()).await;
            services.insert(hook.namespace.clone(), listed.map(|list| list.items.iter().filter_map(|item| serde_json::to_value(item).ok()).collect()).unwrap_or_default());
        }
        let service = services.get(&hook.namespace).and_then(|items| items.iter().find(|item| item.pointer("/metadata/name").and_then(Value::as_str) == Some(hook.service.as_str())));
        if service.is_some_and(|service| owners.iter().any(|labels| signals::selects(service, labels))) && !found.iter().any(|known: &signals::Hook| known.name == hook.name) {
            found.push(hook);
        }
    }
    found
}

async fn hook_problems(ctx: &Context, hook: &signals::Hook, since: Option<DateTime<Utc>>, events: &mut Events) -> Vec<String> {
    let mut problems = Vec::new();
    if !hook.ca {
        problems.push(format!("webhook {} has no caBundle", hook.name));
    }
    let api = Api::<EndpointSlice>::namespaced(ctx.client.clone(), &hook.namespace);
    match api.list(&ListParams::default().labels(&format!("kubernetes.io/service-name={}", hook.service))).await {
        Ok(list) => {
            let slices: Vec<Value> = list.items.iter().filter_map(|item| serde_json::to_value(item).ok()).collect();
            if signals::ready_endpoints(&slices) == 0 {
                problems.push(format!("webhook {} has no ready endpoints behind service {}/{}", hook.name, hook.namespace, hook.service));
            }
        }
        Err(error) => warn!(webhook = %hook.name, error = %format!("{error:#}"), "the webhook endpoints could not be listed"),
    }
    if let Some(since) = since {
        let seen = events.everywhere(ctx).await;
        problems.extend(signals::webhook_failures(&seen, &hook.name, since));
    }
    problems
}

#[derive(Debug, Default)]
struct Facts {
    owners: Vec<(String, Rollout)>,
    involved: Option<(String, String)>,
    workloads: Vec<WorkloadFacts>,
    dependents: Vec<String>,
    webhooks: Vec<String>,
    logs: Option<Logs>,
    notes: Vec<String>,
}

#[derive(Debug, Default)]
struct Logs {
    read: usize,
    fresh: usize,
    excerpts: Vec<String>,
}

#[derive(Debug, Default)]
struct WorkloadFacts {
    label: String,
    skipped: Option<String>,
    problem: Option<String>,
    touches: bool,
    missing: Vec<String>,
    progress: Option<(bool, String)>,
    pods: Vec<PodFacts>,
    events: Vec<String>,
    job: Option<JobFacts>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct PodFacts {
    name: String,
    carries: bool,
    ready: bool,
    scheduled: bool,
    restarts: i32,
    errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
enum JobFacts {
    Pending,
    Suspended,
    Waiting(Option<DateTime<Utc>>),
    Running(String),
    Finished(String, JobState),
}

fn deadline_of(status: &VerificationStatus, spec: &VerificationSpec, now: DateTime<Utc>) -> DateTime<Utc> {
    status.started_at.as_deref().and_then(parse_time).unwrap_or(now) + TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)))
}

fn soak_of(spec: &VerificationSpec) -> TimeDelta {
    TimeDelta::minutes(i64::from(if spec.soak_minutes == 0 { DEFAULT_SOAK_MINUTES } else { spec.soak_minutes }))
}

async fn observe(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, previous: &VerificationStatus, now: DateTime<Utc>) -> Facts {
    let spec = &verification.spec;
    let baseline = previous.baseline.clone().unwrap_or_default();
    let workloads = checked_workloads(spec, &baseline);
    let proposal = ctx.api::<Proposal>().get_opt(&spec.proposal).await.ok().flatten();
    let markers = proposal.as_ref().map(|proposal| markers(&proposal.spec)).unwrap_or_default();
    let mut facts = Facts::default();
    let selected = platforms::select(ctx, policy).await;
    if selected.is_empty() {
        facts.notes.push("no GitOps platform detected, only the workloads are checked".into());
    }
    for platform in &selected {
        let name = format!("{} rollout", platform.name());
        let state = platform.rollout(ctx, &spec.merged_sha, &workloads).await.unwrap_or_else(|error| Rollout::Pending(format!("{error:#}")));
        if let Rollout::Failed(message) = &state
            && involves(message, &markers)
        {
            facts.involved = Some((name.clone(), message.clone()));
        }
        facts.owners.push((name, state));
    }
    let applied_at = previous.applied_at.as_deref().and_then(parse_time);
    let live_since = previous.live_since.as_deref().and_then(parse_time);
    let cutoff = deadline_of(previous, spec, now);
    let mut events = Events::default();
    let mut served = Vec::new();
    let mut log_pods: Vec<(String, String)> = Vec::new();
    let mut untouched: Vec<(String, String)> = Vec::new();
    for workload in &workloads {
        let (found, labels) = inspect(ctx, workload, spec, &baseline, applied_at, cutoff, &mut events).await;
        if let Some(labels) = labels {
            served.push((workload.clone(), labels));
        }
        let names = found.pods.iter().filter(|pod| pod.carries).map(|pod| (workload.namespace.clone(), pod.name.clone()));
        if found.touches || found.job.is_some() {
            log_pods.extend(names);
        } else {
            untouched.extend(names);
        }
        facts.workloads.push(found);
    }
    if applied_at.is_some() {
        let namespaces: BTreeSet<String> = workloads.iter().map(|workload| workload.namespace.clone()).collect();
        facts.dependents = signals::broken(&baseline.ready, &ready_states(ctx, &namespaces).await);
    }
    if let Some(live) = live_since
        && !baseline.webhooks.is_empty()
    {
        for hook in hooks(ctx, &served).await.into_iter().filter(|hook| baseline.webhooks.contains(&hook.name)) {
            facts.webhooks.extend(hook_problems(ctx, &hook, Some(live), &mut events).await);
        }
    }
    let soaked = live_since.is_some_and(|live| now - live >= soak_of(spec));
    let pods = facts.workloads.iter().any(|workload| workload.skipped.is_none() && workload.problem.is_none() && workload.job.is_none());
    let jobs_settled = facts.workloads.iter().all(|workload| !matches!(workload.job, Some(JobFacts::Pending | JobFacts::Running(_) | JobFacts::Waiting(Some(_)))));
    if live_since.is_some() && (soaked || !pods) && jobs_settled {
        let (mut lines, mut read) = read_logs(ctx, &log_pods, None).await;
        if let Some(applied) = applied_at {
            let since = (now - applied).num_seconds().max(1);
            let (more, count) = read_logs(ctx, &untouched, Some(since)).await;
            lines.extend(more);
            read += count;
        }
        facts.logs = Some(compare(&baseline.permission_errors, &lines, read));
    }
    facts
}

async fn inspect(
    ctx: &Context,
    workload: &WorkloadRef,
    spec: &VerificationSpec,
    baseline: &Baseline,
    applied_at: Option<DateTime<Utc>>,
    cutoff: DateTime<Utc>,
    events: &mut Events,
) -> (WorkloadFacts, Option<BTreeMap<String, String>>) {
    let label = label(workload);
    let mut facts = WorkloadFacts { label: label.clone(), ..WorkloadFacts::default() };
    if !supported(workload) {
        facts.skipped = Some("not checked: only Deployments, StatefulSets, DaemonSets and CronJobs are verified".into());
        return (facts, None);
    }
    let (state, pods) = match load(ctx, workload).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            facts.problem = Some("not found".into());
            return (facts, None);
        }
        Err(error) => {
            facts.problem = Some(format!("could not be read: {error:#}"));
            return (facts, None);
        }
    };
    let fields = fields_of(&baseline.fields, &label);
    let images = &spec.expected_images;
    facts.missing = signals::missing(&state.pod, &fields);
    facts.missing.extend(missing_images(state.template.as_ref(), images).into_iter().map(|image| format!("image {image} is not deployed")));
    let print = format!("{label}={}", flow::fingerprint(&state.pod.to_string()));
    let moved = baseline.templates.iter().any(|entry| entry.split_once('=').is_some_and(|(known, _)| known == label) && *entry != print);
    let known = !fields.is_empty() || !images.is_empty();
    facts.touches = known || moved;
    let carries = |pod_spec: &Value, spec: Option<&PodSpec>, name: &str| {
        if known {
            signals::missing(pod_spec, &fields).is_empty() && missing_images(spec, images).is_empty()
        } else if moved && baseline.before {
            !baseline.pods.contains(&format!("{}/{name}", workload.namespace))
        } else {
            true
        }
    };
    let seen = events.namespace(ctx, &workload.namespace).await;
    if let Some(schedule) = &state.cron {
        if schedule.suspended {
            facts.job = Some(JobFacts::Suspended);
            return (facts, Some(state.labels));
        }
        let Some(applied) = applied_at.filter(|_| facts.missing.is_empty()) else {
            facts.job = Some(JobFacts::Pending);
            return (facts, Some(state.labels));
        };
        let jobs = jobs_of(ctx, workload, schedule).await;
        let first = jobs.iter().find(|job| {
            let template = job.spec.as_ref().and_then(|spec| spec.template.spec.clone());
            let value = template.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null);
            created_job(job).is_some_and(|at| at >= applied - PERSISTENT) && carries(&value, template.as_ref(), "")
        });
        let Some(job) = first else {
            let next = Cron::parse(&schedule.schedule).and_then(|cron| cron.next(applied, cutoff));
            facts.job = Some(JobFacts::Waiting(next));
            return (facts, Some(state.labels));
        };
        let name = job.name_any();
        let pods = job_pods(ctx, &workload.namespace, &name).await;
        facts.pods = pods.iter().map(|pod| pod_facts(pod, true)).collect();
        let starts: BTreeMap<String, Option<DateTime<Utc>>> = pods.iter().map(|pod| (pod.name_any(), created(pod).map(|at| at + STARTUP_GRACE))).collect();
        let objects = BTreeSet::from([("Job".to_string(), name.clone()), ("CronJob".to_string(), workload.name.clone())]);
        facts.events = signals::failures(&seen, &starts, &objects, Some(applied));
        facts.job = Some(match signals::job_state(job) {
            JobState::Running => JobFacts::Running(name),
            outcome => JobFacts::Finished(name, outcome),
        });
        return (facts, Some(state.labels));
    }
    facts.progress = Some(state.progress.verdict());
    facts.pods = pods.iter().map(|pod| pod_facts(pod, carries(&pod_value(pod), pod.spec.as_ref(), &pod.name_any()))).collect();
    let starts: BTreeMap<String, Option<DateTime<Utc>>> = pods
        .iter()
        .filter(|pod| facts.pods.iter().any(|seen| seen.name == pod.name_any() && seen.carries))
        .map(|pod| {
            let settled = created(pod).map(|at| at + STARTUP_GRACE);
            let from = if facts.touches { settled } else { settled.max(applied_at) };
            (pod.name_any(), from)
        })
        .filter(|(_, from)| facts.touches || from.is_some())
        .collect();
    let mut objects = BTreeSet::from([(workload.kind.clone(), workload.name.clone())]);
    objects.extend(seen.iter().filter(|event| event.kind == "ReplicaSet" && event.name.starts_with(&format!("{}-", workload.name))).map(|event| (event.kind.clone(), event.name.clone())));
    if applied_at.is_some() {
        facts.events = signals::failures(&seen, &starts, &objects, applied_at);
    }
    (facts, Some(state.labels))
}

fn pod_facts(pod: &Pod, carries: bool) -> PodFacts {
    PodFacts {
        name: pod.name_any(),
        carries,
        ready: pod_condition(pod, "Ready"),
        scheduled: pod_condition(pod, "PodScheduled"),
        restarts: restarts(pod),
        errors: container_errors(std::slice::from_ref(pod)),
    }
}

fn markers(spec: &ProposalSpec) -> Vec<Vec<String>> {
    let mut found: BTreeSet<Vec<String>> = BTreeSet::new();
    for change in &spec.changes {
        let leaf = change.key.rsplit(['.', '[', ']', '"']).find(|part| part.len() >= MARKER_MIN && part.chars().any(|character| character.is_ascii_alphabetic()));
        if let Some(leaf) = leaf {
            found.insert(vec![leaf.to_string()]);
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

fn involves(message: &str, markers: &[Vec<String>]) -> bool {
    markers.iter().any(|marker| marker.iter().all(|part| message.contains(part.as_str())))
}

#[derive(Debug)]
struct Signal {
    name: String,
    detail: String,
    attributable: bool,
    why: String,
}

fn signal(name: impl Into<String>, detail: impl Into<String>, attributable: bool, why: impl Into<String>) -> Signal {
    Signal { name: name.into(), detail: detail.into(), attributable, why: why.into() }
}

fn baseline_lines(label: &str, lines: &[String]) -> Vec<String> {
    let prefix = format!("{label}: ");
    lines.iter().filter(|line| line.starts_with(&prefix)).cloned().collect()
}

fn judge(previous: &VerificationStatus, facts: Facts, spec: &VerificationSpec, now: DateTime<Utc>) -> VerificationStatus {
    let baseline = previous.baseline.clone().unwrap_or_default();
    let mut status = VerificationStatus { checks: Vec::new(), evidence: Vec::new(), ..previous.clone() };
    let mut checks = Vec::new();
    for (name, state) in &facts.owners {
        let (passed, message) = match state {
            Rollout::Applied => (true, "applied".to_string()),
            Rollout::Pending(message) => (false, message.clone()),
            Rollout::Failed(message) => (false, format!("failed: {message}")),
        };
        checks.push(check(name, passed, message));
    }
    let owners_applied = facts.owners.iter().all(|(_, state)| *state == Rollout::Applied);
    let mut templates_live = true;
    for workload in &facts.workloads {
        if let Some(skipped) = &workload.skipped {
            checks.push(check(&workload.label, true, skipped));
        } else if let Some(problem) = &workload.problem {
            templates_live = false;
            checks.push(check(&workload.label, false, problem));
        } else {
            let message = if !workload.missing.is_empty() {
                workload.missing.join("; ")
            } else if workload.touches {
                "the pod template carries the change".into()
            } else {
                "the change does not touch the pod template".into()
            };
            templates_live &= workload.missing.is_empty();
            checks.push(check(format!("{} change", workload.label), workload.missing.is_empty(), message));
        }
    }
    let carried = facts.workloads.iter().any(|workload| workload.skipped.is_none() && workload.problem.is_none() && workload.touches && workload.missing.is_empty());
    let applied = templates_live && (owners_applied || carried);
    if applied && status.applied_at.is_none() {
        status.applied_at = Some(stamp(now));
    }
    let applied_at = status.applied_at.as_deref().and_then(parse_time);
    let checked = || facts.workloads.iter().filter(|workload| workload.skipped.is_none() && workload.problem.is_none());
    let mut rolled = applied;
    let mut stuck: Vec<(String, String, bool, bool)> = Vec::new();
    for workload in checked().filter(|workload| workload.job.is_none()) {
        let (progress_ok, progress) = workload.progress.clone().unwrap_or((true, String::new()));
        let old: Vec<&str> = workload.pods.iter().filter(|pod| !pod.carries).map(|pod| pod.name.as_str()).collect();
        let unready: Vec<&PodFacts> = workload.pods.iter().filter(|pod| pod.carries && !pod.ready).collect();
        let done = applied && progress_ok && (old.is_empty() || !workload.touches) && unready.is_empty();
        let message = if !old.is_empty() && workload.touches {
            format!("{} without the change: {}; {progress}", plural(old.len(), "pod", "pods"), old.join(", "))
        } else if !unready.is_empty() {
            format!("not ready: {}; {progress}", unready.iter().map(|pod| pod.name.as_str()).collect::<Vec<_>>().join(", "))
        } else {
            progress
        };
        checks.push(check(format!("{} pods", workload.label), done, message.clone()));
        if !done {
            rolled = false;
            stuck.push((workload.label.clone(), message, unready.iter().any(|pod| pod.scheduled), workload.touches));
        }
    }
    if rolled && status.live_since.is_none() {
        status.live_since = Some(stamp(now));
    }
    let live = status.live_since.as_deref().and_then(parse_time);
    if live.is_some() {
        let current: BTreeSet<String> = checked().flat_map(|workload| workload.pods.iter().filter(|pod| pod.carries).map(|pod| pod.name.clone())).collect();
        status.restarts.retain(|name, _| current.contains(name));
        for pod in checked().flat_map(|workload| workload.pods.iter().filter(|pod| pod.carries)) {
            status.restarts.entry(pod.name.clone()).or_insert(pod.restarts);
        }
    }
    let mut signals = Vec::new();
    for workload in checked() {
        let problems = baseline_lines(&workload.label, &baseline.problems);
        let earlier_events = baseline_lines(&workload.label, &baseline.events);
        let healthy = baseline.before && problems.is_empty();
        let unhealthy = if baseline.before { format!("the pods were already failing before the change ({})", problems.join("; ")) } else { NO_BASELINE.to_string() };
        let cron = workload.job.is_some();
        let errors: Vec<String> = workload.pods.iter().filter(|pod| pod.carries).flat_map(|pod| pod.errors.iter().cloned()).collect();
        let name = format!("{}{CONTAINERS}", workload.label);
        let since = previous.checks.iter().find(|old| old.name == name && !old.passed).and_then(since_of).unwrap_or(now);
        let message = if errors.is_empty() { String::new() } else { stamped(&errors.join("; "), since) };
        if applied && !cron && !errors.is_empty() && now - since >= PERSISTENT {
            let (attributable, why) = match applied_at.filter(|at| since < *at) {
                Some(_) => (false, format!("the containers were already failing before the change was applied, since {}", stamp(since))),
                None => (healthy, unhealthy.clone()),
            };
            signals.push(signal(&name, format!("{} for at least a minute", errors.join("; ")), attributable, why));
        }
        checks.push(check(name, errors.is_empty(), message));
        if live.is_some() && workload.job.is_none() {
            let climbing: Vec<String> = workload
                .pods
                .iter()
                .filter(|pod| pod.carries)
                .filter_map(|pod| status.restarts.get(&pod.name).filter(|before| pod.restarts > **before).map(|before| format!("{} restarted {} times", pod.name, pod.restarts - before)))
                .collect();
            if !climbing.is_empty() {
                signals.push(signal(format!("{} restarts", workload.label), format!("{} since the change went live", climbing.join(", ")), healthy, &unhealthy));
            }
            checks.push(check(format!("{} restarts", workload.label), climbing.is_empty(), climbing.join("; ")));
        }
        if applied {
            let failing: Vec<&str> = workload.events.iter().filter(|line| !signals::unscheduled(line)).map(String::as_str).collect();
            if !cron && !failing.is_empty() {
                let why = if baseline.before { format!("the same kind of events were seen before the change ({})", earlier_events.join("; ")) } else { NO_BASELINE.to_string() };
                signals.push(signal(format!("{} events", workload.label), failing.join("; "), baseline.before && earlier_events.is_empty(), why));
            }
            checks.push(check(format!("{} events", workload.label), workload.events.is_empty(), workload.events.join("; ")));
        }
        if let Some(JobFacts::Finished(job, JobState::Failed(reason))) = &workload.job {
            let before = baseline_lines(&workload.label, &baseline.jobs);
            let failed_before = before.iter().any(|line| line.contains(" failed"));
            let mut detail = vec![format!("Job {job} failed: {reason}")];
            detail.extend(workload.events.iter().cloned());
            detail.extend(errors.iter().cloned());
            let why = if baseline.before { format!("the last Job before the change failed too ({})", before.join("; ")) } else { NO_BASELINE.to_string() };
            signals.push(signal(format!("{} job", workload.label), detail.join("; "), baseline.before && !failed_before, why));
        }
    }
    let stamp_check = |name: &str, problems: &[String], checks: &mut Vec<GateCheck>, signals: &mut Vec<Signal>| {
        let since = previous.checks.iter().find(|old| old.name == name && !old.passed).and_then(since_of).unwrap_or(now);
        if !problems.is_empty() && now - since >= PERSISTENT {
            signals.push(signal(name, problems.join("; "), baseline.before, NO_BASELINE));
        }
        let message = if problems.is_empty() { String::new() } else { stamped(&problems.join("; "), since) };
        checks.push(check(name, problems.is_empty(), message));
    };
    if applied {
        stamp_check(DEPENDENTS_CHECK, &facts.dependents, &mut checks, &mut signals);
    }
    if live.is_some() && !baseline.webhooks.is_empty() {
        stamp_check(WEBHOOKS_CHECK, &facts.webhooks, &mut checks, &mut signals);
    }
    if let Some(logs) = &facts.logs {
        let message = match (logs.read, logs.fresh) {
            (0, _) => "no container logs could be read".to_string(),
            (_, 0) => format!("no new permission errors in {}", plural(logs.read, "log read", "log reads")),
            (_, fresh) => format!("{}: {}", plural(fresh, "new permission error line", "new permission error lines"), logs.excerpts.join(" | ")),
        };
        if logs.fresh > 0 {
            let attributable = baseline.logs && baseline.before;
            let why = "no logs from before the change exist to compare with";
            signals.push(signal(LOGS_CHECK, message.clone(), attributable, why));
        }
        checks.push(check(LOGS_CHECK, logs.fresh == 0, message));
    }
    if let Some((owner, involved)) = &facts.involved {
        let why = if baseline.before { format!("the owners were already failing before the change ({})", baseline.owners.join("; ")) } else { NO_BASELINE.to_string() };
        signals.push(signal(owner, format!("the change could not be applied: {involved}"), baseline.before && baseline.owners.is_empty(), why));
    }
    status.checks = checks;
    if let Some(found) = signals.iter().find(|found| found.attributable) {
        status.evidence = evidence(&baseline, &status, &found.detail, &facts.notes);
        return finish(status, VerificationPhase::Failed, format!("after the change: {}: {}", found.name, found.detail), now);
    }
    if let Some(found) = signals.first() {
        status.evidence = evidence(&baseline, &status, &found.detail, &facts.notes);
        return finish(status, VerificationPhase::Inconclusive, format!("{}: {}, but {}", found.name, found.detail, found.why), now);
    }
    let deadline_at = deadline_of(previous, spec, now);
    let minutes = deadline(spec.deadline_minutes);
    if !applied {
        let waiting = status.checks.iter().find(|check| !check.passed).map(|check| format!("{}{}", check.name, detail(check))).unwrap_or_default();
        if now >= deadline_at {
            status.evidence = evidence(&baseline, &status, &waiting, &facts.notes);
            return finish(status, VerificationPhase::Inconclusive, format!("the change never became live within {minutes} minutes: {waiting}"), now);
        }
        return running(status, format!("waiting for the change to go live: {waiting}"));
    }
    let Some(live) = live else {
        let (label, message, _, _) = stuck.first().cloned().unwrap_or_default();
        if now >= deadline_at {
            let culprit = stuck.iter().find(|(label, _, scheduled, touches)| *scheduled && *touches && baseline.before && baseline_lines(label, &baseline.problems).is_empty());
            if let Some((label, message, _, _)) = culprit {
                status.evidence = evidence(&baseline, &status, message, &facts.notes);
                return finish(status, VerificationPhase::Failed, format!("after the change: {label} pods did not become ready within {minutes} minutes: {message}"), now);
            }
            status.evidence = evidence(&baseline, &status, &message, &facts.notes);
            return finish(status, VerificationPhase::Inconclusive, format!("{label} pods did not finish rolling out within {minutes} minutes: {message}"), now);
        }
        return running(status, format!("waiting for {label} pods: {message}"));
    };
    let soak = soak_of(spec);
    let cutoff = deadline_at.max(live + soak + TimeDelta::minutes(2));
    let mut notes = facts.notes.clone();
    let mut waiting_for = None;
    for workload in checked() {
        match &workload.job {
            Some(JobFacts::Pending) => waiting_for = Some(format!("the Jobs of {} to be checked", workload.label)),
            Some(JobFacts::Suspended) => notes.push(format!("{} is suspended, no Job runs to check", workload.label)),
            Some(JobFacts::Waiting(Some(next))) => waiting_for = Some(format!("the first Job of {} after the change, due at {}", workload.label, stamp(*next))),
            Some(JobFacts::Waiting(None)) => notes.push(format!("{} has no run before {}, the next Job is not checked", workload.label, stamp(deadline_at))),
            Some(JobFacts::Running(job)) => waiting_for = Some(format!("Job {job} of {} to finish", workload.label)),
            Some(JobFacts::Finished(job, _)) => notes.push(format!("{}: Job {job} succeeded after the change", workload.label)),
            None => {}
        }
    }
    let pods = checked().any(|workload| workload.job.is_none());
    let soaking = pods && now - live < soak;
    let reason = match (waiting_for, soaking, facts.logs.is_some()) {
        (Some(job), _, _) => Some(format!("waiting for {job}")),
        (None, true, _) => Some(format!("soaking: live since {}, {} of {} minutes", stamp(live), (now - live).num_minutes(), soak.num_minutes())),
        (None, false, false) => Some("reading the logs of the new pods".to_string()),
        (None, false, true) => None,
    };
    if let Some(reason) = reason {
        if now >= cutoff {
            status.evidence = evidence(&baseline, &status, &reason, &notes);
            return finish(status, VerificationPhase::Inconclusive, format!("not finished by the deadline: {reason}"), now);
        }
        return running(status, reason);
    }
    let failed_owner = facts.owners.iter().find(|(_, state)| matches!(state, Rollout::Failed(_)));
    let pending_owner = facts.owners.iter().find(|(_, state)| matches!(state, Rollout::Pending(_)));
    if let Some((name, Rollout::Failed(message) | Rollout::Pending(message))) = failed_owner.or(pending_owner) {
        let failed = failed_owner.is_some();
        if failed || now >= cutoff {
            let state = if failed { "failed" } else { "did not finish" };
            let finding = format!("{name} {state}: {message}");
            status.evidence = evidence(&baseline, &status, &finding, &notes);
            return finish(status, VerificationPhase::Inconclusive, format!("the workloads stayed healthy with the change, but {finding}"), now);
        }
        return running(status, format!("the workloads are healthy, waiting for {name}: {message}"));
    }
    status.evidence = evidence(&baseline, &status, "", &notes);
    let ran = checked().any(|workload| matches!(workload.job, Some(JobFacts::Finished(..))));
    let message = match (pods, ran) {
        (true, _) => format!("the change is live since {} and stayed healthy for {} minutes", stamp(live), soak.num_minutes()),
        (false, true) => "the change is live and the first Job after it succeeded".to_string(),
        (false, false) => "the change is live, no Job runs before the deadline to check".to_string(),
    };
    finish(status, VerificationPhase::Passed, message, now)
}

fn evidence(baseline: &Baseline, status: &VerificationStatus, finding: &str, notes: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let taken = if baseline.before { "before the change" } else { "after the change was merged" };
    let health = match (baseline.owners.is_empty(), baseline.problems.is_empty() && baseline.events.is_empty()) {
        (true, true) if baseline.before => "owners and pods healthy".to_string(),
        (true, true) => "owners not failing, pod health before the change unknown".to_string(),
        _ => format!("already failing: {}", baseline.owners.iter().chain(&baseline.problems).chain(&baseline.events).cloned().collect::<Vec<_>>().join("; ")),
    };
    if !baseline.at.is_empty() {
        lines.push(format!("baseline at {} ({taken}): {health}", baseline.at));
    }
    if baseline.logs {
        lines.push(format!("baseline logs: {}", plural(baseline.permission_errors.len(), "permission error shape", "permission error shapes")));
    }
    if !baseline.rendered.is_empty() {
        lines.push(format!("expected fields: {}", baseline.rendered));
    }
    match (&status.applied_at, &status.live_since) {
        (Some(applied), Some(live)) => lines.push(format!("change applied at {applied}, live since {live}")),
        (Some(applied), None) => lines.push(format!("change applied at {applied}, rollout not finished")),
        _ => lines.push("the change never reached the workloads".to_string()),
    }
    if !finding.is_empty() {
        lines.push(flow::text(finding, 400));
    }
    lines.extend(notes.iter().cloned());
    lines.truncate(EVIDENCE);
    lines
}

fn running(status: VerificationStatus, message: String) -> VerificationStatus {
    VerificationStatus { phase: VerificationPhase::Running, message: Some(message), ..status }
}

fn container_errors(pods: &[Pod]) -> Vec<String> {
    let mut errors = Vec::new();
    for pod in pods {
        let Some(status) = &pod.status else { continue };
        for container in status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()) {
            let reason = container.state.as_ref().and_then(|state| state.waiting.as_ref()).and_then(|waiting| waiting.reason.as_deref());
            if let Some(reason) = reason.filter(|reason| CONTAINER_ERRORS.contains(reason)) {
                errors.push(format!("{} {}: {reason}", pod.name_any(), container.name));
            }
        }
    }
    errors
}

fn missing_images(template: Option<&PodSpec>, expected: &[ImageTarget]) -> Vec<String> {
    let deployed: Vec<ImageRef> = template
        .into_iter()
        .flat_map(|spec| spec.init_containers.iter().flatten().chain(spec.containers.iter()))
        .filter_map(|container| container.image.as_deref().and_then(ImageRef::parse))
        .collect();
    expected.iter().filter(|wanted| !deployed.iter().any(|image| deployed_as(wanted, image))).map(ToString::to_string).collect()
}

pub(crate) fn deployed_as(wanted: &ImageTarget, image: &ImageRef) -> bool {
    let same_name = ImageRef::parse(&wanted.name).is_some_and(|name| name.name() == image.name());
    same_name
        && match (&wanted.digest, &wanted.tag) {
            (Some(digest), _) => image.digest.as_ref() == Some(digest),
            (None, Some(tag)) => image.tag.as_ref() == Some(tag),
            (None, None) => true,
        }
}

fn pod_selector(selector: &LabelSelector) -> anyhow::Result<Selector> {
    let selector = Selector::try_from(selector.clone()).context("the pod selector is not valid")?;
    if selector.selects_all() {
        bail!("the pod selector is empty");
    }
    Ok(selector)
}

fn finish(status: VerificationStatus, phase: VerificationPhase, message: String, now: DateTime<Utc>) -> VerificationStatus {
    VerificationStatus { phase, message: Some(message), completed_at: Some(stamp(now)), ..status }
}

fn deadline(minutes: u32) -> u32 {
    if minutes == 0 { DEFAULT_DEADLINE_MINUTES } else { minutes }
}

fn detail(check: &GateCheck) -> String {
    if check.message.is_empty() { String::new() } else { format!(": {}", check.message) }
}

fn check(name: impl Into<String>, passed: bool, message: impl Into<String>) -> GateCheck {
    GateCheck { name: name.into(), passed, message: message.into() }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 { format!("1 {one}") } else { format!("{count} {many}") }
}

fn label(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

fn supported(workload: &WorkloadRef) -> bool {
    (workload.api_version == "apps/v1" && SUPPORTED_KINDS.contains(&workload.kind.as_str())) || (workload.api_version == "batch/v1" && workload.kind == "CronJob")
}

fn unique(workloads: &[WorkloadRef]) -> Vec<WorkloadRef> {
    let distinct: BTreeSet<WorkloadRef> = workloads.iter().map(|workload| WorkloadRef { container: None, ..workload.clone() }).collect();
    distinct.into_iter().collect()
}

fn stamped(text: &str, since: DateTime<Utc>) -> String {
    format!("{text} (since {})", stamp(since))
}

fn since_of(check: &GateCheck) -> Option<DateTime<Utc>> {
    let (_, rest) = check.message.rsplit_once(" (since ")?;
    parse_time(rest.strip_suffix(')')?)
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{FileChange, ValueChange};

    const NAME: &str = "ghcr.io/gucio1200/patched/ghcr.io/home-operations/sonarr";
    const DIGEST: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
    const OTHER: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const SEARXNG: &str = "Deployment selfhosted/searxng";
    const DISK: &str = "CronJob monitoring/disk-health";
    const OLD_POD: &str = "searxng-6d9f7c9b8-x2k4p";
    const NEW_POD: &str = "searxng-7c4b5d6f9-q8w3z";
    const STUCK: &str = "Kustomization flux-system/searxng is applying 0748786";
    const JOB: &str = "disk-health-29434985";

    fn deployment(generation: i64, observed: i64, ready: i32) -> Deployment {
        serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "sonarr", "namespace": "media", "generation": generation},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app.kubernetes.io/name": "sonarr"}},
                "template": {
                    "metadata": {"labels": {"app.kubernetes.io/name": "sonarr"}},
                    "spec": {
                        "initContainers": [{"name": "init", "image": "busybox:1.37"}],
                        "containers": [{"name": "app", "image": format!("{NAME}:4.0.0-patched@{DIGEST}")}]
                    }
                }
            },
            "status": {"observedGeneration": observed, "replicas": 2, "updatedReplicas": 2, "readyReplicas": ready, "availableReplicas": ready}
        }))
        .unwrap()
    }

    fn pod(name: &str, init: Option<&str>, app: Option<&str>) -> Pod {
        let container = |container: &str, waiting: Option<&str>| {
            let state = match waiting {
                Some(reason) => json!({"waiting": {"reason": reason}}),
                None => json!({"running": {}}),
            };
            json!({"name": container, "image": "app", "imageID": "", "ready": waiting.is_none(), "restartCount": 0, "state": state})
        };
        serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "media"},
            "status": {"initContainerStatuses": [container("init", init)], "containerStatuses": [container("app", app)]}
        }))
        .unwrap()
    }

    fn expected() -> ImageTarget {
        ImageTarget { name: NAME.into(), tag: Some("4.0.0-patched".into()), digest: Some(DIGEST.into()) }
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        parse_time("2026-12-13T22:50:00Z").unwrap() + TimeDelta::seconds(seconds)
    }

    fn minutes(count: i64) -> DateTime<Utc> {
        at(count * 60)
    }

    fn spec() -> VerificationSpec {
        VerificationSpec {
            remediation: "searxng".into(),
            proposal: "searxng".into(),
            merged_sha: "0748786".into(),
            pull_request: Some(5050),
            deadline_minutes: 30,
            soak_minutes: 10,
            ..VerificationSpec::default()
        }
    }

    fn baseline() -> Baseline {
        let old = ["2026-12-13 22:31:07 chown: /etc/searxng/settings.yml: Operation not permitted".to_string()];
        Baseline {
            at: stamp(at(-300)),
            pull_request: Some(5050),
            before: true,
            fields: vec![ExpectedField { workload: SEARXNG.into(), path: "/securityContext/seccompProfile/type".into(), value: "\"RuntimeDefault\"".into() }],
            rendered: "1 changed pod template fields in 1 workloads".into(),
            pods: vec![format!("selfhosted/{OLD_POD}")],
            logs: true,
            permission_errors: signals::signatures(&old),
            ..Baseline::default()
        }
    }

    fn cron_baseline() -> Baseline {
        Baseline { jobs: vec![format!("{DISK}: Job disk-health-29434980 succeeded")], fields: Vec::new(), pods: Vec::new(), ..baseline() }
    }

    fn started(baseline: Baseline) -> VerificationStatus {
        VerificationStatus { observed_generation: Some(2), phase: VerificationPhase::Running, started_at: Some(stamp(at(0))), baseline: Some(baseline), ..VerificationStatus::default() }
    }

    fn running_pod(name: &str, carries: bool) -> PodFacts {
        PodFacts { name: name.into(), carries, ready: true, scheduled: true, ..PodFacts::default() }
    }

    fn rollout(missing: &[&str], pods: Vec<PodFacts>) -> WorkloadFacts {
        WorkloadFacts {
            label: SEARXNG.into(),
            touches: true,
            missing: missing.iter().map(ToString::to_string).collect(),
            progress: Some((true, "1/1 updated, 1 ready, 1 available".into())),
            pods,
            ..WorkloadFacts::default()
        }
    }

    fn live() -> WorkloadFacts {
        rollout(&[], vec![running_pod(NEW_POD, true)])
    }

    fn cron(job: JobFacts) -> WorkloadFacts {
        WorkloadFacts { label: DISK.into(), touches: true, job: Some(job), ..WorkloadFacts::default() }
    }

    fn facts(owner: Rollout, workloads: Vec<WorkloadFacts>) -> Facts {
        Facts { owners: vec![("flux rollout".into(), owner)], workloads, ..Facts::default() }
    }

    fn applied(workloads: Vec<WorkloadFacts>) -> Facts {
        facts(Rollout::Applied, workloads)
    }

    fn soaked(mut facts: Facts, logs: Logs) -> Facts {
        facts.logs = Some(logs);
        facts
    }

    fn quiet(read: usize) -> Logs {
        Logs { read, ..Logs::default() }
    }

    fn message(status: &VerificationStatus) -> &str {
        status.message.as_deref().unwrap_or_default()
    }

    fn verification(generation: i64, merged_sha: &str, pull_request: Option<u64>, status: Option<VerificationStatus>) -> Verification {
        let spec = VerificationSpec { merged_sha: merged_sha.into(), pull_request, ..spec() };
        let mut verification = Verification::new("searxng", spec);
        verification.metadata.generation = Some(generation);
        verification.status = status;
        verification
    }

    #[test]
    fn workload_progress_compares_with_the_desired_count() {
        assert_eq!(Workload::from(deployment(3, 3, 2)).progress.verdict(), (true, "2/2 updated, 2 ready, 2 available".to_string()));
        assert_eq!(Workload::from(deployment(4, 3, 2)).progress.verdict(), (false, "generation 4 is not observed yet".to_string()));
        assert_eq!(Workload::from(deployment(3, 3, 1)).progress.verdict(), (false, "2/2 updated, 1 ready, 1 available".to_string()));
        let statefulset: StatefulSet = serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "database", "generation": 1},
            "spec": {"replicas": 3, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {}},
            "status": {"observedGeneration": 1, "replicas": 3, "updatedReplicas": 3, "readyReplicas": 3, "availableReplicas": 2}
        }))
        .unwrap();
        assert_eq!(Workload::from(statefulset).progress.verdict(), (false, "3/3 updated, 3 ready, 2 available".to_string()));
        let daemonset: DaemonSet = serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": "monitoring", "generation": 2},
            "spec": {"selector": {"matchLabels": {"app": "agent"}}, "template": {}},
            "status": {"observedGeneration": 2, "currentNumberScheduled": 4, "desiredNumberScheduled": 4, "numberMisscheduled": 0, "numberReady": 4, "numberAvailable": 4, "updatedNumberScheduled": 4}
        }))
        .unwrap();
        assert_eq!(Workload::from(daemonset).progress.verdict(), (true, "4/4 updated, 4 ready, 4 available".to_string()));
        let workload = Workload::from(deployment(1, 1, 2));
        assert_eq!(workload.labels, BTreeMap::from([("app.kubernetes.io/name".to_string(), "sonarr".to_string())]));
        assert_eq!(workload.pod["containers"][0]["name"], "app");
        assert!(workload.cron.is_none());
    }

    #[test]
    fn cronjobs_read_their_schedule_and_job_template() {
        let cronjob: CronJob = serde_json::from_value(json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "disk-health", "namespace": "monitoring", "uid": "c0ffee"},
            "spec": {
                "schedule": "*/5 * * * *",
                "jobTemplate": {"spec": {"template": {
                    "metadata": {"labels": {"app.kubernetes.io/name": "disk-health"}},
                    "spec": {"restartPolicy": "OnFailure", "containers": [{"name": "smartctl", "image": "ghcr.io/example/smartctl:7.5"}]}
                }}}
            }
        }))
        .unwrap();
        let workload = Workload::from(cronjob);
        let schedule = workload.cron.unwrap();
        assert_eq!((schedule.schedule.as_str(), schedule.suspended, schedule.uid.as_str()), ("*/5 * * * *", false, "c0ffee"));
        assert_eq!(workload.pod["containers"][0]["name"], "smartctl");
        assert_eq!(workload.labels.get("app.kubernetes.io/name").map(String::as_str), Some("disk-health"));
        assert_eq!(workload.progress, Progress::default());
    }

    #[test]
    fn waiting_containers_with_errors_are_reported() {
        let pods = [pod("sonarr-1", None, Some("CrashLoopBackOff")), pod("sonarr-2", Some("ErrImagePull"), Some("PodInitializing")), pod("sonarr-3", None, Some("ContainerCreating"))];
        assert_eq!(container_errors(&pods), ["sonarr-1 app: CrashLoopBackOff", "sonarr-2 init: ErrImagePull"]);
        assert!(container_errors(&[pod("sonarr-4", None, None)]).is_empty());
        assert_eq!(pod_facts(&pods[0], true).errors, ["sonarr-1 app: CrashLoopBackOff"]);
    }

    #[test]
    fn recent_restarts_are_dated_and_old_ones_ignored() {
        let restarted_pod: Pod = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": OLD_POD, "namespace": "selfhosted"},
            "status": {"containerStatuses": [{
                "name": "app", "image": "searxng", "imageID": "", "ready": true, "restartCount": 3,
                "state": {"running": {}},
                "lastState": {"terminated": {"exitCode": 1, "finishedAt": "2026-12-13T22:30:00Z"}}
            }]}
        }))
        .unwrap();
        assert_eq!(restarted(&restarted_pod, at(0)), parse_time("2026-12-13T22:30:00Z"));
        assert_eq!(restarted(&restarted_pod, minutes(41)), None);
        assert_eq!(restarts(&restarted_pod), 3);
        assert_eq!(restarted(&pod("sonarr-1", None, None), at(0)), None);
    }

    #[test]
    fn expected_images_match_by_digest_or_else_by_tag() {
        let deployed = ImageRef::parse(&format!("{NAME}:4.0.0-patched@{DIGEST}")).unwrap();
        let wanted = |tag: Option<&str>, digest: Option<&str>| ImageTarget { name: NAME.into(), tag: tag.map(Into::into), digest: digest.map(Into::into) };
        assert!(deployed_as(&wanted(Some("4.0.0"), Some(DIGEST)), &deployed));
        assert!(!deployed_as(&wanted(Some("4.0.0-patched"), Some(OTHER)), &deployed));
        assert!(deployed_as(&wanted(Some("4.0.0-patched"), None), &deployed));
        assert!(!deployed_as(&wanted(Some("4.0.0"), None), &deployed));
        let upstream = ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: None, digest: Some(DIGEST.into()) };
        assert!(!deployed_as(&upstream, &deployed));
        let python = ImageTarget { name: "docker.io/library/python".into(), tag: Some("3.15-alpine".into()), digest: None };
        assert!(deployed_as(&python, &ImageRef::parse("python:3.15-alpine").unwrap()));
    }

    #[test]
    fn missing_images_are_named() {
        let template = Workload::from(deployment(1, 1, 2)).template;
        assert!(missing_images(template.as_ref(), &[expected()]).is_empty());
        let init = ImageTarget { name: "busybox".into(), tag: Some("1.37".into()), digest: None };
        assert!(missing_images(template.as_ref(), &[init]).is_empty());
        let old = ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: Some("4.0.0".into()), digest: None };
        assert_eq!(missing_images(template.as_ref(), &[old]), ["ghcr.io/home-operations/sonarr:4.0.0"]);
    }

    #[test]
    fn pod_selectors_combine_labels_and_expressions() {
        let selector: LabelSelector = serde_json::from_value(json!({
            "matchLabels": {"app": "sonarr"},
            "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]
        }))
        .unwrap();
        assert_eq!(pod_selector(&selector).unwrap().to_string(), "app=sonarr,tier in (web)");
        assert!(pod_selector(&LabelSelector::default()).is_err());
    }

    #[test]
    fn workloads_are_checked_once_and_cronjobs_are_supported() {
        let workload = |api_version: &str, kind: &str, container: Option<&str>| WorkloadRef {
            api_version: api_version.into(),
            kind: kind.into(),
            namespace: "media".into(),
            name: "sonarr".into(),
            container: container.map(Into::into),
        };
        let distinct = unique(&[workload("apps/v1", "Deployment", Some("app")), workload("apps/v1", "Deployment", Some("sidecar")), workload("apps/v1", "Deployment", None)]);
        assert_eq!(distinct, [workload("apps/v1", "Deployment", None)]);
        assert!(supported(&workload("apps/v1", "StatefulSet", None)));
        assert!(supported(&workload("batch/v1", "CronJob", None)));
        assert!(!supported(&workload("batch/v1", "Job", None)));
        assert!(!supported(&workload("batch/v1", "Deployment", None)));
        assert_eq!(label(&workload("apps/v1", "DaemonSet", None)), "DaemonSet media/sonarr");
        let extra = Baseline { workloads: vec![workload("apps/v1", "Deployment", None), workload("apps/v1", "StatefulSet", None)], ..Baseline::default() };
        let spec = VerificationSpec { workloads: vec![workload("apps/v1", "Deployment", Some("app"))], ..VerificationSpec::default() };
        assert_eq!(checked_workloads(&spec, &extra), [workload("apps/v1", "Deployment", None), workload("apps/v1", "StatefulSet", None)]);
    }

    #[test]
    fn markers_name_the_changed_keys_and_added_objects() {
        let change = |key: &str| ValueChange { file: "k8s/apps/selfhosted/searxng/app/helmrelease.yaml".into(), key: key.into(), value: "x".into(), ..ValueChange::default() };
        let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: searxng\nspec:\n  podSelector: {}\n";
        let proposal = ProposalSpec {
            changes: vec![change("spec.values.defaultPodOptions.securityContext.seccompProfile.type"), change("spec.values.controllers.searxng.containers.app.securityContext.runAsUser")],
            files: vec![FileChange { path: "k8s/apps/selfhosted/searxng/app/networkpolicy.yaml".into(), content: Some(policy.into()) }],
            ..ProposalSpec::default()
        };
        let found = markers(&proposal);
        assert_eq!(found, [vec!["NetworkPolicy/".to_string(), "searxng".to_string()], vec!["runAsUser".to_string()], vec!["seccompProfile".to_string()]]);
        assert!(involves("Deployment.apps \"searxng\" is invalid: spec.template.spec.securityContext.seccompProfile.type: Unsupported value", &found));
        assert!(involves("NetworkPolicy/selfhosted/searxng dry-run failed: field not declared in schema", &found));
        assert!(!involves("Deployment/selfhosted/searxng status: 'InProgress'", &found));
        assert!(!involves("NetworkPolicy/selfhosted/other dry-run failed", &found));
    }

    #[test]
    fn a_baseline_freezes_once_the_pod_templates_move() {
        let earlier = Baseline { templates: vec![format!("{SEARXNG}=0a1b2c3d4e5f")], ..Baseline::default() };
        assert!(!moved(&earlier, &[format!("{SEARXNG}=0a1b2c3d4e5f")]));
        assert!(moved(&earlier, &[format!("{SEARXNG}=99aa88bb77cc")]));
        assert!(!moved(&earlier, &["Deployment selfhosted/other=99aa88bb77cc".into()]));
    }

    #[test]
    fn logs_compare_with_the_baseline_by_shape() {
        let known = baseline().permission_errors;
        let lines = [
            "2026-12-13 23:02:41 chown: /etc/searxng/settings.yml: Operation not permitted".to_string(),
            "2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied".to_string(),
        ];
        let logs = compare(&known, &lines, 2);
        assert_eq!((logs.read, logs.fresh), (2, 1));
        assert_eq!(logs.excerpts, ["2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied"]);
    }

    #[test]
    fn verifications_keep_the_baseline_of_their_pull_request_across_the_merge() {
        let pending = VerificationStatus { observed_generation: Some(1), message: Some("waiting for the merge".into()), baseline: Some(baseline()), ..VerificationStatus::default() };
        assert_eq!(resume(&verification(1, "", Some(5050), Some(pending.clone())), at(0)), Some(pending.clone()));
        let fresh = resume(&verification(1, "", Some(5050), None), at(0)).unwrap();
        assert_eq!((fresh.phase, fresh.started_at.as_deref(), fresh.baseline.as_ref()), (VerificationPhase::Pending, None, None));
        let merged = resume(&verification(2, "0748786", Some(5050), Some(pending.clone())), at(0)).unwrap();
        assert_eq!((merged.phase, merged.started_at.as_deref()), (VerificationPhase::Running, Some("2026-12-13T22:50:00Z")));
        assert_eq!(merged.baseline, Some(baseline()));
        assert_eq!(merged.message, None);
        let other = resume(&verification(2, "0748786", Some(5051), Some(pending)), at(0)).unwrap();
        assert_eq!(other.baseline, None);
        let running = VerificationStatus { observed_generation: Some(2), ..merged.clone() };
        assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(running.clone())), at(60)), Some(running.clone()));
        let restarted = resume(&verification(3, "0748786", Some(5050), Some(running.clone())), at(60)).unwrap();
        assert_eq!((restarted.started_at.as_deref(), restarted.baseline), (Some("2026-12-13T22:51:00Z"), Some(baseline())));
        let finished = VerificationStatus { phase: VerificationPhase::Inconclusive, ..running };
        assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(finished)), at(60)), None);
    }

    #[test]
    fn statuses_are_written_only_when_they_change() {
        let status = started(baseline());
        assert_eq!(scheduled(Some(&status), status.clone(), Some(POLL), at(0)), None);
        let changed = VerificationStatus { message: Some("soaking".into()), ..status.clone() };
        let written = scheduled(Some(&status), changed, Some(POLL), at(0)).unwrap();
        assert_eq!(written.retry_at.as_deref(), Some("2026-12-13T22:51:00Z"));
        assert_eq!(scheduled(None, status, None, at(0)).unwrap().retry_at, None);
    }

    #[test]
    fn a_stuck_owner_and_a_change_that_never_went_live_is_inconclusive() {
        let missing = "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"";
        let stuck = || facts(Rollout::Pending(STUCK.into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
        let waiting = judge(&started(baseline()), stuck(), &spec(), minutes(5));
        assert_eq!(waiting.phase, VerificationPhase::Running);
        assert_eq!(message(&waiting), format!("waiting for the change to go live: flux rollout: {STUCK}"));
        assert_eq!((waiting.applied_at.as_deref(), waiting.live_since.as_deref()), (None, None));
        assert_eq!(judge(&waiting, stuck(), &spec(), minutes(29)).phase, VerificationPhase::Running);
        let late = judge(&waiting, stuck(), &spec(), minutes(30));
        assert_eq!(late.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&late), format!("the change never became live within 30 minutes: flux rollout: {STUCK}"));
        assert_eq!(late.completed_at.as_deref(), Some("2026-12-13T23:20:00Z"));
        assert_eq!(
            late.evidence,
            [
                "baseline at 2026-12-13T22:45:00Z (before the change): owners and pods healthy",
                "baseline logs: 1 permission error shape",
                "expected fields: 1 changed pod template fields in 1 workloads",
                "the change never reached the workloads",
                format!("flux rollout: {STUCK}").as_str(),
            ]
        );
        let names: Vec<(&str, bool)> = late.checks.iter().map(|check| (check.name.as_str(), check.passed)).collect();
        assert_eq!(names, [("flux rollout", false), ("Deployment selfhosted/searxng change", false), ("Deployment selfhosted/searxng pods", false), ("Deployment selfhosted/searxng containers", true)]);
        assert_eq!(late.checks[1].message, missing);
    }

    #[test]
    fn a_change_live_in_the_pods_is_judged_even_when_the_owner_lags() {
        let first = judge(&started(baseline()), facts(Rollout::Pending(STUCK.into()), vec![live()]), &spec(), minutes(2));
        assert_eq!(first.phase, VerificationPhase::Running);
        assert_eq!((first.applied_at.as_deref(), first.live_since.as_deref()), (Some("2026-12-13T22:52:00Z"), Some("2026-12-13T22:52:00Z")));
        assert_eq!(message(&first), "soaking: live since 2026-12-13T22:52:00Z, 0 of 10 minutes");
        let owner_waits = judge(&first, soaked(facts(Rollout::Pending(STUCK.into()), vec![live()]), quiet(2)), &spec(), minutes(12));
        assert_eq!(owner_waits.phase, VerificationPhase::Running);
        assert_eq!(message(&owner_waits), format!("the workloads are healthy, waiting for flux rollout: {STUCK}"));
        let passed = judge(&owner_waits, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(13));
        assert_eq!(passed.phase, VerificationPhase::Passed);
        let late = judge(&owner_waits, soaked(facts(Rollout::Pending(STUCK.into()), vec![live()]), quiet(2)), &spec(), minutes(30));
        assert_eq!(late.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&late), format!("the workloads stayed healthy with the change, but flux rollout did not finish: {STUCK}"));
    }

    #[test]
    fn a_live_change_soaks_before_it_passes() {
        let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
        assert_eq!(first.phase, VerificationPhase::Running);
        assert_eq!(message(&first), "soaking: live since 2026-12-13T22:52:00Z, 0 of 10 minutes");
        assert_eq!(first.restarts, BTreeMap::from([(NEW_POD.to_string(), 0)]));
        let soaking = judge(&first, applied(vec![live()]), &spec(), minutes(7));
        assert_eq!(message(&soaking), "soaking: live since 2026-12-13T22:52:00Z, 5 of 10 minutes");
        let reading = judge(&soaking, applied(vec![live()]), &spec(), minutes(12));
        assert_eq!((reading.phase, message(&reading)), (VerificationPhase::Running, "reading the logs of the new pods"));
        let passed = judge(&soaking, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(12));
        assert_eq!(passed.phase, VerificationPhase::Passed);
        assert_eq!(message(&passed), "the change is live since 2026-12-13T22:52:00Z and stayed healthy for 10 minutes");
        assert_eq!(passed.completed_at.as_deref(), Some("2026-12-13T23:02:00Z"));
        let names: Vec<&str> = passed.checks.iter().map(|check| check.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "flux rollout",
                "Deployment selfhosted/searxng change",
                "Deployment selfhosted/searxng pods",
                "Deployment selfhosted/searxng containers",
                "Deployment selfhosted/searxng restarts",
                "Deployment selfhosted/searxng events",
                "dependents",
                "permission errors"
            ]
        );
        assert!(passed.checks.iter().all(|check| check.passed), "{:?}", passed.checks);
        assert_eq!(passed.checks[1].message, "the pod template carries the change");
        assert_eq!(passed.checks[7].message, "no new permission errors in 2 log reads");
        assert_eq!(passed.evidence.last().map(String::as_str), Some("change applied at 2026-12-13T22:52:00Z, live since 2026-12-13T22:52:00Z"));
    }

    #[test]
    fn new_permission_errors_after_the_change_fail_it() {
        let known = baseline().permission_errors;
        let lines = [
            "2026-12-13 23:02:41 chown: /etc/searxng/settings.yml: Operation not permitted".to_string(),
            "2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied".to_string(),
        ];
        let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
        let failed = judge(&first, soaked(applied(vec![live()]), compare(&known, &lines, 2)), &spec(), minutes(12));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        let excerpt = "1 new permission error line: 2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied";
        assert_eq!(message(&failed), format!("after the change: permission errors: {excerpt}"));
        assert!(failed.checks.iter().any(|check| check.name == LOGS_CHECK && !check.passed && check.message == excerpt));
        assert!(failed.evidence.iter().any(|line| line == excerpt), "{:?}", failed.evidence);

        let same = soaked(applied(vec![live()]), compare(&known, &lines[..1], 2));
        assert_eq!(judge(&first, same, &spec(), minutes(12)).phase, VerificationPhase::Passed);

        let unknown = Baseline { logs: false, permission_errors: Vec::new(), ..baseline() };
        let first = judge(&started(unknown), applied(vec![live()]), &spec(), minutes(2));
        let inconclusive = judge(&first, soaked(applied(vec![live()]), compare(&[], &lines, 2)), &spec(), minutes(12));
        assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
        assert!(message(&inconclusive).ends_with(", but no logs from before the change exist to compare with"), "{}", message(&inconclusive));
    }

    #[test]
    fn crashing_new_pods_fail_once_the_error_persists() {
        let crashing = || {
            let mut workload = live();
            workload.pods[0].ready = false;
            workload.pods[0].errors = vec![format!("{NEW_POD} app: CrashLoopBackOff")];
            applied(vec![workload])
        };
        let first = judge(&started(baseline()), crashing(), &spec(), minutes(3));
        assert_eq!(first.phase, VerificationPhase::Running);
        let containers = first.checks.iter().find(|check| check.name == format!("{SEARXNG} containers")).unwrap();
        assert_eq!(containers.message, format!("{NEW_POD} app: CrashLoopBackOff (since 2026-12-13T22:53:00Z)"));
        assert_eq!(judge(&first, crashing(), &spec(), at(210)).phase, VerificationPhase::Running);
        let failed = judge(&first, crashing(), &spec(), minutes(4));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} containers: {NEW_POD} app: CrashLoopBackOff for at least a minute"));
        assert_eq!(judge(&first, applied(vec![live()]), &spec(), minutes(4)).phase, VerificationPhase::Running);

        let unhealthy = Baseline { problems: vec![format!("{SEARXNG}: pod {OLD_POD} is not ready")], ..baseline() };
        let first = judge(&started(unhealthy), crashing(), &spec(), minutes(3));
        let inconclusive = judge(&first, crashing(), &spec(), minutes(4));
        assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
        assert_eq!(
            message(&inconclusive),
            format!("{SEARXNG} containers: {NEW_POD} app: CrashLoopBackOff for at least a minute, but the pods were already failing before the change ({SEARXNG}: pod {OLD_POD} is not ready)")
        );
    }

    #[test]
    fn restarts_after_the_change_went_live_fail_it() {
        let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
        let mut restarting = live();
        restarting.pods[0].restarts = 2;
        let failed = judge(&first, applied(vec![restarting]), &spec(), minutes(6));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} restarts: {NEW_POD} restarted 2 times since the change went live"));
        let mut replaced = live();
        replaced.pods = vec![PodFacts { name: "searxng-7c4b5d6f9-m2n7c".into(), restarts: 1, ..running_pod("", true) }];
        let moved_on = judge(&first, applied(vec![replaced]), &spec(), minutes(6));
        assert_eq!(moved_on.phase, VerificationPhase::Running);
        assert_eq!(moved_on.restarts, BTreeMap::from([("searxng-7c4b5d6f9-m2n7c".to_string(), 1)]));
    }

    #[test]
    fn failure_events_fail_unless_the_baseline_saw_them() {
        let event = format!("Unhealthy on Pod {NEW_POD} (x4): Readiness probe failed: Get \"http://pod:8080/healthz\": context deadline exceeded");
        let warned = || {
            let mut workload = live();
            workload.events = vec![event.clone()];
            applied(vec![workload])
        };
        let failed = judge(&started(baseline()), warned(), &spec(), minutes(4));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} events: {event}"));
        let seen = Baseline { events: vec![format!("{SEARXNG}: Unhealthy on Pod {OLD_POD} (x9): Readiness probe failed")], ..baseline() };
        let inconclusive = judge(&started(seen), warned(), &spec(), minutes(4));
        assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
        assert!(message(&inconclusive).contains(", but the same kind of events were seen before the change"), "{}", message(&inconclusive));
    }

    #[test]
    fn an_owner_failure_that_names_the_change_fails_at_once() {
        let failure = "Kustomization flux-system/searxng: Deployment.apps \"searxng\" is invalid: spec.template.spec.securityContext.seccompProfile.type: Unsupported value";
        let missing = "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"";
        let mut found = facts(Rollout::Failed(failure.into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
        found.involved = Some(("flux rollout".into(), failure.into()));
        let failed = judge(&started(baseline()), found, &spec(), minutes(3));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: flux rollout: the change could not be applied: {failure}"));
        let unrelated = facts(Rollout::Failed("Kustomization flux-system/searxng: dependency 'flux-system/cert-manager' is not ready".into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
        assert_eq!(judge(&started(baseline()), unrelated, &spec(), minutes(3)).phase, VerificationPhase::Running);
    }

    #[test]
    fn an_owner_failing_while_the_change_stays_healthy_is_inconclusive() {
        let failure = "Kustomization flux-system/searxng: health check failed after 5m0s: timeout waiting for: [Deployment/selfhosted/redis status: 'InProgress']";
        let first = judge(&started(baseline()), facts(Rollout::Failed(failure.into()), vec![live()]), &spec(), minutes(2));
        assert_eq!(first.phase, VerificationPhase::Running);
        let result = judge(&first, soaked(facts(Rollout::Failed(failure.into()), vec![live()]), quiet(2)), &spec(), minutes(12));
        assert_eq!(result.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&result), format!("the workloads stayed healthy with the change, but flux rollout failed: {failure}"));
    }

    #[test]
    fn pods_with_the_change_that_never_become_ready_fail_at_the_deadline() {
        let unready = |scheduled: bool| {
            let mut workload = live();
            workload.pods[0].ready = false;
            workload.pods[0].scheduled = scheduled;
            workload.progress = Some((false, "1/1 updated, 0 ready, 0 available".into()));
            applied(vec![workload])
        };
        let waiting = judge(&started(baseline()), unready(true), &spec(), minutes(10));
        assert_eq!(waiting.phase, VerificationPhase::Running);
        let progress = format!("not ready: {NEW_POD}; 1/1 updated, 0 ready, 0 available");
        assert_eq!(message(&waiting), format!("waiting for {SEARXNG} pods: {progress}"));
        let failed = judge(&waiting, unready(true), &spec(), minutes(30));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} pods did not become ready within 30 minutes: {progress}"));
        let unscheduled = judge(&waiting, unready(false), &spec(), minutes(30));
        assert_eq!(unscheduled.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&unscheduled), format!("{SEARXNG} pods did not finish rolling out within 30 minutes: {progress}"));
        let old = judge(&waiting, applied(vec![rollout(&[], vec![running_pod(NEW_POD, true), running_pod(OLD_POD, false)])]), &spec(), minutes(12));
        assert_eq!(message(&old), format!("waiting for {SEARXNG} pods: 1 pod without the change: {OLD_POD}; 1/1 updated, 1 ready, 1 available"));
    }

    #[test]
    fn broken_dependents_and_webhooks_fail_once_they_persist() {
        let watched = Baseline { ready: vec!["Certificate selfhosted/searxng-tls".into()], webhooks: vec!["webhook.cert-manager.io".into()], ..baseline() };
        let broken = || {
            let mut found = applied(vec![live()]);
            found.dependents = vec!["Certificate selfhosted/searxng-tls is no longer ready: Issuing certificate as Secret does not exist".into()];
            found
        };
        let first = judge(&started(watched.clone()), broken(), &spec(), minutes(2));
        assert_eq!(first.phase, VerificationPhase::Running);
        let failed = judge(&first, broken(), &spec(), minutes(3));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), "after the change: dependents: Certificate selfhosted/searxng-tls is no longer ready: Issuing certificate as Secret does not exist");
        let hooked = || {
            let mut found = applied(vec![live()]);
            found.webhooks = vec!["webhook webhook.cert-manager.io has no ready endpoints behind service cert-manager/cert-manager-webhook".into()];
            found
        };
        let first = judge(&started(watched), hooked(), &spec(), minutes(2));
        assert!(first.checks.iter().any(|check| check.name == WEBHOOKS_CHECK && !check.passed));
        let failed = judge(&first, hooked(), &spec(), minutes(3));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert!(message(&failed).starts_with("after the change: webhooks: webhook webhook.cert-manager.io has no ready endpoints"));
    }

    #[test]
    fn cronjobs_pass_once_the_first_job_after_the_change_succeeds() {
        let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
        assert_eq!(first.phase, VerificationPhase::Running);
        assert_eq!(message(&first), format!("waiting for the Jobs of {DISK} to be checked"));
        let due = judge(&first, applied(vec![cron(JobFacts::Waiting(Some(minutes(5))))]), &spec(), minutes(3));
        assert_eq!(message(&due), format!("waiting for the first Job of {DISK} after the change, due at 2026-12-13T22:55:00Z"));
        let running = judge(&due, applied(vec![cron(JobFacts::Running(JOB.into()))]), &spec(), minutes(6));
        assert_eq!(message(&running), format!("waiting for Job {JOB} of {DISK} to finish"));
        let passed = judge(&running, soaked(applied(vec![cron(JobFacts::Finished(JOB.into(), JobState::Succeeded))]), quiet(1)), &spec(), minutes(7));
        assert_eq!(passed.phase, VerificationPhase::Passed);
        assert_eq!(message(&passed), "the change is live and the first Job after it succeeded");
        assert!(passed.evidence.iter().any(|line| *line == format!("{DISK}: Job {JOB} succeeded after the change")), "{:?}", passed.evidence);
    }

    #[test]
    fn cronjobs_fail_when_the_first_job_after_the_change_fails() {
        let failed_job = || {
            let mut workload = cron(JobFacts::Finished(JOB.into(), JobState::Failed("BackoffLimitExceeded: Job has reached the specified backoff limit".into())));
            workload.events = vec![format!("BackOff on Pod {JOB}-x7k2p (x5): Back-off restarting failed container smartctl in pod {JOB}-x7k2p")];
            applied(vec![workload])
        };
        let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
        let failed = judge(&first, failed_job(), &spec(), minutes(7));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(
            message(&failed),
            format!(
                "after the change: {DISK} job: Job {JOB} failed: BackoffLimitExceeded: Job has reached the specified backoff limit; BackOff on Pod {JOB}-x7k2p (x5): Back-off restarting failed container smartctl in pod {JOB}-x7k2p"
            )
        );
        let flaky = Baseline { jobs: vec![format!("{DISK}: Job disk-health-29434980 failed: BackoffLimitExceeded: Job has reached the specified backoff limit")], ..cron_baseline() };
        let first = judge(&started(flaky), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
        let inconclusive = judge(&first, failed_job(), &spec(), minutes(7));
        assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
        assert!(message(&inconclusive).contains(", but the last Job before the change failed too"), "{}", message(&inconclusive));
    }

    #[test]
    fn review_unscheduled_new_pod_is_inconclusive_not_failed() {
        let note = "0/6 nodes are available: 6 Insufficient memory. preemption: 0/6 nodes are available: 6 No preemption victims found for incoming pod.";
        let event = signals::Seen { kind: "Pod".into(), name: NEW_POD.into(), reason: "FailedScheduling".into(), note: note.into(), count: 1, at: Some(minutes(5)) };
        let starts = BTreeMap::from([(NEW_POD.to_string(), Some(minutes(1) + STARTUP_GRACE))]);
        let events = signals::failures(&[event], &starts, &BTreeSet::new(), Some(minutes(1)));
        assert_eq!(events.len(), 1, "{events:?}");
        let pending = PodFacts { name: NEW_POD.into(), carries: true, ready: false, scheduled: false, ..PodFacts::default() };
        let mut workload = rollout(&[], vec![pending]);
        workload.progress = Some((false, "1/1 updated, 0 ready, 0 available".into()));
        workload.events = events;
        let verdict = judge(&started(baseline()), applied(vec![workload]), &spec(), minutes(5));
        assert_ne!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }

    #[test]
    fn unscheduled_events_are_listed_but_other_failure_events_still_count() {
        let unscheduled = format!("FailedScheduling on Pod {NEW_POD}: 0/6 nodes are available: 6 Insufficient memory.");
        let crashing = format!("BackOff on Pod {NEW_POD} (x3): Back-off restarting failed container app");
        assert!(signals::unscheduled(&unscheduled));
        assert!(!signals::unscheduled(&crashing));
        assert!(!signals::unscheduled("FailedSchedulingPolicy on Pod x: y"));
        let warned = |events: Vec<String>| {
            let mut workload = live();
            workload.events = events;
            applied(vec![workload])
        };
        let listed = judge(&started(baseline()), warned(vec![unscheduled.clone()]), &spec(), minutes(4));
        assert_eq!(listed.phase, VerificationPhase::Running, "{}", message(&listed));
        assert!(listed.checks.iter().any(|check| check.name == format!("{SEARXNG} events") && !check.passed));
        let failed = judge(&started(baseline()), warned(vec![unscheduled, crashing.clone()]), &spec(), minutes(4));
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} events: {crashing}"));
    }

    #[test]
    fn containers_failing_before_the_change_was_applied_are_not_blamed_on_it() {
        let unrendered = Baseline { fields: Vec::new(), rendered: "0 changed pod template fields in 0 workloads".into(), ..baseline() };
        let crashing = |owner: Rollout| {
            let pod = PodFacts { name: OLD_POD.into(), carries: true, ready: false, scheduled: true, errors: vec![format!("{OLD_POD} app: CrashLoopBackOff")], ..PodFacts::default() };
            let workload = WorkloadFacts { label: SEARXNG.into(), touches: false, progress: Some((true, "1/1 updated, 1 ready, 1 available".into())), pods: vec![pod], ..WorkloadFacts::default() };
            facts(owner, vec![workload])
        };
        let pending = judge(&started(unrendered), crashing(Rollout::Pending(STUCK.into())), &spec(), minutes(1));
        let later = judge(&pending, crashing(Rollout::Applied), &spec(), minutes(3));
        assert_eq!(later.applied_at.as_deref(), Some(stamp(minutes(3)).as_str()));
        assert_eq!(later.phase, VerificationPhase::Inconclusive, "{}", message(&later));
        assert!(message(&later).contains("but the containers were already failing before the change was applied"), "{}", message(&later));
    }

    #[test]
    fn without_a_baseline_from_before_the_change_nothing_is_reverted() {
        let after_merge = Baseline { before: false, ..baseline() };
        let warned = || {
            let mut workload = live();
            workload.events = vec![format!("BackOff on Pod {NEW_POD} (x3): Back-off restarting failed container app")];
            let mut found = applied(vec![workload]);
            found.dependents = vec!["Certificate selfhosted/searxng is no longer ready: Issuing: the issuer is not ready".into()];
            found
        };
        let first = judge(&started(after_merge), warned(), &spec(), minutes(3));
        assert_eq!(first.phase, VerificationPhase::Inconclusive, "{}", message(&first));
        assert!(message(&first).ends_with(&format!(", but {NO_BASELINE}")), "{}", message(&first));
    }

    #[test]
    fn review_container_errors_before_the_change_is_applied_do_not_fail() {
        let unrendered = Baseline { fields: Vec::new(), rendered: "0 changed pod template fields in 0 workloads".into(), ..baseline() };
        let crashing = || {
            let pod = PodFacts { name: OLD_POD.into(), carries: true, ready: false, scheduled: true, errors: vec![format!("{OLD_POD} app: CrashLoopBackOff")], ..PodFacts::default() };
            let workload = WorkloadFacts { label: SEARXNG.into(), touches: false, progress: Some((true, "1/1 updated, 1 ready, 1 available".into())), pods: vec![pod], ..WorkloadFacts::default() };
            facts(Rollout::Pending(STUCK.into()), vec![workload])
        };
        let first = judge(&started(unrendered), crashing(), &spec(), minutes(1));
        let second = judge(&first, crashing(), &spec(), minutes(2));
        assert_eq!(second.applied_at, None);
        assert_ne!(second.phase, VerificationPhase::Failed, "{}", message(&second));
    }

    #[test]
    fn review_unknown_health_before_the_change_is_not_attributable() {
        let after_merge = Baseline { before: false, fields: Vec::new(), pods: Vec::new(), logs: false, permission_errors: Vec::new(), rendered: format!("{NOT_RENDERED}: the merge came before the baseline"), ..baseline() };
        let crashing = || {
            let mut workload = live();
            workload.pods[0].ready = false;
            workload.pods[0].errors = vec![format!("{NEW_POD} app: CrashLoopBackOff")];
            applied(vec![workload])
        };
        let first = judge(&started(after_merge), crashing(), &spec(), minutes(3));
        let second = judge(&first, crashing(), &spec(), minutes(4));
        assert_ne!(second.phase, VerificationPhase::Failed, "{} / {:?}", message(&second), second.evidence);
    }

    #[test]
    fn review_an_untouched_workload_does_not_decide_the_deadline_verdict() {
        const OTHER_LABEL: &str = "Deployment selfhosted/a-redis";
        let untouched = || {
            let flaky = PodFacts { name: "a-redis-0".into(), carries: true, ready: false, scheduled: true, ..PodFacts::default() };
            WorkloadFacts { label: OTHER_LABEL.into(), touches: false, progress: Some((true, "1/1 updated, 0 ready, 0 available".into())), pods: vec![flaky], ..WorkloadFacts::default() }
        };
        let found = || applied(vec![untouched(), live()]);
        let first = judge(&started(baseline()), found(), &spec(), minutes(2));
        let late = judge(&first, found(), &spec(), minutes(30));
        assert_ne!(late.phase, VerificationPhase::Failed, "{}", message(&late));
    }

    #[test]
    fn cronjobs_without_a_run_before_the_deadline_pass_with_a_note() {
        let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
        let passed = judge(&first, soaked(applied(vec![cron(JobFacts::Waiting(None))]), quiet(0)), &spec(), minutes(3));
        assert_eq!(passed.phase, VerificationPhase::Passed);
        assert_eq!(message(&passed), "the change is live, no Job runs before the deadline to check");
        assert!(passed.evidence.iter().any(|line| *line == format!("{DISK} has no run before 2026-12-13T23:20:00Z, the next Job is not checked")), "{:?}", passed.evidence);
        let suspended = judge(&first, soaked(applied(vec![cron(JobFacts::Suspended)]), quiet(0)), &spec(), minutes(3));
        assert_eq!(suspended.phase, VerificationPhase::Passed);
        let overdue = judge(&first, applied(vec![cron(JobFacts::Waiting(Some(minutes(5))))]), &spec(), minutes(32));
        assert_eq!(overdue.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&overdue), format!("not finished by the deadline: waiting for the first Job of {DISK} after the change, due at 2026-12-13T22:55:00Z"));
    }
}
