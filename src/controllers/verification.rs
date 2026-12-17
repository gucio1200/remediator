mod blame;
mod signals;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use futures::{AsyncReadExt, StreamExt};
use k8s_openapi::api::admissionregistration::v1::{MutatingWebhookConfiguration, ValidatingWebhookConfiguration};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ContainerStatus, Pod, PodSpec, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, Patch, PatchParams, Preconditions};
use kube::core::Selector;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;
use serde_json::{Value, json};
use tracing::{info, warn};

use self::signals::{Consumer, Cron, FailedCalls, JobState, Line, Seen};
use crate::api::{
    Baseline, CustomKind, ExpectedField, GateCheck, ImageTarget, MANAGER, Proposal, ProposalPhase, ProposalSpec, RemediationPolicy, Survey, TemplateLeaves, Verification, VerificationPhase,
    VerificationSpec, VerificationStatus, WorkloadRef,
};
use crate::context::{Context, Error, current};
use crate::controllers::proposal::trials::{self as rendering, Comparison, Templates};
use crate::controllers::proposal;
use crate::flow;
use crate::metrics::ResultLabel;
use crate::modules::forges::PullState;
use crate::modules::platforms::{self, Rollout};
use crate::tools::dependents::{self, Dependent, Look, Operator};
use crate::tools::image::ImageRef;
use crate::tools::workload::{self, Live, Progress, Schedule, View};
use crate::tools::{posture, trial, work};

const POLL: Duration = Duration::from_secs(60);
const BASELINE_POLL: Duration = Duration::from_secs(300);
const CONCURRENCY: u16 = 4;
const LAG: TimeDelta = TimeDelta::seconds(60);
const SETTLED: TimeDelta = TimeDelta::minutes(3);
const REPEATED_CALLS: i32 = 3;
const RESTART_WINDOW: TimeDelta = TimeDelta::hours(1);
const HANDOVER: TimeDelta = TimeDelta::minutes(5);
const DEFAULT_DEADLINE_MINUTES: u32 = 30;
const DEFAULT_SOAK_MINUTES: u32 = 10;
const CONTAINERS: &str = " containers";
const DEPENDENTS_CHECK: &str = "dependents";
const WEBHOOKS_CHECK: &str = "webhooks";
const CALLS_CHECK: &str = "webhook calls";
const LOGS_CHECK: &str = "permission errors";
const STARTING: [&str; 2] = ["ContainerCreating", "PodInitializing"];
const UNFIXABLE: [&str; 2] = ["CreateContainerConfigError", "InvalidImageName"];
const LOG_BYTES: usize = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const LOG_PODS: usize = 10;
const SHAPES: usize = 1_000;
const MARKER_MIN: usize = 6;
const ADDED_RESOURCE: &str = "resources[+]";
const EVIDENCE: usize = 8;
const NAMED: usize = 3;
const LEAVES: usize = 5_000;
const NOT_RENDERED: &str = "not rendered";
const NO_BASELINE: &str = "no baseline from before the change exists to compare with";
const UNCHECKED: &str = "so its rollout was not checked";
const BEGAN_EARLIER: &str = "it began before the change was applied";
const UNSURVEYED: &str = "custom resources: not checked, because the baseline was recorded by an earlier version of the operator that did not look for them";

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Verification>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(CONCURRENCY))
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
        match step_for(fate(ctx, spec).await, spec, now) {
            Step::Record => {
                let baseline = record(ctx, &policy, verification, previous.baseline.as_ref(), now).await;
                let message = format!("waiting for the merge, baseline recorded at {}", baseline.at);
                (VerificationStatus { phase: VerificationPhase::Pending, message: Some(message), baseline: Some(baseline), ..previous }, Some(BASELINE_POLL))
            }
            Step::Forget(reason) => {
                forget(ctx, verification, reason).await?;
                return Ok(Action::await_change());
            }
            Step::Wait(wait) => return Ok(Action::requeue(wait)),
            Step::Take(sha) => {
                take(ctx, verification, &sha).await?;
                return Ok(Action::await_change());
            }
            Step::Settle(reason) => (VerificationStatus { phase: VerificationPhase::Inconclusive, message: Some(reason), completed_at: Some(stamp(now)), ..previous }, None),
        }
    } else {
        let delivered = delivered(ctx, &policy, &spec.proposal).await;
        let baseline = match previous.baseline.clone() {
            Some(baseline) => matching(baseline, delivered.as_ref().map(content).as_deref()),
            None => record(ctx, &policy, verification, None, now).await,
        };
        let previous = VerificationStatus { baseline: Some(baseline), ..previous };
        let facts = observe(ctx, &policy, verification, delivered.as_ref(), &previous, now).await;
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

#[derive(Debug, PartialEq)]
enum Fate {
    Open,
    Ended(&'static str),
    Merged(Option<String>, Option<DateTime<Utc>>),
}

#[derive(Debug, PartialEq)]
enum Step {
    Record,
    Forget(&'static str),
    Wait(Duration),
    Take(String),
    Settle(String),
}

async fn fate(ctx: &Context, spec: &VerificationSpec) -> Fate {
    let proposal = match ctx.api::<Proposal>().get_opt(&spec.proposal).await {
        Ok(found) => found,
        Err(error) => {
            warn!(proposal = %spec.proposal, error = %format!("{error:#}"), "the proposal could not be read");
            return Fate::Open;
        }
    };
    let Some(proposal) = proposal else {
        return Fate::Ended("the proposal is gone");
    };
    let status = proposal.status.unwrap_or_default();
    let pull = status.pull_request.as_ref();
    if spec.pull_request.is_some() && pull.map(|pull| pull.number) != spec.pull_request {
        return Fate::Ended("the proposal no longer follows this pull request");
    }
    match status.phase {
        ProposalPhase::Closed => Fate::Ended("the pull request was closed"),
        ProposalPhase::Merged => Fate::Merged(pull.and_then(|pull| pull.merged_sha.clone()).filter(|sha| !sha.is_empty()), status.updated_at.as_deref().and_then(parse_time)),
        _ => Fate::Open,
    }
}

fn step_for(fate: Fate, spec: &VerificationSpec, now: DateTime<Utc>) -> Step {
    let judged = TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)));
    match fate {
        Fate::Open => Step::Record,
        Fate::Ended(reason) => Step::Forget(reason),
        Fate::Merged(_, Some(seen)) if now - seen < HANDOVER => Step::Wait((HANDOVER - (now - seen).max(TimeDelta::zero())).to_std().unwrap_or(BASELINE_POLL)),
        Fate::Merged(None, _) => Step::Settle(format!("the pull request was merged, but its merge commit is not known, {UNCHECKED}")),
        Fate::Merged(Some(sha), Some(seen)) if now - seen < judged => Step::Take(sha),
        Fate::Merged(Some(_), seen) => {
            let noticed = seen.map_or_else(|| "at an unknown time".to_string(), |seen| format!("at {}", stamp(seen)));
            Step::Settle(format!("the merge of the pull request was noticed {noticed} and reached this check only at {}, too late to judge its rollout", stamp(now)))
        }
    }
}

async fn forget(ctx: &Context, verification: &Verification, reason: &str) -> anyhow::Result<()> {
    let name = verification.name_any();
    let preconditions = Preconditions { uid: verification.uid(), resource_version: verification.resource_version() };
    match ctx.api::<Verification>().delete(&name, &DeleteParams::default().preconditions(preconditions)).await {
        Ok(_) => info!(verification = %name, %reason, "the pending verification is removed"),
        Err(kube::Error::Api(status)) if matches!(status.code, 404 | 409) => {}
        Err(error) => return Err(error).context("remove the pending verification"),
    }
    Ok(())
}

async fn take(ctx: &Context, verification: &Verification, sha: &str) -> anyhow::Result<()> {
    let name = verification.name_any();
    let patch = json!({"metadata": {"resourceVersion": verification.resource_version()}, "spec": {"mergedSha": sha}});
    let params = PatchParams { field_manager: Some(MANAGER.into()), ..PatchParams::default() };
    match ctx.api::<Verification>().patch(&name, &params, &Patch::Merge(&patch)).await {
        Ok(_) => info!(verification = %name, %sha, "the merge is taken from the proposal"),
        Err(kube::Error::Api(status)) if matches!(status.code, 404 | 409) => {}
        Err(error) => return Err(error).context("take the merge from the proposal"),
    }
    Ok(())
}

struct Workload {
    progress: Progress,
    selector: Selector,
    template: PodSpec,
    pod: Value,
    labels: Labels,
    annotations: Labels,
    cron: Option<Schedule>,
}

type Labels = BTreeMap<String, String>;
type Unchecked = String;

impl Workload {
    fn read(object: &Value) -> anyhow::Result<Workload> {
        let view = View::of(object).context("it has no pod template")?;
        let cron = view.schedule();
        let (progress, selector) = if cron.is_some() { (Progress::default(), Selector::default()) } else { (view.progress()?, pod_selector(view.selector())?) };
        let template = trial::pod_spec(view.pod)?;
        let pod = serde_json::to_value(&template).unwrap_or(Value::Null);
        Ok(Workload { progress, selector, template, pod, labels: view.labels(), annotations: view.annotations(), cron })
    }

    fn prints(&self) -> Vec<String> {
        signals::prints(&self.pod, &self.labels, &self.annotations)
    }
}

async fn load(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Result<(Workload, Vec<Pod>), Unchecked>> {
    let read = match workload::live(&ctx.client, workload).await? {
        Live::Found(object) => Workload::read(&object).map_err(|reason| format!("{reason:#}")),
        Live::Missing => Err("not found".to_string()),
        Live::Unreadable(reason) => Err(reason),
    };
    let state = match read {
        Ok(state) if state.cron.is_none() => state,
        settled => return Ok(settled.map(|state| (state, Vec::new()))),
    };
    let pods = Api::<Pod>::namespaced(ctx.client.clone(), &workload.namespace).list(&ListParams::default().labels_from(&state.selector)).await.context("listing its pods")?;
    Ok(Ok((state, pods.items.into_iter().filter(|pod| pod.metadata.deletion_timestamp.is_none() && !ended(pod)).collect())))
}

fn rolls_out(workload: &WorkloadRef) -> bool {
    workload::rolls_out(&workload.api_version, &workload.kind)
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

fn ended(pod: &Pod) -> bool {
    pod.status.as_ref().and_then(|status| status.phase.as_deref()).is_some_and(|phase| matches!(phase, "Succeeded" | "Failed"))
}

fn containers(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
}

fn waiting(container: &ContainerStatus) -> Option<&str> {
    container.state.as_ref()?.waiting.as_ref()?.reason.as_deref()
}

fn restarts(pod: &Pod) -> i32 {
    containers(pod).map(|container| container.restart_count).sum()
}

fn ended_at(container: &ContainerStatus) -> Option<DateTime<Utc>> {
    let finished = container.last_state.as_ref()?.terminated.as_ref()?.finished_at.as_ref()?;
    DateTime::from_timestamp(finished.0.as_second(), 0)
}

fn restarted(pod: &Pod) -> Option<DateTime<Utc>> {
    containers(pod).filter_map(ended_at).max()
}

fn crashes(pod: &Pod) -> impl Iterator<Item = (&ContainerStatus, DateTime<Utc>)> {
    let initial = |container: &ContainerStatus| pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten()).any(|init| init.name == container.name);
    containers(pod).filter_map(move |container| {
        let last = container.last_state.as_ref()?.terminated.as_ref()?;
        let by_node = last.exit_code == 255 && last.reason.as_deref() == Some("Unknown");
        let finished = last.exit_code == 0 && initial(container);
        Some((container, ended_at(container).filter(|_| !by_node && !finished)?))
    })
}

fn crashed_again(pod: &Pod) -> Option<DateTime<Utc>> {
    let again = |container: &ContainerStatus| !container.ready && container.restart_count + i32::from(waiting(container).is_some()) > 1;
    crashes(pod).filter(|(container, _)| again(container)).map(|(_, at)| at).max()
}

fn resumed(pod: &Pod) -> Option<DateTime<Utc>> {
    crashes(pod).map(|(container, at)| at.max(started(pod, &container.name).unwrap_or_default())).max()
}

fn started(pod: &Pod, container: &str) -> Option<DateTime<Utc>> {
    let state = containers(pod).find(|status| status.name == container)?.state.as_ref()?;
    let running = state.running.as_ref().and_then(|running| running.started_at.as_ref());
    let time = running.or_else(|| state.terminated.as_ref()?.started_at.as_ref())?;
    DateTime::from_timestamp(time.0.as_second(), 0)
}

fn pod_value(pod: &Pod) -> Value {
    pod.spec.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null)
}

fn checked_fields<'a>(fields: &'a [ExpectedField], label: &str) -> Vec<&'a ExpectedField> {
    fields.iter().filter(|field| field.workload == label && field.value.is_some()).collect()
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

async fn compare(baseline: &Baseline, label: &str, lines: Vec<Line>) -> Vec<Fresh> {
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

async fn delivered(ctx: &Context, policy: &RemediationPolicy, name: &str) -> Option<ProposalSpec> {
    match ctx.api::<Proposal>().get_opt(name).await {
        Ok(found) => found.and_then(|found| proposal::delivered(&found, &policy.spec)),
        Err(error) => {
            warn!(proposal = name, error = %format!("{error:#}"), "the proposal could not be read");
            None
        }
    }
}

fn content(spec: &ProposalSpec) -> String {
    flow::fingerprint(&serde_json::to_string(&(&spec.replacements, &spec.changes, &spec.files)).unwrap_or_default())
}

fn matching(baseline: Baseline, change: Option<&str>) -> Baseline {
    let Some(change) = change.filter(|change| !baseline.change.is_empty() && baseline.change != *change) else {
        return baseline;
    };
    let leaves = baseline.leaves.into_iter().map(|entry| TemplateLeaves { rendered: false, ..entry }).collect();
    Baseline { change: change.to_string(), fields: Vec::new(), leaves, rendered: format!("{NOT_RENDERED}: the change was replaced after the baseline"), ..baseline }
}

#[derive(Debug, Default)]
struct Expected {
    fields: Vec<ExpectedField>,
    workloads: Vec<WorkloadRef>,
    known: BTreeSet<String>,
    summary: String,
}

impl Expected {
    fn missing(reason: &str) -> Expected {
        Expected { summary: flow::text(&format!("{NOT_RENDERED}: {reason}"), 300), ..Expected::default() }
    }

    fn recorded(baseline: &Baseline) -> Expected {
        Expected {
            fields: baseline.fields.clone(),
            workloads: baseline.workloads.clone(),
            known: baseline.leaves.iter().filter(|entry| entry.rendered).map(|entry| entry.workload.clone()).collect(),
            summary: baseline.rendered.clone(),
        }
    }

    fn of(compared: Comparison) -> Expected {
        let mut fields: Vec<ExpectedField> = compared.pairs.iter().flat_map(|pair| signals::changed_fields(&label(&pair.workload), &pair.control, &pair.candidate)).collect();
        let total = fields.len();
        for field in fields.iter_mut().skip(signals::FIELD_LIMIT) {
            field.value = None;
        }
        fields.extend(compared.metadata.iter().map(|change| ExpectedField { workload: label(&change.workload), path: signals::metadata_path(change.field, &change.key), value: None }));
        let mut known: BTreeSet<String> = compared.workloads.iter().map(label).collect();
        if fields.len() > signals::PATH_LIMIT {
            fields.truncate(signals::FIELD_LIMIT);
            known.clear();
        }
        let workloads: Vec<WorkloadRef> = compared.pairs.into_iter().map(|pair| pair.workload).collect();
        let checked = if total > signals::FIELD_LIMIT { format!(", the first {} are checked", signals::FIELD_LIMIT) } else { String::new() };
        let summary = format!("{total} changed pod template fields in {} workloads{checked}", workloads.len());
        Expected { fields, workloads, known, summary }
    }
}

async fn render(ctx: &Context, policy: &RemediationPolicy, remediation: &str, spec: &ProposalSpec) -> Expected {
    let expected = async {
        let snapshot = ctx.snapshot(policy).await?;
        let changed = proposal::changed_files(spec, &snapshot.files);
        if changed.is_empty() {
            bail!("the base branch already has the change");
        }
        let mut files = snapshot.files.clone();
        files.extend(changed.iter().map(|(path, text)| (path.clone(), text.clone())));
        let templates = rendering::Cluster::new(ctx, remediation).await?;
        let renderings = templates.renderings(&snapshot.files, &files, &changed).await?;
        work::heavy(move || Expected::of(rendering::compare(&renderings))).await
    };
    expected.await.unwrap_or_else(|error| Expected::missing(&format!("{error:#}")))
}

async fn still_open(ctx: &Context, policy: &RemediationPolicy, spec: &VerificationSpec) -> bool {
    let Some(number) = spec.pull_request else {
        return true;
    };
    let state = async { ctx.forge(policy).await?.state(number).await };
    match state.await {
        Ok(state) => state == PullState::Open,
        Err(error) => {
            warn!(pull_request = number, error = %format!("{error:#}"), "the state of the pull request is not known, the earlier baseline stays");
            false
        }
    }
}

fn examine(workload: &WorkloadRef, state: &Workload, pods: &[Pod], now: DateTime<Utc>) -> Vec<String> {
    let mut problems = Vec::new();
    let (rolled_out, progress) = state.progress.verdict();
    if !rolled_out {
        problems.push(progress);
    }
    for pod in pods {
        if !pod_condition(pod, "Ready") {
            problems.push(format!("pod {} is not ready", pod.name_any()));
        }
        if let Some(restarted) = restarted(pod).filter(|at| now - *at <= RESTART_WINDOW) {
            problems.push(format!("pod {} restarted at {}, {} restarts", pod.name_any(), stamp(restarted), restarts(pod)));
        }
        problems.extend(container_errors(pod));
    }
    problems.into_iter().map(|problem| format!("{}: {problem}", label(workload))).collect()
}

fn last_finished(jobs: &[Job]) -> Option<&Job> {
    jobs.iter().rev().find(|job| signals::job_state(job) != JobState::Running)
}

pub async fn healthy(ctx: &Context, workloads: &[WorkloadRef]) -> bool {
    let mut checked = false;
    for workload in &unique(workloads) {
        let (state, pods) = match load(ctx, workload).await {
            Ok(Ok(found)) => found,
            Ok(Err(_)) if !rolls_out(workload) => continue,
            _ => return false,
        };
        let sound = match &state.cron {
            Some(schedule) => last_finished(&jobs_of(ctx, workload, schedule).await).is_some_and(|job| signals::job_state(job) == JobState::Succeeded),
            None => examine(workload, &state, &pods, Utc::now()).is_empty(),
        };
        if !sound {
            return false;
        }
        checked = true;
    }
    checked
}

async fn record(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, earlier: Option<&Baseline>, now: DateTime<Utc>) -> Baseline {
    let spec = &verification.spec;
    let merged = !spec.merged_sha.is_empty();
    let delivered = delivered(ctx, policy, &spec.proposal).await;
    let change = delivered.as_ref().map(content).or_else(|| earlier.map(|earlier| earlier.change.clone())).unwrap_or_default();
    let reusable = earlier.filter(|earlier| earlier.change == change && !earlier.leaves.is_empty() && !earlier.rendered.is_empty() && !earlier.rendered.starts_with(NOT_RENDERED));
    let expected = match (reusable, &delivered) {
        (Some(earlier), _) => Expected::recorded(earlier),
        (None, _) if merged => Expected::missing("the merge came before the baseline"),
        (None, Some(change)) => render(ctx, policy, &spec.remediation, change).await,
        (None, None) => Expected::missing("the change in the pull request is not known"),
    };
    let known = expected.known;
    let mut baseline =
        Baseline { at: stamp(now), pull_request: spec.pull_request, change, fields: expected.fields, workloads: expected.workloads, rendered: expected.summary, ..Baseline::default() };
    let workloads = checked_workloads(spec, &baseline);
    let (mut comparable, mut carried) = (false, false);
    let mut log_pods: Vec<(String, &WorkloadRef, Vec<String>)> = Vec::new();
    let mut operators: Vec<Operator> = Vec::new();
    let mut consumers: Vec<Consumer> = Vec::new();
    for workload in &workloads {
        let label = label(workload);
        let Ok(Ok((state, pods))) = load(ctx, workload).await else {
            continue;
        };
        let fields = checked_fields(&baseline.fields, &label);
        if !fields.is_empty() || !spec.expected_images.is_empty() {
            comparable = true;
            carried |= signals::missing(&state.pod, &fields).is_empty() && missing_images(Some(&state.template), &spec.expected_images).is_empty();
        }
        baseline.templates.push(format!("{label}={}", flow::fingerprint(&state.pod.to_string())));
        let room = LEAVES.saturating_sub(baseline.leaves.iter().map(|entry| entry.leaves.len()).sum());
        let leaves = Some(state.prints()).filter(|leaves| leaves.len() <= room).unwrap_or_default();
        let recent = pods.iter().filter_map(created).min().filter(|at| now - *at < soak_of(spec)).map(stamp);
        baseline.leaves.push(TemplateLeaves { workload: label.clone(), rendered: known.contains(&label), leaves, recent });
        consumers.push(Consumer { namespace: workload.namespace.clone(), labels: state.labels.clone() });
        operators.extend(Operator::of(&workload.namespace, &workload.name, &state.pod));
        if let Some(schedule) = &state.cron {
            if let Some(job) = last_finished(&jobs_of(ctx, workload, schedule).await) {
                let outcome = match signals::job_state(job) {
                    JobState::Failed(reason) => format!("failed: {reason}"),
                    _ => "succeeded".to_string(),
                };
                baseline.jobs.push(format!("{label}: Job {} {outcome}", job.name_any()));
                let pods = job_pods(ctx, &workload.namespace, &job.name_any()).await;
                log_pods.push((label, workload, pods.iter().map(ResourceExt::name_any).collect()));
            }
            continue;
        }
        baseline.pods.extend(pods.iter().map(|pod| format!("{}/{}", workload.namespace, pod.name_any())));
        baseline.problems.extend(examine(workload, &state, &pods, now));
        log_pods.push((label, workload, pods.iter().map(ResourceExt::name_any).collect()));
    }
    baseline.before = if comparable { !carried } else { !merged };
    if let Some(earlier) = earlier.filter(|earlier| earlier.before && carried) {
        return earlier.clone();
    }
    for platform in platforms::select(ctx, policy).await {
        match platform.health(ctx, &workloads).await {
            Ok(failing) => baseline.owners.extend(failing),
            Err(error) => warn!(platform = platform.name(), error = %format!("{error:#}"), "the owners could not be checked"),
        }
    }
    baseline.survey = survey(ctx, earlier, &operators, now).await;
    let look = dependents::look(&ctx.client, baseline.survey.as_ref().map_or(&[], |survey| &survey.kinds)).await;
    remember(&mut baseline, earlier, look, now);
    let mut events = Events::default();
    for hook in hooks(ctx, &consumers).await {
        let calls = signals::webhook_failures(&events.everywhere(ctx).await, &hook.name);
        if calls.last.is_none_or(|last| now - last >= SETTLED) && hook_problems(ctx, &hook).await.is_empty() {
            baseline.webhooks.push(hook.name);
        }
    }
    if baseline.before {
        baseline.phrases = trial::phrases();
        baseline.excerpts = earlier.map(|earlier| earlier.excerpts.clone()).unwrap_or_default();
        let mut shapes: BTreeSet<String> = earlier.into_iter().flat_map(|earlier| earlier.permission_errors.iter().cloned()).collect();
        let same = earlier.filter(|earlier| earlier.pods == baseline.pods && earlier.jobs == baseline.jobs && earlier.phrases == baseline.phrases);
        for (label, workload, pods) in log_pods {
            let known = same.and_then(|earlier| Some((*earlier.whole_logs.get(&label)?, parse_time(&earlier.at)?)));
            let since = known.map(|(_, at)| (now - at + LAG).num_seconds());
            let log = read_logs(ctx, &workload.namespace, &pods, since, &baseline.phrases).await;
            let whole = match known {
                Some((whole, _)) => (!log.missed).then_some(whole && log.whole),
                None => (log.read > 0).then_some(log.whole),
            };
            baseline.whole_logs.extend(whole.map(|whole| (label, whole)));
            if let Ok((found, excerpts)) = work::heavy(move || (signals::shapes(&log.lines), trial::excerpts(log.lines.iter().map(|line| &line.text)))).await {
                shapes.extend(found);
                if baseline.excerpts.is_empty() {
                    baseline.excerpts = excerpts;
                }
            }
        }
        if shapes.len() > SHAPES {
            baseline.whole_logs.values_mut().for_each(|whole| *whole = false);
        }
        baseline.permission_errors = shapes.into_iter().take(SHAPES).collect();
    }
    if !merged && !still_open(ctx, policy, spec).await {
        if let Some(earlier) = earlier {
            return earlier.clone();
        }
        baseline.before = comparable && !carried;
    }
    if baseline.before { baseline } else { unproven(baseline) }
}

fn unproven(baseline: Baseline) -> Baseline {
    let Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, .. } = Baseline::default();
    Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, ..baseline }
}

#[derive(Debug, Default)]
struct Log {
    lines: Vec<Line>,
    read: usize,
    missed: bool,
    whole: bool,
}

async fn read_log(api: &Api<Pod>, name: &str, params: &LogParams) -> anyhow::Result<(String, bool)> {
    let mut log = Vec::new();
    api.log_stream(name, params).await?.read_to_end(&mut log).await?;
    let cut = log.len() >= LOG_BYTES;
    if cut {
        log.truncate(log.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1));
    }
    Ok((String::from_utf8_lossy(&log).into_owned(), cut))
}

async fn read_logs(ctx: &Context, namespace: &str, pods: &[String], since: Option<i64>, phrases: &[String]) -> Log {
    let api = Api::<Pod>::namespaced(ctx.client.clone(), namespace);
    let mut found = Log { whole: pods.len() <= LOG_PODS, ..Log::default() };
    let mut source = 0;
    for name in pods.iter().take(LOG_PODS) {
        let Ok(Some(pod)) = api.get_opt(name).await else {
            found.missed = true;
            continue;
        };
        let containers: Vec<String> = pod.spec.iter().flat_map(|spec| spec.init_containers.iter().flatten().chain(spec.containers.iter())).map(|container| container.name.clone()).collect();
        for container in containers {
            source += 1;
            let started = started(&pod, &container);
            let head = LogParams { container: Some(container), limit_bytes: i64::try_from(LOG_BYTES).ok(), since_seconds: since, timestamps: true, ..LogParams::default() };
            let tail = LogParams { tail_lines: Some(LOG_LINES), ..head.clone() };
            for (first, params) in [(true, head), (false, tail)] {
                let Ok((log, cut)) = read_log(&api, name, &params).await else {
                    found.missed = true;
                    continue;
                };
                found.read += 1;
                let complete = !cut && log.len() < LOG_BYTES / 2;
                let (name, phrases) = (name.clone(), phrases.to_vec());
                let scan = work::heavy(move || (signals::permission_lines(&log, &name, source, &phrases), signals::reaches_back(&log, started)));
                let (lines, reaches_back) = scan.await.unwrap_or_default();
                found.whole &= !first || (!cut && (reaches_back || since.is_some()));
                found.lines.extend(lines);
                if complete {
                    break;
                }
            }
        }
    }
    found.whole &= found.read > 0 && !found.missed;
    found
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

async fn survey(ctx: &Context, earlier: Option<&Baseline>, operators: &[Operator], now: DateTime<Utc>) -> Option<Survey> {
    if operators.is_empty() {
        return Some(Survey::default());
    }
    let known = earlier.and_then(|earlier| earlier.survey.clone()).filter(|survey| survey.accounts == dependents::accounts(operators));
    if known.as_ref().and_then(|survey| parse_time(survey.renew_at.as_deref()?)).is_some_and(|at| now < at) {
        return known;
    }
    match dependents::survey(&ctx.client, operators, now).await {
        Ok(found) => Some(found),
        Err(error) => {
            let error = format!("{error:#}");
            warn!(%error, "the rights of the workloads could not be reviewed");
            known.or_else(|| Some(Survey { notes: vec![format!("they could not be checked: {error}")], ..Survey::default() }))
        }
    }
}

fn remember(baseline: &mut Baseline, earlier: Option<&Baseline>, look: Look, now: DateTime<Utc>) {
    let recent = earlier.into_iter().flat_map(|earlier| earlier.unsteady.clone()).filter(|(_, at)| parse_time(at).is_some_and(|at| now - at <= RESTART_WINDOW));
    let unready = look.states.iter().filter(|item| !item.ready).map(|item| (item.label.clone(), stamp(now)));
    baseline.unsteady = recent.chain(unready).collect();
    let recording: BTreeSet<&str> = look.states.iter().filter(|item| item.records_checks()).map(Dependent::kind).collect();
    baseline.records_checks = recording.into_iter().map(String::from).collect();
    baseline.ready = look.states.into_iter().filter(|item| item.ready).map(|item| item.label).collect();
    baseline.unread = look.notes;
}

fn kinds_of(survey: &Survey, baseline: &Baseline) -> Vec<CustomKind> {
    let named: BTreeSet<&str> = baseline.ready.iter().chain(baseline.unsteady.keys()).map(|label| dependents::kind_of(label)).collect();
    survey.kinds.iter().filter(|kind| named.contains(kind.kind.as_str())).cloned().collect()
}

async fn hooks(ctx: &Context, consumers: &[Consumer]) -> Vec<signals::Hook> {
    if consumers.is_empty() {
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
        let owners: Vec<&Labels> = consumers.iter().filter(|consumer| consumer.namespace == hook.namespace).map(|consumer| &consumer.labels).collect();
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

async fn hook_problems(ctx: &Context, hook: &signals::Hook) -> Vec<String> {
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
    problems
}

#[derive(Debug, Default)]
struct Facts {
    watched_since: DateTime<Utc>,
    owners: Vec<(String, Rollout)>,
    involved: Option<(String, String)>,
    workloads: Vec<WorkloadFacts>,
    dependents: Vec<Dependent>,
    webhooks: Vec<String>,
    calls: BTreeMap<String, FailedCalls>,
    logs: Option<Logs>,
    notes: Vec<String>,
}

#[derive(Debug, Default)]
struct Logs {
    read: usize,
    fresh: Vec<Fresh>,
}

#[derive(Clone, Debug)]
struct Fresh {
    line: String,
    doubt: Option<String>,
}

#[derive(Debug, Default)]
struct WorkloadFacts {
    label: String,
    skipped: Option<String>,
    problem: Option<String>,
    touches: bool,
    others: Vec<String>,
    recent: Option<String>,
    missing: Vec<String>,
    progress: Option<(bool, String)>,
    pods: Vec<PodFacts>,
    events: Vec<String>,
    job: Option<JobFacts>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct PodFacts {
    name: String,
    uid: String,
    carries: bool,
    ready: bool,
    failing: bool,
    blocked: bool,
    restarts: i32,
    resumed: Option<DateTime<Utc>>,
    crashed_again: Option<DateTime<Utc>>,
    errors: Vec<String>,
}

impl PodFacts {
    fn state(&self) -> String {
        if self.errors.is_empty() { self.name.clone() } else { self.errors.join(", ") }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum JobFacts {
    Pending,
    Suspended,
    Waiting(Option<DateTime<Utc>>),
    Running(String),
    Finished(String, JobState),
}

fn deadline_of(status: &VerificationStatus, spec: &VerificationSpec, watched_since: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    let from = status.applied_at.as_deref().or(status.started_at.as_deref()).and_then(parse_time).unwrap_or(now);
    from.max(watched_since) + TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)))
}

fn soak_of(spec: &VerificationSpec) -> TimeDelta {
    TimeDelta::minutes(i64::from(if spec.soak_minutes == 0 { DEFAULT_SOAK_MINUTES } else { spec.soak_minutes }))
}

async fn observe(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, change: Option<&ProposalSpec>, previous: &VerificationStatus, now: DateTime<Utc>) -> Facts {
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

async fn inspect(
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
    let print = format!("{label}={}", flow::fingerprint(&state.pod.to_string()));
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

fn own_images(state: &Workload, fields: &[&ExpectedField], images: &[ImageTarget]) -> BTreeSet<String> {
    let expected = |image: &Value| image.as_str().and_then(ImageRef::parse).is_some_and(|image| images.iter().any(|wanted| deployed_as(wanted, &image)));
    let own = |path: &str, image: &Value| signals::image_path(path) && (fields.iter().any(|field| field.path == path) || expected(image));
    signals::leaves(&state.pod).into_iter().filter(|(path, image)| own(path, image)).map(|(path, _)| path).collect()
}

fn others(state: &Workload, baseline: &Baseline, label: &str, images: &BTreeSet<String>, markers: &[Vec<String>]) -> Vec<String> {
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

fn pod_facts(pod: &Pod, carries: bool, own_images: &BTreeSet<String>) -> PodFacts {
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

fn markers(spec: &ProposalSpec) -> Vec<Vec<String>> {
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

fn involves(message: &str, markers: &[Vec<String>]) -> bool {
    let common = |part: &String| part.bytes().all(|byte| byte.is_ascii_lowercase());
    let in_path = |marker: &[String]| ['.', '/'].into_iter().any(|separator| message.contains(&format!("{separator}{}", marker.join(&separator.to_string()))));
    let named = |marker: &Vec<String>| if marker.iter().all(common) { in_path(marker) } else { marker.iter().all(|part| message.contains(part.as_str())) };
    !signals::transient(message) && markers.iter().any(named)
}

#[derive(Debug)]
struct Signal {
    name: String,
    detail: String,
    doubt: Option<String>,
}

struct Trouble<'a> {
    name: String,
    problem: String,
    last: DateTime<Utc>,
    workload: Option<&'a WorkloadFacts>,
    lead: Option<(DateTime<Utc>, Option<String>)>,
}

fn named(items: &[String]) -> String {
    let shown = items.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > NAMED { format!("{shown} and {} more", items.len() - NAMED) } else { shown }
}

fn foreign(workload: &WorkloadFacts) -> Option<String> {
    let others = (!workload.others.is_empty()).then(|| format!("other changes reached {} too ({})", workload.label, named(&workload.others)));
    others.or_else(|| workload.recent.as_ref().map(|at| format!("the pods of {} ran only since {at} when the baseline was recorded", workload.label)))
}

fn began(previous: &VerificationStatus, name: &str, now: DateTime<Utc>) -> DateTime<Utc> {
    previous.checks.iter().find(|old| old.name == name && !old.passed).and_then(since_of).unwrap_or(now)
}

fn healed(previous: &VerificationStatus, name: &str, now: DateTime<Utc>) -> String {
    match previous.checks.iter().find(|old| old.name == name) {
        Some(old) if old.passed => old.message.clone(),
        Some(old) => format!("{} until {}", old.message, stamp(now)),
        None => String::new(),
    }
}

fn explained(problem: &str, events: &[String]) -> String {
    std::iter::once(problem).chain(events.iter().take(NAMED).map(String::as_str)).collect::<Vec<_>>().join("; ")
}

fn judge(previous: &VerificationStatus, facts: Facts, spec: &VerificationSpec, now: DateTime<Utc>) -> VerificationStatus {
    let baseline = previous.baseline.clone().unwrap_or_default();
    let mut status = VerificationStatus { checks: Vec::new(), evidence: Vec::new(), ..previous.clone() };
    let soak = soak_of(spec);
    let settled = |since: DateTime<Utc>| now - since >= SETTLED;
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
    let checked = || facts.workloads.iter().filter(|workload| workload.skipped.is_none() && workload.problem.is_none());
    let touched = checked().any(|workload| workload.touches);
    let carried = checked().any(|workload| workload.touches && workload.missing.is_empty());
    let applied = templates_live && (owners_applied || carried);
    if applied && status.applied_at.is_none() {
        status.applied_at = Some(stamp(now));
    }
    let applied_at = status.applied_at.as_deref().and_then(parse_time);
    let mut notes = facts.notes.clone();
    notes.extend(checked().filter_map(foreign));
    notes.extend(checked().filter(|workload| !workload.events.is_empty()).map(|workload| format!("warnings about {}: {}", workload.label, named(&workload.events))));
    let no_baseline = (!baseline.before).then(|| NO_BASELINE.to_string());
    let mixed = checked().find_map(foreign);
    let doubt = |workload: &WorkloadFacts, since: DateTime<Utc>| {
        let failed_jobs = baseline.jobs.iter().filter(|line| line.contains(" failed"));
        let known: Vec<&str> = baseline.problems.iter().chain(failed_jobs).filter_map(|line| line.strip_prefix(&workload.label)?.strip_prefix(": ")).collect();
        let unproven = (!known.is_empty()).then(|| format!("{} was not known to be healthy before the change ({})", workload.label, known.join("; ")));
        let elsewhere = (touched && !workload.touches).then(|| format!("the change does not touch {}", workload.label));
        let earlier = (!workload.touches && applied_at.is_some_and(|at| since < at)).then(|| BEGAN_EARLIER.to_string());
        [no_baseline.clone(), unproven, foreign(workload), elsewhere, earlier].into_iter().flatten().next()
    };
    let mut rolled = applied;
    let mut unready = None;
    let mut stalled = None;
    let mut signals = Vec::new();
    for workload in checked().filter(|workload| workload.job.is_none()) {
        let name = format!("{} pods", workload.label);
        let (progress_ok, progress) = workload.progress.clone().unwrap_or((true, String::new()));
        let old: Vec<&str> = workload.pods.iter().filter(|pod| workload.touches && !pod.carries).map(|pod| pod.name.as_str()).collect();
        let waiting: Vec<&PodFacts> = workload.pods.iter().filter(|pod| pod.carries && !pod.ready).collect();
        let mut message = Vec::new();
        if !old.is_empty() {
            message.push(format!("{} without the change: {}", plural(old.len(), "pod", "pods"), old.join(", ")));
        }
        if !waiting.is_empty() {
            message.push(format!("not ready: {}", waiting.iter().map(|pod| pod.state()).collect::<Vec<_>>().join(", ")));
        }
        message.push(progress);
        let message = message.join("; ");
        if progress_ok && old.is_empty() && waiting.is_empty() {
            checks.push(check(&name, true, message));
            continue;
        }
        let since = began(previous, &name, now);
        checks.push(check(&name, false, stamped(&message, since)));
        let detail = explained(&message, &workload.events);
        let problem = format!("{name}: {detail}");
        let blamed = waiting.iter().any(|pod| pod.failing) || (waiting.is_empty() && workload.events.iter().any(|line| signals::refused(line)));
        let lasts = blamed && applied_at.is_some_and(|at| settled(since.max(at)));
        let doubt = doubt(workload, since).filter(|_| lasts);
        if lasts && doubt.is_none() {
            let crashed = waiting.iter().filter(|pod| pod.failing).filter_map(|pod| pod.crashed_again).max();
            if let Some(at) = applied_at.filter(|_| status.live_since.is_none())
                && crashed.is_some_and(|crashed| crashed - at.max(facts.watched_since) >= soak)
            {
                signals.push(Signal { name, detail: format!("still crashing {} minutes after it was applied: {detail}", (now - at).num_minutes()), doubt: None });
            }
            stalled.get_or_insert(problem.clone());
        }
        unready.get_or_insert(doubt.map_or_else(|| problem.clone(), |doubt| format!("{problem}, but {doubt}")));
        rolled = false;
    }
    if rolled && status.live_since.is_none() {
        status.live_since = Some(stamp(now));
    }
    let live = status.live_since.as_deref().and_then(parse_time);
    if applied || live.is_some() {
        status.stalled = stalled.filter(|_| live.is_none());
    }
    let soaked_at = live.or(applied_at).unwrap_or(now).max(facts.watched_since) + soak;
    let recount = previous.retry_at.as_deref().and_then(parse_time).is_some_and(|at| at < facts.watched_since + POLL);
    if live.is_some() {
        let current: Vec<&PodFacts> = checked().filter(|workload| workload.job.is_none()).flat_map(|workload| &workload.pods).filter(|pod| pod.carries).collect();
        status.restarts.retain(|uid, _| current.iter().any(|pod| pod.uid == *uid));
        for pod in current {
            if pod.ready {
                status.restarts.entry(pod.uid.clone()).or_insert(pod.restarts);
            }
            if let Some(known) = status.restarts.get_mut(&pod.uid).filter(|_| recount || pod.resumed.is_none()) {
                *known = pod.restarts;
            }
        }
    }
    let mut unsettled: Vec<String> = Vec::new();
    let mut troubles = Vec::new();
    for workload in checked() {
        let pods = || workload.pods.iter().filter(|pod| pod.carries);
        let soaking = live.is_some() && workload.job.is_none();
        let broke = |pod: &&PodFacts| pod.blocked || (soaking && pod.failing && (pod.restarts > 0 || status.restarts.contains_key(&pod.uid)));
        let failing: Vec<String> = pods().filter(broke).map(PodFacts::state).collect();
        let problem = if failing.is_empty() { String::new() } else { format!("not ready: {}", failing.join(", ")) };
        troubles.push(Trouble { name: format!("{}{CONTAINERS}", workload.label), problem, last: now, workload: Some(workload), lead: None });
        if soaking {
            let climbing: Vec<(&PodFacts, i32)> = pods().filter_map(|pod| Some((pod, pod.restarts - status.restarts.get(&pod.uid)?))).filter(|(_, count)| *count > 0).collect();
            let problem = climbing.iter().map(|(pod, count)| format!("{} restarted {}", pod.name, plural(usize::try_from(*count).unwrap_or_default(), "time", "times"))).collect::<Vec<_>>().join("; ");
            let last = climbing.iter().filter_map(|(pod, _)| pod.resumed).max().unwrap_or(now);
            troubles.push(Trouble { name: format!("{} restarts", workload.label), problem, last, workload: Some(workload), lead: None });
        }
        if let Some(JobFacts::Finished(job, JobState::Failed(reason))) = &workload.job {
            signals.push(Signal { name: format!("{} job", workload.label), detail: explained(&format!("Job {job} failed: {reason}"), &workload.events), doubt: doubt(workload, now) });
        }
    }
    if live.is_some() {
        let found = blame::weigh(&facts.dependents, &status, now);
        (status.unready, status.reported) = (found.unready, found.reported);
        let problem = named(&found.broken.iter().map(|item| item.message.clone()).collect::<Vec<_>>());
        let lead = found.broken.into_iter().next().map(|item| (item.since, item.doubt));
        troubles.push(Trouble { name: DEPENDENTS_CHECK.into(), problem, last: now, workload: None, lead });
    }
    if live.is_some() && !baseline.webhooks.is_empty() {
        troubles.push(Trouble { name: WEBHOOKS_CHECK.into(), problem: facts.webhooks.join("; "), last: now, workload: None, lead: None });
        let mut problems = Vec::new();
        let mut last = None;
        for (webhook, calls) in &facts.calls {
            let known = status.webhook_failures.entry(webhook.clone()).or_insert(calls.count);
            let expected = recount || !facts.webhooks.is_empty();
            *known = if expected { calls.count } else { calls.count.min(*known) };
            let failed = calls.count - *known;
            let line = format!("{} of webhook {webhook} failed, the last one: {}", plural(usize::try_from(failed).unwrap_or_default(), "call", "calls"), calls.line);
            match failed {
                REPEATED_CALLS.. => {
                    problems.push(line);
                    last = last.max(calls.last);
                }
                1.. if calls.last.is_some_and(|last| !settled(last)) => unsettled.push(line),
                1.. => notes.push(line),
                _ => {}
            }
        }
        let last = last.unwrap_or(now);
        let lasted = last - began(previous, CALLS_CHECK, last) >= SETTLED;
        let last = if lasted { now } else { last };
        troubles.push(Trouble { name: CALLS_CHECK.into(), problem: problems.join("; "), last, workload: None, lead: None });
    }
    for Trouble { name, problem, last, workload, lead } in troubles {
        if problem.is_empty() {
            let healed = healed(previous, &name, now);
            notes.extend((!healed.is_empty()).then(|| format!("{name}: {healed}")));
            checks.push(check(name, true, healed));
            continue;
        }
        let (since, own) = lead.unwrap_or_else(|| (began(previous, &name, last), None));
        let problem = stamped(&problem, since);
        checks.push(check(&name, false, &problem));
        if !applied {
            continue;
        }
        let detail = explained(&problem, workload.map_or(&[], |workload| &workload.events));
        if last - since.max(soaked_at) >= SETTLED {
            let doubt = workload.map_or_else(|| no_baseline.clone().or(mixed.clone()).or(own), |workload| doubt(workload, since));
            signals.push(Signal { name, detail, doubt });
        } else if !settled(last) {
            unsettled.push(format!("{name}: {problem}"));
        } else if workload.is_some_and(|workload| workload.touches || !touched) {
            signals.push(Signal { name, detail, doubt: Some(format!("it is stable since {}", stamp(last))) });
        } else {
            notes.push(format!("{name}: {problem}"));
        }
    }
    if let Some(logs) = &facts.logs {
        let sure: Vec<&Fresh> = logs.fresh.iter().filter(|found| found.doubt.is_none()).collect();
        let found = if sure.is_empty() { logs.fresh.iter().collect() } else { sure };
        let message = match (logs.read, found.len()) {
            (0, _) => "no container logs could be read".to_string(),
            (_, 0) => format!("no new permission errors in {}", plural(logs.read, "log read", "log reads")),
            (_, fresh) => format!("{}: {}", plural(fresh, "new permission error line", "new permission error lines"), trial::excerpts(found.iter().map(|found| &found.line)).join(" | ")),
        };
        checks.push(check(LOGS_CHECK, found.is_empty(), &message));
        if let Some(first) = found.first() {
            signals.push(Signal { name: LOGS_CHECK.into(), detail: message, doubt: no_baseline.clone().or(first.doubt.clone()).or(mixed.clone()) });
        }
    }
    if let Some((owner, involved)) = &facts.involved {
        let failed_before = (!baseline.owners.is_empty()).then(|| format!("the owners were already failing before the change ({})", baseline.owners.join("; ")));
        signals.push(Signal { name: owner.clone(), detail: format!("the change could not be applied: {involved}"), doubt: no_baseline.clone().or(failed_before) });
    }
    status.checks = checks;
    let minutes = deadline(spec.deadline_minutes);
    let deadline_at = deadline_of(&status, spec, facts.watched_since, now);
    let mut waiting_for = None;
    for workload in checked() {
        match &workload.job {
            Some(JobFacts::Pending) => waiting_for = Some(format!("the Jobs of {} to be checked", workload.label)),
            Some(JobFacts::Suspended) => notes.push(format!("{} is suspended, no Job runs to check", workload.label)),
            Some(JobFacts::Waiting(Some(next))) => waiting_for = Some(format!("the first Job of {} after the change, due at {}", workload.label, stamp(*next))),
            Some(JobFacts::Waiting(None)) => notes.push(format!("{} has no run before {}, the next Job is not checked", workload.label, stamp(deadline_at))),
            Some(JobFacts::Running(job)) => waiting_for = Some(format!("Job {job} of {} to finish", workload.label)),
            Some(JobFacts::Finished(job, _)) => notes.push(format!("{}: Job {job} succeeded after the change", workload.label)),
            None if workload.pods.is_empty() => notes.push(format!("{} runs no pods, {UNCHECKED}", workload.label)),
            None => {}
        }
    }
    let decide = || {
        if let Some(found) = signals.iter().find(|found| found.doubt.is_none()) {
            return (VerificationPhase::Failed, format!("after the change: {}: {}", found.name, found.detail));
        }
        let unsure = |reason: String| {
            let doubted = signals.iter().find_map(|found| Some(format!("{}: {}, but {}", found.name, found.detail, found.doubt.as_ref()?)));
            (VerificationPhase::Inconclusive, doubted.unwrap_or(reason))
        };
        if applied && checked().next().is_none() {
            return unsure(format!("the change is applied, but none of its workloads is known, {UNCHECKED}"));
        }
        let Some(live) = live.filter(|_| applied) else {
            let failing = status.checks.iter().find(|check| !check.passed).map(|check| format!("{}{}", check.name, detail(check))).unwrap_or_default();
            let (waiting, late) = match unready.filter(|_| applied) {
                Some(unready) => (format!("waiting for {unready}"), format!("the rollout did not finish within {minutes} minutes: {unready}")),
                None if live.is_some() => (format!("the change is gone from the workloads: {failing}"), format!("the change was live, but it is gone from the workloads: {failing}")),
                None => (format!("waiting for the change to go live: {failing}"), format!("the change never became live within {minutes} minutes: {failing}")),
            };
            return match &status.stalled {
                _ if now < deadline_at => (VerificationPhase::Running, waiting),
                Some(stalled) => (VerificationPhase::Failed, format!("after the change: the rollout did not finish within {minutes} minutes: {stalled}")),
                None => unsure(late),
            };
        };
        let cutoff = deadline_at.max(soaked_at + SETTLED + LAG);
        let pods = checked().any(|workload| workload.job.is_none());
        let reason = if let Some(job) = waiting_for {
            Some(format!("waiting for {job}"))
        } else if pods && now < soaked_at {
            Some(format!("soaking: live since {}, {} of {} minutes", stamp(live), (now + soak - soaked_at).num_minutes(), soak.num_minutes()))
        } else if facts.logs.is_none() {
            Some("reading the logs of the new pods".to_string())
        } else {
            unsettled.first().map(|problem| format!("watching whether this lasts: {problem}")).or(unready.map(|unready| format!("waiting for {unready}")))
        };
        if let Some(reason) = reason {
            return if now < cutoff { (VerificationPhase::Running, reason) } else { unsure(format!("not finished by the deadline: {reason}")) };
        }
        if !signals.is_empty() {
            return unsure(String::new());
        }
        let failed_owner = facts.owners.iter().find(|(_, state)| matches!(state, Rollout::Failed(_)));
        let pending_owner = facts.owners.iter().find(|(_, state)| matches!(state, Rollout::Pending(_)));
        if let Some((name, Rollout::Failed(message) | Rollout::Pending(message))) = failed_owner.or(pending_owner) {
            let state = if failed_owner.is_some() { "failed" } else { "did not finish" };
            if failed_owner.is_none() && now < cutoff {
                return (VerificationPhase::Running, format!("the workloads are healthy, waiting for {name}: {message}"));
            }
            return unsure(format!("the workloads stayed healthy with the change, but {name} {state}: {message}"));
        }
        let finished = checked().any(|workload| matches!(workload.job, Some(JobFacts::Finished(..))));
        let idle = checked().filter(|workload| workload.touches || !touched).all(|workload| workload.job.is_none() && workload.pods.is_empty());
        match (pods, finished) {
            _ if idle => unsure(format!("the change is live, but its workloads run no pods, {UNCHECKED}")),
            (true, _) => (VerificationPhase::Passed, format!("the change is live since {} and healthy after {} minutes", stamp(live), soak.num_minutes())),
            (false, true) => (VerificationPhase::Passed, "the change is live and the first Job after it succeeded".to_string()),
            (false, false) => (VerificationPhase::Passed, "the change is live, no Job runs before the deadline to check".to_string()),
        }
    };
    let (phase, message) = decide();
    if phase.finished() {
        status.evidence = evidence(&baseline, &status, &notes);
        status.completed_at = Some(stamp(now));
    }
    VerificationStatus { phase, message: Some(message), ..status }
}

fn evidence(baseline: &Baseline, status: &VerificationStatus, notes: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let taken = if baseline.before { "before the change" } else { "after the change was merged" };
    let problems = baseline.owners.iter().chain(&baseline.problems).cloned().collect::<Vec<_>>().join("; ");
    let health = match (problems.is_empty(), baseline.before) {
        (true, true) => "owners and pods healthy".to_string(),
        (true, false) => "owners not failing, pod health before the change unknown".to_string(),
        (false, _) => format!("not healthy: {problems}"),
    };
    if !baseline.at.is_empty() {
        lines.push(format!("baseline at {} ({taken}): {health}", baseline.at));
    }
    if !baseline.whole_logs.is_empty() {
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
    lines.extend(notes.iter().cloned());
    lines.truncate(EVIDENCE);
    lines
}

fn container_errors(pod: &Pod) -> Vec<String> {
    let error = |container: &ContainerStatus| waiting(container).filter(|reason| !STARTING.contains(reason)).map(|reason| format!("{} {}: {reason}", pod.name_any(), container.name));
    containers(pod).filter_map(error).collect()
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

fn pod_selector(selector: LabelSelector) -> anyhow::Result<Selector> {
    let selector = Selector::try_from(selector).context("the pod selector is not valid")?;
    if selector.selects_all() {
        bail!("the pod selector is empty");
    }
    Ok(selector)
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

pub fn unique(workloads: &[WorkloadRef]) -> Vec<WorkloadRef> {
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
    use axum::http::StatusCode;
    use kube::Resource;
    use serde_json::json;

    use super::*;
    use crate::api::{FileChange, Platform as PlatformKind, ProposalStatus, PullRequestRef, RemediationPolicySpec, ValueChange};
    use crate::context::tests::{context, with_forge};
    use crate::controllers::proposal::trials::{LABELS, MetadataChange, Pair};
    use crate::modules::forges::{Draft, Forge, PullRequestState};
    use crate::modules::sources::kubescape::tests::{serving, storage};
    use crate::tools::dependents::tests::{Cluster, account, object};
    use crate::tools::repo::Files;

    const NAME: &str = "ghcr.io/gucio1200/patched/ghcr.io/home-operations/sonarr";
    const DIGEST: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
    const OTHER: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const SEARXNG: &str = "Deployment selfhosted/searxng";
    const DISK: &str = "CronJob monitoring/disk-health";
    const OLD_POD: &str = "searxng-6d9f7c9b8-x2k4p";
    const NEW_POD: &str = "searxng-7c4b5d6f9-q8w3z";
    const STUCK: &str = "Kustomization flux-system/searxng is applying 0748786";
    const JOB: &str = "disk-health-29434985";

    fn deployment(generation: i64, observed: i64, ready: i32) -> Workload {
        Workload::read(&json!({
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
        let old = "2026-12-13 22:31:07 chown: /etc/searxng/settings.yml: Operation not permitted";
        Baseline {
            at: stamp(at(-300)),
            pull_request: Some(5050),
            before: true,
            fields: vec![ExpectedField { workload: SEARXNG.into(), path: "/securityContext/seccompProfile/type".into(), value: Some("\"RuntimeDefault\"".into()) }],
            rendered: "1 changed pod template fields in 1 workloads".into(),
            pods: vec![format!("selfhosted/{OLD_POD}")],
            whole_logs: BTreeMap::from([(SEARXNG.to_string(), true)]),
            phrases: trial::phrases(),
            permission_errors: signals::shapes(&signals::permission_lines(old, OLD_POD, 0, &[])).into_iter().collect(),
            survey: Some(Survey::default()),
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
        PodFacts { name: name.into(), uid: name.into(), carries, ready: true, ..PodFacts::default() }
    }

    fn failing_pod(name: &str, reason: &str) -> PodFacts {
        PodFacts { ready: false, failing: true, errors: vec![format!("{name} app: {reason}")], ..running_pod(name, true) }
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

    fn follow(baseline: Baseline, found: impl Fn(i64) -> Facts) -> VerificationStatus {
        let mut status = started(baseline);
        for minute in 1..=60 {
            status = judge(&status, soaked(found(minute), quiet(2)), &spec(), minutes(minute));
            if status.phase.finished() {
                break;
            }
        }
        status
    }

    fn logged(lines: &[(i64, &str)]) -> String {
        lines.iter().map(|(second, line)| format!("{} {line}\n", at(*second).to_rfc3339_opts(SecondsFormat::Nanos, true))).collect()
    }

    async fn reading(baseline: &Baseline, log: &[(i64, &str)]) -> Logs {
        let lines = signals::permission_lines(&logged(log), NEW_POD, 1, &baseline.phrases);
        Logs { read: 2, fresh: compare(baseline, SEARXNG, lines).await }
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
        assert_eq!(deployment(3, 3, 2).progress.verdict(), (true, "2/2 updated, 2 ready, 2 available".to_string()));
        assert_eq!(deployment(4, 3, 2).progress.verdict(), (false, "generation 4 is not observed yet".to_string()));
        assert_eq!(deployment(3, 3, 1).progress.verdict(), (false, "2/2 updated, 1 ready, 1 available".to_string()));
        let statefulset = Workload::read(&json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "database", "generation": 1},
            "spec": {"replicas": 3, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {"spec": {"containers": [{"name": "db"}]}}},
            "status": {"observedGeneration": 1, "replicas": 3, "updatedReplicas": 3, "readyReplicas": 3, "availableReplicas": 2}
        }));
        assert_eq!(statefulset.unwrap().progress.verdict(), (false, "3/3 updated, 3 ready, 2 available".to_string()));
        let daemonset = Workload::read(&json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": "monitoring", "generation": 2},
            "spec": {"selector": {"matchLabels": {"app": "agent"}}, "template": {"spec": {"containers": [{"name": "agent"}]}}},
            "status": {"observedGeneration": 2, "currentNumberScheduled": 4, "desiredNumberScheduled": 4, "numberMisscheduled": 0, "numberReady": 4, "numberAvailable": 4, "updatedNumberScheduled": 4}
        }));
        assert_eq!(daemonset.unwrap().progress.verdict(), (true, "4/4 updated, 4 ready, 4 available".to_string()));
        let workload = deployment(1, 1, 2);
        assert_eq!(workload.labels, BTreeMap::from([("app.kubernetes.io/name".to_string(), "sonarr".to_string())]));
        assert_eq!(workload.pod["containers"][0]["name"], "app");
        assert!(workload.cron.is_none());
    }

    #[test]
    fn cronjobs_read_their_schedule_and_job_template() {
        let cronjob = Workload::read(&json!({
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
        }));
        let workload = cronjob.unwrap();
        let schedule = workload.cron.unwrap();
        assert_eq!((schedule.schedule.as_str(), schedule.suspended, schedule.uid.as_str()), ("*/5 * * * *", false, "c0ffee"));
        assert_eq!(workload.pod["containers"][0]["name"], "smartctl");
        assert_eq!(workload.labels.get("app.kubernetes.io/name").map(String::as_str), Some("disk-health"));
        assert_eq!(workload.progress, Progress::default());
    }

    #[test]
    fn containers_that_wait_for_an_image_of_others_are_not_failing() {
        let facts = |pod: &Pod, images: &[&str]| {
            let found = pod_facts(pod, true, &images.iter().map(ToString::to_string).collect());
            (found.failing, found.blocked, found.errors)
        };
        assert_eq!(facts(&pod("sonarr-1", None, Some("CrashLoopBackOff")), &[]), (true, false, vec!["sonarr-1 app: CrashLoopBackOff".to_string()]));
        let pulling = pod("sonarr-2", Some("ErrImagePull"), Some("PodInitializing"));
        assert_eq!(facts(&pulling, &["/containers/app/image"]), (false, false, vec!["sonarr-2 init: ErrImagePull".to_string()]));
        assert!(facts(&pulling, &["/initContainers/init/image"]).0);
        assert_eq!(facts(&pod("sonarr-3", None, Some("ContainerCreating")), &[]), (true, false, Vec::new()));
        assert_eq!(facts(&pod("sonarr-4", None, None), &[]), (false, false, Vec::new()));
        assert!(facts(&pod("sonarr-5", None, Some("CreateContainerConfigError")), &[]).1);
    }

    #[test]
    fn only_recent_restarts_are_problems() {
        let restarted_pod: Pod = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": OLD_POD, "namespace": "selfhosted"},
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [{
                    "name": "app", "image": "searxng", "imageID": "", "ready": true, "restartCount": 3,
                    "state": {"running": {}},
                    "lastState": {"terminated": {"exitCode": 1, "finishedAt": "2026-12-13T22:30:00Z"}}
                }]
            }
        }))
        .unwrap();
        assert_eq!((restarts(&restarted_pod), restarted(&restarted_pod)), (3, parse_time("2026-12-13T22:30:00Z")));
        let workload = pending().spec.workloads.remove(0);
        let problems = |now| examine(&workload, &deployment(1, 1, 2), std::slice::from_ref(&restarted_pod), now);
        assert_eq!(problems(at(0)), [format!("{SEARXNG}: pod {OLD_POD} restarted at 2026-12-13T22:30:00Z, 3 restarts")]);
        assert!(problems(minutes(41)).is_empty());
        let unfinished = examine(&workload, &deployment(1, 1, 1), &[], at(0));
        assert_eq!(unfinished, [format!("{SEARXNG}: 2/2 updated, 1 ready, 1 available")]);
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
        let template = deployment(1, 1, 2).template;
        assert!(missing_images(Some(&template), &[expected()]).is_empty());
        let init = ImageTarget { name: "busybox".into(), tag: Some("1.37".into()), digest: None };
        assert!(missing_images(Some(&template), &[init]).is_empty());
        let old = ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: Some("4.0.0".into()), digest: None };
        assert_eq!(missing_images(Some(&template), &[old]), ["ghcr.io/home-operations/sonarr:4.0.0"]);
    }

    #[test]
    fn pod_selectors_combine_labels_and_expressions() {
        let selector: LabelSelector = serde_json::from_value(json!({
            "matchLabels": {"app": "sonarr"},
            "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]
        }))
        .unwrap();
        assert_eq!(pod_selector(selector).unwrap().to_string(), "app=sonarr,tier in (web)");
        assert!(pod_selector(LabelSelector::default()).is_err());
    }

    #[test]
    fn workloads_are_checked_once() {
        let workload = |api_version: &str, kind: &str, container: Option<&str>| WorkloadRef {
            api_version: api_version.into(),
            kind: kind.into(),
            namespace: "media".into(),
            name: "sonarr".into(),
            container: container.map(Into::into),
        };
        let distinct = unique(&[workload("apps/v1", "Deployment", Some("app")), workload("apps/v1", "Deployment", Some("sidecar")), workload("apps/v1", "Deployment", None)]);
        assert_eq!(distinct, [workload("apps/v1", "Deployment", None)]);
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
        assert_eq!(found, [vec!["NetworkPolicy/", "searxng"], vec!["runAsUser"], vec!["seccompProfile", "type"]]);
        assert!(involves("Deployment.apps \"searxng\" is invalid: spec.template.spec.securityContext.seccompProfile.type: Unsupported value", &found));
        assert!(involves("NetworkPolicy/selfhosted/searxng dry-run failed: field not declared in schema", &found));
        assert!(!involves("Deployment/selfhosted/searxng status: 'InProgress'", &found));
        assert!(!involves("NetworkPolicy/selfhosted/other dry-run failed", &found));
        assert!(!involves("NetworkPolicy/selfhosted/searxng dry-run failed: Internal error occurred: failed calling webhook \"validate.kyverno.svc-fail\": no endpoints available", &found));
        let tag = markers(&ProposalSpec { changes: vec![change("spec.values.controllers.searxng.containers[0].image.tag")], ..ProposalSpec::default() });
        assert_eq!(tag, [["image", "tag"]]);
        assert!(!involves("Helm upgrade failed: values don't meet the specifications of the schema(s): persistence: Additional property config is not allowed", &tag));
    }

    #[test]
    fn a_common_word_of_a_key_names_the_change_only_inside_a_path() {
        let of = |key: &str, value: &str| markers(&ProposalSpec { changes: vec![ValueChange { key: key.into(), value: value.into(), ..ValueChange::default() }], ..ProposalSpec::default() });
        let digest = of("spec.values.controllers.searxng.containers.app.image.digest", DIGEST);
        assert!(!involves("HelmRelease selfhosted/searxng: ArtifactFailed: Could not load chart: computed digest doesn't match provided 'sha256:0f95'", &digest));
        assert!(involves("HelmRelease selfhosted/searxng: UpgradeFailed: values don't meet the specifications of the schema(s): at '/controllers/searxng/containers/app/image/digest': got null, want string", &digest));
        let building = |file: &str| format!("Kustomization flux-system/searxng: BuildFailed: kustomize build failed: accumulating resources: accumulation err='accumulating resources from '{file}': no such file or directory'");
        for path in ["./networkpolicy.yaml", "networkpolicy.yaml"] {
            let added = of("resources[+]", path);
            assert!(!involves(&building("./httproute.yaml"), &added));
            assert!(involves(&building(path), &added));
        }
        assert_eq!(of("replicaCount", "2"), [["replicaCount"]]);
        assert_eq!(of("spec.values.securityContext.capabilities.drop[+]", "NET_RAW"), [["capabilities", "drop"]]);
        let privileged = of("spec.values.securityContext.privileged", "false");
        assert!(!involves("HelmRelease selfhosted/searxng: UpgradeFailed: admission webhook denied the request: privileged ports are not allowed", &privileged));
        assert!(involves("Deployment.apps \"searxng\" is invalid: spec.template.spec.containers[0].securityContext.privileged: Forbidden: disallowed by cluster policy", &privileged));
        let drop = of("spec.values.controllers.searxng.containers.app.securityContext.capabilities.drop", "[\"ALL\"]");
        assert!(involves("Deployment/selfhosted/searxng dry-run failed: .spec.template.spec.containers[name=\"app\"].securityContext.capabilities.drop: expected list, got string", &drop));
        let chart = of("spec.chart.spec.version", "5.4.0");
        assert!(!involves("HelmRelease selfhosted/searxng: UpgradeFailed: Helm upgrade failed for release selfhosted/searxng with chart app-template@5.4.0: timeout waiting for: [Deployment/selfhosted/searxng status: 'InProgress']", &chart));
    }

    struct Pull(Option<PullState>);

    #[async_trait::async_trait]
    impl Forge for Pull {
        async fn head(&self) -> anyhow::Result<String> {
            Ok("c0ffee".into())
        }

        async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
            Ok(Files::new())
        }

        async fn open_pull_requests(&self) -> anyhow::Result<u32> {
            bail!("not used")
        }

        async fn propose(&self, _draft: &Draft) -> anyhow::Result<PullRequestRef> {
            bail!("not used")
        }

        async fn pull_request(&self, _number: u64) -> anyhow::Result<PullRequestState> {
            bail!("not used")
        }

        async fn state(&self, _number: u64) -> anyhow::Result<PullState> {
            self.0.context("the forge did not answer")
        }

        async fn ready(&self, _number: u64) -> anyhow::Result<()> {
            bail!("not used")
        }

        async fn revert(&self, _number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
            bail!("not used")
        }
    }

    fn searxng_pod(user: i64, image: &str) -> Value {
        json!({"containers": [{"name": "app", "image": image, "securityContext": {"runAsUser": user}}]})
    }

    fn searxng_objects(name: &str, spec: &Value, crashing: bool) -> Vec<(String, Value)> {
        let namespace = "/api/v1/namespaces/selfhosted";
        let state = if crashing { json!({"waiting": {"reason": "CrashLoopBackOff"}}) } else { json!({"running": {}}) };
        let ready = if crashing { "False" } else { "True" };
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "selfhosted", "uid": name, "creationTimestamp": "2026-12-13T22:30:00Z"},
            "spec": spec,
            "status": {
                "conditions": [{"type": "Ready", "status": ready}, {"type": "PodScheduled", "status": "True"}],
                "containerStatuses": [{"name": "app", "image": "searxng", "imageID": "", "ready": !crashing, "restartCount": 0, "state": state}]
            }
        });
        let deployment = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "searxng", "namespace": "selfhosted", "generation": 1},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "searxng"}}, "template": {"metadata": {"labels": {"app": "searxng"}}, "spec": spec}},
            "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}
        });
        let list = |kind: &str, items: Vec<Value>| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": items});
        vec![
            ("/apis/apps/v1/namespaces/selfhosted/deployments/searxng".into(), deployment),
            ("/apis/events.k8s.io/v1/namespaces/selfhosted/events".into(), list("EventList", Vec::new())),
            (format!("{namespace}/pods"), list("PodList", vec![pod.clone()])),
            (format!("{namespace}/pods/{name}"), pod),
            (format!("{namespace}/pods/{name}/log"), json!("started")),
        ]
    }

    fn served(log: &str, query: &str, now: DateTime<Utc>) -> Vec<u8> {
        let asked = |name: &str| query.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('=')?.parse::<i64>().ok());
        let since = asked("sinceSeconds").map(|seconds| now - TimeDelta::seconds(seconds));
        let written = |line: &str| line.split_once(' ').and_then(|(at, _)| parse_time(at));
        let lines: Vec<&str> = log.split_inclusive('\n').collect();
        let first = asked("tailLines").map_or(0, |tail| lines.len().saturating_sub(usize::try_from(tail).unwrap()));
        let mut body: Vec<u8> = lines[first..].iter().filter(|line| since.is_none_or(|since| written(line).is_none_or(|at| at >= since))).flat_map(|line| line.bytes()).collect();
        body.truncate(asked("limitBytes").map_or(usize::MAX, |limit| usize::try_from(limit).unwrap()));
        body
    }

    async fn stage(objects: Vec<(String, Value)>, state: Option<PullState>) -> (Context, RemediationPolicy, tempfile::TempDir) {
        stage_at(objects, state, at(0)).await
    }

    async fn stage_at(objects: Vec<(String, Value)>, state: Option<PullState>, now: DateTime<Utc>) -> (Context, RemediationPolicy, tempfile::TempDir) {
        let root = tempfile::tempdir().unwrap();
        let policy = RemediationPolicy::new("default", RemediationPolicySpec { platform: PlatformKind::Flux, ..RemediationPolicySpec::default() });
        let mut ctx = context(root.path(), "exit 0");
        let objects = objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).collect();
        (ctx.client, _) = serving(objects, move |log, query| served(log, query, now)).await;
        with_forge(&ctx, &policy, Arc::new(Pull(state))).await;
        (ctx, policy, root)
    }

    fn pending() -> Verification {
        let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "selfhosted".into(), name: "searxng".into(), container: None };
        Verification::new("searxng", VerificationSpec { merged_sha: String::new(), workloads: vec![workload], ..spec() })
    }

    #[tokio::test]
    async fn a_refresh_after_an_unnoticed_merge_keeps_the_earlier_baseline() {
        let recorded = async |objects: Vec<(String, Value)>, state: Option<PullState>, earlier: Option<&Baseline>| {
            let (ctx, policy, _root) = stage(objects, state).await;
            record(&ctx, &policy, &pending(), earlier, at(0)).await
        };
        let before = searxng_objects(OLD_POD, &searxng_pod(977, "searxng:1"), false);
        let first = recorded(before.clone(), Some(PullState::Open), None).await;
        assert_eq!((first.before, first.whole_logs.len(), first.pods.as_slice()), (true, 1, [format!("selfhosted/{OLD_POD}")].as_slice()));
        assert_eq!((first.leaves.len(), first.leaves[0].workload.as_str(), first.leaves[0].rendered), (1, SEARXNG, false));
        assert!(first.leaves[0].leaves.iter().any(|entry| entry.starts_with("/containers/app/image=")), "{:?}", first.leaves);

        let after = searxng_objects(NEW_POD, &searxng_pod(1000, "searxng:1"), true);
        for state in [Some(PullState::Merged), Some(PullState::Closed), None] {
            assert_eq!(recorded(after.clone(), state, Some(&first)).await, first);
        }
        let refreshed = recorded(after.clone(), Some(PullState::Open), Some(&first)).await;
        assert_eq!(refreshed.pods, [format!("selfhosted/{NEW_POD}")]);
        assert_eq!(refreshed.problems, [format!("{SEARXNG}: pod {NEW_POD} is not ready"), format!("{SEARXNG}: {NEW_POD} app: CrashLoopBackOff")]);
        let late = recorded(after, Some(PullState::Merged), None).await;
        assert!(!late.before && late.problems.is_empty() && late.whole_logs.is_empty(), "{late:?}");
    }

    #[test]
    fn a_change_without_known_workloads_is_not_judged_healthy() {
        let waiting = judge(&started(baseline()), facts(Rollout::Pending("applying".into()), Vec::new()), &spec(), minutes(1));
        assert_eq!(waiting.phase, VerificationPhase::Running);
        let judged = judge(&waiting, facts(Rollout::Applied, Vec::new()), &spec(), minutes(2));
        assert_eq!((judged.phase, message(&judged)), (VerificationPhase::Inconclusive, "the change is applied, but none of its workloads is known, so its rollout was not checked"));
    }

    #[tokio::test]
    async fn a_baseline_is_recorded_only_while_the_proposal_follows_the_pull_request() {
        let pull = |number: u64, sha: Option<&str>| Some(PullRequestRef { number, merged_sha: sha.map(String::from), ..PullRequestRef::default() });
        let unfollowed = || Fate::Ended("the proposal no longer follows this pull request");
        let followed = [
            (ProposalPhase::Open, pull(5050, None), Fate::Open),
            (ProposalPhase::Trialing, pull(5050, None), Fate::Open),
            (ProposalPhase::Merged, pull(5050, Some("feed")), Fate::Merged(Some("feed".into()), Some(minutes(3)))),
            (ProposalPhase::Merged, pull(5050, Some("")), Fate::Merged(None, Some(minutes(3)))),
            (ProposalPhase::Closed, pull(5050, None), Fate::Ended("the pull request was closed")),
            (ProposalPhase::Draft, pull(5051, None), unfollowed()),
            (ProposalPhase::Unneeded, None, unfollowed()),
            (ProposalPhase::DryRun, None, unfollowed()),
        ];
        let path = format!("{}/searxng", Proposal::url_path(&(), Some("remediator")));
        for (phase, pull_request, expected) in followed {
            let mut proposal = Proposal::new("searxng", ProposalSpec::default());
            proposal.status = Some(ProposalStatus { phase, pull_request, updated_at: Some(stamp(minutes(3))), ..ProposalStatus::default() });
            let (ctx, _policy, _root) = stage(vec![(path.clone(), serde_json::to_value(&proposal).unwrap())], None).await;
            assert_eq!(fate(&ctx, &pending().spec).await, expected, "{phase:?}");
        }
        let (ctx, _policy, _root) = stage(Vec::new(), None).await;
        assert_eq!(fate(&ctx, &pending().spec).await, Fate::Ended("the proposal is gone"));
        let unreadable = stage(vec![(path.clone(), json!({"status": "not a proposal"}))], None).await;
        assert_eq!(fate(&unreadable.0, &pending().spec).await, Fate::Open);
    }

    #[test]
    fn a_pending_check_follows_what_became_of_its_pull_request() {
        let spec = pending().spec;
        let now = minutes(60);
        let merged = |sha: Option<&str>, seen: Option<i64>| Fate::Merged(sha.map(String::from), seen.map(minutes));
        let late = |seen: &str| Step::Settle(format!("the merge of the pull request was noticed {seen} and reached this check only at 2026-12-13T23:50:00Z, too late to judge its rollout"));
        let cases = [
            (Fate::Open, Step::Record),
            (Fate::Ended("the pull request was closed"), Step::Forget("the pull request was closed")),
            (merged(Some("feed"), Some(59)), Step::Wait(Duration::from_secs(240))),
            (merged(Some("feed"), Some(62)), Step::Wait(Duration::from_secs(300))),
            (merged(None, Some(58)), Step::Wait(Duration::from_secs(180))),
            (merged(Some("feed"), Some(55)), Step::Take("feed".into())),
            (merged(Some("feed"), Some(31)), Step::Take("feed".into())),
            (merged(Some("feed"), Some(30)), late("at 2026-12-13T23:20:00Z")),
            (merged(Some("feed"), Some(-2880)), late("at 2026-12-11T22:50:00Z")),
            (merged(Some("feed"), None), late("at an unknown time")),
            (merged(None, Some(40)), Step::Settle("the pull request was merged, but its merge commit is not known, so its rollout was not checked".into())),
            (merged(None, None), Step::Settle("the pull request was merged, but its merge commit is not known, so its rollout was not checked".into())),
        ];
        for (fate, expected) in cases {
            assert_eq!(step_for(fate, &spec, now), expected);
        }
        let longer = VerificationSpec { deadline_minutes: 90, ..spec };
        assert_eq!(step_for(merged(Some("feed"), Some(0)), &longer, now), Step::Take("feed".into()));
    }

    type Write = (String, String, String, Value);

    #[derive(Clone, Default)]
    struct Served {
        objects: Arc<std::sync::Mutex<BTreeMap<String, Value>>>,
        reads: Arc<std::sync::Mutex<Vec<String>>>,
        writes: Arc<std::sync::Mutex<Vec<Write>>>,
        refused: Option<StatusCode>,
    }

    impl Served {
        fn put(&self, path: &str, object: Value) {
            self.objects.lock().unwrap().insert(path.into(), object);
        }

        async fn client(&self) -> kube::Client {
            let served = self.clone();
            let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let served = served.clone();
                async move {
                    let path = uri.path().to_string();
                    let found = served.objects.lock().unwrap().get(&path).cloned();
                    let reading = method == axum::http::Method::GET;
                    if reading {
                        served.reads.lock().unwrap().push(path.clone());
                    } else {
                        let kind = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or_default().to_string();
                        served.writes.lock().unwrap().push((method.to_string(), path, kind, serde_json::from_slice(&body).unwrap_or_default()));
                    }
                    let failure = |code: StatusCode| (code, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "refused", "code": code.as_u16()}));
                    let (code, answer) = match (found, served.refused) {
                        (None, _) => failure(StatusCode::NOT_FOUND),
                        (Some(_), Some(code)) if !reading => failure(code),
                        (Some(found), _) => (StatusCode::OK, found),
                    };
                    (code, [(axum::http::header::CONTENT_TYPE, "application/json")], answer.to_string())
                }
            });
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap()
        }
    }

    fn leftover() -> Verification {
        let mut verification = Verification::new("web", VerificationSpec { remediation: "web".into(), proposal: "web".into(), ..pending().spec });
        verification.metadata.uid = Some("c0ffee-uid".into());
        verification.metadata.resource_version = Some("41".into());
        verification.metadata.generation = Some(1);
        let baseline = Baseline { pull_request: Some(5050), ..baseline() };
        let message = "the pull request was closed, no baseline is recorded".to_string();
        verification.status = Some(VerificationStatus { observed_generation: Some(1), message: Some(message), baseline: Some(baseline), ..VerificationStatus::default() });
        verification
    }

    async fn settled_leftover(proposal: Option<Proposal>, refused: Option<StatusCode>) -> (Action, Vec<String>, Vec<Write>) {
        let root = tempfile::tempdir().unwrap();
        let policy = RemediationPolicy::new("default", RemediationPolicySpec { platform: PlatformKind::Flux, ..RemediationPolicySpec::default() });
        let served = Served { refused, ..Served::default() };
        let place = |kind: String, name: &str| format!("{kind}/{name}");
        let checked = place(Verification::url_path(&(), Some("remediator")), "web");
        served.put(&place(RemediationPolicy::url_path(&(), Some("remediator")), "default"), serde_json::to_value(&policy).unwrap());
        served.put(&checked, serde_json::to_value(leftover()).unwrap());
        served.put(&format!("{checked}/status"), serde_json::to_value(leftover()).unwrap());
        if let Some(proposal) = proposal {
            served.put(&place(Proposal::url_path(&(), Some("remediator")), "web"), serde_json::to_value(&proposal).unwrap());
        }
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = served.client().await;
        with_forge(&ctx, &policy, Arc::new(Pull(Some(PullState::Merged)))).await;
        let action = verify(&ctx, &leftover()).await.unwrap();
        let reads = served.reads.lock().unwrap().clone();
        let writes = served.writes.lock().unwrap().clone();
        (action, reads, writes)
    }

    #[tokio::test]
    async fn leftovers_are_removed_taken_over_or_settled_without_a_new_baseline() {
        let now = Utc::now();
        let pull = |sha: Option<&str>| Some(PullRequestRef { number: 5050, merged_sha: sha.map(String::from), ..PullRequestRef::default() });
        let proposal = |phase: ProposalPhase, pull_request: Option<PullRequestRef>, ago: TimeDelta| {
            let mut proposal = Proposal::new("web", ProposalSpec::default());
            proposal.status = Some(ProposalStatus { phase, pull_request, updated_at: Some(stamp(now - ago)), ..ProposalStatus::default() });
            Some(proposal)
        };
        let checked = format!("{}/web", Verification::url_path(&(), Some("remediator")));
        let removed = vec![("DELETE".to_string(), checked.clone(), json!({"resourceVersion": "41", "uid": "c0ffee-uid"}))];
        let taken = vec![("PATCH".to_string(), checked.clone(), json!({"metadata": {"resourceVersion": "41"}, "spec": {"mergedSha": "feed"}}))];
        let shown = |writes: Vec<Write>| -> Vec<(String, String, Value)> {
            writes.into_iter().map(|(method, path, kind, body)| (format!("{method} {kind}"), path, body.get("preconditions").cloned().unwrap_or(body))).collect()
        };
        let removed = removed.into_iter().map(|(method, path, body)| (format!("{method} application/json"), path, body)).collect::<Vec<_>>();
        let taken = taken.into_iter().map(|(method, path, body)| (format!("{method} application/merge-patch+json"), path, body)).collect::<Vec<_>>();
        let hour = TimeDelta::hours(1);
        let cases = [
            ("closed", proposal(ProposalPhase::Closed, pull(None), hour), None, removed.clone()),
            ("unneeded", proposal(ProposalPhase::Unneeded, None, hour), None, removed.clone()),
            ("dry run", proposal(ProposalPhase::DryRun, None, hour), None, removed.clone()),
            ("gone", None, None, removed.clone()),
            ("changed meanwhile", proposal(ProposalPhase::Closed, pull(None), hour), Some(StatusCode::CONFLICT), removed.clone()),
            ("recent merge", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(10)), None, taken.clone()),
            ("taken meanwhile", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(10)), Some(StatusCode::CONFLICT), taken),
            ("fresh merge", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(1)), None, Vec::new()),
        ];
        for (name, proposal, refused, expected) in cases {
            let (action, reads, writes) = settled_leftover(proposal, refused).await;
            assert_eq!(shown(writes), expected, "{name}");
            assert!(reads.iter().all(|read| read.contains("/remediationpolicies/") || read.contains("/proposals/")), "{name}: {reads:?}");
            let waits = name == "fresh merge";
            assert_eq!(action == Action::await_change(), !waits, "{name}: {action:?}");
        }

        let (action, reads, writes) = settled_leftover(proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::days(2)), None).await;
        assert_eq!(action, Action::await_change());
        assert!(reads.iter().all(|read| !read.contains("/deployments/") && !read.contains("/pods")), "{reads:?}");
        let [(method, path, _, body)] = writes.as_slice() else { panic!("{writes:?}") };
        assert_eq!((method.as_str(), path.as_str(), &body["status"]["phase"]), ("PATCH", format!("{checked}/status").as_str(), &json!("Inconclusive")));
        let told = body["status"]["message"].as_str().unwrap();
        assert!(told.starts_with("the merge of the pull request was noticed at ") && told.ends_with(", too late to judge its rollout"), "{told}");
        assert_eq!(body["status"]["baseline"]["pullRequest"], json!(5050));
    }

    #[tokio::test]
    async fn a_baseline_from_an_earlier_version_says_that_custom_resources_were_not_checked() {
        let cluster = |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
        let earlier = replay(Baseline { survey: None, ..recorded(vec![user(1000)]) }, 20, cluster).await;
        let current = replay(recorded(vec![user(1000)]), 20, cluster).await;
        assert_eq!((earlier.phase, current.phase), (VerificationPhase::Passed, VerificationPhase::Passed), "{}", message(&earlier));
        assert!(earlier.evidence.contains(&UNSURVEYED.to_string()), "{:?}", earlier.evidence);
        assert!(current.evidence.iter().all(|line| !line.starts_with("custom resources")), "{:?}", current.evidence);
    }

    #[tokio::test]
    async fn a_pull_request_that_keeps_an_earlier_change_keeps_the_fields_of_that_change() {
        let earlier = Baseline { rendered: "1 changed pod template fields in 1 workloads".into(), ..recorded(vec![user(1000)]) };
        let (ctx, policy, _root) = stage(searxng_objects(OLD_POD, &searxng_pod(977, "searxng:1"), false), Some(PullState::Open)).await;
        let kept = record(&ctx, &policy, &pending(), Some(&earlier), at(0)).await;
        assert_eq!((&kept.change, &kept.fields, &kept.rendered), (&earlier.change, &earlier.fields, &earlier.rendered));
        assert!(kept.before && kept.leaves[0].rendered, "{kept:?}");
        assert_eq!(matching(kept.clone(), None), kept);
    }

    fn recorded(fields: Vec<ExpectedField>) -> Baseline {
        let workload = searxng(&searxng_pod(977, "searxng:1"));
        Baseline {
            change: "0a1b2c3d4e5f".into(),
            fields,
            templates: vec![format!("{SEARXNG}={}", flow::fingerprint(&workload.pod.to_string()))],
            leaves: vec![TemplateLeaves { workload: SEARXNG.into(), rendered: true, leaves: workload.prints(), recent: None }],
            ..baseline()
        }
    }

    fn user(value: i64) -> ExpectedField {
        ExpectedField { workload: SEARXNG.into(), path: "/containers/app/securityContext/runAsUser".into(), value: Some(value.to_string()) }
    }

    #[tokio::test]
    async fn a_crash_next_to_another_change_of_the_pod_template_is_not_reverted() {
        let crashing = |image: &str| searxng_objects(NEW_POD, &searxng_pod(1000, image), true);
        let alone = replay(recorded(vec![user(1000)]), 31, |_| crashing("searxng:1")).await;
        let stalled = format!("the rollout did not finish within 30 minutes: {SEARXNG} pods: not ready: {NEW_POD} app: CrashLoopBackOff; 1/1 updated, 1 ready, 1 available");
        assert_eq!((alone.phase, message(&alone)), (VerificationPhase::Failed, format!("after the change: {stalled}").as_str()));
        assert_eq!(alone.completed_at.as_deref(), Some(stamp(minutes(31)).as_str()));
        let burst = replay(recorded(vec![user(1000)]), 31, |_| crashing("searxng:2")).await;
        assert_eq!((burst.phase, message(&burst)), (VerificationPhase::Inconclusive, format!("{stalled}, but other changes reached {SEARXNG} too (/containers/app/image)").as_str()));
        let healthy = replay(recorded(vec![user(1000)]), 15, |_| searxng_objects(NEW_POD, &searxng_pod(1000, "searxng:2"), false)).await;
        assert_eq!(healthy.phase, VerificationPhase::Passed, "{}", message(&healthy));
        for verdict in [burst, healthy] {
            assert!(verdict.evidence.contains(&format!("other changes reached {SEARXNG} too (/containers/app/image)")), "{:?}", verdict.evidence);
        }
    }

    #[tokio::test]
    async fn a_change_replaced_before_the_merge_is_judged_by_its_pods() {
        let hardened = |user: i64, read_only: bool| json!({"containers": [{"name": "app", "image": "searxng:1", "securityContext": {"runAsUser": user, "readOnlyRootFilesystem": read_only}}]});
        let known = || {
            let workload = Workload { pod: hardened(977, false), ..searxng(&hardened(977, false)) };
            let leaves = vec![TemplateLeaves { workload: SEARXNG.into(), rendered: true, leaves: workload.prints(), recent: None }];
            Baseline { leaves, templates: vec![format!("{SEARXNG}={}", flow::fingerprint(&workload.pod.to_string()))], ..recorded(vec![user(568)]) }
        };
        let change = ValueChange { key: "spec.values.defaultPodOptions.containers.app.securityContext.runAsUser".into(), ..ValueChange::default() };
        let plan = ProposalSpec { changes: vec![change], ..ProposalSpec::default() };
        let crashing = |user: i64, read_only: bool| searxng_objects(NEW_POD, &hardened(user, read_only), true);
        let stale = replay_of(Some(&plan), known(), 5, |_| crashing(1000, false)).await;
        assert_eq!((stale.phase, message(&stale)), (VerificationPhase::Running, format!("waiting for the change to go live: {SEARXNG} change: /containers/app/securityContext/runAsUser is 1000, expected 568").as_str()));
        let replaced = || matching(known(), Some("99aa88bb77cc"));
        let failed = replay_of(Some(&plan), replaced(), 31, |_| crashing(1000, false)).await;
        assert_eq!(failed.phase, VerificationPhase::Failed, "{}", message(&failed));
        for (user, read_only) in [(1000, true), (977, true)] {
            let mixed = replay_of(Some(&plan), replaced(), 31, |_| crashing(user, read_only)).await;
            assert_eq!(mixed.phase, VerificationPhase::Inconclusive, "{}", message(&mixed));
            let others = format!("other changes reached {SEARXNG} too (/containers/app/securityContext/readOnlyRootFilesystem)");
            assert!(mixed.evidence.contains(&others), "{:?}", mixed.evidence);
        }
    }

    fn searxng(spec: &Value) -> Workload {
        Workload::read(&searxng_objects(NEW_POD, spec, false)[0].1).unwrap()
    }

    #[test]
    fn a_replaced_change_drops_the_expected_fields() {
        let known = recorded(vec![user(568)]);
        assert_eq!(matching(known.clone(), Some("0a1b2c3d4e5f")), known);
        assert_eq!(matching(known.clone(), None), known);
        let undated = Baseline { change: String::new(), ..known.clone() };
        assert_eq!(matching(undated.clone(), Some("99aa88bb77cc")), undated);
        let replaced = matching(known.clone(), Some("99aa88bb77cc"));
        assert!(replaced.fields.is_empty() && !replaced.leaves[0].rendered && replaced.before);
        assert_eq!((replaced.change.as_str(), replaced.rendered.as_str()), ("99aa88bb77cc", "not rendered: the change was replaced after the baseline"));
        assert_eq!((&replaced.pods, &replaced.leaves[0].leaves), (&known.pods, &known.leaves[0].leaves));
    }

    #[test]
    fn without_a_rendering_only_the_named_fields_and_images_belong_to_the_change() {
        let running = |image: &str, user: i64| searxng(&searxng_pod(user, image));
        let found = |workload: &Workload, baseline: &Baseline, images: &[ImageTarget], markers: &[Vec<String>]| others(workload, baseline, SEARXNG, &own_images(workload, &[], images), markers);
        let rendered = recorded(vec![user(1000)]);
        assert!(found(&running("searxng:1", 1000), &rendered, &[], &[]).is_empty());
        assert_eq!(found(&running("searxng:2", 1000), &rendered, &[], &[]), ["/containers/app/image"]);
        assert!(others(&running("searxng:2", 1000), &rendered, "Deployment selfhosted/redis", &BTreeSet::new(), &[]).is_empty());
        let late = Baseline { before: false, ..rendered.clone() };
        assert!(found(&running("searxng:2", 1000), &late, &[], &[]).is_empty());
        let unrendered = matching(rendered, Some("99aa88bb77cc"));
        let markers = [vec!["runAsUser".to_string()]];
        assert!(found(&running("searxng:1", 1000), &unrendered, &[], &markers).is_empty());
        assert_eq!(found(&running("searxng:1", 1000), &unrendered, &[], &[]), ["/containers/app/securityContext/runAsUser"]);
        assert_eq!(found(&running("searxng:2", 1000), &unrendered, &[], &markers), ["/containers/app/image"]);
        let wanted = ImageTarget { name: "searxng".into(), tag: Some("2".into()), digest: None };
        assert!(found(&running("searxng:2", 1000), &unrendered, &[wanted], &markers).is_empty());
    }

    #[test]
    fn fields_beyond_the_limit_are_known_but_not_checked() {
        let workload = pending().spec.workloads.remove(0);
        let pod = |count: usize, value: &str| {
            let env: Vec<Value> = (0..count).map(|index| json!({"name": format!("V{index:03}"), "value": value})).collect();
            json!({"containers": [{"name": "app", "env": env}]})
        };
        let compared = |count: usize| Comparison {
            renders: 1,
            workloads: vec![workload.clone()],
            pairs: vec![Pair { workload: workload.clone(), control: pod(count, "a"), candidate: pod(count, "b") }],
            metadata: vec![MetadataChange { workload: workload.clone(), field: LABELS, key: "version".into() }],
            invalid: Vec::new(),
        };
        let found = Expected::of(compared(60));
        assert_eq!((found.fields.len(), found.fields.iter().filter(|field| field.value.is_some()).count()), (61, signals::FIELD_LIMIT));
        assert_eq!(found.fields.last().map(|field| field.path.as_str()), Some("/metadata/labels/version"));
        assert_eq!((found.known, found.summary.as_str()), (BTreeSet::from([SEARXNG.to_string()]), "60 changed pod template fields in 1 workloads, the first 40 are checked"));
        let large = Expected::of(compared(signals::PATH_LIMIT));
        assert_eq!((large.fields.len(), large.known.len()), (signals::FIELD_LIMIT, 0));
    }

    #[tokio::test]
    async fn new_log_lines_count_once_they_cannot_be_old() {
        const KNOWN: &str = "chown: /etc/searxng/settings.yml: Operation not permitted";
        const NEW: &str = "mkdir /etc/searxng/cache: permission denied";
        let found = async |baseline: &Baseline, log: &[(i64, &str)]| reading(baseline, log).await.fresh.into_iter().map(|found| (found.line, found.doubt)).collect::<Vec<_>>();
        let whole = Baseline { permission_errors: signals::shapes(&signals::permission_lines(KNOWN, OLD_POD, 0, &[])).into_iter().collect(), ..baseline() };
        assert_eq!(found(&whole, &[(31, KNOWN), (32, NEW), (33, NEW)]).await, [(NEW.to_string(), None)]);
        let rotated = Baseline { whole_logs: BTreeMap::from([(SEARXNG.to_string(), false)]), ..whole.clone() };
        let doubt = format!("only a part of the logs of {SEARXNG} from before the change is known");
        assert_eq!(found(&rotated, &[(31, KNOWN), (32, NEW), (33, NEW)]).await, [(NEW.to_string(), Some(doubt))]);
        assert_eq!(found(&rotated, &[(32, NEW), (212, NEW)]).await, [(NEW.to_string(), None)]);
        let unread = Baseline { whole_logs: BTreeMap::new(), ..whole.clone() };
        assert_eq!(found(&unread, &[(32, NEW), (212, NEW)]).await, [(NEW.to_string(), Some(format!("no logs of {SEARXNG} from before the change exist to compare with")))]);
        let fewer = Baseline { phrases: vec!["operation not permitted".into()], ..whole };
        assert_eq!(found(&fewer, &[(32, NEW), (40, "setgroups: Operation not permitted")]).await, [("setgroups: Operation not permitted".to_string(), None)]);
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
        let late = judge(&owner_waits, soaked(facts(Rollout::Pending(STUCK.into()), vec![live()]), quiet(2)), &spec(), minutes(32));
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
        assert_eq!(message(&passed), "the change is live since 2026-12-13T22:52:00Z and healthy after 10 minutes");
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
                "dependents",
                "permission errors"
            ]
        );
        assert!(passed.checks.iter().all(|check| check.passed), "{:?}", passed.checks);
        assert_eq!(passed.checks[1].message, "the pod template carries the change");
        assert_eq!(passed.checks[6].message, "no new permission errors in 2 log reads");
        assert_eq!(passed.evidence.last().map(String::as_str), Some("change applied at 2026-12-13T22:52:00Z, live since 2026-12-13T22:52:00Z"));
    }

    #[tokio::test]
    async fn new_permission_errors_after_the_change_fail_it() {
        const KNOWN: (i64, &str) = (761, "2026-12-13 23:02:41 chown: /etc/searxng/settings.yml: Operation not permitted");
        const NEW: (i64, &str) = (762, "2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied");
        let verdict = async |baseline: Baseline, log: &[(i64, &str)]| {
            let logs = reading(&baseline, log).await;
            let first = judge(&started(baseline), applied(vec![live()]), &spec(), minutes(2));
            judge(&first, soaked(applied(vec![live()]), logs), &spec(), minutes(13))
        };
        let failed = verdict(baseline(), &[KNOWN, NEW]).await;
        assert_eq!(failed.phase, VerificationPhase::Failed);
        let excerpt = "1 new permission error line: 2026-12-13 23:02:42 mkdir /etc/searxng/cache: permission denied";
        assert_eq!(message(&failed), format!("after the change: permission errors: {excerpt}"));
        assert!(failed.checks.iter().any(|check| check.name == LOGS_CHECK && !check.passed && check.message == excerpt));
        assert_eq!(verdict(baseline(), &[KNOWN]).await.phase, VerificationPhase::Passed);

        let rotated = || Baseline { whole_logs: BTreeMap::from([(SEARXNG.to_string(), false)]), ..baseline() };
        let once = verdict(rotated(), &[KNOWN, NEW]).await;
        assert_eq!((once.phase, message(&once)), (VerificationPhase::Inconclusive, format!("permission errors: {excerpt}, but only a part of the logs of {SEARXNG} from before the change is known").as_str()));
        let repeated = verdict(rotated(), &[(200, "mkdir /var/cache: permission denied"), (300, NEW.1), (600, NEW.1)]).await;
        assert_eq!((repeated.phase, message(&repeated)), (VerificationPhase::Failed, format!("after the change: permission errors: {excerpt}").as_str()));

        let shared = || WorkloadFacts { others: vec!["/containers/app/image".into()], ..live() };
        let logs = reading(&baseline(), &[NEW]).await;
        let first = judge(&started(baseline()), applied(vec![shared()]), &spec(), minutes(2));
        let mixed = judge(&first, soaked(applied(vec![shared()]), logs), &spec(), minutes(13));
        assert_eq!((mixed.phase, message(&mixed)), (VerificationPhase::Inconclusive, format!("permission errors: {excerpt}, but other changes reached {SEARXNG} too (/containers/app/image)").as_str()));
    }

    #[test]
    fn containers_that_stay_broken_after_the_change_went_live_fail_it() {
        let crashing = || applied(vec![rollout(&[], vec![PodFacts { restarts: 2, ..failing_pod(NEW_POD, "CrashLoopBackOff") }])]);
        let soaking = |baseline: Baseline| judge(&started(baseline), applied(vec![live()]), &spec(), minutes(2));
        let first = judge(&soaking(baseline()), crashing(), &spec(), minutes(4));
        assert_eq!(first.phase, VerificationPhase::Running);
        let containers = first.checks.iter().find(|check| check.name == format!("{SEARXNG} containers")).unwrap();
        let broken = format!("not ready: {NEW_POD} app: CrashLoopBackOff (since 2026-12-13T22:54:00Z)");
        assert_eq!(containers.message, broken);
        let over = judge(&first, soaked(crashing(), quiet(2)), &spec(), at(890));
        assert_eq!((over.phase, message(&over)), (VerificationPhase::Running, format!("watching whether this lasts: {SEARXNG} containers: {broken}").as_str()));
        let failed = judge(&first, crashing(), &spec(), minutes(15));
        assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARXNG} containers: {broken}").as_str()));
        let healed = judge(&first, applied(vec![live()]), &spec(), minutes(6));
        assert_eq!(judge(&healed, crashing(), &spec(), minutes(15)).phase, VerificationPhase::Running);
        let passed = judge(&healed, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(12));
        assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
        assert!(passed.evidence.contains(&format!("{SEARXNG} containers: {broken} until 2026-12-13T22:56:00Z")), "{:?}", passed.evidence);
        let late = || applied(vec![rollout(&[], vec![PodFacts { restarts: 2, crashed_again: Some(at(725)), ..failing_pod(NEW_POD, "CrashLoopBackOff") }])]);
        let failed = judge(&judge(&soaking(baseline()), late(), &spec(), minutes(13)), late(), &spec(), minutes(16));
        assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARXNG} containers: {}", broken.replace("22:54", "23:03")).as_str()));

        let unhealthy = Baseline { problems: vec![format!("{SEARXNG}: pod {OLD_POD} is not ready")], ..baseline() };
        let doubted = follow(unhealthy, |minute| if minute < 4 { applied(vec![live()]) } else { crashing() });
        assert_eq!(doubted.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&doubted), format!("{SEARXNG} containers: {broken}, but {SEARXNG} was not known to be healthy before the change (pod {OLD_POD} is not ready)"));
    }

    fn restarted_pod(name: &str, restarts: i32, last: i64) -> PodFacts {
        PodFacts { restarts, resumed: Some(at(last)), ..running_pod(name, true) }
    }

    #[test]
    fn restarts_fail_the_change_only_when_they_go_on() {
        let restarted = |count: i32, last: i64| soaked(applied(vec![rollout(&[], vec![restarted_pod(NEW_POD, count, last)])]), quiet(2));
        let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
        let once = judge(&first, restarted(1, 290), &spec(), minutes(5));
        assert_eq!(once.phase, VerificationPhase::Running);
        assert_eq!(judge(&once, restarted(3, 899), &spec(), minutes(15)).phase, VerificationPhase::Running);
        let failed = judge(&once, restarted(4, 900), &spec(), minutes(15));
        assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARXNG} restarts: {NEW_POD} restarted 4 times (since 2026-12-13T22:54:50Z)").as_str()));
        let twice = format!("{SEARXNG} restarts: {NEW_POD} restarted 2 times (since 2026-12-13T22:54:50Z)");
        let waiting = judge(&once, restarted(2, 700), &spec(), minutes(14));
        assert_eq!((waiting.phase, message(&waiting)), (VerificationPhase::Running, format!("watching whether this lasts: {twice}").as_str()));
        let stable = judge(&waiting, restarted(2, 700), &spec(), minutes(15));
        assert_eq!((stable.phase, message(&stable)), (VerificationPhase::Inconclusive, format!("{twice}, but it is stable since 2026-12-13T23:01:40Z").as_str()));
        let beside = |restarts: i32| {
            let valkey = rollout(&[], vec![restarted_pod("valkey-0", restarts, 290)]);
            soaked(applied(vec![live(), WorkloadFacts { label: "Deployment selfhosted/valkey".into(), touches: false, ..valkey }]), quiet(2))
        };
        let passed = judge(&judge(&started(baseline()), beside(0), &spec(), minutes(2)), beside(1), &spec(), minutes(12));
        assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
        assert!(passed.evidence.contains(&"Deployment selfhosted/valkey restarts: valkey-0 restarted 1 time (since 2026-12-13T22:54:50Z)".to_string()), "{:?}", passed.evidence);
        let moved = rollout(&[], vec![PodFacts { restarts: 1, ..running_pod("searxng-7c4b5d6f9-m2n7c", true) }]);
        let moved_on = judge(&first, applied(vec![moved]), &spec(), minutes(6));
        assert_eq!((moved_on.phase, moved_on.restarts), (VerificationPhase::Running, BTreeMap::from([("searxng-7c4b5d6f9-m2n7c".to_string(), 1)])));
    }

    #[test]
    fn warnings_explain_a_failure_but_never_decide_alone() {
        let event = format!("Unhealthy on Pod {NEW_POD} (x4): Readiness probe failed: Get \"http://pod:8080/healthz\": context deadline exceeded");
        let warned = |pod: PodFacts| applied(vec![WorkloadFacts { events: vec![event.clone()], ..rollout(&[], vec![pod]) }]);
        let passed = follow(baseline(), |_| warned(running_pod(NEW_POD, true)));
        assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
        assert!(passed.evidence.contains(&format!("warnings about {SEARXNG}: {event}")), "{:?}", passed.evidence);
        let unready = || PodFacts { ready: false, failing: true, ..running_pod(NEW_POD, true) };
        let failed = follow(baseline(), |minute| warned(if minute < 5 { running_pod(NEW_POD, true) } else { unready() }));
        assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARXNG} containers: not ready: {NEW_POD} (since 2026-12-13T22:55:00Z); {event}").as_str()));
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
        let unready = |failing: bool| {
            let pod = PodFacts { ready: false, failing, ..running_pod(NEW_POD, true) };
            applied(vec![WorkloadFacts { progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![pod]) }])
        };
        let progress = format!("{SEARXNG} pods: not ready: {NEW_POD}; 1/1 updated, 0 ready, 0 available");
        let first = judge(&started(baseline()), unready(true), &spec(), minutes(2));
        assert_eq!((first.phase, message(&first)), (VerificationPhase::Running, format!("waiting for {progress}").as_str()));
        let waiting = judge(&first, unready(true), &spec(), minutes(31));
        assert_eq!(waiting.phase, VerificationPhase::Running);
        let failed = judge(&waiting, unready(true), &spec(), minutes(32));
        let late = format!("the rollout did not finish within 30 minutes: {progress}");
        assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {late}").as_str()));
        let unscheduled = judge(&waiting, unready(false), &spec(), minutes(32));
        assert_eq!((unscheduled.phase, message(&unscheduled)), (VerificationPhase::Inconclusive, late.as_str()));
        let old = judge(&waiting, applied(vec![rollout(&[], vec![running_pod(NEW_POD, true), running_pod(OLD_POD, false)])]), &spec(), minutes(12));
        assert_eq!(message(&old), format!("waiting for {SEARXNG} pods: 1 pod without the change: {OLD_POD}; 1/1 updated, 1 ready, 1 available"));
    }

    #[test]
    fn pods_that_are_refused_fail_the_change_at_the_deadline() {
        let event = "FailedCreate on ReplicaSet searxng-7c4b5d6f9 (x12): Error creating: pods \"searxng-\" is forbidden: violates PodSecurity \"restricted:latest\"";
        let refused = |pods: Vec<PodFacts>| applied(vec![WorkloadFacts { events: vec![event.into()], progress: Some((false, "0/1 updated, 1 ready, 1 available".into())), ..rollout(&[], pods) }]);
        let failed = follow(baseline(), |_| refused(vec![running_pod(OLD_POD, false)]));
        assert_eq!(failed.phase, VerificationPhase::Failed, "{}", message(&failed));
        assert!(message(&failed).ends_with(event), "{}", message(&failed));
        let created = follow(baseline(), |_| refused(vec![running_pod(OLD_POD, false), PodFacts { ready: false, ..running_pod(NEW_POD, true) }]));
        assert_eq!(created.phase, VerificationPhase::Inconclusive, "{}", message(&created));
    }

    const WEBHOOK: &str = "webhook.cert-manager.io";
    const TLS: &str = "Certificate selfhosted/searxng-tls";

    fn watched() -> Baseline {
        Baseline { ready: vec![TLS.into(), "Worker shop/api".into(), "Worker shop/web".into()], webhooks: vec![WEBHOOK.into()], ..baseline() }
    }

    fn unready(label: &str) -> Dependent {
        Dependent { label: label.into(), message: "Issuing certificate as Secret does not exist".into(), ..Dependent::default() }
    }

    fn dependents(broken: &[&str]) -> Facts {
        let state = |label: &String| if broken.contains(&label.as_str()) { unready(label) } else { Dependent { ready: true, ..unready(label) } };
        Facts { dependents: watched().ready.iter().map(state).collect(), ..applied(vec![live()]) }
    }

    fn calls(count: i32, last: i64) -> Facts {
        let mut found = applied(vec![live()]);
        let line = "FailedCreate on CertificateRequest web-1: failed calling webhook".to_string();
        found.calls = BTreeMap::from([(WEBHOOK.to_string(), FailedCalls { count, last: Some(minutes(last)), line })]);
        found
    }

    #[test]
    fn broken_dependents_and_webhooks_fail_once_they_persist() {
        let first = judge(&started(watched()), dependents(&[TLS]), &spec(), minutes(2));
        let second = judge(&first, dependents(&[TLS]), &spec(), minutes(14));
        assert_eq!((first.phase, second.phase), (VerificationPhase::Running, VerificationPhase::Running));
        let failed = judge(&second, dependents(&[TLS]), &spec(), minutes(15));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert_eq!(message(&failed), format!("after the change: dependents: {TLS} is no longer ready: Issuing certificate as Secret does not exist (since 2026-12-13T22:52:00Z)"));
        let recovered = judge(&first, dependents(&[]), &spec(), minutes(11));
        let again = judge(&recovered, dependents(&[TLS]), &spec(), minutes(13));
        assert_eq!(judge(&again, dependents(&[TLS]), &spec(), minutes(15)).phase, VerificationPhase::Running);
        let hooked = || {
            let mut found = applied(vec![live()]);
            found.webhooks = vec![format!("webhook {WEBHOOK} has no ready endpoints behind service cert-manager/cert-manager-webhook")];
            found
        };
        let first = judge(&started(watched()), hooked(), &spec(), minutes(2));
        assert!(first.checks.iter().any(|check| check.name == WEBHOOKS_CHECK && !check.passed));
        assert_eq!(judge(&first, hooked(), &spec(), minutes(14)).phase, VerificationPhase::Running);
        let failed = judge(&first, hooked(), &spec(), minutes(15));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert!(message(&failed).starts_with("after the change: webhooks: webhook webhook.cert-manager.io has no ready endpoints"));
    }

    #[test]
    fn dependents_count_once_the_rollout_is_finished() {
        let verdict = follow(watched(), |minute| {
            let broken = dependents(if minute < 21 { &[TLS] } else { &[] });
            let pulling = PodFacts { ready: false, ..running_pod(NEW_POD, true) };
            if minute < 20 { Facts { workloads: vec![rollout(&[], vec![pulling])], ..broken } } else { broken }
        });
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 30), "{}", message(&verdict));
    }

    #[test]
    fn a_problem_seen_late_in_the_soak_holds_the_verdict_until_it_settles() {
        let logged = |facts: Facts| soaked(facts, quiet(2));
        let first = judge(&started(watched()), dependents(&[]), &spec(), minutes(2));
        let late = judge(&first, logged(dependents(&[TLS])), &spec(), minutes(12));
        assert_eq!(late.phase, VerificationPhase::Running);
        assert!(message(&late).starts_with(&format!("watching whether this lasts: dependents: {TLS} is no longer ready")), "{}", message(&late));
        assert_eq!(judge(&late, logged(dependents(&[])), &spec(), minutes(13)).phase, VerificationPhase::Passed);
        let lasted = judge(&late, logged(dependents(&[TLS])), &spec(), minutes(15));
        assert_eq!(lasted.phase, VerificationPhase::Inconclusive);
        assert!(message(&lasted).ends_with(", but it stayed ready for 10 minutes after the change went live"), "{}", message(&lasted));
    }

    #[tokio::test]
    async fn a_webhook_that_failed_just_before_the_baseline_is_not_watched() {
        let healthy = async |failed: i64| {
            let list = |kind: &str, items: Vec<Value>| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": items});
            let hook = json!({"name": WEBHOOK, "clientConfig": {"caBundle": "Q0E=", "service": {"namespace": "selfhosted", "name": "searxng"}}, "sideEffects": "None", "admissionReviewVersions": ["v1"]});
            let service = json!({"metadata": {"name": "searxng", "namespace": "selfhosted"}, "spec": {"selector": {"app": "searxng"}}});
            let slice = json!({"metadata": {"name": "searxng-1", "namespace": "selfhosted"}, "addressType": "FQDN", "endpoints": [{"addresses": ["searxng"], "conditions": {"ready": true}}]});
            let event = warning("CertificateRequest", "web-1", "FailedCreate", &format!("failed calling webhook \"{WEBHOOK}\": context deadline exceeded"), 1, at(failed));
            let mut objects = cluster_with(&searxng_pod(977, "searxng:1"), Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started");
            objects.extend([
                ("/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations".into(), list("ValidatingWebhookConfigurationList", vec![json!({"metadata": {"name": "searxng"}, "webhooks": [hook]})])),
                ("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations".into(), list("MutatingWebhookConfigurationList", Vec::new())),
                ("/api/v1/namespaces/selfhosted/services".into(), list("ServiceList", vec![service])),
                ("/apis/discovery.k8s.io/v1/namespaces/selfhosted/endpointslices".into(), list("EndpointSliceList", vec![slice])),
                ("/apis/events.k8s.io/v1/events".into(), list("EventList", vec![event])),
            ]);
            let (ctx, policy, _root) = stage(objects, Some(PullState::Open)).await;
            record(&ctx, &policy, &pending(), None, at(0)).await.webhooks
        };
        assert_eq!(healthy(-240).await, vec![WEBHOOK]);
        assert!(healthy(-60).await.is_empty());
    }

    #[test]
    fn only_repeated_webhook_failures_after_the_rollout_count() {
        let live_now = judge(&started(watched()), calls(4, 2), &spec(), minutes(2));
        assert_eq!((live_now.phase, live_now.webhook_failures.get(WEBHOOK)), (VerificationPhase::Running, Some(&4)));
        let single = judge(&live_now, calls(5, 3), &spec(), minutes(3));
        assert!(single.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", single.checks);
        let passed = judge(&single, soaked(calls(5, 3), quiet(2)), &spec(), minutes(12));
        assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
        let note = format!("1 call of webhook {WEBHOOK} failed, the last one: FailedCreate on CertificateRequest web-1: failed calling webhook");
        assert!(passed.evidence.contains(&note), "{:?}", passed.evidence);
        let recent = judge(&single, soaked(calls(5, 10), quiet(2)), &spec(), minutes(12));
        assert_eq!((recent.phase, message(&recent)), (VerificationPhase::Running, format!("watching whether this lasts: {note}").as_str()));

        let repeated = judge(&single, calls(8, 4), &spec(), minutes(4));
        assert!(repeated.checks.iter().any(|check| check.name == CALLS_CHECK && !check.passed), "{:?}", repeated.checks);
        assert_eq!(repeated.phase, VerificationPhase::Running);
        assert_eq!(judge(&repeated, calls(11, 7), &spec(), minutes(14)).phase, VerificationPhase::Running);
        assert_eq!(judge(&repeated, soaked(calls(11, 6), quiet(2)), &spec(), minutes(15)).phase, VerificationPhase::Passed);
        let failed = judge(&repeated, calls(11, 7), &spec(), minutes(15));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert!(message(&failed).starts_with(&format!("after the change: webhook calls: 7 calls of webhook {WEBHOOK} failed, the last one: ")), "{}", message(&failed));

        let expired = judge(&single, calls(1, 3), &spec(), minutes(6));
        assert_eq!(expired.webhook_failures.get(WEBHOOK), Some(&1));
        let fresh = judge(&expired, calls(3, 7), &spec(), minutes(7));
        assert!(fresh.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", fresh.checks);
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
        let inconclusive = judge(&first, soaked(failed_job(), quiet(1)), &spec(), minutes(7));
        assert_eq!(inconclusive.phase, VerificationPhase::Inconclusive);
        assert!(message(&inconclusive).contains(&format!(", but {DISK} was not known to be healthy before the change (Job disk-health-29434980 failed: ")), "{}", message(&inconclusive));
    }

    #[test]
    fn a_pod_without_a_node_is_explained_but_not_blamed_on_the_change() {
        let note = "0/6 nodes are available: 6 Insufficient memory. preemption: 0/6 nodes are available: 6 No preemption victims found for incoming pod.";
        let event = Seen { kind: "Pod".into(), name: NEW_POD.into(), reason: "FailedScheduling".into(), note: note.into(), count: 1, at: Some(minutes(5)) };
        let events = signals::failures(&[event], &BTreeSet::from([("Pod".to_string(), NEW_POD.to_string())]), minutes(1));
        let pending = || WorkloadFacts { events: events.clone(), progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![PodFacts { ready: false, ..running_pod(NEW_POD, true) }]) };
        let verdict = follow(baseline(), |_| applied(vec![pending()]));
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).contains(&format!("FailedScheduling on Pod {NEW_POD}: 0/6 nodes are available")), "{}", message(&verdict));
    }

    #[test]
    fn trouble_from_before_the_change_was_applied_is_not_blamed_on_it() {
        let unrendered = || Baseline { fields: Vec::new(), rendered: "0 changed pod template fields in 0 workloads".into(), ..baseline() };
        let broken = |reason: &str, owner: Rollout| {
            let pod = PodFacts { blocked: reason == UNFIXABLE[0], ..failing_pod(OLD_POD, reason) };
            facts(owner, vec![WorkloadFacts { touches: false, ..rollout(&[], vec![pod]) }])
        };
        let pending = || Rollout::Pending(STUCK.into());
        for reason in ["CrashLoopBackOff", UNFIXABLE[0]] {
            let applied_late = follow(unrendered(), |minute| broken(reason, if minute < 3 { pending() } else { Rollout::Applied }));
            assert_eq!((applied_late.phase, applied_late.applied_at.as_deref()), (VerificationPhase::Inconclusive, Some(stamp(minutes(3)).as_str())), "{}", message(&applied_late));
            let never = follow(unrendered(), |_| broken(reason, pending()));
            assert_eq!((never.phase, never.applied_at.as_deref()), (VerificationPhase::Inconclusive, None), "{}", message(&never));
        }
        let healthy = || facts(Rollout::Applied, vec![WorkloadFacts { touches: false, ..rollout(&[], vec![running_pod(OLD_POD, true)]) }]);
        let after = follow(unrendered(), |minute| if minute < 3 { healthy() } else { broken("CrashLoopBackOff", Rollout::Applied) });
        assert_eq!(after.phase, VerificationPhase::Failed, "{}", message(&after));
    }

    #[test]
    fn without_a_baseline_from_before_the_change_nothing_is_reverted() {
        let after_merge = || Baseline { fields: Vec::new(), pods: Vec::new(), rendered: format!("{NOT_RENDERED}: the merge came before the baseline"), ..unproven(Baseline { before: false, ..baseline() }) };
        let crashing = || applied(vec![rollout(&[], vec![failing_pod(NEW_POD, "CrashLoopBackOff")])]);
        let verdict = follow(after_merge(), |minute| if minute < 3 { applied(vec![live()]) } else { crashing() });
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).ends_with(&format!(", but {NO_BASELINE}")), "{}", message(&verdict));
        let stuck = follow(after_merge(), |_| crashing());
        assert_eq!(stuck.phase, VerificationPhase::Inconclusive, "{}", message(&stuck));
        let refused = follow(Baseline { ready: vec![TLS.into()], ..after_merge() }, |_| dependents(&[TLS]));
        assert_eq!(refused.phase, VerificationPhase::Inconclusive, "{}", message(&refused));
    }

    #[test]
    fn a_workload_the_change_does_not_touch_does_not_fail_it() {
        let redis = |pod: PodFacts| WorkloadFacts { label: "Deployment selfhosted/a-redis".into(), touches: false, ..rollout(&[], vec![pod]) };
        for broken in [1, 4] {
            let pod = |minute: i64| if minute < broken { running_pod("a-redis-0", true) } else { failing_pod("a-redis-0", "CrashLoopBackOff") };
            let verdict = follow(baseline(), |minute| applied(vec![live(), redis(pod(minute))]));
            assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
            assert!(message(&verdict).ends_with("but the change does not touch Deployment selfhosted/a-redis"), "{}", message(&verdict));
        }
    }

    #[test]
    fn cronjobs_without_a_run_before_the_deadline_pass_with_a_note() {
        let first = judge(&started(cron_baseline()), applied(vec![cron(JobFacts::Pending)]), &spec(), minutes(2));
        let passed = judge(&first, soaked(applied(vec![cron(JobFacts::Waiting(None))]), quiet(0)), &spec(), minutes(3));
        assert_eq!(passed.phase, VerificationPhase::Passed);
        assert_eq!(message(&passed), "the change is live, no Job runs before the deadline to check");
        assert!(passed.evidence.iter().any(|line| *line == format!("{DISK} has no run before 2026-12-13T23:22:00Z, the next Job is not checked")), "{:?}", passed.evidence);
        let suspended = judge(&first, soaked(applied(vec![cron(JobFacts::Suspended)]), quiet(0)), &spec(), minutes(3));
        assert_eq!(suspended.phase, VerificationPhase::Passed);
        let overdue = judge(&first, applied(vec![cron(JobFacts::Waiting(Some(minutes(5))))]), &spec(), minutes(32));
        assert_eq!(overdue.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&overdue), format!("not finished by the deadline: waiting for the first Job of {DISK} after the change, due at 2026-12-13T22:55:00Z"));
    }

    struct PodState {
        name: &'static str,
        created: DateTime<Utc>,
        ready: bool,
        state: Value,
        restarts: i32,
        ended: Option<DateTime<Utc>>,
        by_node: bool,
    }

    impl PodState {
        fn running(name: &'static str, created: DateTime<Utc>) -> PodState {
            PodState { name, created, ready: true, state: json!({"running": {"startedAt": stamp(created + TimeDelta::seconds(20))}}), restarts: 0, ended: None, by_node: false }
        }

        fn waiting(name: &'static str, created: DateTime<Utc>, reason: &str) -> PodState {
            PodState { ready: false, state: json!({"waiting": {"reason": reason}}), ..PodState::running(name, created) }
        }
    }

    fn warning(kind: &str, name: &str, reason: &str, note: &str, count: i32, last: DateTime<Utc>) -> Value {
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": format!("{name}.{reason}").to_lowercase(), "namespace": "selfhosted", "creationTimestamp": stamp(last)},
            "type": "Warning",
            "reason": reason,
            "note": note,
            "regarding": {"kind": kind, "name": name, "namespace": "selfhosted"},
            "deprecatedCount": count,
            "deprecatedLastTimestamp": stamp(last)
        })
    }

    fn cluster_with(template: &Value, pod: Option<PodState>, events: Vec<Value>, log: &str) -> Vec<(String, Value)> {
        let ready = i32::from(pod.as_ref().is_some_and(|pod| pod.ready));
        let updated = i32::from(pod.is_some());
        let mut objects = searxng_objects(pod.as_ref().map_or(NEW_POD, |pod| pod.name), template, false);
        objects[0].1["status"] = json!({"observedGeneration": 1, "replicas": updated, "updatedReplicas": updated, "readyReplicas": ready, "availableReplicas": ready});
        objects[1].1["items"] = json!(events);
        match pod {
            Some(pod) => {
                let mut item = objects[3].1.clone();
                item["metadata"]["creationTimestamp"] = json!(stamp(pod.created));
                item["status"]["conditions"][0]["status"] = json!(if pod.ready { "True" } else { "False" });
                let container = &mut item["status"]["containerStatuses"][0];
                container["ready"] = json!(pod.ready);
                container["state"] = pod.state;
                container["restartCount"] = json!(pod.restarts);
                if let Some(ended) = pod.ended {
                    let (code, reason) = if pod.by_node { (255, "Unknown") } else { (1, "Error") };
                    container["lastState"] = json!({"terminated": {"exitCode": code, "reason": reason, "finishedAt": stamp(ended)}});
                }
                objects[2].1["items"] = json!([item.clone()]);
                objects[3].1 = item;
                objects[4].1 = json!(log);
            }
            None => {
                objects[2].1["items"] = json!([]);
                objects.truncate(3);
            }
        }
        objects
    }

    async fn replay(baseline: Baseline, until: i64, cluster: impl Fn(i64) -> Vec<(String, Value)>) -> VerificationStatus {
        replay_of(None, baseline, until, cluster).await
    }

    async fn replay_of(plan: Option<&ProposalSpec>, baseline: Baseline, until: i64, cluster: impl Fn(i64) -> Vec<(String, Value)>) -> VerificationStatus {
        let mut status = started(baseline);
        for minute in 1..=until {
            status = polled(status, plan, DateTime::default(), minute, cluster(minute)).await;
            if status.phase.finished() {
                break;
            }
        }
        status
    }

    async fn polled(status: VerificationStatus, plan: Option<&ProposalSpec>, operator: DateTime<Utc>, minute: i64, objects: Vec<(String, Value)>) -> VerificationStatus {
        let now = minutes(minute);
        let verification = Verification::new("searxng", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
        let (mut ctx, policy, _root) = stage_at(objects, Some(PullState::Merged), now).await;
        ctx.started = operator;
        let facts = observe(&ctx, &policy, &verification, plan, &status, now).await;
        let judged = judge(&status, facts, &verification.spec, now);
        scheduled(Some(&status), judged, Some(POLL), now).unwrap_or(status)
    }

    fn hardened() -> Value {
        searxng_pod(1000, "searxng:1")
    }

    #[tokio::test]
    async fn a_slow_image_pull_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
            let created = at(30);
            let probe = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Readiness probe failed: dial tcp: connection refused", count, at(last))];
            match minute {
                1..=3 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), Vec::new(), ""),
                _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), probe(4, 225), "started"),
            }
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_slow_volume_attach_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
            let created = at(30);
            let mount = vec![warning("Pod", NEW_POD, "FailedMount", "Unable to attach or mount volumes: unmounted volumes=[config], unattached volumes=[], failed to process volumes=[]: timed out waiting for the condition", 1, at(155))];
            match minute {
                1..=2 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), Vec::new(), ""),
                3 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), mount, ""),
                _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), mount, "started"),
            }
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn an_admission_webhook_that_was_down_during_the_rollout_passes() {
        let refused = |count: i32, last: i64| vec![warning("ReplicaSet", "searxng-7c4b5d6f9", "FailedCreate", "Error creating: Internal error occurred: failed calling webhook \"mutate.kyverno.svc-fail\": failed to call webhook: no endpoints available for service \"kyverno-svc\"", count, at(last))];
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| match minute {
            1 => cluster_with(&hardened(), None, refused(5, 50), ""),
            2 => cluster_with(&hardened(), None, refused(6, 90), ""),
            _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(125))), refused(6, 90), "started"),
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_registry_outage_during_the_rollout_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| match minute {
            1..=4 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, at(30), "ImagePullBackOff")), Vec::new(), ""),
            _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"),
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_node_that_restarts_during_the_soak_passes() {
        let prepared = |code: i32, restarts: i32, started: i64| {
            let ended = |code: i32, second: i64| json!({"terminated": {"exitCode": code, "reason": if code == 0 { "Completed" } else { "Error" }, "startedAt": stamp(at(second - 5)), "finishedAt": stamp(at(second))}});
            let last = if restarts == 0 { json!({}) } else { ended(code, 35) };
            json!([{"name": "prepare", "image": "busybox", "imageID": "", "ready": true, "restartCount": restarts, "state": ended(0, started + 5), "lastState": last}])
        };
        let verdict = async |code: i32| {
            replay(recorded(vec![user(1000)]), 20, |minute| {
                let (pod, init) = match minute {
                    1..=5 => (PodState::running(NEW_POD, at(30)), prepared(code, 0, 30)),
                    _ => (PodState { restarts: 1, ended: Some(at(330)), by_node: true, ..PodState::running(NEW_POD, at(30)) }, prepared(code, 1, 340)),
                };
                let mut objects = cluster_with(&hardened(), Some(pod), Vec::new(), "started");
                objects[2].1["items"][0]["status"]["initContainerStatuses"] = init.clone();
                objects[3].1["status"]["initContainerStatuses"] = init;
                objects
            })
            .await
        };
        let rebooted = verdict(0).await;
        assert_eq!(rebooted.phase, VerificationPhase::Passed, "{}", message(&rebooted));
        let crashed = verdict(1).await;
        assert_eq!(crashed.phase, VerificationPhase::Inconclusive, "{}", message(&crashed));
    }

    #[tokio::test]
    async fn warnings_of_a_sibling_whose_name_starts_the_same_are_not_counted() {
        let sibling = vec![warning("ReplicaSet", "searxng-exporter-5d8f7c6b9", "FailedCreate", "Error creating: pods \"searxng-exporter-5d8f7c6b9-\" is forbidden: exceeded quota", 3, at(150))];
        let verdict = replay(recorded(vec![user(1000)]), 20, |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), sibling.clone(), "started")).await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn pods_that_could_not_be_created_before_the_change_are_not_blamed_on_it() {
        let refused = |name: &str, last: i64| vec![warning("ReplicaSet", name, "FailedCreate", "Error creating: pods \"searxng-\" is forbidden: violates PodSecurity \"restricted:latest\"", 12, at(last))];
        let (ctx, policy, _root) = stage(cluster_with(&searxng_pod(977, "searxng:1"), None, refused("searxng-6d9f7c9b8", -60), ""), Some(PullState::Open)).await;
        let before = record(&ctx, &policy, &pending(), None, at(0)).await;
        let verdict = replay(Baseline { fields: vec![user(1000)], ..before }, 35, |minute| cluster_with(&hardened(), None, refused("searxng-7c4b5d6f9", minute * 60 - 10), "")).await;
        assert_ne!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }

    #[test]
    fn pods_that_restarted_before_the_change_are_not_blamed_on_it() {
        let failing = Baseline { problems: vec![format!("{SEARXNG}: pod {OLD_POD} restarted at 2026-12-13T22:20:00Z, 9 restarts")], ..baseline() };
        let verdict = follow(failing, |minute| {
            let restarts = i32::try_from(minute / 3).unwrap();
            applied(vec![rollout(&[], vec![restarted_pod(NEW_POD, restarts, minute * 60)])])
        });
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).contains("was not known to be healthy before the change"), "{}", message(&verdict));
    }

    #[test]
    fn a_short_burst_of_failed_webhook_calls_passes() {
        let verdict = follow(watched(), |minute| if minute < 2 { calls(0, 0) } else { calls(3, 2) });
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
        assert!(verdict.evidence.iter().any(|line| line.starts_with("webhook calls: 3 calls of webhook")), "{:?}", verdict.evidence);
    }

    fn called(failures: &[i64], minute: i64) -> Facts {
        let past: Vec<i64> = failures.iter().copied().filter(|second| *second <= minute * 60).collect();
        let seen = FailedCalls { count: i32::try_from(past.len()).unwrap(), last: past.last().map(|last| at(*last)), line: String::new() };
        Facts { calls: BTreeMap::from([(WEBHOOK.to_string(), seen)]), ..applied(vec![live()]) }
    }

    #[test]
    fn a_webhook_that_nobody_can_call_fails_the_change_although_its_callers_wait_longer_each_time() {
        for first in (70..=650).step_by(10) {
            let failures: Vec<i64> = (0..10).map(|attempt| first + 5 * ((1 << attempt) - 1)).collect();
            let verdict = follow(watched(), |minute| called(&failures, minute));
            assert_eq!(verdict.phase, VerificationPhase::Failed, "from {first}: {}", message(&verdict));
        }
    }

    #[test]
    fn calls_that_failed_while_the_webhook_had_no_endpoints_do_not_fail_the_change() {
        for first in (70..=590).step_by(10) {
            let failures: Vec<i64> = (first..first + 230).step_by(5).collect();
            let verdict = follow(watched(), |minute| {
                let down = (first..first + 230).contains(&(minute * 60));
                let webhooks = if down { vec![format!("webhook {WEBHOOK} has no ready endpoints behind service cert-manager/cert-manager-webhook")] } else { Vec::new() };
                Facts { webhooks, ..called(&failures, minute) }
            });
            assert_eq!(verdict.phase, VerificationPhase::Passed, "from {first}: {}", message(&verdict));
        }
    }

    const SHOP: &str = "shop.example.io";

    fn operator_cluster() -> Cluster {
        let cluster = Cluster::default();
        for kind in ["Queue", "Worker"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
        }
        cluster.readable(SHOP);
        cluster.grant(&account("selfhosted", "default"), None, SHOP, "*/status", "patch");
        cluster.put("Queue", vec![object("shop", "web", "False")]);
        cluster.state().fixed.extend(cluster_with(&searxng_pod(977, "searxng:1"), Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
        cluster.put("Worker", vec![object("shop", "web", "True"), object("data", "api", "True"), object("data", "worker", "False")]);
        cluster
    }

    async fn operated(cluster: &Cluster, changed: &Value) -> VerificationStatus {
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        (ctx.client, ctx.started) = (cluster.client().await, DateTime::default());
        let Baseline { survey, ready, unsteady, unread, .. } = record(&ctx, &policy, &pending(), None, at(-300)).await;
        cluster.asked("");
        cluster.state().fixed.extend(cluster_with(changed, Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"));
        let verification = Verification::new("searxng", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
        let fields = signals::changed_fields(SEARXNG, &searxng_pod(977, "searxng:1"), changed);
        let mut status = started(Baseline { survey, ready, unsteady, unread, ..recorded(fields) });
        for minute in 1..=30 {
            if minute == 3 {
                cluster.put("Worker", vec![object("shop", "web", "False"), object("data", "api", "True"), object("data", "worker", "False")]);
            }
            let facts = observe(&ctx, &policy, &verification, None, &status, minutes(minute)).await;
            status = judge(&status, facts, &verification.spec, minutes(minute));
            if status.phase.finished() {
                break;
            }
        }
        status
    }

    #[tokio::test]
    async fn an_object_that_breaks_under_the_changed_operator_fails_the_change() {
        let pod = |settings: &[(&str, Value)]| {
            let mut pod = hardened();
            settings.iter().for_each(|(name, value)| pod[name] = value.clone());
            pod
        };
        let cases = [("the same account", pod(&[])), ("no token any more", pod(&[("automountServiceAccountToken", json!(false))])), ("an account without rights", pod(&[("serviceAccountName", json!("web"))]))];
        for (name, changed) in cases {
            let cluster = operator_cluster();
            let verdict = operated(&cluster, &changed).await;
            assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{name}: {}", message(&verdict));
            assert_eq!(message(&verdict), "after the change: dependents: Worker shop/web is no longer ready: Checked: the last check (since 2026-12-13T22:53:00Z)", "{name}");
            assert_eq!(verdict.unready, BTreeMap::from([("Worker shop/web".to_string(), stamp(minutes(3)))]), "{name}");
            assert!(["review", "rules"].iter().all(|request| cluster.asked(request).is_empty()), "{name}");
        }
    }

    fn reported_at(mut found: Value, status_minute: i64, edited: Option<i64>) -> Value {
        let mut fields = vec![json!({"manager": "operator", "operation": "Update", "apiVersion": format!("{SHOP}/v1"), "subresource": "status", "time": stamp(minutes(status_minute))})];
        fields.extend(edited.map(|minute| json!({"manager": "delivery", "operation": "Apply", "apiVersion": format!("{SHOP}/v1"), "time": stamp(minutes(minute))})));
        found["metadata"]["managedFields"] = json!(fields);
        found
    }

    fn worker(namespace: &str, name: &str, ready: &str, queue: Option<&str>) -> Value {
        let mut found = object(namespace, name, ready);
        if let Some(queue) = queue {
            found["spec"] = json!({"queueRef": {"kind": "Queue", "name": queue, "namespace": "shop"}});
        }
        found
    }

    async fn soaked_with(cluster: &Cluster, until: i64, change: impl Fn(&Cluster, i64)) -> VerificationStatus {
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        (ctx.client, ctx.started) = (cluster.client().await, DateTime::default());
        let Baseline { survey, ready, unsteady, records_checks, unread, .. } = record(&ctx, &policy, &pending(), None, at(-300)).await;
        cluster.state().fixed.extend(cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"));
        let verification = Verification::new("searxng", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
        let fields = signals::changed_fields(SEARXNG, &searxng_pod(977, "searxng:1"), &hardened());
        let mut status = started(Baseline { survey, ready, unsteady, records_checks, unread, ..recorded(fields) });
        for minute in 1..=until {
            change(cluster, minute);
            status = polled_on(&ctx, &policy, &verification, status, minute).await;
            if status.phase.finished() {
                break;
            }
        }
        status
    }

    async fn polled_on(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, status: VerificationStatus, minute: i64) -> VerificationStatus {
        let facts = observe(ctx, policy, verification, None, &status, minutes(minute)).await;
        let judged = judge(&status, facts, &verification.spec, minutes(minute));
        scheduled(Some(&status), judged, Some(POLL), minutes(minute)).unwrap_or(status)
    }

    #[tokio::test]
    async fn objects_broken_through_something_else_are_not_blamed_on_the_change() {
        let cases = [
            ("another writer breaks the store only", Some((Some(4), "False")), "True"),
            ("another writer breaks the store and its users stop working", Some((Some(4), "False")), "False"),
            ("the server behind the store is down", Some((None, "False")), "False"),
            ("the server behind the objects is down for ten minutes", None, "False"),
        ];
        for references in [false, true] {
            for (name, store, state) in cases {
                let cluster = operator_cluster();
                let queue = references.then_some("store");
                cluster.put("Queue", vec![reported_at(object("shop", "store", "True"), 5, None)]);
                cluster.put("Worker", vec![reported_at(worker("media", "web", "True", queue), 5, None)]);
                let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                    if minute == 5 {
                        if let Some((edited, ready)) = store {
                            cluster.put("Queue", vec![reported_at(object("shop", "store", ready), 5, edited)]);
                        }
                        cluster.put("Worker", vec![reported_at(worker("media", "web", state, queue), 5, None)]);
                    }
                    if minute == 15 {
                        cluster.put("Queue", vec![reported_at(object("shop", "store", "True"), 5, None)]);
                        cluster.put("Worker", vec![reported_at(worker("media", "web", "True", queue), 5, None)]);
                    }
                })
                .await;
                assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Inconclusive, 14), "{name} {references}: {}", message(&verdict));
                assert!(message(&verdict).starts_with("dependents: "), "{name}: {}", message(&verdict));
            }
        }
    }

    #[tokio::test]
    async fn an_object_broken_right_after_the_new_pods_took_over_is_blamed_unless_its_store_was_edited() {
        let cases = [
            ("the store was edited", Some((Some(2), "False")), "False", VerificationPhase::Inconclusive),
            ("the store broke without an edit", Some((None, "False")), "False", VerificationPhase::Failed),
            ("only the users broke", None, "False", VerificationPhase::Failed),
        ];
        for references in [false, true] {
            for (name, store, state, phase) in cases {
                let cluster = operator_cluster();
                let queue = references.then_some("store");
                cluster.put("Queue", vec![object("shop", "store", "True")]);
                cluster.put("Worker", vec![worker("media", "web", "True", queue)]);
                let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                    if minute == 2 {
                        if let Some((edited, ready)) = store {
                            cluster.put("Queue", vec![reported_at(object("shop", "store", ready), 2, edited)]);
                        }
                        cluster.put("Worker", vec![worker("media", "web", state, queue)]);
                    }
                })
                .await;
                assert_eq!((verdict.phase, since_minute(&verdict)), (phase, 14), "{name} {references}: {}", message(&verdict));
            }
        }
    }

    #[tokio::test]
    async fn a_version_that_cannot_do_its_work_fails_with_few_and_many_objects() {
        for count in [3, 300] {
            let workers = |ready: &str, store: Option<&str>| (0..count).map(|index| worker("media", &format!("web-{index:03}"), ready, store)).collect::<Vec<Value>>();
            for (name, store) in [("unreachable provider", Some("store")), ("crash on one kind", None)] {
                let cluster = operator_cluster();
                let queues = |ready: &str| if store.is_some() { vec![object("shop", "store", ready)] } else { vec![object("shop", "store", "True"), object("shop", "other", "True")] };
                cluster.put("Queue", queues("True"));
                cluster.put("Worker", workers("True", store));
                let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                    if minute == 2 {
                        cluster.put("Queue", queues("False").into_iter().map(|queue| reported_at(queue, 2, None)).collect());
                        cluster.put("Worker", workers("False", store));
                    }
                })
                .await;
                assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{name} {count}: {}", message(&verdict));
            }
            let cluster = operator_cluster();
            cluster.put("Worker", workers("True", Some("store")));
            cluster.put("Queue", vec![object("shop", "store", "True")]);
            let unwritten = soaked_with(&cluster, 60, |_, _| {}).await;
            assert_eq!(unwritten.phase, VerificationPhase::Passed, "{count}: {}", message(&unwritten));
        }
    }

    #[tokio::test]
    async fn a_workload_does_not_answer_for_objects_it_only_reads_or_that_may_not_be_listed() {
        let reader = operator_cluster();
        reader.state().rights.retain(|(holder, _, _)| holder == "self");
        reader.grant(&account("selfhosted", "default"), None, SHOP, "workers", "*");
        reader.grant(&account("selfhosted", "default"), None, SHOP, "workers/status", "get");
        let verdict = operated(&reader, &hardened()).await;
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
        assert!(verdict.evidence.iter().all(|line| !line.starts_with("custom resources")), "{:?}", verdict.evidence);

        let blind = operator_cluster();
        blind.state().rights.retain(|(holder, _, _)| holder != "self");
        let verdict = operated(&blind, &hardened()).await;
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
        let told: Vec<&String> = verdict.evidence.iter().filter(|line| line.starts_with("custom resources")).collect();
        assert_eq!(told, [&format!("custom resources: not checked, because they may not be listed: queues, workers of {SHOP}")]);
        assert!(blind.asked("list").is_empty());
    }

    #[tokio::test]
    async fn the_rights_are_reviewed_once_a_day_and_kept_in_the_baseline() {
        let cluster = operator_cluster();
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        ctx.client = cluster.client().await;
        let mut baseline: Option<Baseline> = None;
        let mut seen = Vec::new();
        let day = 24 * 60;
        for (minute, account, served) in [(0, "default", true), (5, "default", true), (day - 1, "default", true), (day, "default", false), (day + 5, "default", true), (day + 10, "web", true), (day + 15, "web", true)] {
            let mut pod = searxng_pod(977, "searxng:1");
            pod["serviceAccountName"] = json!(account);
            cluster.state().fixed.extend(cluster_with(&pod, Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
            if served {
                cluster.state().fixed.remove("/apis");
            } else {
                cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
            }
            let recorded = record(&ctx, &policy, &pending(), baseline.as_ref(), minutes(minute)).await;
            let survey = recorded.survey.clone().unwrap();
            let reviewed = !cluster.asked("rules").is_empty();
            seen.push((reviewed, survey.kinds.len(), recorded.ready.len(), survey.notes.len() + recorded.unread.len()));
            baseline = Some(recorded);
        }
        let expected = [(true, 2, 2, 0), (false, 2, 2, 0), (false, 2, 2, 0), (false, 2, 0, 1), (true, 2, 2, 0), (true, 0, 0, 0), (false, 0, 0, 0)];
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn a_baseline_without_a_review_says_why_and_asks_again() {
        let cluster = operator_cluster();
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        ctx.client = cluster.client().await;
        cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
        let first = record(&ctx, &policy, &pending(), None, minutes(0)).await;
        let notes = first.survey.clone().unwrap().notes;
        assert!(first.ready.is_empty() && notes.len() == 1 && notes[0].starts_with("they could not be checked: reading the served kinds: "), "{notes:?}");
        cluster.state().fixed.remove("/apis");
        let second = record(&ctx, &policy, &pending(), Some(&first), minutes(5)).await;
        assert_eq!((second.ready.len(), second.survey.unwrap().notes.len()), (2, 0));

        let quiet = operator_cluster();
        let mut pod = searxng_pod(977, "searxng:1");
        pod["automountServiceAccountToken"] = json!(false);
        quiet.state().fixed.extend(cluster_with(&pod, Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
        ctx.client = quiet.client().await;
        let without = record(&ctx, &policy, &pending(), None, minutes(0)).await;
        assert_eq!((without.survey, without.ready.len(), quiet.asked("").len()), (Some(Survey::default()), 0, 0));
    }

    #[tokio::test]
    async fn a_baseline_remembers_for_an_hour_which_objects_were_not_ready() {
        let cluster = operator_cluster();
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        ctx.client = cluster.client().await;
        let mut baseline: Option<Baseline> = None;
        let mut seen = Vec::new();
        for (minute, state) in [(0, "False"), (5, "True"), (10, "Unknown"), (15, "True"), (60, "True"), (65, "True")] {
            cluster.put("Worker", vec![object("shop", "web", state), object("shop", "api", "True")]);
            let recorded = record(&ctx, &policy, &pending(), baseline.as_ref(), minutes(minute)).await;
            seen.push((recorded.ready.len(), recorded.unsteady.get("Worker shop/web").cloned()));
            baseline = Some(recorded);
        }
        let first = Some(stamp(minutes(0)));
        assert_eq!(seen, [(1, first.clone()), (2, first.clone()), (1, first.clone()), (2, first.clone()), (2, first), (2, None)]);
    }

    #[test]
    fn objects_that_stop_being_ready_in_turns_do_not_fail_the_change() {
        let turns = |until: i64| follow(watched(), |minute| if minute < until { dependents(&[if minute % 2 == 0 { "Worker shop/web" } else { "Worker shop/api" }]) } else { dependents(&[]) });
        let verdict = turns(20);
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 20), "{}", message(&verdict));
        let verdict = turns(60);
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        let verdict = follow(watched(), |minute| dependents(if minute % 2 == 0 { &["Worker shop/web", "Worker shop/api"] } else { &["Worker shop/web"] }));
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{}", message(&verdict));
    }

    #[test]
    fn an_object_with_another_possible_cause_never_fails_the_change_but_does_not_hide_one_without() {
        let broken = |name: &str| Dependent { label: name.into(), ..Dependent::default() };
        let found = |items: Vec<Dependent>| Facts { dependents: items, ..applied(vec![live()]) };
        let doubted = || Dependent { changed: Some(("delivery".into(), at(30))), ..broken("Worker shop/api") };
        let alone = follow(watched(), |_| found(vec![doubted()]));
        let reason = "dependents: Worker shop/api is no longer ready (since 2026-12-13T22:51:00Z), but delivery changed it at 2026-12-13T22:50:30Z";
        assert_eq!((alone.phase, message(&alone), since_minute(&alone)), (VerificationPhase::Inconclusive, reason, 14));
        let both = follow(watched(), |minute| found(if minute < 3 { vec![doubted()] } else { vec![doubted(), broken("Worker shop/web")] }));
        let reason = "after the change: dependents: Worker shop/web is no longer ready, Worker shop/api is no longer ready (since 2026-12-13T22:53:00Z)";
        assert_eq!((both.phase, message(&both), since_minute(&both)), (VerificationPhase::Failed, reason, 14));
        let healed = follow(watched(), |minute| found(if minute == 14 { vec![doubted(), broken("Worker shop/web")] } else { vec![doubted()] }));
        assert_eq!((healed.phase, since_minute(&healed)), (VerificationPhase::Inconclusive, 14), "{}", message(&healed));
    }

    #[tokio::test]
    async fn a_permission_error_an_older_build_did_not_look_for_is_not_new() {
        let log = logged(&[(-86375, "sqlite3.OperationalError: attempt to write a readonly database")]);
        let logging = |user: i64, pod: &'static str, created: i64| cluster_with(&searxng_pod(user, "searxng:1"), Some(PodState::running(pod, at(created))), Vec::new(), &log);
        let stored = |phrases: &[&str]| Baseline { phrases: phrases.iter().map(ToString::to_string).collect(), whole_logs: if phrases.is_empty() { BTreeMap::new() } else { baseline().whole_logs }, ..recorded(vec![user(1000)]) };
        let verdict = async |baseline: Baseline| replay(baseline, 20, |_| logging(1000, NEW_POD, 30)).await.phase;
        let (ctx, policy, _root) = stage(logging(977, OLD_POD, -86400), Some(PullState::Open)).await;
        let refreshed = record(&ctx, &policy, &pending(), Some(&stored(&[])), at(0)).await;
        assert_eq!((refreshed.permission_errors.len(), refreshed.whole_logs.get(SEARXNG), refreshed.phrases.clone()), (2, Some(&true), trial::phrases()));
        assert_eq!(verdict(refreshed).await, VerificationPhase::Passed);
        assert_eq!(verdict(stored(&["permission denied", "operation not permitted"])).await, VerificationPhase::Passed);
        assert_eq!(verdict(stored(&[])).await, VerificationPhase::Inconclusive);
        assert_eq!(verdict(recorded(vec![user(1000)])).await, VerificationPhase::Failed);
    }

    #[tokio::test]
    async fn a_permission_error_that_began_after_the_first_baseline_is_not_new() {
        const LINE: &str = "cp: /data/cache: Permission denied";
        const UNREADABLE: &str = "unreadable";
        let logging = |user: i64, pod: &'static str, created: i64, log: &str| cluster_with(&searxng_pod(user, "searxng:1"), Some(PodState::running(pod, at(created))), Vec::new(), log);
        let recorded_at = async |pod: &'static str, log: &str, earlier: Option<&Baseline>, second: i64| {
            let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
            let mut objects = logging(977, pod, -86400, log);
            objects.retain(|(path, _)| log != UNREADABLE || !path.ends_with("/log"));
            let (client, requests) = storage(objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).collect()).await;
            ctx.client = client;
            let baseline = record(&ctx, &policy, &pending(), earlier, at(second)).await;
            let reads: Vec<String> = requests.lock().unwrap().iter().filter(|request| request.contains("/log?")).cloned().collect();
            (baseline, reads)
        };
        let (first, reads) = recorded_at(OLD_POD, &logged(&[(-86375, "started")]), None, -7200).await;
        assert_eq!((first.permission_errors.len(), first.whole_logs.get(SEARXNG), reads.len()), (0, Some(&true), 1));
        assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
        let (last, reads) = recorded_at(OLD_POD, &logged(&[(-6500, LINE)]), Some(&first), -60).await;
        assert_eq!((last.permission_errors.len(), last.whole_logs.get(SEARXNG), reads.len()), (1, Some(&true), 1));
        assert!(reads[0].contains("sinceSeconds=7200"), "{reads:?}");
        let (quiet, _) = recorded_at(OLD_POD, "", Some(&last), 0).await;
        assert_eq!(quiet.permission_errors, last.permission_errors);
        let verdict = replay(quiet, 20, |_| logging(1000, NEW_POD, 30, &logged(&[(55, LINE)]))).await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
        let (missed, _) = recorded_at(OLD_POD, UNREADABLE, Some(&last), 0).await;
        assert_eq!((&missed.permission_errors, missed.whole_logs.get(SEARXNG)), (&last.permission_errors, None));
        let (again, reads) = recorded_at(OLD_POD, &logged(&[(-86375, "started")]), Some(&missed), 300).await;
        assert_eq!((again.permission_errors.len(), again.whole_logs.get(SEARXNG)), (1, Some(&true)));
        assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
        let (moved, reads) = recorded_at(NEW_POD, &logged(&[(-6500, "ready")]), Some(&last), 0).await;
        assert_eq!((&moved.permission_errors, moved.whole_logs.get(SEARXNG)), (&last.permission_errors, Some(&false)));
        assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
        let word = |index: usize| index.to_string().bytes().map(|digit| char::from(digit + b'g' - b'0')).collect::<String>();
        let lines: Vec<String> = (0..=SHAPES).map(|index| format!("open /data/{}: permission denied", word(index))).collect();
        let many = |count: usize| logged(&lines.iter().take(count).map(|line| (-86375, line.as_str())).collect::<Vec<_>>());
        let (full, _) = recorded_at(OLD_POD, &many(SHAPES), None, 0).await;
        assert_eq!((full.permission_errors.len(), full.whole_logs.get(SEARXNG)), (SHAPES, Some(&true)));
        let (over, _) = recorded_at(OLD_POD, &many(SHAPES + 1), None, 0).await;
        assert_eq!((over.permission_errors.len(), over.whole_logs.get(SEARXNG)), (SHAPES, Some(&false)));
    }

    #[test]
    fn changes_that_were_not_checked_do_not_pass() {
        let skipped = follow(baseline(), |_| applied(vec![WorkloadFacts { label: "Cluster database/postgres".into(), skipped: Some("not checked".into()), ..WorkloadFacts::default() }]));
        let idle = || WorkloadFacts { progress: Some((true, "0/0 updated, 0 ready, 0 available".into())), ..rollout(&[], Vec::new()) };
        let asleep = follow(baseline(), |_| applied(vec![idle()]));
        assert_eq!((skipped.phase, asleep.phase), (VerificationPhase::Inconclusive, VerificationPhase::Inconclusive), "{} {}", message(&skipped), message(&asleep));
        let untouched = || WorkloadFacts { label: "Deployment selfhosted/valkey".into(), touches: false, ..live() };
        let neighbour = follow(baseline(), |_| applied(vec![idle(), untouched()]));
        assert_eq!((neighbour.phase, message(&neighbour)), (VerificationPhase::Inconclusive, "the change is live, but its workloads run no pods, so its rollout was not checked"));
        let outside = follow(baseline(), |_| applied(vec![WorkloadFacts { touches: false, ..idle() }, untouched()]));
        assert_eq!(outside.phase, VerificationPhase::Passed, "{}", message(&outside));
    }

    #[test]
    fn a_change_that_is_gone_after_it_was_live_is_inconclusive() {
        let verdict = follow(baseline(), |minute| applied(vec![if minute < 5 { live() } else { rollout(&["/securityContext/seccompProfile/type is not set"], vec![running_pod(OLD_POD, false)]) }]));
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive);
        assert_eq!(message(&verdict), format!("the change was live, but it is gone from the workloads: {SEARXNG} change: /securityContext/seccompProfile/type is not set"));
    }

    #[tokio::test]
    async fn an_application_that_needs_three_minutes_to_start_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
            let created = at(30);
            let probes = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Startup probe failed: dial tcp: connection refused", count, at(last))];
            let starting = || PodState { ready: false, ..PodState::running(NEW_POD, created) };
            match minute {
                1 => cluster_with(&hardened(), Some(starting()), probes(1, 55), "started"),
                2 => cluster_with(&hardened(), Some(starting()), probes(7, 115), "started"),
                3 => cluster_with(&hardened(), Some(starting()), probes(13, 175), "started"),
                _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), probes(16, 205), "started"),
            }
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn one_failed_probe_after_a_normal_start_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
            let probes = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Readiness probe failed: HTTP probe failed with statuscode: 503", count, at(last))];
            let events = if minute < 6 { probes(3, 60) } else { probes(4, 330) };
            cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), events, "started")
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_slow_container_an_admission_webhook_added_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
            let mut objects = cluster_with(&hardened(), Some(PodState { ready: minute > 3, ..PodState::running(NEW_POD, at(30)) }), Vec::new(), "started");
            let state = if minute > 3 { json!({"terminated": {"exitCode": 0, "reason": "Completed"}}) } else { json!({"waiting": {"reason": "ImagePullBackOff"}}) };
            let mut pod = objects[3].1.clone();
            pod["spec"]["initContainers"] = json!([{"name": "provide-timezone", "image": "quay.io/k8tz/k8tz:0.22.0"}]);
            pod["status"]["initContainerStatuses"] = json!([{"name": "provide-timezone", "image": "k8tz", "imageID": "", "ready": minute > 3, "restartCount": 0, "state": state}]);
            if minute <= 3 {
                pod["status"]["containerStatuses"][0]["state"] = json!({"waiting": {"reason": "PodInitializing"}});
            }
            objects[2].1["items"] = json!([pod.clone()]);
            objects[3].1 = pod;
            objects
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[test]
    fn a_change_applied_just_before_the_deadline_gets_time_to_start() {
        let verdict = follow(baseline(), |minute| match minute {
            1..=28 => facts(Rollout::Pending(STUCK.into()), vec![rollout(&["/securityContext/seccompProfile/type is missing"], vec![running_pod(OLD_POD, false)])]),
            29..=33 => applied(vec![WorkloadFacts { progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![failing_pod(NEW_POD, "CrashLoopBackOff")]) }]),
            _ => applied(vec![live()]),
        });
        assert_eq!((verdict.phase, verdict.applied_at), (VerificationPhase::Passed, Some(stamp(minutes(29)))));
    }

    #[tokio::test]
    async fn a_log_line_with_the_name_of_its_pod_is_not_new() {
        let line = |pod: &str| format!(r#"{{"level":50,"time":1797202260000,"pid":1,"hostname":"{pod}","msg":"EACCES: permission denied, mkdir '/app/.cache'"}}"#);
        let logging = |user: i64, pod: &'static str, created: i64| cluster_with(&searxng_pod(user, "searxng:1"), Some(PodState::running(pod, at(created))), Vec::new(), &line(pod));
        let (ctx, policy, _root) = stage(logging(977, OLD_POD, -86400), Some(PullState::Open)).await;
        let known = record(&ctx, &policy, &pending(), None, at(0)).await;
        assert_eq!(known.permission_errors.len(), 1, "the baseline knows the line");
        let verdict = replay(known, 20, |_| logging(1000, NEW_POD, 30)).await;
        assert_ne!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_start_line_the_old_pod_lost_to_log_rotation_is_not_new() {
        const LINE: &str = "chown: /config: Operation not permitted";
        let logging = |user: i64, pod: &'static str, created: i64, log: &str| cluster_with(&searxng_pod(user, "searxng:1"), Some(PodState::running(pod, at(created))), Vec::new(), log);
        let (ctx, policy, _root) = stage(logging(977, OLD_POD, -30 * 86400, &logged(&[(-3600, "GET /search 200")])), Some(PullState::Open)).await;
        let known = record(&ctx, &policy, &pending(), None, at(0)).await;
        let once = replay(known.clone(), 20, |_| logging(1000, NEW_POD, 30, &logged(&[(51, LINE)]))).await;
        assert_eq!(once.phase, VerificationPhase::Inconclusive, "{}", message(&once));
        assert!(message(&once).contains("only a part of the logs"), "{}", message(&once));
        let lasting = Baseline { fields: vec![user(1000)], ..known };
        let lasting = replay(Baseline { leaves: lasting.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect(), ..lasting }, 20, |_| logging(1000, NEW_POD, 30, &logged(&[(51, LINE), (351, LINE)]))).await;
        assert_eq!(lasting.phase, VerificationPhase::Failed, "{}", message(&lasting));
    }

    const CRASHES: [i64; 9] = [40, 55, 80, 125, 210, 375, 680, 985, 1290];

    fn crash_loop(minute: i64, crashes: &[i64]) -> PodState {
        let past: Vec<i64> = crashes.iter().copied().filter(|second| *second <= minute * 60).collect();
        PodState { restarts: i32::try_from(past.len()).unwrap() - 1, ended: past.last().map(|second| at(*second)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") }
    }

    #[tokio::test]
    async fn a_database_that_restarts_in_the_same_batch_of_merges_passes() {
        for back in [4, 9] {
            let verdict = replay(recorded(vec![user(1000)]), 40, |minute| {
                let pod = if minute < back { crash_loop(minute, &CRASHES) } else { PodState { restarts: 6, ended: Some(at(375)), ..PodState::running(NEW_POD, at(30)) } };
                cluster_with(&hardened(), Some(pod), Vec::new(), "could not connect to server: Connection refused")
            })
            .await;
            assert_eq!((verdict.phase, verdict.live_since), (VerificationPhase::Passed, Some(stamp(minutes(back)))), "{:?}", verdict.message);
        }
    }

    #[tokio::test]
    async fn a_change_that_still_crashes_after_the_soak_time_fails_before_the_deadline() {
        let verdict = replay(recorded(vec![user(1000)]), 40, |minute| cluster_with(&hardened(), Some(crash_loop(minute, &CRASHES)), Vec::new(), "started")).await;
        assert_eq!((verdict.phase, verdict.applied_at, verdict.completed_at), (VerificationPhase::Failed, Some(stamp(minutes(1))), Some(stamp(minutes(12)))), "{:?}", verdict.message);
        let detail = format!("not ready: {NEW_POD} app: CrashLoopBackOff; 1/1 updated, 0 ready, 0 available");
        assert_eq!(verdict.message, Some(format!("after the change: {SEARXNG} pods: still crashing 11 minutes after it was applied: {detail}")));
    }

    #[tokio::test]
    async fn a_container_still_in_back_off_after_an_early_crash_passes_once_it_recovers() {
        let verdict = async |until: i64| {
            let pod = |minute: i64| if minute < 12 { crash_loop(minute, &CRASHES[..6]) } else { PodState { restarts: 6, ended: Some(at(375)), ..PodState::running(NEW_POD, at(30)) } };
            replay(recorded(vec![user(1000)]), until, |minute| cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started")).await
        };
        let waiting = verdict(11).await;
        assert_eq!((waiting.phase, waiting.applied_at.as_deref()), (VerificationPhase::Running, Some(stamp(minutes(1)).as_str())), "{:?}", waiting.message);
        assert!(message(&waiting).contains("CrashLoopBackOff"), "{}", message(&waiting));
        let passed = verdict(40).await;
        assert_eq!((passed.phase, passed.live_since), (VerificationPhase::Passed, Some(stamp(minutes(12)))), "{:?}", passed.message);
    }

    #[tokio::test]
    async fn a_slow_start_has_until_the_deadline() {
        for crashed in [None, Some(at(770))] {
            let verdict = async |until: i64| {
                let pod = |minute: i64| {
                    let ended = crashed.filter(|_| minute > 12);
                    PodState { ready: minute >= 25, restarts: i32::from(ended.is_some()), ended, ..PodState::running(NEW_POD, at(30)) }
                };
                replay(recorded(vec![user(1000)]), until, |minute| cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started")).await
            };
            let waiting = verdict(20).await;
            assert_eq!(waiting.phase, VerificationPhase::Running, "{}", message(&waiting));
            let passed = verdict(40).await;
            assert_eq!((passed.phase, passed.live_since), (VerificationPhase::Passed, Some(stamp(minutes(25)))), "{:?}", passed.message);
        }
    }

    #[tokio::test]
    async fn a_crash_after_the_soak_time_with_another_possible_cause_is_inconclusive_at_the_deadline() {
        let proxy = json!({"name": "proxy", "image": "proxy", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}});
        let known = || recorded(vec![user(1000)]);
        let cases = [
            (known(), searxng_pod(1000, "searxng:2"), None, format!("but other changes reached {SEARXNG} too (/containers/app/image)")),
            (Baseline { before: false, ..known() }, hardened(), None, format!("but {NO_BASELINE}")),
            (known(), hardened(), Some(proxy), "proxy: ImagePullBackOff; 1/1 updated, 0 ready, 0 available".into()),
        ];
        for (baseline, template, beside, reason) in cases {
            let looping = |minute: i64| {
                let mut objects = cluster_with(&template, Some(crash_loop(minute, &CRASHES)), Vec::new(), "started");
                objects[3].1["status"]["containerStatuses"].as_array_mut().unwrap().extend(beside.clone());
                objects[2].1["items"] = json!([objects[3].1.clone()]);
                objects
            };
            let waiting = replay(baseline.clone(), 30, looping).await;
            assert_eq!(waiting.phase, VerificationPhase::Running, "{}", message(&waiting));
            let verdict = replay(baseline, 31, looping).await;
            assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
            assert!(message(&verdict).ends_with(&reason), "{}", message(&verdict));
        }
    }

    #[test]
    fn only_the_second_crash_of_a_container_that_is_not_ready_counts() {
        let ended = |last: Value, restarts: i32, ready: bool, state: Value| {
            let container = json!({"name": "app", "image": "searxng", "imageID": "", "ready": ready, "restartCount": restarts, "state": state, "lastState": {"terminated": last}});
            let starting = json!({"name": "metrics", "image": "metrics", "imageID": "", "ready": false, "restartCount": 0, "state": {"running": {}}});
            crashed_again(&serde_json::from_value(json!({"apiVersion": "v1", "kind": "Pod", "metadata": {}, "status": {"containerStatuses": [container, starting]}})).unwrap())
        };
        let crashed = |restarts: i32, ready: bool, state: Value| ended(json!({"exitCode": 1, "finishedAt": stamp(at(680))}), restarts, ready, state);
        let waiting = |reason: &str| json!({"waiting": {"reason": reason}});
        let running = || json!({"running": {}});
        assert_eq!(ended(json!({"exitCode": 255, "reason": "Unknown", "finishedAt": stamp(at(680))}), 2, false, running()), None);
        assert_eq!(ended(json!({"exitCode": 255, "reason": "Error", "finishedAt": stamp(at(680))}), 2, false, running()), Some(at(680)));
        assert_eq!(ended(json!({"exitCode": 0, "reason": "Completed", "finishedAt": stamp(at(680))}), 2, false, running()), Some(at(680)));
        assert_eq!(crashed(1, false, waiting("CrashLoopBackOff")), Some(at(680)));
        assert_eq!(crashed(2, false, running()), Some(at(680)));
        assert_eq!(crashed(1, false, running()), None);
        assert_eq!(crashed(0, false, waiting("ContainerCreating")), None);
        assert_eq!(crashed(2, true, running()), None);
    }

    #[test]
    fn a_late_crash_counts_only_in_a_pod_that_waits_for_no_image_of_another_change() {
        for (failing, phase) in [(true, VerificationPhase::Failed), (false, VerificationPhase::Running)] {
            let beside = || PodFacts { failing, crashed_again: Some(at(680)), ..failing_pod("searxng-node-5", "CrashLoopBackOff") };
            let pods = || applied(vec![rollout(&[], vec![failing_pod(NEW_POD, "starting"), beside()])]);
            let first = judge(&started(baseline()), pods(), &spec(), minutes(1));
            let late = judge(&first, pods(), &spec(), minutes(12));
            assert_eq!((first.phase, late.phase), (VerificationPhase::Running, phase), "{}", message(&late));
        }
    }

    #[tokio::test]
    async fn a_workload_without_a_ready_pod_at_the_end_does_not_pass() {
        let verdict = replay(recorded(vec![user(1000)]), 31, |minute| {
            if minute < 5 {
                return cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
            }
            let replaced = "searxng-7c4b5d6f9-zzzzz";
            let events = vec![warning("Pod", replaced, "FailedScheduling", "0/5 nodes are available: 5 Insufficient memory.", 1, at(60 * minute))];
            let mut objects = cluster_with(&hardened(), Some(PodState::waiting(replaced, at(300), "ContainerCreating")), events, "");
            let mut pod = objects[3].1.clone();
            pod["status"]["conditions"][1]["status"] = json!("False");
            pod["status"]["containerStatuses"] = json!([]);
            objects[2].1["items"] = json!([pod.clone()]);
            objects[3].1 = pod;
            objects
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    }

    #[test]
    fn a_daemonset_pod_on_a_node_that_went_down_is_not_blamed_on_the_change() {
        let down = || PodFacts { ready: false, ..running_pod("searxng-node-5", true) };
        let verdict = follow(baseline(), |_| applied(vec![WorkloadFacts { progress: Some((false, "5/5 updated, 4 ready, 4 available".into())), ..rollout(&[], vec![running_pod(NEW_POD, true), down()]) }]));
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn every_changed_workload_is_compared_with_its_own_logs() {
        const LINE: &str = "chown: /config: Operation not permitted";
        let cache = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "cache".into(), name: "a-cache".into(), container: None };
        let cluster = |user: i64, pod: &'static str, created: i64| {
            let mut objects = cluster_with(&searxng_pod(user, "searxng:1"), Some(PodState::running(pod, at(created))), Vec::new(), LINE);
            let template = json!({"containers": [{"name": "app", "image": "redis:8"}]});
            let names: Vec<String> = (1..=6).map(|index| format!("a-cache-5f6d7c8b9-{index}")).collect();
            let items: Vec<Value> = names
                .iter()
                .map(|name| {
                    let mut item = objects[3].1.clone();
                    item["metadata"] = json!({"name": name, "namespace": "cache", "creationTimestamp": "2026-12-01T00:00:00Z"});
                    item["spec"] = template.clone();
                    item
                })
                .collect();
            let mut deployment = objects[0].1.clone();
            deployment["metadata"] = json!({"name": "a-cache", "namespace": "cache", "generation": 1});
            deployment["spec"] = json!({"replicas": 6, "selector": {"matchLabels": {"app": "a-cache"}}, "template": {"metadata": {"labels": {"app": "a-cache"}}, "spec": template}});
            deployment["status"] = json!({"observedGeneration": 1, "replicas": 6, "updatedReplicas": 6, "readyReplicas": 6, "availableReplicas": 6});
            objects.push(("/apis/apps/v1/namespaces/cache/deployments/a-cache".into(), deployment));
            objects.push(("/apis/events.k8s.io/v1/namespaces/cache/events".into(), json!({"apiVersion": "v1", "kind": "EventList", "metadata": {"resourceVersion": "1"}, "items": []})));
            objects.push(("/api/v1/namespaces/cache/pods".into(), json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"resourceVersion": "1"}, "items": items.clone()})));
            for (name, item) in names.iter().zip(items) {
                objects.push((format!("/api/v1/namespaces/cache/pods/{name}"), item));
                let log = if user == 977 { "Ready to accept connections" } else { "open /data/dump.rdb: Permission denied" };
                objects.push((format!("/api/v1/namespaces/cache/pods/{name}/log"), json!(log)));
            }
            objects
        };
        let mut verification = pending();
        verification.spec.workloads.push(cache);
        let (ctx, policy, _root) = stage(cluster(977, OLD_POD, -86400), Some(PullState::Open)).await;
        let known = record(&ctx, &policy, &verification, None, at(0)).await;
        let leaves = known.leaves.into_iter().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
        let mut status = started(Baseline { fields: vec![user(1000)], leaves, ..known });
        verification.spec.merged_sha = "0748786".into();
        for minute in 1..=20 {
            let (ctx, policy, _root) = stage(cluster(1000, NEW_POD, 30), Some(PullState::Merged)).await;
            let facts = observe(&ctx, &policy, &verification, None, &status, minutes(minute)).await;
            status = judge(&status, facts, &verification.spec, minutes(minute));
            if status.phase.finished() {
                break;
            }
        }
        assert_eq!(status.phase, VerificationPhase::Passed, "{}", message(&status));
    }

    #[tokio::test]
    async fn a_quiet_rollout_passes() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started")).await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_change_rolled_out_minutes_before_the_baseline_is_not_blamed_on_the_next_one() {
        let bumped = |user: i64| searxng_pod(user, "searxng:2");
        let (ctx, policy, _root) = stage(cluster_with(&bumped(977), Some(PodState::running(OLD_POD, at(-240))), Vec::new(), "started"), Some(PullState::Open)).await;
        let last = record(&ctx, &policy, &pending(), None, at(-60)).await;
        let leaves = last.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
        let verdict = replay(Baseline { fields: vec![user(1000)], leaves, ..last }, 35, |minute| {
            let pod = match minute {
                1..=3 => PodState::running(NEW_POD, at(30)),
                _ => PodState { restarts: i32::try_from(minute).unwrap() - 2, ended: Some(at(minute * 60 - 20)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") },
            };
            cluster_with(&bumped(1000), Some(pod), Vec::new(), "started")
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).ends_with(&format!("but the pods of {SEARXNG} ran only since 2026-12-13T22:46:00Z when the baseline was recorded")), "{}", message(&verdict));
    }

    #[tokio::test]
    async fn a_container_that_keeps_crashing_until_the_end_of_the_soak_fails_the_change() {
        let crashed = |minute: i64| PodState { restarts: i32::try_from(minute).unwrap() - 3, ended: Some(at(minute * 60 - 30)), ..PodState::running(NEW_POD, at(30)) };
        let waiting = |minute: i64| PodState { ready: false, state: json!({"waiting": {"reason": "CrashLoopBackOff"}}), ..crashed(minute) };
        let ready_again = |minute: i64| PodState { ready: minute % 2 == 0, ..crashed(minute) };
        let replaced = |minute: i64| PodState { name: "searxng-7c4b5d6f9-m2n7c", ..waiting(minute) };
        let crashes: [&dyn Fn(i64) -> PodState; 3] = [&waiting, &ready_again, &replaced];
        for crash in crashes {
            let verdict = replay(recorded(vec![user(1000)]), 20, |minute| cluster_with(&hardened(), Some(if minute < 4 { PodState::running(NEW_POD, at(30)) } else { crash(minute) }), Vec::new(), "started")).await;
            assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
        }
    }

    #[tokio::test]
    async fn a_change_that_is_rolled_back_after_its_pods_crashed_fails() {
        let rolled_back = async |reason: &'static str, gone: i64| {
            let old = || cluster_with(&searxng_pod(977, "searxng:1"), Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started");
            replay(recorded(vec![user(1000)]), 35, |minute| if minute < gone { cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, at(30), reason)), Vec::new(), "") } else { old() }).await
        };
        let crashed = rolled_back("CrashLoopBackOff", 6).await;
        assert_eq!(crashed.phase, VerificationPhase::Failed, "{}", message(&crashed));
        assert!(message(&crashed).contains("CrashLoopBackOff"), "{}", message(&crashed));
        for (reason, gone) in [("ImagePullBackOff", 6), ("CrashLoopBackOff", 3)] {
            let verdict = rolled_back(reason, gone).await;
            assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        }
    }

    #[tokio::test]
    async fn pods_a_node_shutdown_left_behind_do_not_count() {
        let verdict = replay(recorded(vec![user(1000)]), 20, |_| {
            let mut objects = cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
            let mut ended = objects[3].1.clone();
            ended["metadata"]["name"] = json!("searxng-7c4b5d6f9-gone1");
            ended["metadata"]["uid"] = json!("gone1");
            ended["status"] = json!({"phase": "Failed", "reason": "Terminated", "conditions": [{"type": "Ready", "status": "False"}]});
            objects[2].1["items"].as_array_mut().unwrap().push(ended);
            objects
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    }

    const FOREVER: i64 = 10_000_000;

    struct App {
        lives: i64,
        again: i64,
        ready_again: Option<i64>,
        unready: (i64, i64),
        down: (i64, i64),
    }

    impl Default for App {
        fn default() -> App {
            App { lives: FOREVER, again: FOREVER, ready_again: Some(5), unready: (0, 0), down: (FOREVER, FOREVER) }
        }
    }

    impl App {
        fn pod(&self, second: i64) -> PodState {
            let (mut started, mut restarts, mut ended) = (40, 0, None);
            let mut delays = [0, 10, 20, 40, 80, 160].into_iter();
            loop {
                let (from, to) = self.down;
                let lives = if restarts == 0 { self.lives } else { self.again };
                let end = if (from..to).contains(&started) { started + 5 } else if started < from { from.min(started + lives) } else { started + lives };
                let past = PodState { restarts, ended: ended.map(at), ..PodState::running(NEW_POD, at(30)) };
                if second < end {
                    let after = if restarts == 0 { Some(5) } else { self.ready_again };
                    let ready = after.is_some_and(|after| second >= started + after) && !(self.unready.0..self.unready.1).contains(&second);
                    return PodState { ready, state: json!({"running": {"startedAt": stamp(at(started))}}), ..past };
                }
                let delay = delays.next().unwrap_or(300);
                if second < end + delay {
                    return PodState { ready: false, state: json!({"waiting": {"reason": "CrashLoopBackOff"}}), ended: Some(at(end)), ..past };
                }
                (started, restarts, ended) = (end + delay, restarts + 1, Some(end));
            }
        }
    }

    async fn lived(app: &App) -> VerificationStatus {
        replay(recorded(vec![user(1000)]), 65, |minute| cluster_with(&hardened(), Some(app.pod(minute * 60)), Vec::new(), "started")).await
    }

    fn judged(pod: impl Fn(i64) -> PodState) -> VerificationStatus {
        follow(baseline(), |minute| {
            let objects = cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started");
            let pod: Pod = serde_json::from_value(objects[3].1.clone()).unwrap();
            applied(vec![rollout(&[], vec![pod_facts(&pod, true, &BTreeSet::new())])])
        })
    }

    fn since_minute(status: &VerificationStatus) -> i64 {
        (status.completed_at.as_deref().and_then(parse_time).unwrap() - at(0)).num_minutes()
    }

    #[tokio::test]
    async fn an_application_that_waits_for_a_dependency_during_the_soak_is_not_reverted() {
        for begin in (70..=700).step_by(10) {
            for length in (60..180).step_by(10) {
                let app = |unready: (i64, i64), down: (i64, i64)| App { unready, down, ..App::default() };
                let (unready, crashing) = (app((begin, begin + length), (FOREVER, FOREVER)), app((0, 0), (begin, begin + length)));
                let verdict = judged(|minute| unready.pod(minute * 60));
                assert_eq!(verdict.phase, VerificationPhase::Passed, "not ready from {begin} for {length} s: {}", message(&verdict));
                let verdict = judged(|minute| crashing.pod(minute * 60));
                assert_ne!(verdict.phase, VerificationPhase::Failed, "crashes from {begin} for {length} s: {}", message(&verdict));
            }
        }
        for begin in (70..=700).step_by(50) {
            for length in (180..180 + (660 - begin).max(0)).step_by(20) {
                let app = App { unready: (begin, begin + length), ..App::default() };
                let verdict = judged(|minute| app.pod(minute * 60));
                assert_eq!(verdict.phase, VerificationPhase::Passed, "not ready from {begin} for {length} s: {}", message(&verdict));
            }
        }
        let unready = lived(&App { unready: (410, 650), ..App::default() }).await;
        assert_eq!(unready.phase, VerificationPhase::Passed, "{}", message(&unready));
        let note = format!("{SEARXNG} containers: not ready: {NEW_POD} (since 2026-12-13T22:57:00Z) until 2026-12-13T23:01:00Z");
        assert!(unready.evidence.contains(&note), "{:?}", unready.evidence);
        let crashing = lived(&App { down: (410, 650), ..App::default() }).await;
        let restarted = format!("{SEARXNG} restarts: {NEW_POD} restarted 6 times (since 2026-12-13T22:56:55Z), but it is stable since 2026-12-13T23:02:25Z");
        assert_eq!((crashing.phase, message(&crashing)), (VerificationPhase::Inconclusive, restarted.as_str()));
    }

    #[test]
    fn trouble_that_begins_in_the_soak_and_goes_on_fails_the_change() {
        for begin in (70..=650).step_by(10) {
            let app = App { unready: (begin, FOREVER), ..App::default() };
            let unready = judged(|minute| app.pod(minute * 60));
            assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 14), "from {begin}: {}", message(&unready));
            for again in [2, 10, 30, 60, 90, 120, 150, 170] {
                for ready_again in [None, Some(0), Some(15)] {
                    let app = App { lives: begin - 40, again, ready_again, ..App::default() };
                    let looping = judged(|minute| app.pod(minute * 60));
                    assert_eq!(looping.phase, VerificationPhase::Failed, "from {begin}, {again} s each, ready after {ready_again:?}: {}", message(&looping));
                    assert!((14..20).contains(&since_minute(&looping)), "from {begin}, {again} s each, ready after {ready_again:?}: {:?}", looping.completed_at);
                }
            }
        }
    }

    #[test]
    fn trouble_near_the_end_of_a_soak_that_began_late_fails_the_change() {
        let late = |pod: fn(i64) -> PodState| judged(|minute| if minute < 29 { PodState::waiting(NEW_POD, at(30), "ContainerCreating") } else { pod(minute) });
        let unready = late(|minute| PodState { ready: minute < 38, ..PodState::running(NEW_POD, at(30)) });
        assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 42), "{}", message(&unready));
        let restarted = late(|minute| PodState { ready: minute < 40, restarts: i32::from(minute >= 38), ended: (minute >= 38).then(|| at(2270)), ..PodState::running(NEW_POD, at(30)) });
        assert_eq!((restarted.phase, since_minute(&restarted)), (VerificationPhase::Failed, 43), "{}", message(&restarted));
    }

    #[test]
    fn a_container_that_crashes_every_few_minutes_does_not_pass() {
        for lives in (20..=600).step_by(20) {
            for again in (10..=600).step_by(10) {
                let app = App { lives, again, ..App::default() };
                let verdict = judged(|minute| app.pod(minute * 60));
                assert_ne!(verdict.phase, VerificationPhase::Passed, "first after {lives} s, then every {again} s: {}", message(&verdict));
            }
        }
    }

    #[tokio::test]
    async fn a_container_that_crashed_once_and_recovered_is_inconclusive() {
        let verdict = lived(&App { lives: 250, ..App::default() }).await;
        let restarted = format!("{SEARXNG} restarts: {NEW_POD} restarted 1 time (since 2026-12-13T22:54:50Z), but it is stable since 2026-12-13T22:54:50Z");
        assert_eq!((verdict.phase, message(&verdict), since_minute(&verdict)), (VerificationPhase::Inconclusive, restarted.as_str(), 11));
        let late = lived(&App { down: (480, 520), ..App::default() }).await;
        let restarted = format!("{SEARXNG} restarts: {NEW_POD} restarted 3 times (since 2026-12-13T22:58:00Z), but it is stable since 2026-12-13T22:58:40Z");
        assert_eq!((late.phase, message(&late), since_minute(&late)), (VerificationPhase::Inconclusive, restarted.as_str(), 12));
    }

    #[test]
    fn a_container_that_cannot_be_created_gets_the_soak_time() {
        let verdict = |from: i64, to: i64| judged(|minute| if (from..to).contains(&minute) { PodState::waiting(NEW_POD, at(30), "CreateContainerConfigError") } else { PodState::running(NEW_POD, at(30)) });
        let failed = verdict(1, 60);
        assert_eq!(message(&failed), format!("after the change: {SEARXNG} containers: not ready: {NEW_POD} app: CreateContainerConfigError (since 2026-12-13T22:51:00Z)"));
        assert_eq!((failed.phase, since_minute(&failed)), (VerificationPhase::Failed, 14));
        for (from, to) in [(1, 10), (1, 14), (4, 14), (11, 14)] {
            assert_eq!(verdict(from, to).phase, VerificationPhase::Passed, "from {from} to {to}");
        }
        let again = verdict(4, 60);
        assert_eq!((again.phase, since_minute(&again)), (VerificationPhase::Failed, 14), "{}", message(&again));
    }

    async fn after_a_power_cut(pod: impl Fn(i64) -> PodState) -> VerificationStatus {
        logged_after_a_power_cut(pod, "started").await
    }

    async fn logged_after_a_power_cut(pod: impl Fn(i64) -> PodState, log: &str) -> VerificationStatus {
        let mut status = started(recorded(vec![user(1000)]));
        for minute in [1, 2].into_iter().chain(39..=80) {
            let operator = if minute < 39 { DateTime::default() } else { at(2310) };
            status = polled(status, None, operator, minute, cluster_with(&hardened(), Some(pod(minute)), Vec::new(), log)).await;
            if status.phase.finished() {
                break;
            }
        }
        status
    }

    #[tokio::test]
    async fn a_power_cut_during_the_rollout_gives_the_change_a_new_deadline() {
        let until = |ready: i64| move |minute: i64| if minute < ready { PodState::waiting(NEW_POD, at(30), "ContainerCreating") } else { PodState::running(NEW_POD, at(30)) };
        let recovered = after_a_power_cut(until(43)).await;
        assert_eq!((recovered.phase, since_minute(&recovered)), (VerificationPhase::Passed, 53), "{}", message(&recovered));
        assert_eq!((recovered.applied_at, recovered.live_since), (Some(stamp(minutes(1))), Some(stamp(minutes(43)))));
        let broken = after_a_power_cut(until(FOREVER)).await;
        assert_eq!((broken.phase, since_minute(&broken)), (VerificationPhase::Failed, 69), "{}", message(&broken));
        assert!(message(&broken).contains("the rollout did not finish within 30 minutes"), "{}", message(&broken));
    }

    #[tokio::test]
    async fn a_schedule_that_is_due_before_the_new_deadline_is_awaited() {
        let template = json!({"spec": {"restartPolicy": "OnFailure", "containers": [{"name": "smartctl", "image": "ghcr.io/example/smartctl:7.5"}]}});
        let cronjob = json!({"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "disk-health", "namespace": "monitoring"}, "spec": {"schedule": "25 23 * * *", "jobTemplate": {"spec": {"template": template}}}});
        let jobs = json!({"apiVersion": "batch/v1", "kind": "JobList", "metadata": {"resourceVersion": "1"}, "items": []});
        let next = async |operator: DateTime<Utc>| {
            let path = "/apis/batch/v1/namespaces/monitoring";
            let (mut ctx, _policy, _root) = stage(vec![(format!("{path}/cronjobs/disk-health"), cronjob.clone()), (format!("{path}/jobs"), jobs.clone())], None).await;
            ctx.started = operator;
            let workload = WorkloadRef { api_version: "batch/v1".into(), kind: "CronJob".into(), namespace: "monitoring".into(), name: "disk-health".into(), container: None };
            let status = VerificationStatus { applied_at: Some(stamp(minutes(1))), ..started(cron_baseline()) };
            inspect(&ctx, &workload, &spec(), &status, &[], &mut Events::default(), minutes(12)).await.0.job
        };
        assert_eq!(next(DateTime::default()).await, Some(JobFacts::Waiting(None)));
        assert_eq!(next(minutes(10)).await, Some(JobFacts::Waiting(Some(minutes(35)))));
    }

    async fn shop(status: StatusCode, object: &Value, ready: bool) -> (Context, tempfile::TempDir) {
        let kinds = json!([{"name": "workers", "singularName": "worker", "namespaced": true, "kind": "Worker", "verbs": ["get"]}]);
        let pod = json!({
            "metadata": {"name": "web-1", "namespace": "shop", "creationTimestamp": "2026-12-13T22:30:00Z"},
            "spec": {"containers": [{"name": "app"}]},
            "status": {"conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}
        });
        let list = |items: Vec<Value>| json!({"metadata": {}, "items": items});
        let (client, _) = storage(vec![
            ("/apis/example.com/v1", StatusCode::OK, json!({"groupVersion": "example.com/v1", "resources": kinds})),
            ("/apis/example.com/v1/namespaces/shop/workers/web", status, object.clone()),
            ("/apis/apps/v1/namespaces/shop/deployments/web", status, object.clone()),
            ("/apis/apps/v1/namespaces/shop/statefulsets/web", StatusCode::FORBIDDEN, refusal(StatusCode::FORBIDDEN)),
            ("/apis/apps/v1/namespaces/shop/daemonsets/web", StatusCode::INTERNAL_SERVER_ERROR, refusal(StatusCode::INTERNAL_SERVER_ERROR)),
            ("/api/v1/namespaces/shop/pods", StatusCode::OK, list(vec![pod])),
            ("/apis/events.k8s.io/v1/namespaces/shop/events", StatusCode::OK, list(Vec::new())),
        ])
        .await;
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = client;
        (ctx, root)
    }

    fn web(api_version: &str, kind: &str) -> WorkloadRef {
        WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "shop".into(), name: "web".into(), container: None }
    }

    fn web_object(spec: Value, status: Value) -> Value {
        let mut object = json!({"metadata": {"name": "web", "namespace": "shop", "generation": 2}, "spec": {"selector": {"matchLabels": {"app": "web"}}}, "status": status});
        object["spec"].as_object_mut().unwrap().extend(spec.as_object().unwrap().clone());
        object
    }

    fn rolled_out() -> Value {
        web_object(json!({"template": {"spec": {"containers": [{"name": "app"}]}}}), json!({"observedGeneration": 2, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}))
    }

    fn refusal(status: StatusCode) -> Value {
        json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "no", "reason": "no", "code": status.as_u16()})
    }

    #[tokio::test]
    async fn other_kinds_are_followed_like_a_deployment_or_skipped_with_the_reason() {
        let outcome = async |workload: &WorkloadRef, status: StatusCode, object: &Value, known: bool| {
            let (ctx, _root) = shop(status, object, true).await;
            let leaves = known.then(|| TemplateLeaves { workload: label(workload), ..TemplateLeaves::default() });
            let previous = started(Baseline { leaves: leaves.into_iter().collect(), ..Baseline::default() });
            let facts = inspect(&ctx, workload, &VerificationSpec::default(), &previous, &[], &mut Events::default(), at(0)).await.0;
            let pods: Vec<String> = facts.pods.into_iter().map(|pod| pod.name).collect();
            (facts.progress.map(|progress| (progress, pods)), facts.skipped, facts.problem)
        };
        let (deployment, worker) = (web("apps/v1", "Deployment"), web("example.com/v1", "Worker"));
        let followed = (Some(((true, "1/1 updated, 1 ready, 1 available".to_string()), vec!["web-1".to_string()])), None, None);
        for (workload, known) in [(&deployment, false), (&worker, false), (&worker, true)] {
            assert_eq!(outcome(workload, StatusCode::OK, &rolled_out(), known).await, followed, "{} {known}", workload.kind);
        }
        let uncounted = web_object(json!({"template": {"spec": {"containers": [{"name": "app"}]}}}), json!({"observedGeneration": 2}));
        let bare = web_object(json!({"containers": [{"name": "app"}]}), json!({"observedGeneration": 2}));
        let mut unselected = rolled_out();
        unselected["spec"]["selector"] = Value::Null;
        let unread = [
            (StatusCode::OK, uncounted, "it has no update strategy and no count of updated pods"),
            (StatusCode::OK, bare, "it has no pod template"),
            (StatusCode::OK, unselected, "the pod selector is empty"),
            (StatusCode::FORBIDDEN, refusal(StatusCode::FORBIDDEN), "the operator may not get workers.example.com"),
            (StatusCode::NOT_FOUND, refusal(StatusCode::NOT_FOUND), "not found"),
        ];
        for (status, object, reason) in unread {
            assert_eq!(outcome(&worker, status, &object, false).await, (None, Some(format!("not checked: {reason}")), None), "new to the baseline: {reason}");
            assert_eq!(outcome(&worker, status, &object, true).await, (None, None, Some(reason.to_string())), "known to the baseline: {reason}");
        }
        for (status, reason) in [(StatusCode::FORBIDDEN, "the operator may not get deployments.apps"), (StatusCode::NOT_FOUND, "not found")] {
            assert_eq!(outcome(&deployment, status, &refusal(status), false).await, (None, None, Some(reason.to_string())));
        }
        let broken = StatusCode::INTERNAL_SERVER_ERROR;
        let (_, skipped, problem) = outcome(&worker, broken, &refusal(broken), false).await;
        assert_eq!(skipped, None);
        assert!(problem.as_ref().is_some_and(|problem| problem.starts_with("could not be read: reading Worker shop/web: ")), "{problem:?}");
    }

    #[tokio::test]
    async fn only_workloads_that_could_be_checked_are_healthy() {
        let (deployment, worker, unserved) = (web("apps/v1", "Deployment"), web("example.com/v1", "Worker"), web("example.com/v1", "Database"));
        let (forbidden, broken) = (web("apps/v1", "StatefulSet"), web("apps/v1", "DaemonSet"));
        let gone = WorkloadRef { name: "api".into(), ..deployment.clone() };
        let cases = [
            ("a custom kind", vec![&worker], true, true),
            ("a pod that is not ready", vec![&worker], false, false),
            ("only a kind the cluster does not serve", vec![&unserved], true, false),
            ("a kind the cluster does not serve next to a healthy workload", vec![&deployment, &unserved], true, true),
            ("a workload that is gone next to a healthy one", vec![&deployment, &gone], true, false),
            ("a built-in kind the operator may not read next to a healthy workload", vec![&deployment, &forbidden], true, false),
            ("an error of the API next to a healthy workload", vec![&deployment, &broken], true, false),
        ];
        for (case, workloads, ready, expected) in cases {
            let (ctx, _root) = shop(StatusCode::OK, &rolled_out(), ready).await;
            let workloads: Vec<WorkloadRef> = workloads.into_iter().cloned().collect();
            assert_eq!(healthy(&ctx, &workloads).await, expected, "{case}");
        }
    }

    #[tokio::test]
    async fn a_power_cut_while_a_dependency_is_down_gives_the_change_a_new_soak() {
        let crashes = [2335, 2350, 2375, 2420, 2505, 2670, 2975, 3280, 3585, 3890];
        let until = |back: i64, live: bool| {
            move |minute: i64| {
                let past: Vec<i64> = crashes.iter().copied().filter(|second| *second <= minute * 60 && *second < back).collect();
                let restarts = i32::try_from(past.len()).unwrap();
                match past.last() {
                    None if live => PodState::running(NEW_POD, at(30)),
                    None => PodState::waiting(NEW_POD, at(30), "ContainerCreating"),
                    Some(last) if minute * 60 < back => PodState { restarts, ended: Some(at(*last)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") },
                    Some(last) => PodState { restarts: restarts + 1, ended: Some(at(*last)), state: json!({"running": {"startedAt": stamp(at(back))}}), ..PodState::running(NEW_POD, at(30)) },
                }
            }
        };
        let rollout = after_a_power_cut(until(2830, false)).await;
        assert_eq!((rollout.phase, since_minute(&rollout)), (VerificationPhase::Passed, 58), "{}", message(&rollout));
        let soaking = after_a_power_cut(until(2830, true)).await;
        assert_eq!((soaking.phase, since_minute(&soaking)), (VerificationPhase::Inconclusive, 51), "{}", message(&soaking));
        assert!(message(&soaking).ends_with("but it is stable since 2026-12-13T23:37:10Z"), "{}", message(&soaking));
        assert_eq!((soaking.applied_at, soaking.live_since), (Some(stamp(minutes(1))), Some(stamp(minutes(1)))));
        let broken = after_a_power_cut(until(FOREVER, true)).await;
        assert_eq!((broken.phase, since_minute(&broken)), (VerificationPhase::Failed, 52), "{}", message(&broken));
    }

    #[tokio::test]
    async fn restarts_of_the_power_cut_do_not_count() {
        for by_node in [true, false] {
            let pod = |minute: i64| if minute < 39 { PodState::running(NEW_POD, at(30)) } else { PodState { restarts: 2, ended: Some(at(2280)), by_node, ..PodState::running(NEW_POD, at(30)) } };
            let verdict = after_a_power_cut(pod).await;
            assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 49), "{}", message(&verdict));
        }
        let unready = after_a_power_cut(|minute| PodState { ready: minute < 39, ..PodState::running(NEW_POD, at(30)) }).await;
        assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 52), "{}", message(&unready));
        let denied = logged_after_a_power_cut(|_| PodState::running(NEW_POD, at(30)), DENIED).await;
        assert_eq!((denied.phase, since_minute(&denied)), (VerificationPhase::Failed, 49), "{}", message(&denied));
    }

    #[test]
    fn webhook_calls_that_failed_before_the_operator_started_do_not_count() {
        let first = judge(&started(watched()), calls(4, 2), &spec(), minutes(2));
        let stored = scheduled(None, first, Some(POLL), minutes(2)).unwrap();
        let seen = |count: i32, last: i64| Facts { watched_since: minutes(38), ..calls(count, last) };
        let back = judge(&stored, seen(50, 38), &spec(), minutes(39));
        assert_eq!((back.phase, back.webhook_failures.get(WEBHOOK)), (VerificationPhase::Running, Some(&50)), "{}", message(&back));
        assert!(back.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", back.checks);
        let stored = scheduled(None, back, Some(POLL), minutes(39)).unwrap();
        let more = judge(&stored, seen(53, 40), &spec(), minutes(40));
        assert!(more.checks.iter().any(|check| check.name == CALLS_CHECK && check.message.starts_with("3 calls of webhook")), "{:?}", more.checks);
    }

    fn lasting(from: i64, to: i64, every: usize, text: &str) -> String {
        (from..to).step_by(every).map(|second| logged(&[(second, &format!("{text} {second}"))])).collect()
    }

    async fn compared_logs(old: &str, new: &str) -> VerificationStatus {
        let until = |log: &str, now: i64| log.split_inclusive('\n').filter(|line| line.split_once(' ').and_then(|(written, _)| parse_time(written)).is_none_or(|written| written <= at(now))).collect::<String>();
        let mut known: Option<Baseline> = None;
        for second in [-300, 0] {
            let old_pod = PodState { state: json!({"running": {"startedAt": stamp(at(-86_400))}}), ..PodState::running(OLD_POD, at(-86_420)) };
            let objects = cluster_with(&searxng_pod(977, "searxng:1"), Some(old_pod), Vec::new(), &until(old, second));
            let (ctx, policy, _root) = stage_at(objects, Some(PullState::Open), at(second)).await;
            known = Some(record(&ctx, &policy, &pending(), known.as_ref(), at(second)).await);
        }
        let known = known.unwrap();
        let leaves = known.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
        replay(Baseline { fields: vec![user(1000)], leaves, ..known }, 20, |minute| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), &until(new, minute * 60))).await
    }

    const DENIED: &str = "cp: cannot create regular file '/data/cache/index': Permission denied";
    const REQUEST: &str = "INFO GET /search?q=weather&language=en 200 12ms upstream=searx-engine-duckduckgo agent=Mozilla/5.0";

    #[tokio::test]
    async fn an_error_in_a_part_of_the_old_log_that_was_not_read_is_not_new() {
        let new = logged(&[(50, "INFO ready"), (300, DENIED)]);
        let quiet = lasting(-86_395, 0, 600, "INFO ready");
        assert_eq!(compared_logs(&quiet, &new).await.phase, VerificationPhase::Failed);
        let middle = format!("{}{}{}", lasting(-86_395, -43_200, 10, REQUEST), logged(&[(-43_200, DENIED)]), lasting(-43_190, 0, 10, REQUEST));
        let burst: String = (0..6000).map(|line| logged(&[(-290 + line / 22, if line == 3000 { DENIED } else { REQUEST })])).collect();
        for old in [middle, format!("{}{burst}", lasting(-86_395, -300, 600, "INFO ready"))] {
            let verdict = compared_logs(&old, &new).await;
            assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
            assert!(message(&verdict).ends_with(&format!("but only a part of the logs of {SEARXNG} from before the change is known")), "{}", message(&verdict));
        }
    }

    #[tokio::test]
    async fn a_line_cut_by_the_byte_limit_is_not_new() {
        let spam = |entry: i64| format!("WARN cache: could not write entry {entry}: EACCES: permission denied, mkdir '/app/.cache/fontconfig/{entry}' (retry in a second)");
        let old = format!("{}{}", logged(&[(-86_395, "INFO ready")]), (-3600..0).step_by(60).map(|second| logged(&[(second, &spam(second + 4000))])).collect::<String>());
        for lead in [0, 60, 120] {
            let new: String = logged(&[(50, &format!("INFO ready{}", "x".repeat(lead)))]) + &(0..3600).map(|line| logged(&[(51 + line / 6, &spam(line % 100 + 100))])).collect::<String>();
            let verdict = compared_logs(&old, &new).await;
            assert_eq!(verdict.phase, VerificationPhase::Passed, "{lead} more bytes: {}", message(&verdict));
        }
    }

    #[tokio::test]
    async fn a_log_cut_inside_a_character_is_still_read() {
        let quiet = lasting(-86_395, 0, 600, "INFO ready");
        for lead in ["", "x"] {
            let new: String = logged(&[(50, &format!("INFO ready{lead}")), (51, DENIED)]) + &(0..6000).map(|line| logged(&[(52 + line / 11, &"ż".repeat(40))])).collect::<String>();
            let verdict = compared_logs(&quiet, &new).await;
            assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
        }
        let requests: String = (0..3000).map(|line| logged(&[(52 + line / 11, "INFO GET /")])).collect();
        let huge = format!("{}{requests}{}", logged(&[(50, "INFO ready"), (51, &"x".repeat(300_000))]), logged(&[(330, DENIED)]));
        let verdict = compared_logs(&quiet, &huge).await;
        assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }
}
