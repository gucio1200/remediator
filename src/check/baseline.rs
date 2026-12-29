use std::collections::BTreeSet;

use anyhow::bail;
use chrono::{DateTime, TimeDelta, Utc};
use kube::ResourceExt;
use tracing::warn;

use super::live::{Events, RESTART_WINDOW, created, examine, job_pods, jobs_of, last_finished, load, missing_images};
use super::logs::read_logs;
use super::signals::{self, Consumer, JobState, SETTLED, parse_time};
use super::webhooks::{hook_problems, hooks};
use super::{DEFAULT_SOAK_MINUTES, LAG, label, stamp, unique};
use crate::api::{Baseline, CustomKind, ExpectedField, Proposal, ProposalSpec, RemediationPolicy, Survey, TemplateLeaves, Verification, VerificationSpec, WorkloadRef};
use crate::context::Context;
use crate::modules::forges::PullState;
use crate::modules::platforms;
use crate::r#try::proposal;
use crate::r#try::proposal::trials::{self as rendering, Comparison, Templates};
use crate::tools::dependents::{self, Dependent, Look, Operator};
use crate::tools::text::{clean, fingerprint};
use crate::tools::{trial, work};

pub const SHAPES: usize = 1_000;
const LEAVES: usize = 5_000;
pub const NOT_RENDERED: &str = "not rendered";

pub fn checked_fields<'a>(fields: &'a [ExpectedField], label: &str) -> Vec<&'a ExpectedField> {
    fields.iter().filter(|field| field.workload == label && field.value.is_some()).collect()
}

pub fn checked_workloads(spec: &VerificationSpec, baseline: &Baseline) -> Vec<WorkloadRef> {
    let mut all = spec.workloads.clone();
    all.extend(baseline.workloads.iter().cloned());
    unique(&all)
}

pub async fn delivered(ctx: &Context, policy: &RemediationPolicy, name: &str) -> Option<ProposalSpec> {
    match ctx.api::<Proposal>().get_opt(name).await {
        Ok(found) => found.and_then(|found| proposal::delivered(&found, &policy.spec)),
        Err(error) => {
            warn!(proposal = name, error = %format!("{error:#}"), "the proposal could not be read");
            None
        }
    }
}

pub fn content(spec: &ProposalSpec) -> String {
    fingerprint(&serde_json::to_string(&(&spec.replacements, &spec.changes, &spec.files)).unwrap_or_default())
}

pub fn matching(baseline: Baseline, change: Option<&str>) -> Baseline {
    let Some(change) = change.filter(|change| !baseline.change.is_empty() && baseline.change != *change) else {
        return baseline;
    };
    let leaves = baseline.leaves.into_iter().map(|entry| TemplateLeaves { rendered: false, ..entry }).collect();
    Baseline { change: change.to_string(), fields: Vec::new(), leaves, rendered: format!("{NOT_RENDERED}: the change was replaced after the baseline"), ..baseline }
}

#[derive(Debug, Default)]
pub struct Expected {
    pub fields: Vec<ExpectedField>,
    pub workloads: Vec<WorkloadRef>,
    pub known: BTreeSet<String>,
    pub summary: String,
}

impl Expected {
    pub fn missing(reason: &str) -> Expected {
        Expected { summary: clean(&format!("{NOT_RENDERED}: {reason}"), 300), ..Expected::default() }
    }

    pub fn recorded(baseline: &Baseline) -> Expected {
        Expected {
            fields: baseline.fields.clone(),
            workloads: baseline.workloads.clone(),
            known: baseline.leaves.iter().filter(|entry| entry.rendered).map(|entry| entry.workload.clone()).collect(),
            summary: baseline.rendered.clone(),
        }
    }

    pub fn of(compared: Comparison) -> Expected {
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
        let changed = proposal::gate::changed_files(spec, &snapshot.files);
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

pub async fn record(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, earlier: Option<&Baseline>, now: DateTime<Utc>) -> Baseline {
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
        baseline.templates.push(format!("{label}={}", fingerprint(&state.pod.to_string())));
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

pub fn unproven(baseline: Baseline) -> Baseline {
    let Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, .. } = Baseline::default();
    Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, ..baseline }
}

pub async fn survey(ctx: &Context, earlier: Option<&Baseline>, operators: &[Operator], now: DateTime<Utc>) -> Option<Survey> {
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

pub fn kinds_of(survey: &Survey, baseline: &Baseline) -> Vec<CustomKind> {
    let named: BTreeSet<&str> = baseline.ready.iter().chain(baseline.unsteady.keys()).map(|label| dependents::kind_of(label)).collect();
    survey.kinds.iter().filter(|kind| named.contains(kind.kind.as_str())).cloned().collect()
}

pub fn soak_of(spec: &VerificationSpec) -> TimeDelta {
    TimeDelta::minutes(i64::from(if spec.soak_minutes == 0 { DEFAULT_SOAK_MINUTES } else { spec.soak_minutes }))
}
