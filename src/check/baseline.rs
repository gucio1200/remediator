use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use futures::future::join_all;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use tracing::warn;

use super::expected::{Expected, checked_fields, checked_workloads, expect};
use super::live::{Events, RESTART_WINDOW, Workload, created, examine, failed_at_start, job_pods, jobs_of, last_finished, load, missing_images};
use super::logs::read_logs;
use super::pages::Visit;
use super::signals::events::webhook_failures;
use super::signals::hooks::Consumer;
use super::signals::jobs::{JobState, job_state};
use super::signals::{SETTLED, lines, parse_time, template};
use super::webhooks::{hook_problems, hooks};
use super::{LAG, label, soak_of, stamp};
use crate::api::{Baseline, CustomKind, RemediationPolicy, Survey, TemplateLeaves, Verification, VerificationSpec, WorkloadRef};
use crate::context::Context;
use crate::modules::forges::PullState;
use crate::modules::platforms;
use crate::tools::dependents::{self, Dependent, Look, Operator};
use crate::tools::probes::{self, FailedProbe, REPEATED};
use crate::tools::text::fingerprint;
use crate::tools::workload::Schedule;
use crate::tools::{trial, work};

pub const SHAPES: usize = 1_000;
const LEAVES: usize = 5_000;

pub async fn record(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, earlier: Option<&Baseline>, now: DateTime<Utc>) -> Baseline {
    let spec = &verification.spec;
    let merged = !spec.merged_sha.is_empty();
    let mut recorder = Recorder::start(ctx, policy, spec, earlier, now).await;
    let workloads = checked_workloads(spec, &recorder.baseline);
    for workload in &workloads {
        recorder.record_workload(workload).await;
    }
    let (comparable, carried) = (recorder.comparable, recorder.carried);
    recorder.baseline.before = if comparable { !carried } else { !merged };
    if let Some(earlier) = earlier.filter(|earlier| earlier.before && carried) {
        return earlier.clone();
    }
    recorder.record_owners(&workloads).await;
    recorder.record_dependents().await;
    recorder.record_webhooks().await;
    if recorder.baseline.before {
        recorder.record_logs().await;
        recorder.record_pages().await;
    }
    let mut baseline = recorder.baseline;
    if !merged && !still_open(ctx, policy, spec).await {
        if let Some(earlier) = earlier {
            return earlier.clone();
        }
        baseline.before = comparable && !carried;
    }
    if baseline.before { baseline } else { unproven(baseline) }
}

struct Recorder<'a> {
    ctx: &'a Context,
    policy: &'a RemediationPolicy,
    spec: &'a VerificationSpec,
    earlier: Option<&'a Baseline>,
    now: DateTime<Utc>,
    baseline: Baseline,
    known: BTreeSet<String>,
    comparable: bool,
    carried: bool,
    operators: Vec<Operator>,
    consumers: Vec<Consumer>,
    logs: Vec<LogSource>,
    visits: Vec<Visit>,
    events: Events,
}

struct LogSource {
    label: String,
    namespace: String,
    pods: Vec<String>,
}

impl<'a> Recorder<'a> {
    async fn start(ctx: &'a Context, policy: &'a RemediationPolicy, spec: &'a VerificationSpec, earlier: Option<&'a Baseline>, now: DateTime<Utc>) -> Recorder<'a> {
        let (change, expected) = expect(ctx, policy, spec, earlier).await;
        let Expected { fields, workloads, known, summary, complete } = expected;
        let failed_probes = earlier.map(|earlier| earlier.failed_probes.clone()).unwrap_or_default();
        let baseline = Baseline { at: stamp(now), pull_request: spec.pull_request, change, fields, workloads, rendered: summary, complete, failed_probes, ..Baseline::default() };
        let events = Events::default();
        Recorder { ctx, policy, spec, earlier, now, baseline, known, comparable: false, carried: false, operators: Vec::new(), consumers: Vec::new(), logs: Vec::new(), visits: Vec::new(), events }
    }

    async fn record_workload(&mut self, workload: &WorkloadRef) {
        let label = label(workload);
        let Ok(Ok((state, pods))) = load(self.ctx, workload).await else {
            return;
        };
        let fields = checked_fields(&self.baseline.fields, &label);
        let images = &self.spec.expected_images;
        if !fields.is_empty() || !images.is_empty() {
            self.comparable = true;
            self.carried |= template::missing(&state.pod, &fields).is_empty() && missing_images(Some(&state.template), images).is_empty();
        }
        self.baseline.templates.push(format!("{label}={}", fingerprint(&state.pod.to_string())));
        self.baseline.leaves.push(self.leaves(&label, &state, &pods));
        self.consumers.push(Consumer { namespace: workload.namespace.clone(), labels: state.labels.clone() });
        self.operators.extend(Operator::of(&workload.namespace, &workload.name, &state.pod));
        if let Some(schedule) = &state.cron {
            self.record_last_job(workload, schedule).await;
            return;
        }
        self.baseline.pods.extend(pods.iter().map(|pod| format!("{}/{}", workload.namespace, pod.name_any())));
        self.baseline.problems.extend(examine(workload, &state, &pods, self.now));
        self.logs.push(LogSource::of(workload, &pods));
        self.visits.extend(Visit::of(workload, &pods));
        self.record_failed_probes(workload, &label, &pods).await;
    }

    async fn record_failed_probes(&mut self, workload: &WorkloadRef, label: &str, pods: &[Pod]) {
        let failed = probes::failed(&self.events.namespace(self.ctx, &workload.namespace).await);
        let while_up = |probe: &&FailedProbe| pods.iter().any(|pod| pod.metadata.uid.as_ref() == Some(&probe.pod) && !failed_at_start(pod, probe));
        for probe in failed.iter().filter(|probe| probe.count >= REPEATED).filter(while_up).map(|probe| probe.of(label)) {
            if !self.baseline.failed_probes.contains(&probe) {
                self.baseline.failed_probes.push(probe);
            }
        }
    }

    fn leaves(&self, label: &str, state: &Workload, pods: &[Pod]) -> TemplateLeaves {
        let room = LEAVES.saturating_sub(self.baseline.leaves.iter().map(|entry| entry.leaves.len()).sum());
        let leaves = Some(state.prints()).filter(|leaves| leaves.len() <= room).unwrap_or_default();
        let recent = pods.iter().filter_map(created).min().filter(|at| self.now - *at < soak_of(self.spec)).map(stamp);
        TemplateLeaves { workload: label.to_string(), rendered: self.known.contains(label), leaves, recent }
    }

    async fn record_last_job(&mut self, workload: &WorkloadRef, schedule: &Schedule) {
        let jobs = jobs_of(self.ctx, workload, schedule).await;
        let Some(job) = last_finished(&jobs) else {
            return;
        };
        let run = format!("{}: Job {}", label(workload), job.name_any());
        if let JobState::Failed(reason) = job_state(job) {
            self.baseline.problems.push(format!("{run} failed: {reason}"));
        }
        self.baseline.jobs.push(run);
        let pods = job_pods(self.ctx, &workload.namespace, &job.name_any()).await;
        self.logs.push(LogSource::of(workload, &pods));
    }

    async fn record_owners(&mut self, workloads: &[WorkloadRef]) {
        for platform in platforms::select(self.ctx, self.policy).await {
            match platform.health(self.ctx, workloads).await {
                Ok(failing) => self.baseline.owners.extend(failing),
                Err(error) => warn!(platform = platform.name(), error = %format!("{error:#}"), "the owners could not be checked"),
            }
        }
    }

    async fn record_dependents(&mut self) {
        self.baseline.survey = survey(self.ctx, self.earlier, &self.operators, self.now).await;
        let look = dependents::look(&self.ctx.client, self.baseline.survey.as_ref().map_or(&[], |survey| &survey.kinds)).await;
        remember(&mut self.baseline, self.earlier, look, self.now);
    }

    async fn record_webhooks(&mut self) {
        for hook in hooks(self.ctx, &self.consumers).await {
            let calls = webhook_failures(&self.events.everywhere(self.ctx).await, &hook.name);
            if calls.last.is_none_or(|last| self.now - last >= SETTLED) && hook_problems(self.ctx, &hook).await.is_empty() {
                self.baseline.webhooks.push(hook.name);
            }
        }
    }

    async fn record_logs(&mut self) {
        let (baseline, earlier) = (&mut self.baseline, self.earlier);
        baseline.phrases = lines::phrases();
        baseline.excerpts = earlier.map(|earlier| earlier.excerpts.clone()).unwrap_or_default();
        let mut shapes: BTreeSet<String> = earlier.into_iter().flat_map(|earlier| earlier.permission_errors.iter().cloned()).collect();
        let same = earlier.filter(|earlier| earlier.pods == baseline.pods && earlier.jobs == baseline.jobs && earlier.phrases == baseline.phrases);
        for LogSource { label, namespace, pods } in std::mem::take(&mut self.logs) {
            let known = same.and_then(|earlier| Some((*earlier.whole_logs.get(&label)?, parse_time(&earlier.at)?)));
            let since = known.map(|(_, at)| (self.now - at + LAG).num_seconds());
            let log = read_logs(self.ctx, &namespace, &pods, &[], since, &baseline.phrases).await;
            let whole = match known {
                Some((whole, _)) => (!log.missed).then_some(whole && log.whole),
                None => (log.read > 0).then_some(log.whole),
            };
            baseline.whole_logs.extend(whole.map(|whole| (label, whole)));
            if let Ok((found, excerpts)) = work::heavy(move || (lines::shapes(&log.lines), trial::excerpts(log.lines.iter().map(|line| &line.text)))).await {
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

    async fn record_pages(&mut self) {
        let visits = std::mem::take(&mut self.visits);
        let opened = join_all(visits.iter().map(|visit| visit.look(self.ctx))).await;
        self.baseline.pages = visits.iter().map(Visit::label).zip(opened).filter(|(_, pages)| !pages.is_empty()).collect();
    }
}

impl LogSource {
    fn of(workload: &WorkloadRef, pods: &[Pod]) -> LogSource {
        LogSource { label: label(workload), namespace: workload.namespace.clone(), pods: pods.iter().map(ResourceExt::name_any).collect() }
    }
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

pub fn unproven(baseline: Baseline) -> Baseline {
    let Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, failed_probes, pages, .. } = Baseline::default();
    Baseline { owners, problems, whole_logs, phrases, permission_errors, excerpts, failed_probes, pages, ..baseline }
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

pub fn kinds_of(survey: &Survey, baseline: &Baseline) -> Vec<CustomKind> {
    let named: BTreeSet<&str> = baseline.ready.iter().chain(baseline.unsteady.keys()).map(|label| dependents::kind_of(label)).collect();
    survey.kinds.iter().filter(|kind| named.contains(kind.kind.as_str())).cloned().collect()
}
