use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::Value;
use tracing::warn;

use super::baseline::kinds_of;
use super::expected::checked_workloads;
use super::facts::{Facts, Fresh, JobFacts, Logs, WorkloadFacts};
use super::inspect::inspect;
use super::live::Events;
use super::logs::read_logs;
use super::signals::events::{transient, webhook_failures};
use super::signals::hooks::Consumer;
use super::signals::lines::{Line, fresh};
use super::signals::parse_time;
use super::webhooks::{hook_problems, hooks};
use super::{LAG, soak_of};
use crate::api::{Baseline, ProposalSpec, RemediationPolicy, Verification, VerificationStatus, WorkloadRef};
use crate::context::Context;
use crate::modules::platforms::{self, Rollout};
use crate::tools::dependents;
use crate::tools::{posture, work};

const MARKER_MIN: usize = 6;
const ADDED_RESOURCE: &str = "resources[+]";
pub const UNSURVEYED: &str = "custom resources: not checked, because the baseline was recorded by an earlier version of the operator that did not look for them";

pub async fn observe(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, change: Option<&ProposalSpec>, previous: &VerificationStatus, now: DateTime<Utc>) -> Facts {
    let spec = &verification.spec;
    let baseline = previous.baseline.clone().unwrap_or_default();
    let workloads = checked_workloads(spec, &baseline);
    let markers = change.map(markers).unwrap_or_default();
    let mut facts = Facts { watched_since: ctx.started, ..Facts::default() };
    facts.ask_owners(ctx, policy, &spec.merged_sha, &workloads, &markers).await;
    let mut events = Events::default();
    let mut consumers: Vec<Consumer> = Vec::new();
    for workload in &workloads {
        let (found, consumer) = inspect(ctx, workload, spec, previous, &markers, &mut events, now).await;
        consumers.extend(consumer);
        facts.workloads.push(found);
    }
    let Some(live) = previous.live_since.as_deref().and_then(parse_time) else {
        return facts;
    };
    facts.look_at_dependents(ctx, &baseline).await;
    facts.look_at_webhooks(ctx, &baseline, &consumers, &mut events).await;
    let applied_at = previous.applied_at.as_deref().and_then(parse_time);
    let soaked = now - live.max(ctx.started) >= soak_of(spec);
    if let Some(applied) = applied_at.filter(|_| facts.ready_for_logs(soaked)) {
        facts.logs = Some(new_errors(ctx, &workloads, &facts.workloads, &baseline, (now - applied + LAG).num_seconds()).await);
    }
    facts
}

impl Facts {
    async fn ask_owners(&mut self, ctx: &Context, policy: &RemediationPolicy, merged_sha: &str, workloads: &[WorkloadRef], markers: &[Vec<String>]) {
        let selected = platforms::select(ctx, policy).await;
        if selected.is_empty() {
            self.notes.push("no GitOps platform detected, only the workloads are checked".into());
        }
        for platform in &selected {
            let name = format!("{} rollout", platform.name());
            let state = platform.rollout(ctx, &ctx.checkout, merged_sha, workloads).await.unwrap_or_else(|error| Rollout::Pending(format!("{error:#}")));
            if let Rollout::Failed(message) = &state
                && involves(message, markers)
            {
                self.involved = Some((name.clone(), message.clone()));
            }
            self.owners.push((name, state));
        }
    }

    async fn look_at_dependents(&mut self, ctx: &Context, baseline: &Baseline) {
        let Some(survey) = &baseline.survey else {
            self.notes.push(UNSURVEYED.into());
            return;
        };
        let look = dependents::look(&ctx.client, &kinds_of(survey, baseline)).await;
        self.dependents = look.states;
        let notes: BTreeSet<&str> = survey.notes.iter().chain(&baseline.unread).chain(&look.notes).map(String::as_str).collect();
        self.notes.extend((!notes.is_empty()).then(|| format!("custom resources: {}", notes.into_iter().collect::<Vec<_>>().join("; "))));
    }

    async fn look_at_webhooks(&mut self, ctx: &Context, baseline: &Baseline, consumers: &[Consumer], events: &mut Events) {
        if baseline.webhooks.is_empty() {
            return;
        }
        for hook in hooks(ctx, consumers).await.into_iter().filter(|hook| baseline.webhooks.contains(&hook.name)) {
            self.webhooks.extend(hook_problems(ctx, &hook).await);
            let calls = webhook_failures(&events.everywhere(ctx).await, &hook.name);
            self.calls.insert(hook.name, calls);
        }
    }

    fn ready_for_logs(&self, soaked: bool) -> bool {
        let pods = self.workloads.iter().any(|workload| workload.skipped.is_none() && workload.problem.is_none() && workload.job.is_none());
        let jobs_settled = self.workloads.iter().all(|workload| !matches!(workload.job, Some(JobFacts::Pending | JobFacts::Running(_) | JobFacts::Waiting(Some(_)))));
        (soaked || !pods) && jobs_settled
    }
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

pub async fn compare(baseline: &Baseline, label: &str, lines: Vec<Line>) -> Vec<Fresh> {
    let known = baseline.permission_errors.clone();
    let whole = baseline.whole_logs.get(label).copied();
    let doubt = match whole {
        Some(_) => format!("only a part of the logs of {label} from before the change is known"),
        None => format!("no logs of {label} from before the change exist to compare with"),
    };
    let scan = work::heavy(move || {
        let sure = |repeats: bool| whole.is_some_and(|whole| whole || repeats);
        fresh(&known, &lines).into_iter().map(|(line, repeats)| Fresh { line: line.text.clone(), doubt: (!sure(repeats)).then(|| doubt.clone()) }).collect()
    });
    scan.await.unwrap_or_else(|error| {
        warn!(error = %format!("{error:#}"), "the logs could not be compared");
        Vec::new()
    })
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
    !transient(message) && markers.iter().any(named)
}
