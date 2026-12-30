mod doubt;
mod rollout;
mod rules;
mod troubles;

use chrono::{DateTime, TimeDelta, Utc};

use super::facts::{Facts, Fresh, WorkloadFacts};
use super::signals::{SETTLED, parse_time};
use super::{deadline_of, plural, soak_of, stamp};
use crate::api::{Baseline, GateCheck, VerificationSpec, VerificationStatus};
use crate::tools::trial;

use rules::{Verdict, decide};

pub const WEBHOOKS_CHECK: &str = "webhooks";
pub const CALLS_CHECK: &str = "webhook calls";
pub const LOGS_CHECK: &str = "permission errors";
pub const NO_BASELINE: &str = "no baseline from before the change exists to compare with";
const EVIDENCE: usize = 8;
const NAMED: usize = 3;

pub fn judge(previous: &VerificationStatus, facts: Facts, spec: &VerificationSpec, now: DateTime<Utc>) -> VerificationStatus {
    let mut case = Case::open(previous, &facts, spec, now);
    case.check_owners();
    case.check_templates();
    case.mark_applied();
    case.note_other_causes();
    case.check_pods();
    case.mark_live();
    case.check_troubles();
    case.check_logs();
    case.check_blamed_owner();
    case.follow_jobs();
    let verdict = decide(&case);
    case.close(verdict)
}

struct Case<'a> {
    previous: &'a VerificationStatus,
    facts: &'a Facts,
    spec: &'a VerificationSpec,
    now: DateTime<Utc>,
    baseline: Baseline,
    status: VerificationStatus,
    notes: Vec<String>,
    signals: Vec<Signal>,
    unsettled: Vec<String>,
    unready: Option<String>,
    stuck: Option<String>,
    waiting_for: Option<String>,
}

#[derive(Debug)]
struct Signal {
    name: String,
    detail: String,
    doubt: Option<String>,
}

impl<'a> Case<'a> {
    fn open(previous: &'a VerificationStatus, facts: &'a Facts, spec: &'a VerificationSpec, now: DateTime<Utc>) -> Case<'a> {
        Case {
            previous,
            facts,
            spec,
            now,
            baseline: previous.baseline.clone().unwrap_or_default(),
            status: VerificationStatus { checks: Vec::new(), evidence: Vec::new(), ..previous.clone() },
            notes: facts.notes.clone(),
            signals: Vec::new(),
            unsettled: Vec::new(),
            unready: None,
            stuck: None,
            waiting_for: None,
        }
    }

    fn checked(&self) -> impl Iterator<Item = &'a WorkloadFacts> + use<'a> {
        self.facts.workloads.iter().filter(|workload| workload.skipped.is_none() && workload.problem.is_none())
    }

    fn without_job(&self) -> impl Iterator<Item = &'a WorkloadFacts> + use<'a> {
        self.checked().filter(|workload| workload.job.is_none())
    }

    fn touched(&self) -> bool {
        self.checked().any(|workload| workload.touches)
    }

    fn applied_at(&self) -> Option<DateTime<Utc>> {
        self.status.applied_at.as_deref().and_then(parse_time)
    }

    fn live(&self) -> Option<DateTime<Utc>> {
        self.status.live_since.as_deref().and_then(parse_time)
    }

    fn soak(&self) -> TimeDelta {
        soak_of(self.spec)
    }

    fn soaked_at(&self) -> DateTime<Utc> {
        self.live().or(self.applied_at()).unwrap_or(self.now).max(self.facts.watched_since) + self.soak()
    }

    fn deadline_at(&self) -> DateTime<Utc> {
        deadline_of(&self.status, self.spec, self.facts.watched_since, self.now)
    }

    fn settled(&self, since: DateTime<Utc>) -> bool {
        self.now - since >= SETTLED
    }

    fn began(&self, name: &str, at: DateTime<Utc>) -> DateTime<Utc> {
        self.previous.checks.iter().find(|old| old.name == name).and_then(|old| parse_time(old.since.as_deref()?)).unwrap_or(at)
    }

    fn close(self, (phase, message): Verdict) -> VerificationStatus {
        let mut status = self.status;
        if phase.finished() {
            status.evidence = evidence(&self.baseline, &status, &self.notes);
            status.completed_at = Some(stamp(self.now));
        }
        VerificationStatus { phase, message: Some(message), ..status }
    }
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

pub fn new_errors(found: &[&Fresh]) -> String {
    let lines = trial::excerpts(found.iter().map(|found| &found.line)).join(" | ");
    format!("{}: {lines}", plural(found.len(), "new permission error line", "new permission error lines"))
}

fn named(items: &[String]) -> String {
    let shown = items.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > NAMED { format!("{shown} and {} more", items.len() - NAMED) } else { shown }
}

fn explained(problem: &str, events: &[String]) -> String {
    std::iter::once(problem).chain(events.iter().take(NAMED).map(String::as_str)).collect::<Vec<_>>().join("; ")
}

fn check(name: impl Into<String>, passed: bool, message: impl Into<String>) -> GateCheck {
    GateCheck { name: name.into(), passed, message: message.into(), since: None }
}

fn failing(name: &str, problem: &str, since: DateTime<Utc>) -> GateCheck {
    GateCheck { since: Some(stamp(since)), ..check(name, false, stamped(problem, since)) }
}

fn stamped(text: &str, since: DateTime<Utc>) -> String {
    format!("{text} (since {})", stamp(since))
}
