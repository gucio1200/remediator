use chrono::{DateTime, Utc};

use super::Case;
use crate::api::VerificationPhase;
use crate::check::facts::JobFacts;
use crate::check::signals::SETTLED;
use crate::check::{LAG, UNCHECKED, deadline, stamp};
use crate::modules::platforms::Rollout;

pub type Verdict = (VerificationPhase, String);
type Rule = fn(&Case) -> Option<Verdict>;

const RULES: [Rule; 10] = [
    sure_signal,
    no_known_workload,
    rolling_out,
    stalled,
    not_live,
    unfinished,
    doubted_signal,
    failed_owner,
    pending_owner,
    no_pods,
];

pub fn decide(case: &Case) -> Verdict {
    RULES.iter().find_map(|rule| rule(case)).unwrap_or_else(|| passed(case))
}

fn sure_signal(case: &Case) -> Option<Verdict> {
    let found = case.signals.iter().find(|found| found.doubt.is_none())?;
    Some((VerificationPhase::Failed, format!("after the change: {}: {}", found.name, found.detail)))
}

fn no_known_workload(case: &Case) -> Option<Verdict> {
    let unknown = case.applied() && case.checked().next().is_none();
    unknown.then(|| case.unsure(format!("the change is applied, but none of its workloads is known, {UNCHECKED}")))
}

fn rolling_out(case: &Case) -> Option<Verdict> {
    if case.rolled_out() || case.now >= case.deadline_at() {
        return None;
    }
    let message = match (case.held_up_by(), case.live()) {
        (Some(unready), _) => format!("waiting for {unready}"),
        (None, Some(_)) => format!("the change is gone from the workloads: {}", case.first_failing()),
        (None, None) => format!("waiting for the change to go live: {}", case.first_failing()),
    };
    Some((VerificationPhase::Running, message))
}

fn stalled(case: &Case) -> Option<Verdict> {
    let stalled = case.status.stalled.as_ref().filter(|_| !case.rolled_out())?;
    let minutes = deadline(case.spec.deadline_minutes);
    Some((VerificationPhase::Failed, format!("after the change: the rollout did not finish within {minutes} minutes: {stalled}")))
}

fn not_live(case: &Case) -> Option<Verdict> {
    if case.rolled_out() {
        return None;
    }
    let minutes = deadline(case.spec.deadline_minutes);
    Some(case.unsure(match (case.held_up_by(), case.live()) {
        (Some(unready), _) => format!("the rollout did not finish within {minutes} minutes: {unready}"),
        (None, Some(_)) => format!("the change was live, but it is gone from the workloads: {}", case.first_failing()),
        (None, None) => format!("the change never became live within {minutes} minutes: {}", case.first_failing()),
    }))
}

fn unfinished(case: &Case) -> Option<Verdict> {
    let reason = left_to_watch(case)?;
    Some(if case.now < case.cutoff() { (VerificationPhase::Running, reason) } else { case.unsure(format!("not finished by the deadline: {reason}")) })
}

fn left_to_watch(case: &Case) -> Option<String> {
    if let Some(job) = &case.waiting_for {
        return Some(format!("waiting for {job}"));
    }
    let (soak, soaked_at) = (case.soak(), case.soaked_at());
    if case.runs_pods() && case.now < soaked_at {
        return Some(format!("soaking: live since {}, {} of {} minutes", case.live_since(), (case.now + soak - soaked_at).num_minutes(), soak.num_minutes()));
    }
    if case.facts.logs.is_none() {
        return Some("reading the logs of the new pods".to_string());
    }
    let unsettled = case.unsettled.first().map(|problem| format!("watching whether this lasts: {problem}"));
    unsettled.or(case.unready.as_ref().map(|unready| format!("waiting for {unready}")))
}

fn doubted_signal(case: &Case) -> Option<Verdict> {
    (!case.signals.is_empty()).then(|| case.unsure(String::new()))
}

fn failed_owner(case: &Case) -> Option<Verdict> {
    let (name, message) = case.facts.owners.iter().find_map(|(name, state)| match state {
        Rollout::Failed(message) => Some((name, message)),
        _ => None,
    })?;
    Some(case.unsure(format!("the workloads stayed healthy with the change, but {name} failed: {message}")))
}

fn pending_owner(case: &Case) -> Option<Verdict> {
    let (name, message) = case.facts.owners.iter().find_map(|(name, state)| match state {
        Rollout::Pending(message) => Some((name, message)),
        _ => None,
    })?;
    if case.now < case.cutoff() {
        return Some((VerificationPhase::Running, format!("the workloads are healthy, waiting for {name}: {message}")));
    }
    Some(case.unsure(format!("the workloads stayed healthy with the change, but {name} did not finish: {message}")))
}

fn no_pods(case: &Case) -> Option<Verdict> {
    let idle = case.checked().filter(|workload| workload.touches || !case.touched()).all(|workload| workload.job.is_none() && workload.pods.is_empty());
    idle.then(|| case.unsure(format!("the change is live, but its workloads run no pods, {UNCHECKED}")))
}

fn passed(case: &Case) -> Verdict {
    let message = if case.runs_pods() {
        format!("the change is live since {} and healthy after {} minutes", case.live_since(), case.soak().num_minutes())
    } else if case.checked().any(|workload| matches!(workload.job, Some(JobFacts::Finished(..) | JobFacts::Deleted(_)))) {
        "the change is live and the first Job after it succeeded".to_string()
    } else {
        "the change is live, no Job runs before the deadline to check".to_string()
    };
    (VerificationPhase::Passed, message)
}

impl Case<'_> {
    fn unsure(&self, reason: String) -> Verdict {
        let doubted = self.signals.iter().find_map(|found| Some(format!("{}: {}, but {}", found.name, found.detail, found.doubt.as_ref()?)));
        (VerificationPhase::Inconclusive, doubted.unwrap_or(reason))
    }

    fn rolled_out(&self) -> bool {
        self.applied() && self.live().is_some()
    }

    fn held_up_by(&self) -> Option<&String> {
        self.unready.as_ref().filter(|_| self.applied())
    }

    fn first_failing(&self) -> String {
        let failing = self.status.checks.iter().find(|check| !check.passed);
        failing.map(|check| if check.message.is_empty() { check.name.clone() } else { format!("{}: {}", check.name, check.message) }).unwrap_or_default()
    }

    fn runs_pods(&self) -> bool {
        self.without_job().next().is_some()
    }

    fn live_since(&self) -> String {
        self.live().map(stamp).unwrap_or_default()
    }

    fn cutoff(&self) -> DateTime<Utc> {
        self.deadline_at().max(self.soaked_at() + SETTLED + LAG)
    }
}
