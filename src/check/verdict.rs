use chrono::{DateTime, Utc};

use super::baseline::soak_of;
use super::facts::{Facts, Fresh, JobFacts, PodFacts, WorkloadFacts, deadline_of};
use super::signals::{self, JobState, SETTLED, parse_time};
use super::{LAG, POLL, UNCHECKED, blame, deadline, plural, stamp};
use crate::api::{Baseline, GateCheck, VerificationPhase, VerificationSpec, VerificationStatus};
use crate::modules::platforms::Rollout;
use crate::tools::trial;

const REPEATED_CALLS: i32 = 3;
const CONTAINERS: &str = " containers";
const DEPENDENTS_CHECK: &str = "dependents";
pub const WEBHOOKS_CHECK: &str = "webhooks";
pub const CALLS_CHECK: &str = "webhook calls";
pub const LOGS_CHECK: &str = "permission errors";
const EVIDENCE: usize = 8;
const NAMED: usize = 3;
pub const NO_BASELINE: &str = "no baseline from before the change exists to compare with";
const BEGAN_EARLIER: &str = "it began before the change was applied";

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

pub fn named(items: &[String]) -> String {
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

pub fn healed(previous: &VerificationStatus, name: &str, now: DateTime<Utc>) -> String {
    match previous.checks.iter().find(|old| old.name == name) {
        Some(old) if old.passed => old.message.clone(),
        Some(old) => format!("{} until {}", old.message, stamp(now)),
        None => String::new(),
    }
}

fn explained(problem: &str, events: &[String]) -> String {
    std::iter::once(problem).chain(events.iter().take(NAMED).map(String::as_str)).collect::<Vec<_>>().join("; ")
}

pub fn judge(previous: &VerificationStatus, facts: Facts, spec: &VerificationSpec, now: DateTime<Utc>) -> VerificationStatus {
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

pub fn detail(check: &GateCheck) -> String {
    if check.message.is_empty() { String::new() } else { format!(": {}", check.message) }
}

pub fn check(name: impl Into<String>, passed: bool, message: impl Into<String>) -> GateCheck {
    GateCheck { name: name.into(), passed, message: message.into() }
}

fn stamped(text: &str, since: DateTime<Utc>) -> String {
    format!("{text} (since {})", stamp(since))
}

fn since_of(check: &GateCheck) -> Option<DateTime<Utc>> {
    let (_, rest) = check.message.rsplit_once(" (since ")?;
    parse_time(rest.strip_suffix(')')?)
}
