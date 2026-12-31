use chrono::{DateTime, TimeDelta, Utc};

use super::{CALLS_CHECK, Case, LOGS_CHECK, Signal, WEBHOOKS_CHECK, check, explained, failing, named, new_errors, stamped};
use crate::check::facts::{Fresh, JobFacts, PodFacts, WorkloadFacts};
use crate::check::signals::jobs::JobState;
use crate::check::signals::{SETTLED, parse_time};
use crate::check::{POLL, blame, plural, stamp};
use crate::tools::probes::{FailedProbe, REPEATED};

const CONTAINERS: &str = " containers";
const STILL_READY: &str = "Kubernetes kept the pods ready";
const EVENTS_UNREAD: &str = "the warning events could not be listed";
const DEPENDENTS_CHECK: &str = "dependents";
const RARE_EVENTS: TimeDelta = TimeDelta::minutes(6);

struct Trouble<'a> {
    name: String,
    problem: String,
    last: DateTime<Utc>,
    quiet: TimeDelta,
    workload: Option<&'a WorkloadFacts>,
    lead: Option<(DateTime<Utc>, Option<String>)>,
}

impl<'a> Trouble<'a> {
    fn of(name: impl Into<String>, problem: String, last: DateTime<Utc>, workload: Option<&'a WorkloadFacts>) -> Trouble<'a> {
        Trouble { name: name.into(), problem, last, quiet: SETTLED, workload, lead: None }
    }
}

impl<'a> Case<'a> {
    pub fn check_troubles(&mut self) {
        if self.live().is_some() {
            self.count_restarts();
            self.count_failed_probes();
            self.unsettled.extend(self.facts.events_unread.then(|| EVENTS_UNREAD.to_string()));
        }
        let mut troubles = Vec::new();
        for workload in self.checked() {
            troubles.push(self.broken_containers(workload));
            troubles.extend(self.new_restarts(workload));
            troubles.extend(self.failed_probes(workload));
            troubles.extend(self.broken_pages(workload));
            self.signals.extend(self.failed_job(workload));
        }
        if self.live().is_some() {
            troubles.push(self.unready_dependents());
        }
        if self.live().is_some() && !self.baseline.webhooks.is_empty() {
            troubles.push(self.broken_webhooks());
            troubles.push(self.failed_calls());
        }
        for trouble in troubles {
            self.weigh(trouble);
        }
    }

    fn count_restarts(&mut self) {
        let recount = self.recount();
        let current: Vec<&PodFacts> = self.without_job().flat_map(carriers).collect();
        self.status.restarts.retain(|uid, _| current.iter().any(|pod| pod.uid == *uid));
        for pod in current {
            if pod.ready {
                self.status.restarts.entry(pod.uid.clone()).or_insert(pod.restarts);
            }
            if let Some(known) = self.status.restarts.get_mut(&pod.uid).filter(|_| recount || pod.resumed.is_none()) {
                *known = pod.restarts;
            }
        }
    }

    fn count_failed_probes(&mut self) {
        let recount = self.recount();
        let current: Vec<&PodFacts> = self.without_job().flat_map(carriers).collect();
        self.status.failed_probes.retain(|key, _| current.iter().any(|pod| key.split('/').next() == Some(&pod.uid)));
        for pod in current {
            let counting = pod.ready && !recount && self.previous.restarts.contains_key(&pod.uid);
            for probe in &pod.failed_probes {
                let known = self.status.failed_probes.entry(probe.of(&pod.uid)).or_insert(probe.count - 1);
                *known = if counting { probe.count.min(*known) } else { probe.count };
            }
        }
    }

    fn recount(&self) -> bool {
        self.previous.retry_at.as_deref().and_then(parse_time).is_some_and(|at| at < self.facts.watched_since + POLL)
    }

    fn soaking(&self, workload: &WorkloadFacts) -> bool {
        self.live().is_some() && workload.job.is_none()
    }

    fn broken_containers(&self, workload: &'a WorkloadFacts) -> Trouble<'a> {
        let soaking = self.soaking(workload);
        let broke = |pod: &&PodFacts| pod.blocked || (soaking && pod.failing && (pod.restarts > 0 || self.status.restarts.contains_key(&pod.uid)));
        let failing: Vec<String> = carriers(workload).filter(broke).map(PodFacts::state).collect();
        let problem = if failing.is_empty() { String::new() } else { format!("not ready: {}", failing.join(", ")) };
        Trouble::of(format!("{}{CONTAINERS}", workload.label), problem, self.now, Some(workload))
    }

    fn new_restarts(&self, workload: &'a WorkloadFacts) -> Option<Trouble<'a>> {
        if !self.soaking(workload) {
            return None;
        }
        let climbing: Vec<(&PodFacts, i32)> = carriers(workload).filter_map(|pod| Some((pod, pod.restarts - self.status.restarts.get(&pod.uid)?))).filter(|(_, count)| *count > 0).collect();
        let problem = climbing.iter().map(|(pod, count)| format!("{} restarted {}", pod.name, plural(usize::try_from(*count).unwrap_or_default(), "time", "times"))).collect::<Vec<_>>().join("; ");
        let last = climbing.iter().filter_map(|(pod, _)| pod.resumed).max().unwrap_or(self.now);
        Some(Trouble::of(format!("{} restarts", workload.label), problem, last, Some(workload)))
    }

    fn failed_probes(&self, workload: &'a WorkloadFacts) -> Option<Trouble<'a>> {
        if !self.soaking(workload) || !carriers(workload).any(|pod| pod.probed) {
            return None;
        }
        let repeated = |pod: &'a PodFacts, probe: &'a FailedProbe| {
            let failed = probe.count - self.status.failed_probes.get(&probe.of(&pod.uid))?;
            (failed >= REPEATED && !self.baseline.failed_probes.contains(&probe.of(&workload.label))).then_some((pod, probe, failed))
        };
        let failing: Vec<_> = carriers(workload).flat_map(|pod| pod.failed_probes.iter().filter_map(move |probe| repeated(pod, probe))).collect();
        let problems: Vec<String> = failing.iter().map(|(pod, probe, failed)| format!("the {} probe of {} in {} failed {failed} times", probe.probe, probe.container, pod.name)).collect();
        let last = failing.iter().filter_map(|(_, probe, _)| probe.last).max().unwrap_or(self.now);
        let name = format!("{} health checks", workload.label);
        let lead = Some((self.began(&name, last), Some(STILL_READY.to_string())));
        Some(Trouble { quiet: RARE_EVENTS, lead, ..Trouble::of(name, named(&problems), last, Some(workload)) })
    }

    fn broken_pages(&self, workload: &'a WorkloadFacts) -> Option<Trouble<'a>> {
        let problem = named(workload.pages.as_ref()?);
        Some(Trouble::of(format!("{} pages", workload.label), problem, self.now, Some(workload)))
    }

    fn failed_job(&self, workload: &WorkloadFacts) -> Option<Signal> {
        let Some(JobFacts::Finished(job, JobState::Failed(reason))) = &workload.job else {
            return None;
        };
        let detail = explained(&format!("Job {job} failed: {reason}"), &workload.events);
        Some(Signal { name: format!("{} job", workload.label), detail, doubt: self.doubt(workload, self.now) })
    }

    fn unready_dependents(&mut self) -> Trouble<'a> {
        let found = blame::weigh(&self.facts.dependents, &self.status, self.now);
        (self.status.unready, self.status.reported) = (found.unready, found.reported);
        let problem = named(&found.broken.iter().map(|item| item.message.clone()).collect::<Vec<_>>());
        let lead = found.broken.into_iter().next().map(|item| (item.since, item.doubt));
        Trouble { lead, ..Trouble::of(DEPENDENTS_CHECK, problem, self.now, None) }
    }

    fn broken_webhooks(&self) -> Trouble<'a> {
        Trouble::of(WEBHOOKS_CHECK, self.facts.webhooks.join("; "), self.now, None)
    }

    fn failed_calls(&mut self) -> Trouble<'a> {
        let expected = self.recount() || !self.facts.webhooks.is_empty();
        let mut problems = Vec::new();
        let mut last = None;
        for (webhook, calls) in &self.facts.calls {
            let known = self.status.webhook_failures.entry(webhook.clone()).or_insert(calls.count);
            *known = if expected { calls.count } else { calls.count.min(*known) };
            let failed = calls.count - *known;
            let line = format!("{} of webhook {webhook} failed, the last one: {}", plural(usize::try_from(failed).unwrap_or_default(), "call", "calls"), calls.line);
            match failed {
                REPEATED.. => {
                    problems.push(line);
                    last = last.max(calls.last);
                }
                1.. if calls.last.is_some_and(|last| !self.settled(last)) => self.unsettled.push(line),
                1.. => self.notes.push(line),
                _ => {}
            }
        }
        let last = last.unwrap_or(self.now);
        let lasted = last - self.began(CALLS_CHECK, last) >= SETTLED;
        let last = if lasted { self.now } else { last };
        Trouble::of(CALLS_CHECK, problems.join("; "), last, None)
    }

    fn weigh(&mut self, Trouble { name, problem, last, quiet, workload, lead }: Trouble) {
        if problem.is_empty() {
            let healed = self.healed(&name);
            self.notes.extend((!healed.is_empty()).then(|| format!("{name}: {healed}")));
            self.status.checks.push(check(name, true, healed));
            return;
        }
        let (since, own) = lead.unwrap_or_else(|| (self.began(&name, last), None));
        self.status.checks.push(failing(&name, &problem, since));
        let problem = stamped(&problem, since);
        if !self.applied() {
            return;
        }
        let detail = explained(&problem, workload.map_or(&[], |workload| &workload.events));
        if last - since.max(self.soaked_at()) >= SETTLED {
            let doubt = workload.map_or_else(|| self.no_baseline().or(self.mixed()), |workload| self.doubt(workload, since)).or(own);
            self.signals.push(Signal { name, detail, doubt });
        } else if self.now - last < quiet {
            self.unsettled.push(format!("{name}: {problem}"));
        } else if own.is_none() && workload.is_some_and(|workload| workload.touches || !self.touched()) {
            self.signals.push(Signal { name, detail, doubt: Some(format!("it is stable since {}", stamp(last))) });
        } else {
            self.notes.push(format!("{name}: {problem}"));
        }
    }

    fn healed(&self, name: &str) -> String {
        match self.previous.checks.iter().find(|old| old.name == name) {
            Some(old) if old.passed => old.message.clone(),
            Some(old) => format!("{} until {}", old.message, stamp(self.now)),
            None => String::new(),
        }
    }

    pub fn check_logs(&mut self) {
        let Some(logs) = &self.facts.logs else {
            return;
        };
        let sure: Vec<&Fresh> = logs.fresh.iter().filter(|found| found.doubt.is_none()).collect();
        let found = if sure.is_empty() { logs.fresh.iter().collect() } else { sure };
        let message = match (logs.read, found.len()) {
            (0, _) => "no container logs could be read".to_string(),
            (_, 0) => format!("no new permission errors in {}", plural(logs.read, "log read", "log reads")),
            _ => new_errors(&found),
        };
        self.status.checks.push(check(LOGS_CHECK, found.is_empty(), &message));
        if let Some(first) = found.first() {
            self.signals.push(Signal { name: LOGS_CHECK.into(), detail: message, doubt: self.no_baseline().or(first.doubt.clone()).or(self.mixed()) });
        }
    }
}

fn carriers(workload: &WorkloadFacts) -> impl Iterator<Item = &PodFacts> {
    workload.pods.iter().filter(|pod| pod.carries)
}
