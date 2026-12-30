use chrono::{DateTime, Utc};

use super::{CALLS_CHECK, Case, LOGS_CHECK, Signal, WEBHOOKS_CHECK, check, explained, failing, named, stamped};
use crate::check::facts::{Fresh, JobFacts, PodFacts, WorkloadFacts};
use crate::check::signals::jobs::JobState;
use crate::check::signals::{SETTLED, parse_time};
use crate::check::{POLL, blame, plural, stamp};
use crate::tools::trial;

const REPEATED_CALLS: i32 = 3;
const CONTAINERS: &str = " containers";
const DEPENDENTS_CHECK: &str = "dependents";

struct Trouble<'a> {
    name: String,
    problem: String,
    last: DateTime<Utc>,
    workload: Option<&'a WorkloadFacts>,
    lead: Option<(DateTime<Utc>, Option<String>)>,
}

impl<'a> Case<'a> {
    pub fn check_troubles(&mut self) {
        self.count_restarts();
        let mut troubles = Vec::new();
        for workload in self.checked() {
            troubles.push(self.broken_containers(workload));
            troubles.extend(self.new_restarts(workload));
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
        if self.live().is_none() {
            return;
        }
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
        Trouble { name: format!("{}{CONTAINERS}", workload.label), problem, last: self.now, workload: Some(workload), lead: None }
    }

    fn new_restarts(&self, workload: &'a WorkloadFacts) -> Option<Trouble<'a>> {
        if !self.soaking(workload) {
            return None;
        }
        let climbing: Vec<(&PodFacts, i32)> = carriers(workload).filter_map(|pod| Some((pod, pod.restarts - self.status.restarts.get(&pod.uid)?))).filter(|(_, count)| *count > 0).collect();
        let problem = climbing.iter().map(|(pod, count)| format!("{} restarted {}", pod.name, plural(usize::try_from(*count).unwrap_or_default(), "time", "times"))).collect::<Vec<_>>().join("; ");
        let last = climbing.iter().filter_map(|(pod, _)| pod.resumed).max().unwrap_or(self.now);
        Some(Trouble { name: format!("{} restarts", workload.label), problem, last, workload: Some(workload), lead: None })
    }

    fn broken_pages(&self, workload: &'a WorkloadFacts) -> Option<Trouble<'a>> {
        let problem = named(workload.pages.as_ref()?);
        Some(Trouble { name: format!("{} pages", workload.label), problem, last: self.now, workload: Some(workload), lead: None })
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
        Trouble { name: DEPENDENTS_CHECK.into(), problem, last: self.now, workload: None, lead }
    }

    fn broken_webhooks(&self) -> Trouble<'a> {
        Trouble { name: WEBHOOKS_CHECK.into(), problem: self.facts.webhooks.join("; "), last: self.now, workload: None, lead: None }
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
                REPEATED_CALLS.. => {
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
        Trouble { name: CALLS_CHECK.into(), problem: problems.join("; "), last, workload: None, lead: None }
    }

    fn weigh(&mut self, Trouble { name, problem, last, workload, lead }: Trouble) {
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
            let doubt = workload.map_or_else(|| self.no_baseline().or(self.mixed()).or(own), |workload| self.doubt(workload, since));
            self.signals.push(Signal { name, detail, doubt });
        } else if !self.settled(last) {
            self.unsettled.push(format!("{name}: {problem}"));
        } else if workload.is_some_and(|workload| workload.touches || !self.touched()) {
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
            (_, fresh) => format!("{}: {}", plural(fresh, "new permission error line", "new permission error lines"), trial::excerpts(found.iter().map(|found| &found.line)).join(" | ")),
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
