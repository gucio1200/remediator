use super::{Case, Signal, check, explained, failing};
use crate::api::GateCheck;
use crate::check::facts::{JobFacts, PodFacts, WorkloadFacts};
use crate::check::signals::events::refused;
use crate::check::signals::jobs::JobState;
use crate::check::{UNCHECKED, plural, stamp};
use crate::modules::platforms::Rollout;

impl Case<'_> {
    pub fn check_owners(&mut self) {
        for (name, state) in &self.facts.owners {
            let (passed, message) = match state {
                Rollout::Applied => (true, "applied".to_string()),
                Rollout::Pending(message) => (false, message.clone()),
                Rollout::Failed(message) => (false, format!("failed: {message}")),
            };
            self.status.checks.push(check(name, passed, message));
        }
    }

    pub fn check_blamed_owner(&mut self) {
        if let Some((owner, involved)) = &self.facts.involved {
            let failed_before = (!self.baseline.owners.is_empty()).then(|| format!("the owners were already failing before the change ({})", self.baseline.owners.join("; ")));
            self.signals.push(Signal { name: owner.clone(), detail: format!("the change could not be applied: {involved}"), doubt: self.no_baseline().or(failed_before) });
        }
    }

    pub fn check_templates(&mut self) {
        self.status.checks.extend(self.facts.workloads.iter().map(template_check));
    }

    pub fn applied(&self) -> bool {
        let owners_applied = self.facts.owners.iter().all(|(_, state)| *state == Rollout::Applied);
        let carried = self.checked().any(|workload| workload.touches && workload.missing.is_empty());
        let templates_live = self.facts.workloads.iter().all(|workload| workload.skipped.is_some() || (workload.problem.is_none() && workload.missing.is_empty()));
        templates_live && (owners_applied || carried)
    }

    pub fn mark_applied(&mut self) {
        if self.applied() && self.status.applied_at.is_none() {
            self.status.applied_at = Some(stamp(self.now));
        }
    }

    pub fn check_pods(&mut self) {
        for workload in self.without_job() {
            let name = format!("{} pods", workload.label);
            let pods = Pods::of(workload);
            if pods.done {
                self.status.checks.push(check(&name, true, pods.message));
                continue;
            }
            let since = self.began(&name, self.now);
            self.status.checks.push(failing(&name, &pods.message, since));
            let detail = explained(&pods.message, &workload.events);
            let problem = format!("{name}: {detail}");
            let lasts = pods.blamed(workload) && self.applied_at().is_some_and(|at| self.settled(since.max(at)));
            let doubt = self.doubt(workload, since).filter(|_| lasts);
            if lasts && doubt.is_none() {
                self.signals.extend(self.still_crashing(name, &detail, &pods));
                self.stuck.get_or_insert(problem.clone());
            }
            self.unready.get_or_insert(doubt.map_or_else(|| problem.clone(), |doubt| format!("{problem}, but {doubt}")));
        }
    }

    fn still_crashing(&self, name: String, detail: &str, pods: &Pods) -> Option<Signal> {
        let at = self.applied_at().filter(|_| self.status.live_since.is_none())?;
        let crashed = pods.waiting.iter().filter(|pod| pod.failing).filter_map(|pod| pod.crashed_again).max()?;
        let lasts = crashed - at.max(self.facts.watched_since) >= self.soak();
        lasts.then(|| Signal { name, detail: format!("still crashing {} minutes after it was applied: {detail}", (self.now - at).num_minutes()), doubt: None })
    }

    pub fn mark_live(&mut self) {
        if self.applied() && self.unready.is_none() && self.status.live_since.is_none() {
            self.status.live_since = Some(stamp(self.now));
        }
        if self.applied() || self.live().is_some() {
            self.status.stalled = self.stuck.take().filter(|_| self.live().is_none());
        }
    }

    pub fn follow_jobs(&mut self) {
        for workload in self.checked() {
            let label = &workload.label;
            match &workload.job {
                Some(JobFacts::Pending) => self.waiting_for = Some(format!("the Jobs of {label} to be checked")),
                Some(JobFacts::Suspended) => self.notes.push(format!("{label} is suspended, no Job runs to check")),
                Some(JobFacts::Waiting(Some(next))) => self.waiting_for = Some(format!("the first Job of {label} after the change, due at {}", stamp(*next))),
                Some(JobFacts::Waiting(None)) => self.notes.push(format!("{label} has no run before {}, the next Job is not checked", stamp(self.deadline_at()))),
                Some(JobFacts::Running(job)) => self.waiting_for = Some(format!("Job {job} of {label} to finish")),
                Some(JobFacts::Finished(job, JobState::Succeeded)) => self.notes.push(format!("{label}: Job {job} succeeded after the change")),
                Some(JobFacts::Deleted(run)) => {
                    self.notes.push(format!("{label}: the Job of {} succeeded after the change and is already deleted, its logs are not checked", stamp(*run)));
                }
                None if workload.pods.is_empty() => self.notes.push(format!("{label} runs no pods, {UNCHECKED}")),
                Some(JobFacts::Finished(..)) | None => {}
            }
        }
    }
}

fn template_check(workload: &WorkloadFacts) -> GateCheck {
    if let Some(skipped) = &workload.skipped {
        return check(&workload.label, true, skipped);
    }
    if let Some(problem) = &workload.problem {
        return check(&workload.label, false, problem);
    }
    let message = if !workload.missing.is_empty() {
        workload.missing.join("; ")
    } else if workload.touches {
        "the pod template carries the change".into()
    } else {
        "the change does not touch the pod template".into()
    };
    check(format!("{} change", workload.label), workload.missing.is_empty(), message)
}

struct Pods<'a> {
    waiting: Vec<&'a PodFacts>,
    done: bool,
    message: String,
}

impl<'a> Pods<'a> {
    fn of(workload: &'a WorkloadFacts) -> Pods<'a> {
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
        Pods { done: progress_ok && old.is_empty() && waiting.is_empty(), message: message.join("; "), waiting }
    }

    fn blamed(&self, workload: &WorkloadFacts) -> bool {
        self.waiting.iter().any(|pod| pod.failing) || (self.waiting.is_empty() && workload.events.iter().any(|line| refused(line)))
    }
}
