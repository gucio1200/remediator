use chrono::{DateTime, Utc};

use super::{Case, NO_BASELINE, named};
use crate::check::facts::WorkloadFacts;

const BEGAN_EARLIER: &str = "it began before the change was applied";

impl Case<'_> {
    pub fn note_other_causes(&mut self) {
        self.notes.extend(self.checked().filter_map(foreign));
        self.notes.extend(self.checked().filter(|workload| !workload.events.is_empty()).map(|workload| format!("warnings about {}: {}", workload.label, named(&workload.events))));
    }

    pub fn doubt(&self, workload: &WorkloadFacts, since: DateTime<Utc>) -> Option<String> {
        let failed_jobs = self.baseline.jobs.iter().filter(|line| line.contains(" failed"));
        let known: Vec<&str> = self.baseline.problems.iter().chain(failed_jobs).filter_map(|line| line.strip_prefix(&workload.label)?.strip_prefix(": ")).collect();
        let unproven = (!known.is_empty()).then(|| format!("{} was not known to be healthy before the change ({})", workload.label, known.join("; ")));
        let elsewhere = (self.touched() && !workload.touches).then(|| format!("the change does not touch {}", workload.label));
        let earlier = (!workload.touches && self.applied_at().is_some_and(|at| since < at)).then(|| BEGAN_EARLIER.to_string());
        [self.no_baseline(), unproven, foreign(workload), elsewhere, earlier].into_iter().flatten().next()
    }

    pub fn no_baseline(&self) -> Option<String> {
        (!self.baseline.before).then(|| NO_BASELINE.to_string())
    }

    pub fn mixed(&self) -> Option<String> {
        self.checked().find_map(foreign)
    }
}

fn foreign(workload: &WorkloadFacts) -> Option<String> {
    let others = (!workload.others.is_empty()).then(|| format!("other changes reached {} too ({})", workload.label, named(&workload.others)));
    others.or_else(|| workload.recent.as_ref().map(|at| format!("the pods of {} ran only since {at} when the baseline was recorded", workload.label)))
}
