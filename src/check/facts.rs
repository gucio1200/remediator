use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use super::signals::events::FailedCalls;
use super::signals::jobs::JobState;
use crate::modules::platforms::Rollout;
use crate::tools::dependents::Dependent;
use crate::tools::probes::FailedProbe;

#[derive(Debug, Default)]
pub struct Facts {
    pub watched_since: DateTime<Utc>,
    pub owners: Vec<(String, Rollout)>,
    pub involved: Option<(String, String)>,
    pub workloads: Vec<WorkloadFacts>,
    pub dependents: Vec<Dependent>,
    pub webhooks: Vec<String>,
    pub calls: BTreeMap<String, FailedCalls>,
    pub events_unread: bool,
    pub logs: Option<Logs>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Logs {
    pub read: usize,
    pub fresh: Vec<Fresh>,
}

#[derive(Clone, Debug)]
pub struct Fresh {
    pub line: String,
    pub doubt: Option<String>,
}

#[derive(Debug, Default)]
pub struct WorkloadFacts {
    pub label: String,
    pub skipped: Option<String>,
    pub problem: Option<String>,
    pub touches: bool,
    pub others: Vec<String>,
    pub recent: Option<String>,
    pub missing: Vec<String>,
    pub progress: Option<(bool, String)>,
    pub pods: Vec<PodFacts>,
    pub pages: Option<Vec<String>>,
    pub events: Vec<String>,
    pub job: Option<JobFacts>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PodFacts {
    pub name: String,
    pub uid: String,
    pub carries: bool,
    pub ready: bool,
    pub failing: bool,
    pub blocked: bool,
    pub restarts: i32,
    pub resumed: Option<DateTime<Utc>>,
    pub crashed_again: Option<DateTime<Utc>>,
    pub errors: Vec<String>,
    pub probed: bool,
    pub failed_probes: Vec<FailedProbe>,
}

impl PodFacts {
    pub fn state(&self) -> String {
        if self.errors.is_empty() { self.name.clone() } else { self.errors.join(", ") }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum JobFacts {
    Pending,
    Suspended,
    Waiting(Option<DateTime<Utc>>),
    Running(String),
    Finished(String, JobState),
    Deleted(DateTime<Utc>),
}
