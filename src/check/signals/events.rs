use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::NOTE_LIMIT;
use crate::tools::events::Seen;
use crate::tools::probes;
use crate::tools::text::clean;

const REFUSED: &str = "FailedCreate";
const FAILURE_REASONS: [&str; 10] =
    ["BackOff", "CrashLoopBackOff", "Failed", "FailedAttachVolume", "FailedCreatePodSandBox", "FailedMount", "OOMKilling", "Unhealthy", "FailedScheduling", REFUSED];
const TRANSIENT_NOTES: [&str; 3] = ["waiting for ephemeral volume controller", "unbound immediate persistentvolumeclaims", "failed calling webhook"];

pub fn transient(note: &str) -> bool {
    let note = note.to_ascii_lowercase();
    TRANSIENT_NOTES.iter().any(|marker| note.contains(marker))
}

fn describe(event: &Seen) -> String {
    let repeated = if event.count > 1 { format!(" (x{})", event.count) } else { String::new() };
    clean(&format!("{} on {} {}{repeated}: {}", event.reason, event.kind, event.name, event.note.split_whitespace().collect::<Vec<_>>().join(" ")), NOTE_LIMIT)
}

pub fn failures(events: &[Seen], objects: &BTreeSet<(String, String)>, since: DateTime<Utc>) -> Vec<String> {
    let failure = |event: &&Seen| FAILURE_REASONS.contains(&event.reason.as_str()) && !transient(&event.note);
    let own = |event: &&Seen| objects.contains(&(event.kind.clone(), event.name.clone())) && event.at.is_some_and(|at| at >= since);
    let mut found: Vec<&Seen> = events.iter().filter(failure).filter(own).collect();
    found.sort_by_key(|event| std::cmp::Reverse(event.at));
    let mut keys = BTreeSet::new();
    found.retain(|event| keys.insert((&event.kind, &event.name, &event.reason, probes::kind(&event.note))));
    found.into_iter().map(describe).collect()
}

pub fn refused(line: &str) -> bool {
    line.strip_prefix(REFUSED).is_some_and(|rest| rest.starts_with(" on "))
}

pub fn replica_set(workload: &str, name: &str) -> bool {
    name.strip_prefix(workload).and_then(|rest| rest.strip_prefix('-')).is_some_and(|hash| !hash.contains('-'))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FailedCalls {
    pub count: i32,
    pub last: Option<DateTime<Utc>>,
    pub line: String,
}

pub fn webhook_failures(events: &[Seen], webhook: &str) -> FailedCalls {
    let marker = format!("failed calling webhook \"{webhook}\"");
    let failed: Vec<&Seen> = events.iter().filter(|event| event.note.contains(&marker)).collect();
    let latest = failed.iter().max_by_key(|event| event.at);
    FailedCalls { count: failed.iter().fold(0, |total, event| total.saturating_add(event.count)), last: latest.and_then(|event| event.at), line: latest.map(|event| describe(event)).unwrap_or_default() }
}
