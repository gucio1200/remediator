use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use k8s_openapi::api::events::v1::Event;

use super::NOTE_LIMIT;
use crate::tools::text::clean;

const REFUSED: &str = "FailedCreate";
const FAILURE_REASONS: [&str; 10] =
    ["BackOff", "CrashLoopBackOff", "Failed", "FailedAttachVolume", "FailedCreatePodSandBox", "FailedMount", "OOMKilling", "Unhealthy", "FailedScheduling", REFUSED];
const TRANSIENT_NOTES: [&str; 3] = ["waiting for ephemeral volume controller", "unbound immediate persistentvolumeclaims", "failed calling webhook"];

#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub kind: String,
    pub name: String,
    pub reason: String,
    pub note: String,
    pub count: i32,
    pub at: Option<DateTime<Utc>>,
}

pub fn seen(event: &Event) -> Option<Seen> {
    if event.type_.as_deref() != Some("Warning") {
        return None;
    }
    let regarding = event.regarding.as_ref()?;
    let at = event
        .series
        .as_ref()
        .map(|series| series.last_observed_time.0.as_second())
        .or_else(|| event.event_time.as_ref().map(|time| time.0.as_second()))
        .or_else(|| event.deprecated_last_timestamp.as_ref().map(|time| time.0.as_second()))
        .or_else(|| event.metadata.creation_timestamp.as_ref().map(|time| time.0.as_second()))
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0));
    let count = event.series.as_ref().map(|series| series.count).or(event.deprecated_count).unwrap_or(1).max(1);
    Some(Seen {
        kind: regarding.kind.clone().unwrap_or_default(),
        name: regarding.name.clone().unwrap_or_default(),
        reason: event.reason.clone().unwrap_or_default(),
        note: event.note.clone().unwrap_or_default(),
        count,
        at,
    })
}

pub fn transient(note: &str) -> bool {
    let note = note.to_ascii_lowercase();
    TRANSIENT_NOTES.iter().any(|marker| note.contains(marker))
}

fn describe(event: &Seen) -> String {
    let repeated = if event.count > 1 { format!(" (x{})", event.count) } else { String::new() };
    clean(&format!("{} on {} {}{repeated}: {}", event.reason, event.kind, event.name, event.note.split_whitespace().collect::<Vec<_>>().join(" ")), NOTE_LIMIT)
}

pub fn failures(events: &[Seen], objects: &BTreeSet<(String, String)>, since: DateTime<Utc>) -> Vec<String> {
    let mut keys = BTreeSet::new();
    events
        .iter()
        .filter(|event| FAILURE_REASONS.contains(&event.reason.as_str()) && !transient(&event.note))
        .filter(|event| objects.contains(&(event.kind.clone(), event.name.clone())) && event.at.is_some_and(|at| at >= since))
        .filter(|event| keys.insert((&event.kind, &event.name, &event.reason)))
        .map(describe)
        .collect()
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
