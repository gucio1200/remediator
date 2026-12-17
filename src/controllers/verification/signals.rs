use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::events::v1::Event;
use serde_json::Value;

use super::{BEGAN_EARLIER, LAG, SETTLED, parse_time, stamp};
use crate::api::{Baseline, ExpectedField};
use crate::controllers::proposal::trials::{ANNOTATIONS, LABELS};
use crate::flow;
use crate::tools::dependents::Dependent;
use crate::tools::{quantity, trial};

pub const FIELD_LIMIT: usize = 40;
pub const PATH_LIMIT: usize = 400;
const LEAF_LIMIT: usize = 1_000;
const PRINT_LENGTH: usize = 8;
const UNTRACKED: [&str; 1] = ["kubectl.kubernetes.io/restartedAt"];
const REFUSED: &str = "FailedCreate";
const FAILURE_REASONS: [&str; 10] =
    ["BackOff", "CrashLoopBackOff", "Failed", "FailedAttachVolume", "FailedCreatePodSandBox", "FailedMount", "OOMKilling", "Unhealthy", "FailedScheduling", REFUSED];
const TRANSIENT_NOTES: [&str; 3] = ["waiting for ephemeral volume controller", "unbound immediate persistentvolumeclaims", "failed calling webhook"];
const NOTE_LIMIT: usize = 160;
const OMITTED_AT_ZERO: [&str; 9] = ["hostIPC", "hostNetwork", "hostPID", "hostPort", "initialDelaySeconds", "readOnly", "stdin", "stdinOnce", "tty"];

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
    flow::text(&format!("{} on {} {}{repeated}: {}", event.reason, event.kind, event.name, event.note.split_whitespace().collect::<Vec<_>>().join(" ")), NOTE_LIMIT)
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

#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub source: usize,
    pub at: Option<DateTime<Utc>>,
    pub text: String,
}

fn dated(line: &str) -> (Option<DateTime<Utc>>, &str) {
    match line.split_once(' ').map(|(at, text)| (parse_time(at), text)) {
        Some((Some(at), text)) => (Some(at), text),
        _ => (None, line),
    }
}

pub fn permission_lines(log: &str, pod: &str, source: usize, phrases: &[String]) -> Vec<Line> {
    let wanted = |line: &&str| {
        let lower = line.to_ascii_lowercase();
        trial::denied(line) && (phrases.is_empty() || phrases.iter().any(|phrase| lower.contains(phrase)))
    };
    let line = |(at, text): (Option<DateTime<Utc>>, &str)| Line { source, at, text: trial::anonymous(text, pod) };
    log.lines().filter(wanted).map(dated).map(line).collect()
}

pub fn reaches_back(log: &str, started: Option<DateTime<Utc>>) -> bool {
    let Some(first) = log.lines().next() else {
        return true;
    };
    matches!((dated(first).0, started), (Some(at), Some(started)) if at - started <= SETTLED)
}

fn shape(line: &Line) -> String {
    flow::fingerprint(&trial::signature(&line.text))
}

pub fn shapes(lines: &[Line]) -> BTreeSet<String> {
    lines.iter().map(shape).collect()
}

fn repeats(lines: &[&Line]) -> bool {
    let mut first = BTreeMap::new();
    lines.iter().filter_map(|line| Some((line.source, line.at?))).any(|(source, at)| at - *first.entry(source).or_insert(at) >= SETTLED)
}

pub fn fresh<'a>(known: &[String], lines: &'a [Line]) -> Vec<(&'a Line, bool)> {
    let mut found: Vec<(String, Vec<&Line>)> = Vec::new();
    for line in lines {
        let shape = shape(line);
        match found.iter_mut().find(|(seen, _)| *seen == shape) {
            Some((_, same)) => same.push(line),
            None if known.contains(&shape) => {}
            None => found.push((shape, vec![line])),
        }
    }
    found.into_iter().map(|(_, same)| (same[0], repeats(&same))).collect()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Broken {
    pub label: String,
    pub message: String,
    pub doubt: Option<String>,
}

pub fn broken(item: &Dependent, baseline: &Baseline, applied_at: Option<DateTime<Utc>>) -> Option<Broken> {
    if item.ready || !baseline.ready.contains(&item.label) {
        return None;
    }
    let recorded = parse_time(&baseline.at)?;
    let unsteady = baseline.unsteady.get(&item.label).map(|at| format!("it was not ready at {at} either, before the change"));
    let early = item.turned.filter(|turned| *turned >= recorded && applied_at.is_some_and(|at| *turned < at - LAG * 2)).map(|_| BEGAN_EARLIER.to_string());
    let changed = item.changed.as_ref().filter(|(_, at)| *at > recorded).map(|(manager, at)| format!("{manager} changed it at {}", stamp(*at)));
    let told = flow::text(&item.message, NOTE_LIMIT);
    let message = if told.is_empty() { format!("{} is no longer ready", item.label) } else { format!("{} is no longer ready: {told}", item.label) };
    Some(Broken { label: item.label.clone(), message, doubt: unsteady.or(early).or(changed) })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Consumer {
    pub namespace: String,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub name: String,
    pub namespace: String,
    pub service: String,
    pub ca: bool,
}

pub fn hooks(configuration: &Value) -> Vec<Hook> {
    configuration
        .get("webhooks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|webhook| {
            let config = webhook.get("clientConfig")?;
            let service = config.get("service")?;
            Some(Hook {
                name: webhook.get("name")?.as_str()?.to_string(),
                namespace: service.get("namespace")?.as_str()?.to_string(),
                service: service.get("name")?.as_str()?.to_string(),
                ca: config.get("caBundle").and_then(Value::as_str).is_some_and(|bundle| !bundle.trim().is_empty()),
            })
        })
        .collect()
}

pub fn selects(service: &Value, labels: &BTreeMap<String, String>) -> bool {
    let Some(selector) = service.pointer("/spec/selector").and_then(Value::as_object).filter(|selector| !selector.is_empty()) else {
        return false;
    };
    selector.iter().all(|(key, value)| value.as_str().is_some_and(|value| labels.get(key).map(String::as_str) == Some(value)))
}

pub fn ready_endpoints(slices: &[Value]) -> usize {
    slices
        .iter()
        .flat_map(|slice| slice.get("endpoints").and_then(Value::as_array).into_iter().flatten())
        .filter(|endpoint| endpoint.pointer("/conditions/ready").and_then(Value::as_bool) != Some(false))
        .count()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobState {
    Succeeded,
    Failed(String),
    Running,
}

pub fn job_state(job: &Job) -> JobState {
    let status = job.status.clone().unwrap_or_default();
    let condition = |kind: &str| status.conditions.iter().flatten().find(|condition| condition.type_ == kind && condition.status == "True").cloned();
    if condition("Complete").is_some() || condition("SuccessCriteriaMet").is_some() {
        return JobState::Succeeded;
    }
    if let Some(failed) = condition("Failed").or_else(|| condition("FailureTarget")) {
        let reason = [failed.reason.unwrap_or_default(), failed.message.unwrap_or_default()].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(": ");
        return JobState::Failed(flow::text(&reason, NOTE_LIMIT));
    }
    JobState::Running
}

pub fn leaves(value: &Value) -> BTreeMap<String, Value> {
    let mut found = BTreeMap::new();
    walk(value, String::new(), &mut found);
    found
}

pub fn image_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["", "containers" | "initContainers", _, "image"])
}

pub fn metadata_path(field: &str, key: &str) -> String {
    format!("/metadata/{field}/{}", escape(key))
}

pub fn prints(pod: &Value, labels: &BTreeMap<String, String>, annotations: &BTreeMap<String, String>) -> Vec<String> {
    let mut found = leaves(pod);
    for (field, entries) in [(LABELS, labels), (ANNOTATIONS, annotations)] {
        let tracked = entries.iter().filter(|(key, _)| !UNTRACKED.contains(&key.as_str()));
        found.extend(tracked.map(|(key, value)| (metadata_path(field, key), Value::String(value.clone()))));
    }
    if found.len() > LEAF_LIMIT {
        return Vec::new();
    }
    found.iter().map(|(path, value)| format!("{path}={}", flow::fingerprint(&value.to_string()).chars().take(PRINT_LENGTH).collect::<String>())).collect()
}

pub fn others(before: &[String], now: &[String], own: &BTreeSet<&str>) -> Vec<String> {
    let (before, now) = (printed(before), printed(now));
    if before.is_empty() || now.is_empty() {
        return Vec::new();
    }
    let changed = before.iter().filter(|(path, print)| now.get(*path).is_some_and(|other| other != *print) && !own.contains(*path)).map(|(path, _)| *path);
    let moved = |from: &BTreeMap<&str, &str>, to: &BTreeMap<&str, &str>| -> Vec<String> {
        from.keys().filter(|path| !to.contains_key(*path) && !to.keys().any(|known| inside(path, known)) && !explained(path, to, own)).map(ToString::to_string).collect()
    };
    changed.map(String::from).chain(moved(&now, &before)).chain(moved(&before, &now)).collect()
}

fn printed(entries: &[String]) -> BTreeMap<&str, &str> {
    entries.iter().filter_map(|entry| entry.rsplit_once('=')).collect()
}

fn inside(parent: &str, path: &str) -> bool {
    path.strip_prefix(parent).is_some_and(|rest| rest.starts_with('/'))
}

fn explained(path: &str, other: &BTreeMap<&str, &str>, own: &BTreeSet<&str>) -> bool {
    let holds = |parent: &str, entry: &str| entry == parent || inside(parent, entry);
    let parents = path.match_indices('/').skip(1).map(|(at, _)| &path[..at]).chain([path]);
    let root = parents.into_iter().find(|parent| !other.keys().any(|known| holds(parent, known)));
    root.is_some_and(|root| own.iter().any(|entry| holds(root, entry)))
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn walk(value: &Value, path: String, found: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, item) in map {
                walk(item, format!("{path}/{}", escape(key)), found);
            }
        }
        Value::Array(items) if !items.is_empty() && items.iter().all(|item| item.get("name").and_then(Value::as_str).is_some()) => {
            for item in items {
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                walk(item, format!("{path}/{}", escape(name)), found);
            }
        }
        _ => {
            found.insert(path, value.clone());
        }
    }
}

pub fn changed_fields(workload: &str, control: &Value, candidate: &Value) -> Vec<ExpectedField> {
    let before = leaves(control);
    let after = leaves(candidate);
    let field = |path: &String, value: &Value| {
        let visible = !unset(path, Some(value)) || !unset(path, before.get(path));
        ExpectedField { workload: workload.to_string(), path: path.clone(), value: visible.then(|| value.to_string()) }
    };
    let mut fields: Vec<ExpectedField> = after.iter().filter(|(path, value)| before.get(*path) != Some(*value)).map(|(path, value)| field(path, value)).collect();
    fields.extend(before.keys().filter(|path| !after.contains_key(*path)).map(|path| field(path, &Value::Null)));
    fields
}

pub fn missing(spec: &Value, fields: &[&ExpectedField]) -> Vec<String> {
    let found = leaves(spec);
    fields
        .iter()
        .filter_map(|field| {
            let expected: Value = serde_json::from_str(field.value.as_deref()?).unwrap_or(Value::Null);
            let actual = found.get(&field.path);
            let cleared = unset(&field.path, Some(&expected));
            if same(&expected, actual) || cleared && unset(&field.path, actual) {
                return None;
            }
            Some(match (actual, expected.is_null()) {
                (Some(actual), true) => format!("{} is still {actual}", field.path),
                (Some(actual), false) => format!("{} is {actual}, expected {expected}", field.path),
                (None, _) => format!("{} is not set, expected {expected}", field.path),
            })
        })
        .collect()
}

fn unset(path: &str, value: Option<&Value>) -> bool {
    let omitted = || path.rsplit('/').next().is_some_and(|field| OMITTED_AT_ZERO.contains(&field));
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(entries)) => entries.is_empty(),
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Bool(set)) => !set && omitted(),
        Some(Value::Number(number)) => number.as_f64() == Some(0.0) && omitted(),
    }
}

fn same(expected: &Value, actual: Option<&Value>) -> bool {
    let Some(actual) = actual else {
        return expected.is_null();
    };
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (Value::Array(wanted), Value::Array(found)) => wanted.len() == found.len() && wanted.iter().all(|item| found.iter().any(|other| same(item, Some(other)))),
        _ => matches!((quantity(expected), quantity(actual)), (Some(left), Some(right)) if (left - right).abs() <= left.abs().max(right.abs()) * 1e-9),
    }
}

fn quantity(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => quantity::parse(text),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    minutes: Vec<bool>,
    hours: Vec<bool>,
    days: Vec<bool>,
    months: Vec<bool>,
    weekdays: Vec<bool>,
    any_day: bool,
    any_weekday: bool,
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn value(text: &str, names: &[&str], offset: u32) -> Option<u32> {
    let lower = text.to_ascii_lowercase();
    names.iter().position(|name| *name == lower).map(|index| index as u32 + offset).or_else(|| text.parse().ok())
}

fn field(text: &str, low: u32, high: u32, names: &[&str], offset: u32) -> Option<(Vec<bool>, bool)> {
    let mut allowed = vec![false; high as usize + 1];
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<u32>().ok().filter(|step| *step > 0)?),
            None => (part, 1),
        };
        let (start, end) = match range {
            "*" | "?" => (low, high),
            _ => match range.split_once('-') {
                Some((start, end)) => (value(start, names, offset)?, value(end, names, offset)?),
                None => {
                    let start = value(range, names, offset)?;
                    (start, if part.contains('/') { high } else { start })
                }
            },
        };
        if start < low || end > high || start > end {
            return None;
        }
        for index in (start..=end).step_by(step as usize) {
            allowed[index as usize] = true;
        }
    }
    Some((allowed, text == "*" || text == "?"))
}

impl Cron {
    pub fn parse(schedule: &str) -> Option<Cron> {
        let words: Vec<&str> = schedule.split_whitespace().filter(|word| !word.starts_with("CRON_TZ=") && !word.starts_with("TZ=")).collect();
        let expanded = match words.as_slice() {
            ["@yearly" | "@annually"] => "0 0 1 1 *".to_string(),
            ["@monthly"] => "0 0 1 * *".to_string(),
            ["@weekly"] => "0 0 * * 0".to_string(),
            ["@daily" | "@midnight"] => "0 0 * * *".to_string(),
            ["@hourly"] => "0 * * * *".to_string(),
            _ => words.join(" "),
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = parts.as_slice() else {
            return None;
        };
        let (minutes, _) = field(minute, 0, 59, &[], 0)?;
        let (hours, _) = field(hour, 0, 23, &[], 0)?;
        let (days, any_day) = field(day, 1, 31, &[], 0)?;
        let (months, _) = field(month, 1, 12, &MONTHS, 1)?;
        let (mut weekdays, any_weekday) = field(weekday, 0, 7, &WEEKDAYS, 0)?;
        if weekdays[7] {
            weekdays[0] = true;
        }
        weekdays.truncate(7);
        Some(Cron { minutes, hours, days, months, weekdays, any_day, any_weekday })
    }

    fn matches(&self, at: DateTime<Utc>) -> bool {
        let day = self.days[at.day() as usize];
        let weekday = self.weekdays[at.weekday().num_days_from_sunday() as usize];
        let calendar = match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        };
        self.minutes[at.minute() as usize] && self.hours[at.hour() as usize] && self.months[at.month() as usize] && calendar
    }

    pub fn next(&self, after: DateTime<Utc>, until: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = after.with_second(0)?.with_nanosecond(0)? + TimeDelta::minutes(1);
        let mut at = start;
        while at <= until {
            if self.matches(at) {
                return Some(at);
            }
            at += TimeDelta::minutes(1);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text).unwrap().with_timezone(&Utc)
    }

    fn event(value: Value) -> Seen {
        seen(&serde_json::from_value(value).unwrap()).unwrap()
    }

    fn kubelet(pod: &str, reason: &str, note: &str, count: i32, last: &str) -> Value {
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": format!("{pod}.1"), "namespace": "downloads", "creationTimestamp": "2026-12-13T23:56:28Z"},
            "regarding": {"kind": "Pod", "name": pod, "namespace": "downloads", "fieldPath": "spec.containers{app}"},
            "reason": reason,
            "note": note,
            "type": "Warning",
            "deprecatedCount": count,
            "deprecatedFirstTimestamp": "2026-12-13T23:56:28Z",
            "deprecatedLastTimestamp": last,
            "reportingController": "kubelet"
        })
    }

    fn scheduler(pod: &str, note: &str) -> Value {
        json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": format!("{pod}.2"), "namespace": "downloads"},
            "regarding": {"kind": "Pod", "name": pod, "namespace": "downloads"},
            "eventTime": "2026-12-13T23:56:20.123456Z",
            "reason": "FailedScheduling",
            "note": note,
            "type": "Warning",
            "action": "Scheduling",
            "reportingController": "default-scheduler"
        })
    }

    #[test]
    fn warnings_are_named_once_and_transient_ones_are_ignored() {
        let pod = "sabnzbd-5d7bbdc85-zcsz2";
        let refused = "Readiness probe failed: Get \"http://pod:8080/api?mode=version\": dial tcp pod:8080: connect: connection refused";
        let normal: Event = serde_json::from_value(json!({"metadata": {"name": "normal"}, "type": "Normal", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})).unwrap();
        assert!(seen(&normal).is_none());
        let objects = |pod: &str| BTreeSet::from([("Pod".to_string(), pod.to_string())]);
        let since = at("2026-12-13T23:56:00Z");
        let events = [
            event(scheduler(pod, "0/8 nodes are available: waiting for ephemeral volume controller to create the persistentvolumeclaim \"sabnzbd-5d7bbdc85-zcsz2-ephemeral\". not found")),
            event(scheduler(pod, "0/8 nodes are available: pod has unbound immediate PersistentVolumeClaims. not found")),
            event(json!({"metadata": {"name": "n"}, "type": "Warning", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})),
        ];
        assert!(failures(&events, &objects(pod), since).is_empty());
        let unhealthy = event(kubelet(pod, "Unhealthy", refused, 5, "2026-12-14T00:05:00Z"));
        let backoff = event(kubelet(pod, "BackOff", "Back-off restarting failed container app in pod sabnzbd", 4, "2026-12-14T00:04:00Z"));
        let events = [unhealthy, backoff.clone(), backoff];
        let found = failures(&events, &objects(pod), since);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("Unhealthy on Pod sabnzbd-5d7bbdc85-zcsz2 (x5): Readiness probe failed"), "{found:?}");
        assert!(found[1].starts_with("BackOff on Pod sabnzbd-5d7bbdc85-zcsz2 (x4)"), "{found:?}");
        assert!(failures(&events, &objects("radarr-1"), since).is_empty());
        assert!(failures(&events, &objects(pod), at("2026-12-14T00:06:00Z")).is_empty());
    }

    #[test]
    fn refused_pods_are_told_from_those_of_a_sibling_and_of_a_webhook_that_is_down() {
        let refused = |note: &str| {
            event(json!({
                "metadata": {"name": "rs.1"},
                "type": "Warning",
                "reason": "FailedCreate",
                "note": note,
                "regarding": {"kind": "ReplicaSet", "name": "searxng-6f5d7c8b9"},
                "deprecatedLastTimestamp": "2026-12-13T22:51:00Z"
            }))
        };
        let objects = BTreeSet::from([("ReplicaSet".to_string(), "searxng-6f5d7c8b9".to_string())]);
        let found = failures(&[refused("Error creating: pods \"searxng-6f5d7c8b9-\" is forbidden: violates PodSecurity")], &objects, at("2026-12-13T22:50:00Z"));
        assert!(found.len() == 1 && super::refused(&found[0]), "{found:?}");
        assert!(!super::refused("FailedCreatePodSandBox on Pod searxng-6f5d7c8b9-x2k4p: Failed to create pod sandbox"));
        let down = refused("Error creating: Internal error occurred: failed calling webhook \"mutate.kyverno.svc-fail\": no endpoints available for service \"kyverno-svc\"");
        assert!(failures(&[down], &objects, at("2026-12-13T22:50:00Z")).is_empty());
        assert!(replica_set("searxng", "searxng-6f5d7c8b9") && replica_set("searxng-exporter", "searxng-exporter-5d8f7c6b9"));
        assert!(!replica_set("searxng", "searxng-exporter-5d8f7c6b9") && !replica_set("searxng", "searxng"));
    }

    #[test]
    fn webhook_failures_are_counted_over_their_events() {
        let failed = |name: &str, count: i32, last: &str| {
            event(json!({
                "metadata": {"name": name},
                "type": "Warning",
                "reason": "FailedCreate",
                "note": "Internal error occurred: failed calling webhook \"webhook.cert-manager.io\": failed to call webhook: no endpoints available for service \"cert-manager-webhook\"",
                "regarding": {"kind": "CertificateRequest", "name": name},
                "deprecatedCount": count,
                "deprecatedLastTimestamp": last
            }))
        };
        let events = [failed("web-1", 2, "2026-12-14T10:05:00Z"), failed("web-2", 5, "2026-12-14T10:02:00Z")];
        let calls = webhook_failures(&events, "webhook.cert-manager.io");
        assert_eq!((calls.count, calls.last), (7, Some(at("2026-12-14T10:05:00Z"))));
        assert!(calls.line.starts_with("FailedCreate on CertificateRequest web-1 (x2): Internal error occurred: failed calling webhook"), "{}", calls.line);
        assert_eq!(webhook_failures(&events, "validate.kyverno.svc"), FailedCalls::default());
    }

    #[test]
    fn permission_lines_compare_by_shape() {
        let lines = |pod: &str, log: &str| permission_lines(log, pod, 1, &[]);
        let before = "{\"level\":\"warn\",\"pod\":\"node-agent-x2k4p\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-1678437981: read-only file system\"}\n\
            [aist#0:0/wmav2 @ 0x564846029d40] [dec:wmav2 @ 0x564846039980] Error submitting packet to decoder: Operation not permitted\nready";
        let after = "{\"level\":\"warn\",\"pod\":\"node-agent-q8w3z\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-2984411: read-only file system\"}\n\
            [aist#0:0/wmav2 @ 0x7f1c2a0b9e40] [dec:wmav2 @ 0x7f1c2a0ba980] Error submitting packet to decoder: Operation not permitted\n\
            mkdir /config/cache: permission denied\nmkdir /config/cache: permission denied";
        let known: Vec<String> = shapes(&lines("node-agent-x2k4p", before)).into_iter().collect();
        assert_eq!(known.len(), 2);
        let later = lines("node-agent-q8w3z", after);
        assert_eq!(fresh(&known, &later), [(&later[2], false)]);
        assert!(fresh(&shapes(&later).into_iter().collect::<Vec<_>>(), &later).is_empty());
        assert!(permission_lines(after, "node-agent-q8w3z", 1, &["not permitted".into()]).iter().all(|line| line.text.contains("not permitted")));
    }

    #[test]
    fn lines_repeat_when_the_same_container_logs_them_again_minutes_later() {
        let line = |source: usize, second: u32| permission_lines(&format!("2026-12-13T22:{:02}:{:02}.123456789Z mkdir /data: permission denied", 50 + second / 60, second % 60), "web-1", source, &[]);
        let repeated = |lines: &[Vec<Line>]| fresh(&[], &lines.concat()).iter().map(|(line, repeats)| (line.text.clone(), *repeats)).collect::<Vec<_>>();
        let text = "mkdir /data: permission denied".to_string();
        assert_eq!(repeated(&[line(1, 0), line(1, 179)]), [(text.clone(), false)]);
        assert_eq!(repeated(&[line(1, 0), line(1, 60), line(1, 180)]), [(text.clone(), true)]);
        assert_eq!(repeated(&[line(1, 0), line(2, 180)]), [(text, false)]);
    }

    #[test]
    fn logs_reach_back_when_they_begin_with_their_container() {
        let started = Some(at("2026-12-13T22:50:00Z"));
        assert!(reaches_back("2026-12-13T22:50:02.5Z started\n2026-12-14T10:00:00Z ready", started));
        assert!(reaches_back("", started));
        assert!(!reaches_back("2026-12-14T10:00:00Z ready", started));
        assert!(!reaches_back("2026-12-13T22:50:02.5Z started", None));
        assert!(!reaches_back("failed to try resolving symlinks in path", started));
    }

    #[test]
    fn an_object_that_broke_for_another_possible_reason_is_doubted() {
        const WEB: &str = "Worker shop/web";
        let baseline = Baseline { at: "2026-12-13T22:50:00Z".into(), ready: vec![WEB.into()], ..Baseline::default() };
        let unsteady = Baseline { unsteady: BTreeMap::from([(WEB.into(), "2026-12-13T22:20:00Z".into())]), ..baseline.clone() };
        let item = |turned: Option<&str>, changed: Option<&str>| Dependent {
            label: WEB.into(),
            ready: false,
            message: "Failed: no answer".into(),
            turned: turned.map(at),
            changed: changed.map(|time| ("delivery".into(), at(time))),
        };
        let doubt = |baseline: &Baseline, item: Dependent| broken(&item, baseline, Some(at("2026-12-13T22:56:00Z"))).unwrap().doubt;
        assert_eq!(doubt(&baseline, item(None, None)), None);
        assert_eq!(doubt(&unsteady, item(None, None)).as_deref(), Some("it was not ready at 2026-12-13T22:20:00Z either, before the change"));
        for (turned, early) in [("2026-12-13T22:49:00Z", false), ("2026-12-13T22:50:00Z", true), ("2026-12-13T22:53:59Z", true), ("2026-12-13T22:54:00Z", false), ("2026-12-13T23:10:00Z", false)] {
            assert_eq!(doubt(&baseline, item(Some(turned), None)).as_deref(), early.then_some(BEGAN_EARLIER), "{turned}");
        }
        assert_eq!(doubt(&baseline, item(None, Some("2026-12-13T22:50:00Z"))), None);
        assert_eq!(doubt(&baseline, item(None, Some("2026-12-13T22:55:00Z"))).as_deref(), Some("delivery changed it at 2026-12-13T22:55:00Z"));

        let found = broken(&item(None, None), &baseline, None).unwrap();
        assert_eq!((found.label.as_str(), found.message.as_str()), (WEB, "Worker shop/web is no longer ready: Failed: no answer"));
        let silent = broken(&Dependent { message: String::new(), ..item(None, None) }, &baseline, None).unwrap();
        assert_eq!(silent.message, "Worker shop/web is no longer ready");
        assert_eq!(broken(&Dependent { ready: true, ..item(None, None) }, &baseline, None), None);
        assert_eq!(broken(&Dependent { label: "Worker shop/api".into(), ..item(None, None) }, &baseline, None), None);
    }

    #[test]
    fn webhooks_point_at_services_that_select_the_pods() {
        let configuration = json!({
            "metadata": {"name": "cert-manager-webhook"},
            "webhooks": [
                {"name": "webhook.cert-manager.io", "clientConfig": {"caBundle": "TFMwdExTMUNSVWRKVGlCRA==", "service": {"name": "cert-manager-webhook", "namespace": "cert-manager", "path": "/validate"}}},
                {"name": "url.example.io", "clientConfig": {"url": "https://example.invalid/hook"}},
                {"name": "empty.example.io", "clientConfig": {"caBundle": "", "service": {"name": "other", "namespace": "cert-manager"}}}
            ]
        });
        let found = hooks(&configuration);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], Hook { name: "webhook.cert-manager.io".into(), namespace: "cert-manager".into(), service: "cert-manager-webhook".into(), ca: true });
        assert!(!found[1].ca);
        let labels = BTreeMap::from([("app.kubernetes.io/name".to_string(), "webhook".to_string()), ("app.kubernetes.io/instance".to_string(), "cert-manager".to_string())]);
        assert!(selects(&json!({"spec": {"selector": {"app.kubernetes.io/name": "webhook"}}}), &labels));
        assert!(!selects(&json!({"spec": {"selector": {"app.kubernetes.io/name": "cainjector"}}}), &labels));
        assert!(!selects(&json!({"spec": {}}), &labels));
        let slices = [json!({"endpoints": [{"addresses": ["pod"], "conditions": {"ready": true}}, {"addresses": ["pod"], "conditions": {"ready": false}}, {"addresses": ["pod"]}]})];
        assert_eq!(ready_endpoints(&slices), 2);
        assert_eq!(ready_endpoints(&[json!({"endpoints": null})]), 0);
    }

    #[test]
    fn jobs_report_their_outcome() {
        let job = |conditions: Value| serde_json::from_value::<Job>(json!({"metadata": {"name": "disk-health-29431245"}, "spec": {"template": {}}, "status": {"conditions": conditions}})).unwrap();
        assert_eq!(job_state(&job(json!([{"type": "SuccessCriteriaMet", "status": "True"}, {"type": "Complete", "status": "True"}]))), JobState::Succeeded);
        assert_eq!(
            job_state(&job(json!([{"type": "FailureTarget", "status": "True", "reason": "BackoffLimitExceeded", "message": "Job has reached the specified backoff limit"}]))),
            JobState::Failed("BackoffLimitExceeded: Job has reached the specified backoff limit".into())
        );
        assert_eq!(job_state(&job(json!([]))), JobState::Running);
    }

    fn template(image: &str) -> Value {
        json!({"containers": [{"name": "app", "image": image, "securityContext": {"runAsUser": 977}}], "securityContext": {}, "volumes": [{"name": "tmp", "emptyDir": {}}]})
    }

    fn changes(before: &Value, now: &Value, own: &[&str]) -> Vec<String> {
        let none = BTreeMap::new();
        others(&prints(before, &none, &none), &prints(now, &none, &none), &own.iter().copied().collect())
    }

    #[test]
    fn changes_next_to_the_own_fields_are_told_apart() {
        let before = template("searxng:1");
        assert!(changes(&before, &before, &[]).is_empty());
        let mut hardened = before.clone();
        hardened["containers"][0]["securityContext"]["runAsGroup"] = json!(977);
        hardened["securityContext"] = json!({"seccompProfile": {"type": "RuntimeDefault"}});
        let own = ["/containers/app/securityContext/runAsGroup", "/securityContext/seccompProfile/type"];
        assert!(changes(&before, &hardened, &own).is_empty());
        assert_eq!(changes(&before, &hardened, &own[..1]), ["/securityContext/seccompProfile/type"]);
        let mut bumped = hardened.clone();
        bumped["containers"][0]["image"] = json!("searxng:2");
        assert_eq!(changes(&before, &bumped, &own), ["/containers/app/image"]);
        assert!(image_path("/containers/app/image") && image_path("/initContainers/init/image") && !image_path("/containers/app/imagePullPolicy"));
        let mut sidecar = hardened.clone();
        sidecar["containers"].as_array_mut().unwrap().push(json!({"name": "exporter", "image": "exporter:1"}));
        assert_eq!(changes(&before, &sidecar, &own), ["/containers/exporter/image", "/containers/exporter/name"]);
        assert_eq!(changes(&sidecar, &before, &own), ["/containers/exporter/image", "/containers/exporter/name"]);
    }

    #[test]
    fn defaults_the_server_adds_to_an_own_object_belong_to_the_change() {
        let before = template("searxng:1");
        let mut probed = before.clone();
        probed["containers"][0]["livenessProbe"] = json!({"httpGet": {"path": "/healthz", "port": 8080, "scheme": "HTTP"}, "periodSeconds": 10, "timeoutSeconds": 1});
        let own = ["/containers/app/livenessProbe/httpGet/path", "/containers/app/livenessProbe/httpGet/port"];
        assert!(changes(&before, &probed, &own).is_empty());
        assert!(changes(&probed, &before, &own).is_empty());
        assert_eq!(changes(&before, &probed, &[]).len(), 5);
    }

    #[test]
    fn leaves_are_stored_as_prints_without_their_values() {
        let labels = BTreeMap::from([("app.kubernetes.io/version".to_string(), "1.2.3".to_string())]);
        let annotations = BTreeMap::from([("checksum/config".to_string(), "abc=def".to_string()), ("kubectl.kubernetes.io/restartedAt".to_string(), "2026-12-14T10:00:00Z".to_string())]);
        let stored = prints(&json!({"containers": [{"name": "app", "env": [{"name": "PASSWORD", "value": "hunter2"}]}]}), &labels, &annotations);
        let paths: Vec<&str> = stored.iter().filter_map(|entry| entry.rsplit_once('=')).map(|(path, _)| path).collect();
        assert_eq!(
            paths,
            [
                "/containers/app/env/PASSWORD/name",
                "/containers/app/env/PASSWORD/value",
                "/containers/app/name",
                "/metadata/annotations/checksum~1config",
                "/metadata/labels/app.kubernetes.io~1version"
            ]
        );
        assert!(stored.iter().all(|entry| entry.rsplit_once('=').is_some_and(|(_, print)| print.len() == PRINT_LENGTH)), "{stored:?}");
        assert!(!stored.join(" ").contains("hunter2") && !stored.join(" ").contains("1.2.3"));
        let long: Vec<Value> = (0..=LEAF_LIMIT).map(|index| json!({"name": format!("V{index}")})).collect();
        assert!(prints(&json!({"containers": [{"name": "app", "env": long}]}), &labels, &annotations).is_empty());
    }

    #[test]
    fn changed_fields_follow_containers_by_name() {
        let control = json!({"containers": [{"name": "app", "image": "searxng:1", "securityContext": {"runAsUser": 977, "capabilities": {"add": ["CHOWN"]}}}], "volumes": [{"name": "tmp", "emptyDir": {}}]});
        let candidate = json!({
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "app", "image": "searxng:1", "securityContext": {"runAsUser": 977, "runAsGroup": 977, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"memory": "512Mi", "cpu": "0.5"}}}],
            "volumes": [{"name": "tmp", "emptyDir": {}}]
        });
        let fields = changed_fields("Deployment selfhosted/searxng", &control, &candidate);
        let paths: Vec<(&str, &str)> = fields.iter().map(|field| (field.path.as_str(), field.value.as_deref().unwrap_or_default())).collect();
        assert_eq!(
            paths,
            [
                ("/containers/app/resources/limits/cpu", "\"0.5\""),
                ("/containers/app/resources/limits/memory", "\"512Mi\""),
                ("/containers/app/securityContext/capabilities/drop", "[\"ALL\"]"),
                ("/containers/app/securityContext/runAsGroup", "977"),
                ("/securityContext/seccompProfile/type", "\"RuntimeDefault\""),
                ("/containers/app/securityContext/capabilities/add", "null"),
            ]
        );
        let live = json!({
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "app", "image": "searxng:1", "imagePullPolicy": "IfNotPresent", "securityContext": {"runAsUser": 977, "runAsGroup": 977, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"memory": "512Mi", "cpu": "500m"}}}],
            "volumes": [{"name": "tmp", "emptyDir": {}}]
        });
        let all: Vec<&ExpectedField> = fields.iter().collect();
        assert!(missing(&live, &all).is_empty(), "{:?}", missing(&live, &all));
        assert_eq!(
            missing(&control, &all),
            [
                "/containers/app/resources/limits/cpu is not set, expected \"0.5\"",
                "/containers/app/resources/limits/memory is not set, expected \"512Mi\"",
                "/containers/app/securityContext/capabilities/drop is not set, expected [\"ALL\"]",
                "/containers/app/securityContext/runAsGroup is not set, expected 977",
                "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"",
                "/containers/app/securityContext/capabilities/add is still [\"CHOWN\"]",
            ]
        );
        assert!(changed_fields("x", &control, &control).is_empty());
    }

    #[test]
    fn values_the_api_server_leaves_out_count_as_unset() {
        let control = json!({"hostNetwork": true, "containers": [{"name": "app", "securityContext": {"capabilities": {"add": ["CHOWN"]}}, "volumeMounts": [{"name": "data", "mountPath": "/data", "readOnly": true}]}]});
        let candidate = json!({
            "hostNetwork": false,
            "hostPID": false,
            "nodeSelector": {},
            "containers": [{
                "name": "app",
                "command": [],
                "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"add": []}},
                "volumeMounts": [{"name": "data", "mountPath": "/data", "readOnly": false}]
            }]
        });
        let fields = changed_fields("Deployment store/shop", &control, &candidate);
        let values: Vec<(&str, Option<&str>)> = fields.iter().map(|field| (field.path.as_str(), field.value.as_deref())).collect();
        assert_eq!(
            values,
            [
                ("/containers/app/command", None),
                ("/containers/app/securityContext/allowPrivilegeEscalation", Some("false")),
                ("/containers/app/securityContext/capabilities/add", Some("[]")),
                ("/containers/app/volumeMounts/data/readOnly", Some("false")),
                ("/hostNetwork", Some("false")),
                ("/hostPID", None),
                ("/nodeSelector", None),
            ]
        );
        let all: Vec<&ExpectedField> = fields.iter().collect();
        assert_eq!(
            missing(&control, &all),
            [
                "/containers/app/securityContext/allowPrivilegeEscalation is not set, expected false",
                "/containers/app/securityContext/capabilities/add is [\"CHOWN\"], expected []",
                "/containers/app/volumeMounts/data/readOnly is true, expected false",
                "/hostNetwork is true, expected false",
            ]
        );
        let live = json!({"containers": [{"name": "app", "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {}}, "volumeMounts": [{"name": "data", "mountPath": "/data"}]}]});
        assert!(missing(&live, &all).is_empty(), "{:?}", missing(&live, &all));
        let removed = changed_fields("Deployment store/shop", &json!({"nodeSelector": {"disk": "ssd"}, "tolerations": [{"key": "a"}]}), &json!({}));
        assert!(missing(&json!({"nodeSelector": {}, "tolerations": []}), &removed.iter().collect::<Vec<_>>()).is_empty());
        assert!(unset("/hostPort", Some(&json!(0))) && unset("/workingDir", Some(&json!(""))) && unset("/x", Some(&Value::Null)) && unset("/x", None));
        assert!(!unset("/runAsUser", Some(&json!(0))) && !unset("/hostPort", Some(&json!(80))) && !unset("/tty", Some(&json!(true))) && !unset("/privileged", Some(&json!(false))));
    }

    #[test]
    fn quantities_compare_by_value() {
        assert!(same(&json!("0.5"), Some(&json!("500m"))));
        assert!(same(&json!("1Gi"), Some(&json!("1024Mi"))));
        assert!(same(&json!(1000), Some(&json!(1000))));
        assert!(!same(&json!("1Gi"), Some(&json!("1G"))));
        assert!(!same(&json!("RuntimeDefault"), Some(&json!("Unconfined"))));
        assert!(same(&json!(["NET_RAW", "ALL"]), Some(&json!(["ALL", "NET_RAW"]))));
        assert!(!same(&json!(["ALL"]), Some(&json!(["ALL", "NET_RAW"]))));
        assert!(same(&Value::Null, None));
    }

    #[test]
    fn cron_schedules_give_the_next_run() {
        let start = at("2026-12-14T00:47:30Z");
        let until = at("2026-12-14T03:00:00Z");
        let next = |schedule: &str| Cron::parse(schedule).and_then(|cron| cron.next(start, until));
        assert_eq!(next("*/5 * * * *"), Some(at("2026-12-14T00:50:00Z")));
        assert_eq!(next("15 * * * *"), Some(at("2026-12-14T01:15:00Z")));
        assert_eq!(next("@hourly"), Some(at("2026-12-14T01:00:00Z")));
        assert_eq!(next("0 2-23 * * *"), Some(at("2026-12-14T02:00:00Z")));
        assert_eq!(next("30 3,15 * * *"), None);
        assert_eq!(next("0 1 * * 1-6"), Some(at("2026-12-14T01:00:00Z")));
        assert_eq!(next("0 1 * * SUN"), None);
        assert_eq!(next("CRON_TZ=Europe/Warsaw 0 1 * * MON"), Some(at("2026-12-14T01:00:00Z")));
        assert_eq!(next("0 1 15 * MON"), Some(at("2026-12-14T01:00:00Z")));
        assert_eq!(next("0 1 15 * *"), None);
        assert!(Cron::parse("61 * * * *").is_none() && Cron::parse("* * *").is_none() && Cron::parse("*/0 * * * *").is_none());
    }
}
