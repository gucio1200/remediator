use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::events::v1::Event;
use regex::Regex;
use serde_json::Value;

use crate::api::ExpectedField;
use crate::flow;
use crate::tools::trial;

pub const STARTUP_GRACE: TimeDelta = TimeDelta::seconds(120);
pub const FIELD_LIMIT: usize = 40;
const UNSCHEDULED: &str = "FailedScheduling";
const FAILURE_REASONS: [&str; 8] = ["BackOff", "CrashLoopBackOff", "Failed", "FailedMount", "OOMKilling", "Unhealthy", "FailedCreate", UNSCHEDULED];
const TRANSIENT_NOTES: [&str; 2] = ["waiting for ephemeral volume controller", "unbound immediate persistentvolumeclaims"];
const UNHEALTHY_REPEATS: i32 = 3;
const NOTE_LIMIT: usize = 160;
const QUANTITY_SUFFIXES: [(&str, f64); 13] = [
    ("Ki", 1024.0),
    ("Mi", 1_048_576.0),
    ("Gi", 1_073_741_824.0),
    ("Ti", 1_099_511_627_776.0),
    ("Pi", 1_125_899_906_842_624.0),
    ("Ei", 1_152_921_504_606_846_976.0),
    ("m", 0.001),
    ("k", 1e3),
    ("M", 1e6),
    ("G", 1e9),
    ("T", 1e12),
    ("P", 1e15),
    ("E", 1e18),
];

static VOLATILE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [r"(?i)\b0x[0-9a-f]+\b", r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", r"(?i)\b[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]*\b"]
        .into_iter()
        .filter_map(|pattern| Regex::new(pattern).ok())
        .collect()
});

static NUMBER: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?").ok());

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

fn transient(event: &Seen) -> bool {
    let note = event.note.to_ascii_lowercase();
    TRANSIENT_NOTES.iter().any(|marker| note.contains(marker))
}

fn describe(event: &Seen) -> String {
    let repeated = if event.count > 1 { format!(" (x{})", event.count) } else { String::new() };
    flow::text(&format!("{} on {} {}{repeated}: {}", event.reason, event.kind, event.name, event.note.split_whitespace().collect::<Vec<_>>().join(" ")), NOTE_LIMIT)
}

pub fn failures(events: &[Seen], pods: &BTreeMap<String, Option<DateTime<Utc>>>, objects: &BTreeSet<(String, String)>, since: Option<DateTime<Utc>>) -> Vec<String> {
    let mut found = Vec::new();
    let mut keys = BTreeSet::new();
    for event in events.iter().filter(|event| FAILURE_REASONS.contains(&event.reason.as_str()) && !transient(event)) {
        let counted = if event.kind == "Pod" && pods.contains_key(&event.name) {
            let from = pods.get(&event.name).copied().flatten();
            let settled = match (from, event.at) {
                (Some(from), Some(at)) => at >= from,
                _ => true,
            };
            settled && (event.reason != "Unhealthy" || event.count >= UNHEALTHY_REPEATS)
        } else {
            objects.contains(&(event.kind.clone(), event.name.clone())) && matches!((since, event.at), (Some(since), Some(at)) if at >= since)
        };
        if counted && keys.insert((event.kind.clone(), event.name.clone(), event.reason.clone())) {
            found.push(describe(event));
        }
    }
    found
}

pub fn unscheduled(line: &str) -> bool {
    line.strip_prefix(UNSCHEDULED).is_some_and(|rest| rest.starts_with(" on "))
}

pub fn webhook_failures(events: &[Seen], webhook: &str, since: DateTime<Utc>) -> Vec<String> {
    let marker = format!("failed calling webhook \"{webhook}\"");
    events.iter().filter(|event| event.note.contains(&marker) && event.at.is_some_and(|at| at >= since)).map(describe).take(3).collect()
}

fn normalized(line: &str) -> String {
    let mut text = line.to_string();
    for pattern in VOLATILE.iter() {
        text = pattern.replace_all(&text, "#").into_owned();
    }
    trial::signature(&text)
}

pub fn signatures(lines: &[String]) -> Vec<String> {
    let known: BTreeSet<String> = lines.iter().map(|line| flow::fingerprint(&normalized(line))).collect();
    known.into_iter().collect()
}

pub fn fresh<'a>(known: &[String], lines: &'a [String]) -> Vec<&'a String> {
    let mut seen = BTreeSet::new();
    lines
        .iter()
        .filter(|line| {
            let id = flow::fingerprint(&normalized(line));
            !known.contains(&id) && seen.insert(id)
        })
        .collect()
}

pub fn ready_state(object: &Value, kind: &str) -> Option<(String, bool, String)> {
    let name = object.pointer("/metadata/name")?.as_str()?;
    let namespace = object.pointer("/metadata/namespace").and_then(Value::as_str).unwrap_or_default();
    let ready = object.pointer("/status/conditions")?.as_array()?.iter().find(|condition| condition.get("type").and_then(Value::as_str) == Some("Ready"))?;
    let status = ready.get("status").and_then(Value::as_str)?;
    let field = |key: &str| ready.get(key).and_then(Value::as_str).unwrap_or_default();
    let message = flow::text(&format!("{}: {}", field("reason"), field("message")), NOTE_LIMIT);
    let label = if namespace.is_empty() { format!("{kind} {name}") } else { format!("{kind} {namespace}/{name}") };
    match status {
        "True" => Some((label, true, message)),
        "False" => Some((label, false, message)),
        _ => None,
    }
}

pub fn broken(ready_before: &[String], now: &[(String, bool, String)]) -> Vec<String> {
    now.iter().filter(|(label, ready, _)| !ready && ready_before.contains(label)).map(|(label, _, message)| format!("{label} is no longer ready: {message}")).collect()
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
    let field = |path: &String, value: &Value| ExpectedField { workload: workload.to_string(), path: path.clone(), value: value.to_string() };
    let mut fields: Vec<ExpectedField> = after.iter().filter(|(path, value)| before.get(*path) != Some(*value)).map(|(path, value)| field(path, value)).collect();
    fields.extend(before.keys().filter(|path| !after.contains_key(*path)).map(|path| field(path, &Value::Null)));
    fields
}

pub fn missing(spec: &Value, fields: &[&ExpectedField]) -> Vec<String> {
    let found = leaves(spec);
    fields
        .iter()
        .filter_map(|field| {
            let expected: Value = serde_json::from_str(&field.value).unwrap_or(Value::Null);
            let actual = found.get(&field.path);
            if same(&expected, actual) {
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
        Value::String(text) => {
            let text = text.trim();
            let digits = NUMBER.as_ref()?.find(text)?;
            let base: f64 = digits.as_str().parse().ok()?;
            let suffix = &text[digits.end()..];
            if suffix.is_empty() {
                return Some(base);
            }
            QUANTITY_SUFFIXES.iter().find(|(name, _)| *name == suffix).map(|(_, factor)| base * factor)
        }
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
    fn startup_noise_is_ignored_and_real_failures_are_named() {
        let pod = "sabnzbd-5d7bbdc85-zcsz2";
        let refused = "Readiness probe failed: Get \"http://pod:8080/api?mode=version\": dial tcp pod:8080: connect: connection refused";
        let normal: Event = serde_json::from_value(json!({"metadata": {"name": "normal"}, "type": "Normal", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})).unwrap();
        assert!(seen(&normal).is_none());
        let events = [
            event(kubelet(pod, "Unhealthy", refused, 2, "2026-12-13T23:56:38Z")),
            event(scheduler(pod, "0/8 nodes are available: waiting for ephemeral volume controller to create the persistentvolumeclaim \"sabnzbd-5d7bbdc85-zcsz2-ephemeral\". not found")),
            event(scheduler(pod, "0/8 nodes are available: pod has unbound immediate PersistentVolumeClaims. not found")),
            event(json!({"metadata": {"name": "n"}, "type": "Warning", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})),
        ];
        let pods = BTreeMap::from([(pod.to_string(), Some(at("2026-12-13T23:56:20Z") + STARTUP_GRACE))]);
        assert!(failures(&events, &pods, &BTreeSet::new(), None).is_empty());
        let late = event(kubelet(pod, "Unhealthy", refused, 5, "2026-12-14T00:05:00Z"));
        let backoff = event(kubelet(pod, "BackOff", "Back-off restarting failed container app in pod sabnzbd", 4, "2026-12-14T00:04:00Z"));
        let found = failures(&[late, backoff.clone(), backoff], &pods, &BTreeSet::new(), None);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("Unhealthy on Pod sabnzbd-5d7bbdc85-zcsz2 (x5): Readiness probe failed"), "{found:?}");
        assert!(found[1].starts_with("BackOff on Pod sabnzbd-5d7bbdc85-zcsz2 (x4)"), "{found:?}");
        let other = BTreeMap::from([("radarr-1".to_string(), None)]);
        assert!(failures(&[event(kubelet(pod, "BackOff", "x", 1, "2026-12-14T00:04:00Z"))], &other, &BTreeSet::new(), None).is_empty());
    }

    #[test]
    fn workload_events_count_only_after_the_change() {
        let created = json!({
            "metadata": {"name": "rs.1"},
            "type": "Warning",
            "reason": "FailedCreate",
            "note": "Error creating: pods \"searxng-6f\" is forbidden: violates PodSecurity",
            "regarding": {"kind": "ReplicaSet", "name": "searxng-6f"},
            "deprecatedLastTimestamp": "2026-12-13T22:51:00Z"
        });
        let objects = BTreeSet::from([("ReplicaSet".to_string(), "searxng-6f".to_string())]);
        assert_eq!(failures(&[event(created.clone())], &BTreeMap::new(), &objects, Some(at("2026-12-13T22:50:00Z"))).len(), 1);
        assert!(failures(&[event(created.clone())], &BTreeMap::new(), &objects, Some(at("2026-12-13T22:52:00Z"))).is_empty());
        assert!(failures(&[event(created)], &BTreeMap::new(), &objects, None).is_empty());
    }

    #[test]
    fn webhook_failures_name_the_webhook() {
        let failed = event(json!({
            "metadata": {"name": "cert.1"},
            "type": "Warning",
            "reason": "FailedCreate",
            "note": "Internal error occurred: failed calling webhook \"webhook.cert-manager.io\": failed to call webhook: no endpoints available for service \"cert-manager-webhook\"",
            "regarding": {"kind": "CertificateRequest", "name": "web-1"},
            "eventTime": "2026-12-14T10:05:00.000000Z"
        }));
        assert_eq!(webhook_failures(std::slice::from_ref(&failed), "webhook.cert-manager.io", at("2026-12-14T10:00:00Z")).len(), 1);
        assert!(webhook_failures(std::slice::from_ref(&failed), "webhook.cert-manager.io", at("2026-12-14T10:06:00Z")).is_empty());
        assert!(webhook_failures(&[failed], "validate.kyverno.svc", at("2026-12-14T10:00:00Z")).is_empty());
    }

    #[test]
    fn permission_lines_compare_by_shape() {
        let baseline = vec![
            "{\"level\":\"warn\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-1678437981: read-only file system\"}".to_string(),
            "[aist#0:0/wmav2 @ 0x564846029d40] [dec:wmav2 @ 0x564846039980] Error submitting packet to decoder: Operation not permitted".to_string(),
        ];
        let known = signatures(&baseline);
        assert_eq!(known.len(), 2);
        let later = vec![
            "{\"level\":\"warn\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-2984411: read-only file system\"}".to_string(),
            "[aist#0:0/wmav2 @ 0x7f1c2a0b9e40] [dec:wmav2 @ 0x7f1c2a0ba980] Error submitting packet to decoder: Operation not permitted".to_string(),
            "mkdir /config/cache: permission denied".to_string(),
            "mkdir /config/cache: permission denied".to_string(),
        ];
        assert_eq!(fresh(&known, &later), [&later[2]]);
        assert!(fresh(&signatures(&later), &later).is_empty());
    }

    #[test]
    fn dependents_that_were_ready_and_are_not_any_more_break() {
        let certificate = |ready: &str| {
            json!({
                "metadata": {"name": "webhook-tls", "namespace": "cert-manager"},
                "status": {"conditions": [{"type": "Ready", "status": ready, "reason": "Issuing", "message": "Issuing certificate as Secret does not exist"}]}
            })
        };
        let before = ready_state(&certificate("True"), "Certificate").unwrap();
        assert_eq!(before.0, "Certificate cert-manager/webhook-tls");
        assert!(before.1);
        let after = ready_state(&certificate("False"), "Certificate").unwrap();
        assert_eq!(broken(std::slice::from_ref(&before.0), std::slice::from_ref(&after)), ["Certificate cert-manager/webhook-tls is no longer ready: Issuing: Issuing certificate as Secret does not exist"]);
        assert!(broken(&[], &[after]).is_empty());
        assert!(ready_state(&certificate("Unknown"), "Certificate").is_none());
        assert!(ready_state(&json!({"metadata": {"name": "x"}}), "Issuer").is_none());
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

    #[test]
    fn changed_fields_follow_containers_by_name() {
        let control = json!({"containers": [{"name": "app", "image": "searxng:1", "securityContext": {"runAsUser": 977, "capabilities": {"add": ["CHOWN"]}}}], "volumes": [{"name": "tmp", "emptyDir": {}}]});
        let candidate = json!({
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "app", "image": "searxng:1", "securityContext": {"runAsUser": 977, "runAsGroup": 977, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"memory": "512Mi", "cpu": "0.5"}}}],
            "volumes": [{"name": "tmp", "emptyDir": {}}]
        });
        let fields = changed_fields("Deployment selfhosted/searxng", &control, &candidate);
        let paths: Vec<(&str, &str)> = fields.iter().map(|field| (field.path.as_str(), field.value.as_str())).collect();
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
