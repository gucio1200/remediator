use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use k8s_openapi::api::core::v1::{Container, PodSpec, Probe};

use crate::api::ProbeKind;
use crate::tools::events::Seen;
use crate::tools::text::clean;

pub const KINDS: [ProbeKind; 3] = [ProbeKind::Startup, ProbeKind::Readiness, ProbeKind::Liveness];
pub const REPEATED: i32 = 3;

const UNHEALTHY: &str = "Unhealthy";
const FAILED: &str = " probe failed: ";
const TIMEOUTS: [&str; 3] = ["deadline exceeded", "timed out", "timeout"];
const MESSAGE_LIMIT: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub struct FailedProbe {
    pub pod: String,
    pub container: String,
    pub probe: ProbeKind,
    pub count: i32,
    pub message: String,
    pub last: Option<DateTime<Utc>>,
}

impl FailedProbe {
    pub fn of(&self, owner: &str) -> String {
        format!("{owner}/{}/{}", self.container, self.probe)
    }
}

pub fn of(container: &Container, kind: ProbeKind) -> Option<&Probe> {
    match kind {
        ProbeKind::Startup => container.startup_probe.as_ref(),
        ProbeKind::Readiness => container.readiness_probe.as_ref(),
        ProbeKind::Liveness => container.liveness_probe.as_ref(),
    }
}

pub fn declared(pod: &PodSpec) -> bool {
    let mut containers = pod.init_containers.iter().flatten().chain(&pod.containers);
    containers.any(|container| KINDS.iter().any(|kind| of(container, *kind).is_some()))
}

pub fn failed(events: &[Seen]) -> Vec<FailedProbe> {
    let mut found: BTreeMap<(&str, &str, ProbeKind), FailedProbe> = BTreeMap::new();
    for event in events.iter().filter(|event| event.reason == UNHEALTHY) {
        let Some((probe, message)) = read(&event.note) else {
            continue;
        };
        let new = || FailedProbe { pod: event.uid.clone(), container: event.container.clone(), probe, count: 0, message: String::new(), last: None };
        let known = found.entry((&event.uid, &event.container, probe)).or_insert_with(new);
        known.count = known.count.saturating_add(event.count);
        if event.at >= known.last {
            known.last = event.at;
            known.message = clean(&message.split_whitespace().collect::<Vec<_>>().join(" "), MESSAGE_LIMIT);
        }
    }
    found.into_values().collect()
}

pub fn kind(note: &str) -> Option<ProbeKind> {
    read(note).map(|(probe, _)| probe)
}

fn read(note: &str) -> Option<(ProbeKind, &str)> {
    let (head, message) = note.split_once(FAILED)?;
    let probe = match head.rsplit(' ').next()? {
        "Startup" => ProbeKind::Startup,
        "Readiness" => ProbeKind::Readiness,
        "Liveness" => ProbeKind::Liveness,
        _ => return None,
    };
    Some((probe, message))
}

pub fn timed_out(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    TIMEOUTS.iter().any(|marker| message.contains(marker))
}

#[cfg(test)]
pub mod tests {
    use k8s_openapi::api::events::v1::Event;
    use serde_json::{Value, json};

    use super::*;
    use crate::tools::events::seen;

    pub fn unhealthy(pod: &str, container: &str, note: &str, count: i32, last: &str) -> Value {
        json!({
            "metadata": {"name": format!("{pod}.{container}.{}", note.len()), "namespace": "store"},
            "regarding": {"kind": "Pod", "name": pod, "uid": format!("uid-{pod}"), "fieldPath": format!("spec.containers{{{container}}}")},
            "type": "Warning",
            "reason": UNHEALTHY,
            "note": note,
            "deprecatedCount": count,
            "deprecatedLastTimestamp": last
        })
    }

    fn read_all(events: &[Value]) -> Vec<FailedProbe> {
        let events: Vec<Seen> = events.iter().filter_map(|event| seen(&serde_json::from_value::<Event>(event.clone()).unwrap())).collect();
        failed(&events)
    }

    #[test]
    fn failures_are_added_up_per_probe_and_tell_the_latest_message() {
        let events = [
            unhealthy("web-1", "app", "Liveness probe failed: dial tcp 10.0.0.7:80: connect: connection refused", 4, "2026-12-14T10:00:05Z"),
            unhealthy("web-1", "app", "Liveness probe failed: HTTP probe failed with statuscode: 500", 2, "2026-12-14T10:01:05Z"),
            unhealthy("web-1", "app", "(combined from similar events): Readiness probe failed: \n  no   answer\npassword=hunter2hunter2", 1, "2026-12-14T10:00:01Z"),
            unhealthy("web-1", "proxy", "Startup probe failed: not yet", 1, "2026-12-14T10:00:01Z"),
            unhealthy("web-2", "app", "Liveness probe failed: not yet", 1, "2026-12-14T10:00:01Z"),
            unhealthy("web-1", "app", "Liveness probe errored and resulted in unknown state: rpc error", 9, "2026-12-14T10:02:00Z"),
        ];
        let found = read_all(&events);
        let short: Vec<(&str, &str, ProbeKind, i32, &str)> = found.iter().map(|probe| (probe.pod.as_str(), probe.container.as_str(), probe.probe, probe.count, probe.message.as_str())).collect();
        let expected = [
            ("uid-web-1", "app", ProbeKind::Readiness, 1, "no answer password=[redacted]"),
            ("uid-web-1", "app", ProbeKind::Liveness, 6, "HTTP probe failed with statuscode: 500"),
            ("uid-web-1", "proxy", ProbeKind::Startup, 1, "not yet"),
            ("uid-web-2", "app", ProbeKind::Liveness, 1, "not yet"),
        ];
        assert_eq!(short, expected);
        assert_eq!(found[1].last.map(|at| at.to_rfc3339()), Some("2026-12-14T10:01:05+00:00".to_string()));
    }

    #[test]
    fn only_an_answer_that_never_came_is_a_timeout() {
        let late = [
            "Get \"http://<pod>:80/healthz\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
            "Get \"http://<pod>:80/healthz\": net/http: request canceled (Client.Timeout exceeded while awaiting headers)",
            "dial tcp <pod>:80: i/o timeout",
            "command timed out: \"pg_isready\" timed out after 1s",
        ];
        assert!(late.iter().all(|message| timed_out(message)));
        let clear = ["dial tcp <pod>:80: connect: connection refused", "HTTP probe failed with statuscode: 503", "not ready"];
        assert!(!clear.iter().any(|message| timed_out(message)));
    }
}
