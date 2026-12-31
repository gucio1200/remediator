use std::sync::LazyLock;

use k8s_openapi::api::core::v1::{ContainerState, ContainerStatus, Pod, Probe};
use kube::ResourceExt;
use regex::Regex;

use super::errors::{POD, anonymous};
use super::observe::Known;
use super::pod::containers;
use super::status::{ready_since, seconds, statuses};
use super::helps;
use crate::api::{ProbeKind, TrialPod, TrialProbe};
use crate::tools::probes::{FailedProbe, KINDS, of, timed_out};

const PERIOD_SECONDS: i32 = 10;
const TIMEOUT_SECONDS: i32 = 1;
const FAILURE_THRESHOLD: i32 = 3;
const GRACE_SECONDS: i64 = 30;
const MARGIN_SECONDS: i64 = 5;
const TOLD_FAILURES: i32 = 15;

static HIDDEN: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [(r"^command .*timed out.*$", "command timed out"), (r#"(https?://[^\s"?]*)\?[^\s"]*"#, "$1"), (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<address>")]
        .into_iter()
        .filter_map(|(pattern, shown)| Some((Regex::new(pattern).ok()?, shown)))
        .collect()
});

fn threshold(probe: &Probe) -> i32 {
    probe.failure_threshold.unwrap_or(FAILURE_THRESHOLD)
}

fn timeout(probe: &Probe) -> i64 {
    i64::from(probe.timeout_seconds.unwrap_or(TIMEOUT_SECONDS))
}

fn pace(probe: &Probe) -> i64 {
    i64::from(probe.period_seconds.unwrap_or(PERIOD_SECONDS)).max(timeout(probe))
}

fn grace(pod: &Pod, probe: &Probe) -> i64 {
    probe.termination_grace_period_seconds.or_else(|| pod.spec.as_ref()?.termination_grace_period_seconds).unwrap_or(GRACE_SECONDS)
}

pub fn due(pod: &Pod, status: &ContainerStatus) -> Option<i64> {
    let started = status.state.as_ref()?.running.as_ref()?.started_at.as_ref().map(seconds)?;
    let container = containers(pod.spec.as_ref()?).find(|container| container.name == status.name)?;
    let probe = container.liveness_probe.as_ref()?;
    let after_startup = ready_since(pod).filter(|_| container.startup_probe.is_some());
    let begun = (started + i64::from(probe.initial_delay_seconds.unwrap_or(0))).max(after_startup.unwrap_or(started));
    Some(begun + i64::from(threshold(probe)) * pace(probe) + timeout(probe) + grace(pod, probe) + MARGIN_SECONDS)
}

pub fn checks(pod: &Pod, known: &Known, now: i64) -> Vec<TrialProbe> {
    let mut checks = Vec::new();
    for container in pod.spec.iter().flat_map(containers).filter(|container| !helps(&container.name)) {
        let Some(status) = statuses(pod).find(|status| status.name == container.name) else {
            continue;
        };
        for kind in KINDS {
            let added = kind == ProbeKind::Readiness && known.ports.iter().any(|port| port.container == container.name);
            let Some(probe) = of(container, kind).filter(|_| !added) else {
                continue;
            };
            let failure = known.failed.iter().find(|failure| failure.container == container.name && failure.probe == kind);
            let stopped = kind != ProbeKind::Readiness && failure.is_some_and(|failure| stopped(pod, probe, status, failure));
            let problem = failure.filter(|_| stopped || blocked(kind, status)).map(|failure| shown(pod, &failure.message));
            if problem.is_some() || tested(pod, status, kind, now) {
                checks.push(TrialProbe { container: container.name.clone(), probe: kind, problem, stopped });
            }
        }
    }
    checks
}

fn running(status: &ContainerStatus) -> bool {
    status.state.as_ref().is_some_and(|state| state.running.is_some())
}

fn tested(pod: &Pod, status: &ContainerStatus, kind: ProbeKind, now: i64) -> bool {
    let starting = status.started == Some(false);
    let begun = match kind {
        ProbeKind::Startup => true,
        ProbeKind::Readiness => !starting,
        ProbeKind::Liveness => !starting && due(pod, status).is_none_or(|due| now >= due),
    };
    running(status) && begun
}

fn stopped(pod: &Pod, probe: &Probe, status: &ContainerStatus, failure: &FailedProbe) -> bool {
    let end = |state: Option<&ContainerState>| state?.terminated.as_ref()?.finished_at.as_ref().map(seconds);
    let over = end(status.state.as_ref());
    let Some((ended, last)) = over.or_else(|| end(status.last_state.as_ref())).zip(failure.last) else {
        return false;
    };
    let since = ended - last.timestamp();
    let untold = i64::from(threshold(probe) - failure.count).max(0);
    let latest = untold * pace(probe) + grace(pod, probe) + MARGIN_SECONDS;
    let fails_again = untold == 0 && over.is_none();
    (untold == 0 || failure.count >= TOLD_FAILURES) && since <= latest && (fails_again || since >= (untold - 1).max(0) * pace(probe))
}

pub fn late(pod: Option<&Pod>, seen: &TrialPod) -> bool {
    let own: Vec<&ContainerStatus> = pod.into_iter().flat_map(statuses).filter(|status| !helps(&status.name)).collect();
    let late = |status: &ContainerStatus| seen.probes.iter().any(|check| check.container == status.name && check.stopped && check.problem.as_deref().is_some_and(timed_out));
    let failed = |status: &ContainerStatus| [&status.state, &status.last_state].into_iter().flatten().filter_map(|state| state.terminated.as_ref()).any(|end| end.exit_code != 0);
    own.iter().any(|status| late(status)) && own.iter().all(|status| late(status) || !failed(status))
}

fn blocked(kind: ProbeKind, status: &ContainerStatus) -> bool {
    let wanted = if status.started == Some(false) { ProbeKind::Startup } else { ProbeKind::Readiness };
    running(status) && !status.ready && kind == wanted
}

fn shown(pod: &Pod, message: &str) -> String {
    let addresses = pod.status.iter().flat_map(|status| status.pod_ip.iter().chain(status.pod_ips.iter().flatten().map(|address| &address.ip)));
    let named = addresses.filter(|address| !address.is_empty()).fold(message.to_string(), |text, address| text.replace(address.as_str(), POD));
    let hidden = HIDDEN.iter().fold(named, |text, (pattern, shown)| pattern.replace_all(&text, *shown).into_owned());
    anonymous(&hidden, &pod.name_any())
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use serde_json::{Value, json};

    use super::*;
    use crate::api::TrialPort;

    const BEGUN: i64 = 1_797_242_400;
    const REFUSED: &str = "dial tcp 10.0.0.7:80: connect: connection refused";

    fn time(offset: i64) -> String {
        DateTime::from_timestamp(BEGUN + offset, 0).unwrap().to_rfc3339()
    }

    fn with(mut object: Value, fields: &Value) -> Value {
        object.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        object
    }

    fn web(probes: &Value, status: &Value) -> Pod {
        let known = json!({"name": "web", "image": "web", "imageID": "", "ready": true, "started": true, "restartCount": 0, "state": {"running": {"startedAt": time(5)}}});
        serde_json::from_value(json!({
            "metadata": {"name": "web-0a1b2c3d4e-control"},
            "spec": {"terminationGracePeriodSeconds": 5, "containers": [with(json!({"name": "web"}), probes)]},
            "status": {
                "podIP": "10.0.0.7",
                "podIPs": [{"ip": "10.0.0.7"}, {"ip": "fd00::7"}],
                "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": time(25)}],
                "containerStatuses": [with(known, status)]
            }
        }))
        .unwrap()
    }

    fn failed(probe: ProbeKind, count: i32, message: &str, last: i64) -> FailedProbe {
        FailedProbe { pod: "uid".into(), container: "web".into(), probe, count, message: message.into(), last: DateTime::from_timestamp(BEGUN + last, 0) }
    }

    fn seen(pod: &Pod, failed: &[FailedProbe], now: i64) -> Vec<(ProbeKind, Option<String>, bool)> {
        checks(pod, &Known { failed, ..Known::default() }, BEGUN + now).into_iter().map(|check| (check.probe, check.problem, check.stopped)).collect()
    }

    fn all() -> Value {
        json!({"startupProbe": {}, "readinessProbe": {}, "livenessProbe": {}})
    }

    #[test]
    fn a_liveness_probe_is_due_once_it_could_have_stopped_its_container() {
        let slow = json!({"livenessProbe": {"initialDelaySeconds": 20, "periodSeconds": 20, "failureThreshold": 2, "timeoutSeconds": 4}});
        let hanging = json!({"livenessProbe": {"periodSeconds": 5, "timeoutSeconds": 20, "terminationGracePeriodSeconds": 60}});
        let cases = [
            (json!({"livenessProbe": {}}), Some(46)),
            (slow, Some(79)),
            (hanging, Some(150)),
            (json!({"livenessProbe": {}, "startupProbe": {}}), Some(66)),
            (json!({"livenessProbe": {"initialDelaySeconds": 60}, "startupProbe": {}}), Some(106)),
            (json!({"readinessProbe": {}}), None),
        ];
        let due_at = |pod: &Pod| due(pod, statuses(pod).next().unwrap()).map(|due| due - BEGUN);
        for (probes, expected) in cases {
            assert_eq!(due_at(&web(&probes, &json!({}))), expected, "{probes}");
        }
        assert_eq!(due_at(&web(&all(), &json!({"state": {"terminated": {"exitCode": 1}}}))), None);
    }

    #[test]
    fn only_checks_that_had_time_to_fail_are_listed() {
        use ProbeKind::{Liveness, Readiness, Startup};
        let kinds = |pod: &Pod, now: i64| seen(pod, &[], now).into_iter().map(|(kind, ..)| kind).collect::<Vec<_>>();
        let ready = web(&all(), &json!({}));
        assert_eq!((kinds(&ready, 65), kinds(&ready, 66)), (vec![Startup, Readiness], vec![Startup, Readiness, Liveness]));
        assert_eq!(kinds(&web(&all(), &json!({"ready": false, "started": false})), 300), [Startup]);
        for state in [json!({"terminated": {"exitCode": 0}}), json!({"waiting": {"reason": "PodInitializing"}})] {
            assert!(kinds(&web(&all(), &json!({"ready": false, "started": false, "state": state})), 300).is_empty());
        }
        let ports = [TrialPort { container: "web".into(), service: "web".into(), port: 80, opened: true }];
        assert!(checks(&web(&json!({"readinessProbe": {}}), &json!({})), &Known { ports: &ports, ..Known::default() }, BEGUN + 300).is_empty());
    }

    #[test]
    fn a_probe_stopped_its_container_when_it_failed_often_enough_right_before_the_end() {
        use ProbeKind::{Liveness, Readiness, Startup};
        let ended = web(&all(), &json!({"ready": false, "started": false, "state": {"terminated": {"exitCode": 0, "finishedAt": time(100)}}}));
        let refused = Some("dial tcp <pod>:80: connect: connection refused".to_string());
        for (kind, count, last, stopped) in [(Liveness, 3, 95, true), (Startup, 7, 90, true), (Liveness, 2, 95, false), (Liveness, 3, 89, false), (Liveness, 3, 101, false), (Readiness, 9, 95, false)] {
            let expected = if stopped { vec![(kind, refused.clone(), true)] } else { Vec::new() };
            assert_eq!(seen(&ended, &[failed(kind, count, REFUSED, last)], 100), expected, "{kind} {count} {last}");
        }
        let patient = web(&json!({"livenessProbe": {"failureThreshold": 5, "terminationGracePeriodSeconds": 60}}), &json!({"state": {"terminated": {"exitCode": 137, "finishedAt": time(100)}}}));
        assert!(seen(&patient, &[failed(Liveness, 4, REFUSED, 60)], 100).is_empty());
        assert_eq!(seen(&patient, &[failed(Liveness, 5, REFUSED, 60)], 100), [(Liveness, refused, true)]);
    }

    #[test]
    fn a_probe_that_failed_too_often_for_its_events_still_stopped_its_container() {
        let probes = json!({"startupProbe": {"periodSeconds": 5, "failureThreshold": 30}});
        let over = |end: i64| json!({"terminated": {"exitCode": 137, "finishedAt": time(end)}});
        let ended = |end: i64| web(&probes, &json!({"ready": false, "started": false, "state": over(end)}));
        let restarted = |end: i64| web(&probes, &json!({"ready": false, "started": false, "restartCount": 1, "state": {"waiting": {"reason": "CrashLoopBackOff"}}, "lastState": over(end)}));
        for (count, end, stopped) in [(21, 155, true), (21, 165, true), (21, 149, false), (21, 166, false), (15, 180, true), (14, 185, false), (30, 112, true)] {
            for pod in [ended(end), restarted(end)] {
                let found = seen(&pod, &[failed(ProbeKind::Startup, count, REFUSED, 110)], 300);
                assert_eq!(found.first().is_some_and(|(_, _, stopped)| *stopped), stopped, "{count} {end}");
            }
        }
    }

    #[test]
    fn only_a_pod_whose_failed_containers_were_all_stopped_by_a_late_answer_is_late() {
        let ended = |name: &str, code: i32| json!({"name": name, "image": "web", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": code}}});
        let restarted = |name: &str, code: i32| json!({"name": name, "image": "web", "imageID": "", "ready": true, "restartCount": 1, "state": {"running": {}}, "lastState": {"terminated": {"exitCode": code}}});
        let pod = |statuses: Value| serde_json::from_value::<Pod>(json!({"status": {"containerStatuses": statuses}})).unwrap();
        let stopped = |container: &str, problem: &str| TrialProbe { container: container.into(), probe: ProbeKind::Liveness, problem: Some(problem.into()), stopped: true };
        let slow = || stopped("web", "context deadline exceeded");
        let cases = [
            (pod(json!([ended("web", 137)])), vec![slow()], true),
            (pod(json!([ended("web", 0)])), vec![slow()], true),
            (pod(json!([restarted("web", 137), ended("setup", 0)])), vec![slow()], true),
            (pod(json!([ended("web", 137), ended("proxy", 143)])), vec![slow(), stopped("proxy", "i/o timeout")], true),
            (pod(json!([ended("web", 137), ended("proxy", 1)])), vec![slow()], false),
            (pod(json!([ended("web", 137), restarted("proxy", 1)])), vec![slow()], false),
            (pod(json!([ended("web", 137)])), vec![stopped("web", "connection refused")], false),
            (pod(json!([ended("web", 137)])), vec![TrialProbe { stopped: false, ..slow() }], false),
            (pod(json!([ended("web", 137)])), Vec::new(), false),
        ];
        for (index, (pod, probes, expected)) in cases.into_iter().enumerate() {
            assert_eq!(late(Some(&pod), &TrialPod { probes, ..TrialPod::default() }), expected, "{index}");
        }
        assert!(!late(None, &TrialPod { probes: vec![slow()], ..TrialPod::default() }));
    }

    #[test]
    fn the_message_of_a_probe_shows_no_address_query_or_command() {
        let unready = web(&json!({"readinessProbe": {}}), &json!({"ready": false}));
        let cases = [
            ("Get \"http://10.0.0.7:80/health?key=abc\": read tcp 192.0.2.10:41522->10.0.0.7:80: EOF", "Get \"http://<pod>:80/health\": read tcp <address>:41522-><pod>:80: EOF"),
            ("command timed out: \"ask --user web\" timed out after 1s", "command timed out"),
            ("is it up? no", "is it up? no"),
        ];
        for (message, shown) in cases {
            assert_eq!(seen(&unready, &[failed(ProbeKind::Readiness, 9, message, 290)], 300), [(ProbeKind::Readiness, Some(shown.to_string()), false)]);
        }
    }

    #[test]
    fn a_probe_that_made_its_container_restart_is_named_while_the_container_runs_again() {
        use ProbeKind::Liveness;
        let refused = Some("dial tcp <pod>:80: connect: connection refused".to_string());
        let before = json!({"terminated": {"exitCode": 0, "finishedAt": time(100)}});
        for state in [json!({"running": {"startedAt": time(130)}}), json!({"waiting": {"reason": "CrashLoopBackOff"}})] {
            let restarted = web(&json!({"livenessProbe": {}}), &json!({"restartCount": 1, "state": state, "lastState": before}));
            for (count, last, stopped) in [(3, 95, true), (4, 140, true), (2, 95, false), (3, 89, false)] {
                let expected = if stopped { vec![(Liveness, refused.clone(), true)] } else { Vec::new() };
                assert_eq!(seen(&restarted, &[failed(Liveness, count, REFUSED, last)], 145), expected, "{state} {count} {last}");
            }
        }
    }

    #[test]
    fn the_probe_that_keeps_a_container_from_being_ready_is_named_without_its_address() {
        use ProbeKind::{Readiness, Startup};
        let failures = [failed(Startup, 2, "not yet", 20), failed(Readiness, 9, "Get \"http://[fd00::7]:80/\" of web-0a1b2c3d4e-control: EOF", 290)];
        let unready = web(&json!({"startupProbe": {}, "readinessProbe": {}}), &json!({"ready": false}));
        assert_eq!(seen(&unready, &failures, 300), [(Startup, None, false), (Readiness, Some("Get \"http://[<pod>]:80/\" of <pod>: EOF".into()), false)]);
        let starting = web(&json!({"startupProbe": {}, "readinessProbe": {}}), &json!({"ready": false, "started": false}));
        assert_eq!(seen(&starting, &failures, 300), [(Startup, Some("not yet".into()), false)]);
        assert_eq!(seen(&web(&json!({"readinessProbe": {}}), &json!({})), &failures, 300), [(Readiness, None, false)]);
    }
}
