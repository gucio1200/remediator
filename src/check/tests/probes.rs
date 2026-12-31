use super::*;
use crate::api::ProbeKind;
use crate::tools::probes::FailedProbe;
use crate::tools::probes::tests::unhealthy;

const BROKEN: &str = "HTTP probe failed with statuscode: 500";

fn probed(count: i32, last: i64) -> PodFacts {
    let failed = FailedProbe { pod: NEW_POD.into(), container: "app".into(), probe: ProbeKind::Liveness, count, message: BROKEN.into(), last: Some(minutes(last)) };
    PodFacts { probed: true, failed_probes: vec![failed], ..running_pod(NEW_POD, true) }
}

fn checked(user: i64) -> Value {
    let mut template = search_pod(user, "search:1");
    template["containers"][0]["livenessProbe"] = json!({"httpGet": {"path": "/healthz", "port": 8080}});
    template
}

fn known() -> Baseline {
    let workload = search(&checked(977));
    Baseline {
        templates: vec![format!("{SEARCH}={}", fingerprint(&workload.pod.to_string()))],
        leaves: vec![TemplateLeaves { workload: SEARCH.into(), rendered: true, leaves: workload.prints(), recent: None }],
        ..recorded(vec![user(1000)])
    }
}

fn failed(pod: &str, kind: &str, count: i32, last: DateTime<Utc>) -> Value {
    let mut event = unhealthy(pod, "app", &format!("{kind} probe failed: {BROKEN}"), count, &stamp(last));
    event["regarding"]["uid"] = json!(pod);
    event
}

fn check_of(status: &VerificationStatus) -> (bool, &str) {
    let check = status.checks.iter().find(|check| check.name == format!("{SEARCH} health checks")).unwrap();
    (check.passed, check.message.as_str())
}

#[test]
fn a_probe_that_keeps_failing_while_the_pod_stays_ready_leaves_the_change_unproven() {
    let count = |minute: i64| i32::try_from(minute.max(4) - 4).unwrap();
    let verdict = follow(baseline(), |minute| applied(vec![rollout(&[], vec![probed(count(minute), minute)])]));
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Inconclusive, 14), "{}", message(&verdict));
    let problem = format!("the liveness probe of app in {NEW_POD} failed 10 times (since 2026-12-13T22:57:00Z)");
    assert_eq!(message(&verdict), format!("{SEARCH} health checks: {problem}, but Kubernetes kept the pods ready"));
    assert_eq!(check_of(&verdict), (false, problem.as_str()));
}

#[test]
fn a_probe_that_works_again_passes_and_is_noted() {
    let verdict = follow(baseline(), |minute| applied(vec![rollout(&[], vec![probed(i32::try_from(minute.clamp(4, 8) - 4).unwrap(), minute.min(8))])]));
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 14), "{}", message(&verdict));
    let note = format!("{SEARCH} health checks: the liveness probe of app in {NEW_POD} failed 4 times (since 2026-12-13T22:57:00Z)");
    assert!(verdict.evidence.contains(&note), "{:?}", verdict.evidence);
}

#[test]
fn a_probe_whose_events_come_only_every_five_minutes_still_fails() {
    let told = |minute: i64| if minute <= 5 { minute } else { minute / 5 * 5 };
    let verdict = follow(baseline(), |minute| applied(vec![rollout(&[], vec![probed(i32::try_from(told(minute) * 4).unwrap(), told(minute))])]));
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Inconclusive, 15), "{}", message(&verdict));
}

#[test]
fn a_poll_without_the_events_adds_no_failures() {
    let told = |minute: i64| match minute {
        ..=10 => (40, 1),
        11..=13 => (41, 11),
        _ => (42, 14),
    };
    for gap in [0, 6] {
        let verdict = follow(baseline(), |minute| {
            let (count, last) = told(minute);
            let mut pod = probed(count, last);
            pod.failed_probes.retain(|_| minute != gap);
            Facts { events_unread: minute == gap, ..applied(vec![rollout(&[], vec![pod])]) }
        });
        assert_eq!((verdict.phase, verdict.failed_probes.values().copied().collect::<Vec<_>>()), (VerificationPhase::Passed, vec![40]), "{gap}: {}", message(&verdict));
    }
}

#[tokio::test]
async fn a_poll_that_cannot_list_the_events_does_not_end_the_check() {
    let verdict = replay(known(), 20, |minute| {
        let events = vec![failed(NEW_POD, "Liveness", i32::try_from(minute).unwrap(), minutes(minute))];
        let mut objects = cluster_with(&checked(1000), Some(PodState::running(NEW_POD, at(30))), events, "started");
        if minute == 12 {
            objects.remove(1);
        }
        objects
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).ends_with("but Kubernetes kept the pods ready"), "{}", message(&verdict));
}

#[test]
fn failures_from_before_the_change_or_the_start_do_not_count() {
    let failing = |minute: i64| applied(vec![rollout(&[], vec![probed(i32::try_from(minute).unwrap(), minute)])]);
    let before = follow(Baseline { failed_probes: vec![format!("{SEARCH}/app/liveness")], ..baseline() }, failing);
    assert_eq!((before.phase, check_of(&before)), (VerificationPhase::Passed, (true, "")), "{}", message(&before));
    let starting = |minute: i64| PodFacts { ready: minute > 3, ..probed(i32::try_from(minute.min(4) * 10).unwrap(), minute.min(4)) };
    let started = follow(baseline(), |minute| applied(vec![rollout(&[], vec![starting(minute)])]));
    assert_eq!((started.phase, check_of(&started)), (VerificationPhase::Passed, (true, "")), "{}", message(&started));
    assert_eq!(started.failed_probes, BTreeMap::from([(format!("{NEW_POD}/app/liveness"), 40)]));
}

#[tokio::test]
async fn failed_probes_count_only_for_their_own_pod() {
    let sibling = "search-exporter-5d8f7c6b9-j4m2x";
    for (pod, phase) in [(NEW_POD, VerificationPhase::Inconclusive), (sibling, VerificationPhase::Passed)] {
        let verdict = replay(known(), 20, |minute| {
            let events = vec![failed(pod, "Liveness", i32::try_from(minute).unwrap(), minutes(minute))];
            cluster_with(&checked(1000), Some(PodState::running(NEW_POD, at(30))), events, "started")
        })
        .await;
        assert_eq!(verdict.phase, phase, "{pod}: {}", message(&verdict));
        assert_eq!(check_of(&verdict).0, phase == VerificationPhase::Passed);
    }
}

#[tokio::test]
async fn failures_while_the_operator_was_away_do_not_count() {
    let mut status = started(known());
    for minute in [1, 2].into_iter().chain(39..=80) {
        let (operator, events) = if minute < 39 { (DateTime::default(), Vec::new()) } else { (at(2310), vec![failed(NEW_POD, "Liveness", 30, at(2300))]) };
        let objects = cluster_with(&checked(1000), Some(PodState::running(NEW_POD, at(30))), events, "started");
        status = polled(status, None, operator, minute, objects).await;
        if status.phase.finished() {
            break;
        }
    }
    assert_eq!((status.phase, check_of(&status)), (VerificationPhase::Passed, (true, "")), "{}", message(&status));
}

#[tokio::test]
async fn the_baseline_leaves_out_probes_that_failed_only_while_the_pod_started() {
    let known = async |started: i64, ready: i64, last: i64| {
        let mut objects = cluster_with(&checked(977), Some(PodState::running(OLD_POD, at(started - 20))), vec![failed(OLD_POD, "Readiness", 6, at(last))], "");
        objects[2].1["items"][0]["status"]["conditions"][0]["lastTransitionTime"] = json!(stamp(at(ready)));
        let (ctx, policy, _root) = stage(objects, Some(PullState::Open)).await;
        !record(&ctx, &policy, &pending(), None, at(0)).await.failed_probes.is_empty()
    };
    for (started, ready, last, expected) in [(-1800, -1700, -1710, false), (-1800, -1700, -60, true), (-86400, -600, -610, true), (-1800, -1700, -1810, true)] {
        assert_eq!(known(started, ready, last).await, expected, "{started} {ready} {last}");
    }
}

#[tokio::test]
async fn the_baseline_remembers_probes_that_failed_before_the_change() {
    let recorded = async |events: Vec<Value>, earlier: Option<&Baseline>, now: i64| {
        let objects = cluster_with(&checked(977), Some(PodState::running(OLD_POD, at(-86400))), events, "");
        let (ctx, policy, _root) = stage(objects, Some(PullState::Open)).await;
        record(&ctx, &policy, &pending(), earlier, at(now)).await
    };
    let events = vec![failed(OLD_POD, "Liveness", 3, at(-60)), failed(OLD_POD, "Readiness", 2, at(-60)), failed(NEW_POD, "Startup", 9, at(-60))];
    let first = recorded(events, None, 0).await;
    assert_eq!(first.failed_probes, [format!("{SEARCH}/app/liveness")]);
    let later = recorded(vec![failed(OLD_POD, "Readiness", 5, at(240))], Some(&first), 300).await;
    assert_eq!(later.failed_probes, [format!("{SEARCH}/app/liveness"), format!("{SEARCH}/app/readiness")]);
    assert!(unproven(later).failed_probes.is_empty());
}
