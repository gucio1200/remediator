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
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
    let note = format!("{SEARCH} health checks: the liveness probe of app in {NEW_POD} failed 4 times (since 2026-12-13T22:57:00Z)");
    assert!(verdict.evidence.contains(&note), "{:?}", verdict.evidence);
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
