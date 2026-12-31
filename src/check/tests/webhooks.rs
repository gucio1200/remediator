use super::*;

fn calls(count: i32, last: i64) -> Facts {
    let mut found = applied(vec![live()]);
    let line = "FailedCreate on CertificateRequest web-1: failed calling webhook".to_string();
    found.calls = BTreeMap::from([(WEBHOOK.to_string(), FailedCalls { count, last: Some(minutes(last)), line })]);
    found
}

fn hooked(template: &Value, pod: PodState, events: Vec<Value>) -> Vec<(String, Value)> {
    let list = |kind: &str, items: Vec<Value>| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": items});
    let hook = json!({"name": WEBHOOK, "clientConfig": {"caBundle": "Q0E=", "service": {"namespace": "office", "name": "search"}}, "sideEffects": "None", "admissionReviewVersions": ["v1"]});
    let service = json!({"metadata": {"name": "search", "namespace": "office"}, "spec": {"selector": {"app": "search"}}});
    let slice = json!({"metadata": {"name": "search-1", "namespace": "office"}, "addressType": "FQDN", "endpoints": [{"addresses": ["search"], "conditions": {"ready": true}}]});
    let mut objects = cluster_with(template, Some(pod), Vec::new(), "started");
    objects.extend([
        ("/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations".into(), list("ValidatingWebhookConfigurationList", vec![json!({"metadata": {"name": "search"}, "webhooks": [hook]})])),
        ("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations".into(), list("MutatingWebhookConfigurationList", Vec::new())),
        ("/api/v1/namespaces/office/services".into(), list("ServiceList", vec![service])),
        ("/apis/discovery.k8s.io/v1/namespaces/office/endpointslices".into(), list("EndpointSliceList", vec![slice])),
        ("/apis/events.k8s.io/v1/events".into(), list("EventList", events)),
    ]);
    objects
}

#[tokio::test]
async fn a_webhook_that_failed_just_before_the_baseline_is_not_watched() {
    let healthy = async |failed: i64| {
        let event = warning("CertificateRequest", "web-1", "FailedCreate", &format!("failed calling webhook \"{WEBHOOK}\": context deadline exceeded"), 1, at(failed));
        let objects = hooked(&search_pod(977, "search:1"), PodState::running(OLD_POD, at(-86400)), vec![event]);
        let (ctx, policy, _root) = stage(objects, Some(PullState::Open)).await;
        record(&ctx, &policy, &pending(), None, at(0)).await.webhooks
    };
    assert_eq!(healthy(-240).await, vec![WEBHOOK]);
    assert!(healthy(-60).await.is_empty());
}

#[tokio::test]
async fn a_poll_that_cannot_list_the_failed_calls_does_not_end_the_check() {
    let ended = async |unread: std::ops::RangeInclusive<i64>| {
        let before = Baseline { webhooks: vec![WEBHOOK.into()], ..recorded(vec![user(1000)]) };
        let verdict = replay(before, 20, |minute| {
            let mut objects = hooked(&hardened(), PodState::running(NEW_POD, at(30)), Vec::new());
            objects.truncate(objects.len() - usize::from(unread.contains(&minute)));
            objects
        })
        .await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
        since_minute(&verdict)
    };
    assert_eq!((ended(9..=13).await, ended(30..=30).await), (14, 11));
}

#[test]
fn only_repeated_webhook_failures_after_the_rollout_count() {
    let live_now = judge(&started(watched()), calls(4, 2), &spec(), minutes(2));
    assert_eq!((live_now.phase, live_now.webhook_failures.get(WEBHOOK)), (VerificationPhase::Running, Some(&4)));
    let single = judge(&live_now, calls(5, 3), &spec(), minutes(3));
    assert!(single.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", single.checks);
    let passed = judge(&single, soaked(calls(5, 3), quiet(2)), &spec(), minutes(12));
    assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
    let note = format!("1 call of webhook {WEBHOOK} failed, the last one: FailedCreate on CertificateRequest web-1: failed calling webhook");
    assert!(passed.evidence.contains(&note), "{:?}", passed.evidence);
    let recent = judge(&single, soaked(calls(5, 10), quiet(2)), &spec(), minutes(12));
    assert_eq!((recent.phase, message(&recent)), (VerificationPhase::Running, format!("watching whether this lasts: {note}").as_str()));

    let repeated = judge(&single, calls(8, 4), &spec(), minutes(4));
    assert!(repeated.checks.iter().any(|check| check.name == CALLS_CHECK && !check.passed), "{:?}", repeated.checks);
    assert_eq!(repeated.phase, VerificationPhase::Running);
    assert_eq!(judge(&repeated, calls(11, 7), &spec(), minutes(14)).phase, VerificationPhase::Running);
    assert_eq!(judge(&repeated, soaked(calls(11, 6), quiet(2)), &spec(), minutes(15)).phase, VerificationPhase::Passed);
    let failed = judge(&repeated, calls(11, 7), &spec(), minutes(15));
    assert_eq!(failed.phase, VerificationPhase::Failed);
    assert!(message(&failed).starts_with(&format!("after the change: webhook calls: 7 calls of webhook {WEBHOOK} failed, the last one: ")), "{}", message(&failed));

    let expired = judge(&single, calls(1, 3), &spec(), minutes(6));
    assert_eq!(expired.webhook_failures.get(WEBHOOK), Some(&1));
    let fresh = judge(&expired, calls(3, 7), &spec(), minutes(7));
    assert!(fresh.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", fresh.checks);
}

#[tokio::test]
async fn an_admission_webhook_that_was_down_during_the_rollout_passes() {
    let refused = |count: i32, last: i64| vec![warning("ReplicaSet", "search-7c4b5d6f9", "FailedCreate", "Error creating: Internal error occurred: failed calling webhook \"mutate.guard.svc-fail\": failed to call webhook: no endpoints available for service \"guard-svc\"", count, at(last))];
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| match minute {
        1 => cluster_with(&hardened(), None, refused(5, 50), ""),
        2 => cluster_with(&hardened(), None, refused(6, 90), ""),
        _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(125))), refused(6, 90), "started"),
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[test]
fn a_short_burst_of_failed_webhook_calls_passes() {
    let verdict = follow(watched(), |minute| if minute < 2 { calls(0, 0) } else { calls(3, 2) });
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    assert!(verdict.evidence.iter().any(|line| line.starts_with("webhook calls: 3 calls of webhook")), "{:?}", verdict.evidence);
}

fn called(failures: &[i64], minute: i64) -> Facts {
    let past: Vec<i64> = failures.iter().copied().filter(|second| *second <= minute * 60).collect();
    let seen = FailedCalls { count: i32::try_from(past.len()).unwrap(), last: past.last().map(|last| at(*last)), line: String::new() };
    Facts { calls: BTreeMap::from([(WEBHOOK.to_string(), seen)]), ..applied(vec![live()]) }
}

#[test]
fn a_webhook_that_nobody_can_call_fails_the_change_although_its_callers_wait_longer_each_time() {
    for first in (70..=650).step_by(10) {
        let failures: Vec<i64> = (0..10).map(|attempt| first + 5 * ((1 << attempt) - 1)).collect();
        let verdict = follow(watched(), |minute| called(&failures, minute));
        assert_eq!(verdict.phase, VerificationPhase::Failed, "from {first}: {}", message(&verdict));
    }
}

#[test]
fn calls_that_failed_while_the_webhook_had_no_endpoints_do_not_fail_the_change() {
    for first in (70..=590).step_by(10) {
        let failures: Vec<i64> = (first..first + 230).step_by(5).collect();
        let verdict = follow(watched(), |minute| {
            let down = (first..first + 230).contains(&(minute * 60));
            let webhooks = if down { vec![format!("webhook {WEBHOOK} has no ready endpoints behind service issuer/issuer-webhook")] } else { Vec::new() };
            Facts { webhooks, ..called(&failures, minute) }
        });
        assert_eq!(verdict.phase, VerificationPhase::Passed, "from {first}: {}", message(&verdict));
    }
}

#[test]
fn webhook_calls_that_failed_before_the_operator_started_do_not_count() {
    let first = judge(&started(watched()), calls(4, 2), &spec(), minutes(2));
    let stored = scheduled(None, first, Some(POLL), minutes(2)).unwrap();
    let seen = |count: i32, last: i64| Facts { watched_since: minutes(38), ..calls(count, last) };
    let back = judge(&stored, seen(50, 38), &spec(), minutes(39));
    assert_eq!((back.phase, back.webhook_failures.get(WEBHOOK)), (VerificationPhase::Running, Some(&50)), "{}", message(&back));
    assert!(back.checks.iter().any(|check| check.name == CALLS_CHECK && check.passed), "{:?}", back.checks);
    let stored = scheduled(None, back, Some(POLL), minutes(39)).unwrap();
    let more = judge(&stored, seen(53, 40), &spec(), minutes(40));
    assert!(more.checks.iter().any(|check| check.name == CALLS_CHECK && check.message.starts_with("3 calls of webhook")), "{:?}", more.checks);
}
