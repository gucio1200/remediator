use super::*;

async fn after_a_power_cut(pod: impl Fn(i64) -> PodState) -> VerificationStatus {
    logged_after_a_power_cut(pod, "started").await
}

async fn logged_after_a_power_cut(pod: impl Fn(i64) -> PodState, log: &str) -> VerificationStatus {
    let mut status = started(recorded(vec![user(1000)]));
    for minute in [1, 2].into_iter().chain(39..=80) {
        let operator = if minute < 39 { DateTime::default() } else { at(2310) };
        status = polled(status, None, operator, minute, cluster_with(&hardened(), Some(pod(minute)), Vec::new(), log)).await;
        if status.phase.finished() {
            break;
        }
    }
    status
}

#[tokio::test]
async fn a_power_cut_during_the_rollout_gives_the_change_a_new_deadline() {
    let until = |ready: i64| move |minute: i64| if minute < ready { PodState::waiting(NEW_POD, at(30), "ContainerCreating") } else { PodState::running(NEW_POD, at(30)) };
    let recovered = after_a_power_cut(until(43)).await;
    assert_eq!((recovered.phase, since_minute(&recovered)), (VerificationPhase::Passed, 53), "{}", message(&recovered));
    assert_eq!((recovered.applied_at, recovered.live_since), (Some(stamp(minutes(1))), Some(stamp(minutes(43)))));
    let broken = after_a_power_cut(until(FOREVER)).await;
    assert_eq!((broken.phase, since_minute(&broken)), (VerificationPhase::Failed, 69), "{}", message(&broken));
    assert!(message(&broken).contains("the rollout did not finish within 30 minutes"), "{}", message(&broken));
}

#[tokio::test]
async fn a_power_cut_while_a_dependency_is_down_gives_the_change_a_new_soak() {
    let crashes = [2335, 2350, 2375, 2420, 2505, 2670, 2975, 3280, 3585, 3890];
    let until = |back: i64, live: bool| {
        move |minute: i64| {
            let past: Vec<i64> = crashes.iter().copied().filter(|second| *second <= minute * 60 && *second < back).collect();
            let restarts = i32::try_from(past.len()).unwrap();
            match past.last() {
                None if live => PodState::running(NEW_POD, at(30)),
                None => PodState::waiting(NEW_POD, at(30), "ContainerCreating"),
                Some(last) if minute * 60 < back => PodState { restarts, ended: Some(at(*last)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") },
                Some(last) => PodState { restarts: restarts + 1, ended: Some(at(*last)), state: json!({"running": {"startedAt": stamp(at(back))}}), ..PodState::running(NEW_POD, at(30)) },
            }
        }
    };
    let rollout = after_a_power_cut(until(2830, false)).await;
    assert_eq!((rollout.phase, since_minute(&rollout)), (VerificationPhase::Passed, 58), "{}", message(&rollout));
    let soaking = after_a_power_cut(until(2830, true)).await;
    assert_eq!((soaking.phase, since_minute(&soaking)), (VerificationPhase::Inconclusive, 51), "{}", message(&soaking));
    assert!(message(&soaking).ends_with("but it is stable since 2026-12-13T23:37:10Z"), "{}", message(&soaking));
    assert_eq!((soaking.applied_at, soaking.live_since), (Some(stamp(minutes(1))), Some(stamp(minutes(1)))));
    let broken = after_a_power_cut(until(FOREVER, true)).await;
    assert_eq!((broken.phase, since_minute(&broken)), (VerificationPhase::Failed, 52), "{}", message(&broken));
}

#[tokio::test]
async fn restarts_of_the_power_cut_do_not_count() {
    for by_node in [true, false] {
        let pod = |minute: i64| if minute < 39 { PodState::running(NEW_POD, at(30)) } else { PodState { restarts: 2, ended: Some(at(2280)), by_node, ..PodState::running(NEW_POD, at(30)) } };
        let verdict = after_a_power_cut(pod).await;
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 49), "{}", message(&verdict));
    }
    let unready = after_a_power_cut(|minute| PodState { ready: minute < 39, ..PodState::running(NEW_POD, at(30)) }).await;
    assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 52), "{}", message(&unready));
    let denied = logged_after_a_power_cut(|_| PodState::running(NEW_POD, at(30)), DENIED).await;
    assert_eq!((denied.phase, since_minute(&denied)), (VerificationPhase::Failed, 49), "{}", message(&denied));
}
