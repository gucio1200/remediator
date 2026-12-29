use super::*;

#[test]
fn containers_that_stay_broken_after_the_change_went_live_fail_it() {
    let crashing = || applied(vec![rollout(&[], vec![PodFacts { restarts: 2, ..failing_pod(NEW_POD, "CrashLoopBackOff") }])]);
    let soaking = |baseline: Baseline| judge(&started(baseline), applied(vec![live()]), &spec(), minutes(2));
    let first = judge(&soaking(baseline()), crashing(), &spec(), minutes(4));
    assert_eq!(first.phase, VerificationPhase::Running);
    let containers = first.checks.iter().find(|check| check.name == format!("{SEARCH} containers")).unwrap();
    let broken = format!("not ready: {NEW_POD} app: CrashLoopBackOff (since 2026-12-13T22:54:00Z)");
    assert_eq!(containers.message, broken);
    let over = judge(&first, soaked(crashing(), quiet(2)), &spec(), at(890));
    assert_eq!((over.phase, message(&over)), (VerificationPhase::Running, format!("watching whether this lasts: {SEARCH} containers: {broken}").as_str()));
    let failed = judge(&first, crashing(), &spec(), minutes(15));
    assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARCH} containers: {broken}").as_str()));
    let healed = judge(&first, applied(vec![live()]), &spec(), minutes(6));
    assert_eq!(judge(&healed, crashing(), &spec(), minutes(15)).phase, VerificationPhase::Running);
    let passed = judge(&healed, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(12));
    assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
    assert!(passed.evidence.contains(&format!("{SEARCH} containers: {broken} until 2026-12-13T22:56:00Z")), "{:?}", passed.evidence);
    let late = || applied(vec![rollout(&[], vec![PodFacts { restarts: 2, crashed_again: Some(at(725)), ..failing_pod(NEW_POD, "CrashLoopBackOff") }])]);
    let failed = judge(&judge(&soaking(baseline()), late(), &spec(), minutes(13)), late(), &spec(), minutes(16));
    assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARCH} containers: {}", broken.replace("22:54", "23:03")).as_str()));

    let unhealthy = Baseline { problems: vec![format!("{SEARCH}: pod {OLD_POD} is not ready")], ..baseline() };
    let doubted = follow(unhealthy, |minute| if minute < 4 { applied(vec![live()]) } else { crashing() });
    assert_eq!(doubted.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&doubted), format!("{SEARCH} containers: {broken}, but {SEARCH} was not known to be healthy before the change (pod {OLD_POD} is not ready)"));
}

#[test]
fn restarts_fail_the_change_only_when_they_go_on() {
    let restarted = |count: i32, last: i64| soaked(applied(vec![rollout(&[], vec![restarted_pod(NEW_POD, count, last)])]), quiet(2));
    let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
    let once = judge(&first, restarted(1, 290), &spec(), minutes(5));
    assert_eq!(once.phase, VerificationPhase::Running);
    assert_eq!(judge(&once, restarted(3, 899), &spec(), minutes(15)).phase, VerificationPhase::Running);
    let failed = judge(&once, restarted(4, 900), &spec(), minutes(15));
    assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARCH} restarts: {NEW_POD} restarted 4 times (since 2026-12-13T22:54:50Z)").as_str()));
    let twice = format!("{SEARCH} restarts: {NEW_POD} restarted 2 times (since 2026-12-13T22:54:50Z)");
    let waiting = judge(&once, restarted(2, 700), &spec(), minutes(14));
    assert_eq!((waiting.phase, message(&waiting)), (VerificationPhase::Running, format!("watching whether this lasts: {twice}").as_str()));
    let stable = judge(&waiting, restarted(2, 700), &spec(), minutes(15));
    assert_eq!((stable.phase, message(&stable)), (VerificationPhase::Inconclusive, format!("{twice}, but it is stable since 2026-12-13T23:01:40Z").as_str()));
    let beside = |restarts: i32| {
        let valkey = rollout(&[], vec![restarted_pod("valkey-0", restarts, 290)]);
        soaked(applied(vec![live(), WorkloadFacts { label: "Deployment office/valkey".into(), touches: false, ..valkey }]), quiet(2))
    };
    let passed = judge(&judge(&started(baseline()), beside(0), &spec(), minutes(2)), beside(1), &spec(), minutes(12));
    assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
    assert!(passed.evidence.contains(&"Deployment office/valkey restarts: valkey-0 restarted 1 time (since 2026-12-13T22:54:50Z)".to_string()), "{:?}", passed.evidence);
    let moved = rollout(&[], vec![PodFacts { restarts: 1, ..running_pod("search-7c4b5d6f9-m2n7c", true) }]);
    let moved_on = judge(&first, applied(vec![moved]), &spec(), minutes(6));
    assert_eq!((moved_on.phase, moved_on.restarts), (VerificationPhase::Running, BTreeMap::from([("search-7c4b5d6f9-m2n7c".to_string(), 1)])));
}

#[test]
fn pods_that_restarted_before_the_change_are_not_blamed_on_it() {
    let failing = Baseline { problems: vec![format!("{SEARCH}: pod {OLD_POD} restarted at 2026-12-13T22:20:00Z, 9 restarts")], ..baseline() };
    let verdict = follow(failing, |minute| {
        let restarts = i32::try_from(minute / 3).unwrap();
        applied(vec![rollout(&[], vec![restarted_pod(NEW_POD, restarts, minute * 60)])])
    });
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).contains("was not known to be healthy before the change"), "{}", message(&verdict));
}

const CRASHES: [i64; 9] = [40, 55, 80, 125, 210, 375, 680, 985, 1290];

fn crash_loop(minute: i64, crashes: &[i64]) -> PodState {
    let past: Vec<i64> = crashes.iter().copied().filter(|second| *second <= minute * 60).collect();
    PodState { restarts: i32::try_from(past.len()).unwrap() - 1, ended: past.last().map(|second| at(*second)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") }
}

#[tokio::test]
async fn a_database_that_restarts_in_the_same_batch_of_merges_passes() {
    for back in [4, 9] {
        let verdict = replay(recorded(vec![user(1000)]), 40, |minute| {
            let pod = if minute < back { crash_loop(minute, &CRASHES) } else { PodState { restarts: 6, ended: Some(at(375)), ..PodState::running(NEW_POD, at(30)) } };
            cluster_with(&hardened(), Some(pod), Vec::new(), "could not connect to server: Connection refused")
        })
        .await;
        assert_eq!((verdict.phase, verdict.live_since), (VerificationPhase::Passed, Some(stamp(minutes(back)))), "{:?}", verdict.message);
    }
}

#[tokio::test]
async fn a_change_that_still_crashes_after_the_soak_time_fails_before_the_deadline() {
    let verdict = replay(recorded(vec![user(1000)]), 40, |minute| cluster_with(&hardened(), Some(crash_loop(minute, &CRASHES)), Vec::new(), "started")).await;
    assert_eq!((verdict.phase, verdict.applied_at, verdict.completed_at), (VerificationPhase::Failed, Some(stamp(minutes(1))), Some(stamp(minutes(12)))), "{:?}", verdict.message);
    let detail = format!("not ready: {NEW_POD} app: CrashLoopBackOff; 1/1 updated, 0 ready, 0 available");
    assert_eq!(verdict.message, Some(format!("after the change: {SEARCH} pods: still crashing 11 minutes after it was applied: {detail}")));
}

#[tokio::test]
async fn a_container_still_in_back_off_after_an_early_crash_passes_once_it_recovers() {
    let verdict = async |until: i64| {
        let pod = |minute: i64| if minute < 12 { crash_loop(minute, &CRASHES[..6]) } else { PodState { restarts: 6, ended: Some(at(375)), ..PodState::running(NEW_POD, at(30)) } };
        replay(recorded(vec![user(1000)]), until, |minute| cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started")).await
    };
    let waiting = verdict(11).await;
    assert_eq!((waiting.phase, waiting.applied_at.as_deref()), (VerificationPhase::Running, Some(stamp(minutes(1)).as_str())), "{:?}", waiting.message);
    assert!(message(&waiting).contains("CrashLoopBackOff"), "{}", message(&waiting));
    let passed = verdict(40).await;
    assert_eq!((passed.phase, passed.live_since), (VerificationPhase::Passed, Some(stamp(minutes(12)))), "{:?}", passed.message);
}

#[tokio::test]
async fn a_crash_after_the_soak_time_with_another_possible_cause_is_inconclusive_at_the_deadline() {
    let proxy = json!({"name": "proxy", "image": "proxy", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}});
    let known = || recorded(vec![user(1000)]);
    let cases = [
        (known(), search_pod(1000, "search:2"), None, format!("but other changes reached {SEARCH} too (/containers/app/image)")),
        (Baseline { before: false, ..known() }, hardened(), None, format!("but {NO_BASELINE}")),
        (known(), hardened(), Some(proxy), "proxy: ImagePullBackOff; 1/1 updated, 0 ready, 0 available".into()),
    ];
    for (baseline, template, beside, reason) in cases {
        let looping = |minute: i64| {
            let mut objects = cluster_with(&template, Some(crash_loop(minute, &CRASHES)), Vec::new(), "started");
            objects[3].1["status"]["containerStatuses"].as_array_mut().unwrap().extend(beside.clone());
            objects[2].1["items"] = json!([objects[3].1.clone()]);
            objects
        };
        let waiting = replay(baseline.clone(), 30, looping).await;
        assert_eq!(waiting.phase, VerificationPhase::Running, "{}", message(&waiting));
        let verdict = replay(baseline, 31, looping).await;
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).ends_with(&reason), "{}", message(&verdict));
    }
}

#[test]
fn a_late_crash_counts_only_in_a_pod_that_waits_for_no_image_of_another_change() {
    for (failing, phase) in [(true, VerificationPhase::Failed), (false, VerificationPhase::Running)] {
        let beside = || PodFacts { failing, crashed_again: Some(at(680)), ..failing_pod("search-node-5", "CrashLoopBackOff") };
        let pods = || applied(vec![rollout(&[], vec![failing_pod(NEW_POD, "starting"), beside()])]);
        let first = judge(&started(baseline()), pods(), &spec(), minutes(1));
        let late = judge(&first, pods(), &spec(), minutes(12));
        assert_eq!((first.phase, late.phase), (VerificationPhase::Running, phase), "{}", message(&late));
    }
}

#[tokio::test]
async fn a_container_that_keeps_crashing_until_the_end_of_the_soak_fails_the_change() {
    let crashed = |minute: i64| PodState { restarts: i32::try_from(minute).unwrap() - 3, ended: Some(at(minute * 60 - 30)), ..PodState::running(NEW_POD, at(30)) };
    let waiting = |minute: i64| PodState { ready: false, state: json!({"waiting": {"reason": "CrashLoopBackOff"}}), ..crashed(minute) };
    let ready_again = |minute: i64| PodState { ready: minute % 2 == 0, ..crashed(minute) };
    let replaced = |minute: i64| PodState { name: "search-7c4b5d6f9-m2n7c", ..waiting(minute) };
    let crashes: [&dyn Fn(i64) -> PodState; 3] = [&waiting, &ready_again, &replaced];
    for crash in crashes {
        let verdict = replay(recorded(vec![user(1000)]), 20, |minute| cluster_with(&hardened(), Some(if minute < 4 { PodState::running(NEW_POD, at(30)) } else { crash(minute) }), Vec::new(), "started")).await;
        assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }
}

#[tokio::test]
async fn a_change_that_is_rolled_back_after_its_pods_crashed_fails() {
    let rolled_back = async |reason: &'static str, gone: i64| {
        let old = || cluster_with(&search_pod(977, "search:1"), Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started");
        replay(recorded(vec![user(1000)]), 35, |minute| if minute < gone { cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, at(30), reason)), Vec::new(), "") } else { old() }).await
    };
    let crashed = rolled_back("CrashLoopBackOff", 6).await;
    assert_eq!(crashed.phase, VerificationPhase::Failed, "{}", message(&crashed));
    assert!(message(&crashed).contains("CrashLoopBackOff"), "{}", message(&crashed));
    for (reason, gone) in [("ImagePullBackOff", 6), ("CrashLoopBackOff", 3)] {
        let verdict = rolled_back(reason, gone).await;
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    }
}

struct App {
    lives: i64,
    again: i64,
    ready_again: Option<i64>,
    unready: (i64, i64),
    down: (i64, i64),
}

impl Default for App {
    fn default() -> App {
        App { lives: FOREVER, again: FOREVER, ready_again: Some(5), unready: (0, 0), down: (FOREVER, FOREVER) }
    }
}

impl App {
    fn pod(&self, second: i64) -> PodState {
        let (mut started, mut restarts, mut ended) = (40, 0, None);
        let mut delays = [0, 10, 20, 40, 80, 160].into_iter();
        loop {
            let (from, to) = self.down;
            let lives = if restarts == 0 { self.lives } else { self.again };
            let end = if (from..to).contains(&started) { started + 5 } else if started < from { from.min(started + lives) } else { started + lives };
            let past = PodState { restarts, ended: ended.map(at), ..PodState::running(NEW_POD, at(30)) };
            if second < end {
                let after = if restarts == 0 { Some(5) } else { self.ready_again };
                let ready = after.is_some_and(|after| second >= started + after) && !(self.unready.0..self.unready.1).contains(&second);
                return PodState { ready, state: json!({"running": {"startedAt": stamp(at(started))}}), ..past };
            }
            let delay = delays.next().unwrap_or(300);
            if second < end + delay {
                return PodState { ready: false, state: json!({"waiting": {"reason": "CrashLoopBackOff"}}), ended: Some(at(end)), ..past };
            }
            (started, restarts, ended) = (end + delay, restarts + 1, Some(end));
        }
    }
}

async fn lived(app: &App) -> VerificationStatus {
    replay(recorded(vec![user(1000)]), 65, |minute| cluster_with(&hardened(), Some(app.pod(minute * 60)), Vec::new(), "started")).await
}

#[tokio::test]
async fn an_application_that_waits_for_a_dependency_during_the_soak_is_not_reverted() {
    for begin in (70..=700).step_by(10) {
        for length in (60..180).step_by(10) {
            let app = |unready: (i64, i64), down: (i64, i64)| App { unready, down, ..App::default() };
            let (unready, crashing) = (app((begin, begin + length), (FOREVER, FOREVER)), app((0, 0), (begin, begin + length)));
            let verdict = judged(|minute| unready.pod(minute * 60));
            assert_eq!(verdict.phase, VerificationPhase::Passed, "not ready from {begin} for {length} s: {}", message(&verdict));
            let verdict = judged(|minute| crashing.pod(minute * 60));
            assert_ne!(verdict.phase, VerificationPhase::Failed, "crashes from {begin} for {length} s: {}", message(&verdict));
        }
    }
    for begin in (70..=700).step_by(50) {
        for length in (180..180 + (660 - begin).max(0)).step_by(20) {
            let app = App { unready: (begin, begin + length), ..App::default() };
            let verdict = judged(|minute| app.pod(minute * 60));
            assert_eq!(verdict.phase, VerificationPhase::Passed, "not ready from {begin} for {length} s: {}", message(&verdict));
        }
    }
    let unready = lived(&App { unready: (410, 650), ..App::default() }).await;
    assert_eq!(unready.phase, VerificationPhase::Passed, "{}", message(&unready));
    let note = format!("{SEARCH} containers: not ready: {NEW_POD} (since 2026-12-13T22:57:00Z) until 2026-12-13T23:01:00Z");
    assert!(unready.evidence.contains(&note), "{:?}", unready.evidence);
    let crashing = lived(&App { down: (410, 650), ..App::default() }).await;
    let restarted = format!("{SEARCH} restarts: {NEW_POD} restarted 6 times (since 2026-12-13T22:56:55Z), but it is stable since 2026-12-13T23:02:25Z");
    assert_eq!((crashing.phase, message(&crashing)), (VerificationPhase::Inconclusive, restarted.as_str()));
}

#[test]
fn trouble_that_begins_in_the_soak_and_goes_on_fails_the_change() {
    for begin in (70..=650).step_by(10) {
        let app = App { unready: (begin, FOREVER), ..App::default() };
        let unready = judged(|minute| app.pod(minute * 60));
        assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 14), "from {begin}: {}", message(&unready));
        for again in [2, 10, 30, 60, 90, 120, 150, 170] {
            for ready_again in [None, Some(0), Some(15)] {
                let app = App { lives: begin - 40, again, ready_again, ..App::default() };
                let looping = judged(|minute| app.pod(minute * 60));
                assert_eq!(looping.phase, VerificationPhase::Failed, "from {begin}, {again} s each, ready after {ready_again:?}: {}", message(&looping));
                assert!((14..20).contains(&since_minute(&looping)), "from {begin}, {again} s each, ready after {ready_again:?}: {:?}", looping.completed_at);
            }
        }
    }
}

#[test]
fn trouble_near_the_end_of_a_soak_that_began_late_fails_the_change() {
    let late = |pod: fn(i64) -> PodState| judged(|minute| if minute < 29 { PodState::waiting(NEW_POD, at(30), "ContainerCreating") } else { pod(minute) });
    let unready = late(|minute| PodState { ready: minute < 38, ..PodState::running(NEW_POD, at(30)) });
    assert_eq!((unready.phase, since_minute(&unready)), (VerificationPhase::Failed, 42), "{}", message(&unready));
    let restarted = late(|minute| PodState { ready: minute < 40, restarts: i32::from(minute >= 38), ended: (minute >= 38).then(|| at(2270)), ..PodState::running(NEW_POD, at(30)) });
    assert_eq!((restarted.phase, since_minute(&restarted)), (VerificationPhase::Failed, 43), "{}", message(&restarted));
}

#[test]
fn a_container_that_crashes_every_few_minutes_does_not_pass() {
    for lives in (20..=600).step_by(20) {
        for again in (10..=600).step_by(10) {
            let app = App { lives, again, ..App::default() };
            let verdict = judged(|minute| app.pod(minute * 60));
            assert_ne!(verdict.phase, VerificationPhase::Passed, "first after {lives} s, then every {again} s: {}", message(&verdict));
        }
    }
}

#[tokio::test]
async fn a_container_that_crashed_once_and_recovered_is_inconclusive() {
    let verdict = lived(&App { lives: 250, ..App::default() }).await;
    let restarted = format!("{SEARCH} restarts: {NEW_POD} restarted 1 time (since 2026-12-13T22:54:50Z), but it is stable since 2026-12-13T22:54:50Z");
    assert_eq!((verdict.phase, message(&verdict), since_minute(&verdict)), (VerificationPhase::Inconclusive, restarted.as_str(), 11));
    let late = lived(&App { down: (480, 520), ..App::default() }).await;
    let restarted = format!("{SEARCH} restarts: {NEW_POD} restarted 3 times (since 2026-12-13T22:58:00Z), but it is stable since 2026-12-13T22:58:40Z");
    assert_eq!((late.phase, message(&late), since_minute(&late)), (VerificationPhase::Inconclusive, restarted.as_str(), 12));
}

#[test]
fn a_container_that_cannot_be_created_gets_the_soak_time() {
    let verdict = |from: i64, to: i64| judged(|minute| if (from..to).contains(&minute) { PodState::waiting(NEW_POD, at(30), "CreateContainerConfigError") } else { PodState::running(NEW_POD, at(30)) });
    let failed = verdict(1, 60);
    assert_eq!(message(&failed), format!("after the change: {SEARCH} containers: not ready: {NEW_POD} app: CreateContainerConfigError (since 2026-12-13T22:51:00Z)"));
    assert_eq!((failed.phase, since_minute(&failed)), (VerificationPhase::Failed, 14));
    for (from, to) in [(1, 10), (1, 14), (4, 14), (11, 14)] {
        assert_eq!(verdict(from, to).phase, VerificationPhase::Passed, "from {from} to {to}");
    }
    let again = verdict(4, 60);
    assert_eq!((again.phase, since_minute(&again)), (VerificationPhase::Failed, 14), "{}", message(&again));
}
