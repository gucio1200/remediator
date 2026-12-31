use super::*;

#[test]
fn pods_with_the_change_that_never_become_ready_fail_at_the_deadline() {
    let unready = |failing: bool| {
        let pod = PodFacts { ready: false, failing, ..running_pod(NEW_POD, true) };
        applied(vec![WorkloadFacts { progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![pod]) }])
    };
    let progress = format!("{SEARCH} pods: not ready: {NEW_POD}; 1/1 updated, 0 ready, 0 available");
    let first = judge(&started(baseline()), unready(true), &spec(), minutes(2));
    assert_eq!((first.phase, message(&first)), (VerificationPhase::Running, format!("waiting for {progress}").as_str()));
    let waiting = judge(&first, unready(true), &spec(), minutes(31));
    assert_eq!(waiting.phase, VerificationPhase::Running);
    let failed = judge(&waiting, unready(true), &spec(), minutes(32));
    let late = format!("the rollout did not finish within 30 minutes: {progress}");
    assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {late}").as_str()));
    let unscheduled = judge(&waiting, unready(false), &spec(), minutes(32));
    assert_eq!((unscheduled.phase, message(&unscheduled)), (VerificationPhase::Inconclusive, late.as_str()));
    let old = judge(&waiting, applied(vec![rollout(&[], vec![running_pod(NEW_POD, true), running_pod(OLD_POD, false)])]), &spec(), minutes(12));
    assert_eq!(message(&old), format!("waiting for {SEARCH} pods: 1 pod without the change: {OLD_POD}; 1/1 updated, 1 ready, 1 available"));
}

#[test]
fn pods_that_are_refused_fail_the_change_at_the_deadline() {
    let event = "FailedCreate on ReplicaSet search-7c4b5d6f9 (x12): Error creating: pods \"search-\" is forbidden: violates PodSecurity \"restricted:latest\"";
    let refused = |pods: Vec<PodFacts>| applied(vec![WorkloadFacts { events: vec![event.into()], progress: Some((false, "0/1 updated, 1 ready, 1 available".into())), ..rollout(&[], pods) }]);
    let failed = follow(baseline(), |_| refused(vec![running_pod(OLD_POD, false)]));
    assert_eq!(failed.phase, VerificationPhase::Failed, "{}", message(&failed));
    assert!(message(&failed).ends_with(event), "{}", message(&failed));
    let created = follow(baseline(), |_| refused(vec![running_pod(OLD_POD, false), PodFacts { ready: false, ..running_pod(NEW_POD, true) }]));
    assert_eq!(created.phase, VerificationPhase::Inconclusive, "{}", message(&created));
}

#[test]
fn a_pod_without_a_node_is_explained_but_not_blamed_on_the_change() {
    let note = "0/6 nodes are available: 6 Insufficient memory. preemption: 0/6 nodes are available: 6 No preemption victims found for incoming pod.";
    let event = Seen { kind: "Pod".into(), name: NEW_POD.into(), reason: "FailedScheduling".into(), note: note.into(), count: 1, at: Some(minutes(5)), ..Seen::default() };
    let events = failures(&[event], &BTreeSet::from([("Pod".to_string(), NEW_POD.to_string())]), minutes(1));
    let pending = || WorkloadFacts { events: events.clone(), progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![PodFacts { ready: false, ..running_pod(NEW_POD, true) }]) };
    let verdict = follow(baseline(), |_| applied(vec![pending()]));
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).contains(&format!("FailedScheduling on Pod {NEW_POD}: 0/6 nodes are available")), "{}", message(&verdict));
}

#[tokio::test]
async fn a_slow_image_pull_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
        let created = at(30);
        let probe = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Readiness probe failed: dial tcp: connection refused", count, at(last))];
        match minute {
            1..=3 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), Vec::new(), ""),
            _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), probe(4, 225), "started"),
        }
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_slow_volume_attach_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
        let created = at(30);
        let mount = vec![warning("Pod", NEW_POD, "FailedMount", "Unable to attach or mount volumes: unmounted volumes=[config], unattached volumes=[], failed to process volumes=[]: timed out waiting for the condition", 1, at(155))];
        match minute {
            1..=2 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), Vec::new(), ""),
            3 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, created, "ContainerCreating")), mount, ""),
            _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), mount, "started"),
        }
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_registry_outage_during_the_rollout_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| match minute {
        1..=4 => cluster_with(&hardened(), Some(PodState::waiting(NEW_POD, at(30), "ImagePullBackOff")), Vec::new(), ""),
        _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"),
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_node_that_restarts_during_the_soak_passes() {
    let prepared = |code: i32, restarts: i32, started: i64| {
        let ended = |code: i32, second: i64| json!({"terminated": {"exitCode": code, "reason": if code == 0 { "Completed" } else { "Error" }, "startedAt": stamp(at(second - 5)), "finishedAt": stamp(at(second))}});
        let last = if restarts == 0 { json!({}) } else { ended(code, 35) };
        json!([{"name": "prepare", "image": "busybox", "imageID": "", "ready": true, "restartCount": restarts, "state": ended(0, started + 5), "lastState": last}])
    };
    let verdict = async |code: i32| {
        replay(recorded(vec![user(1000)]), 20, |minute| {
            let (pod, init) = match minute {
                1..=5 => (PodState::running(NEW_POD, at(30)), prepared(code, 0, 30)),
                _ => (PodState { restarts: 1, ended: Some(at(330)), by_node: true, ..PodState::running(NEW_POD, at(30)) }, prepared(code, 1, 340)),
            };
            let mut objects = cluster_with(&hardened(), Some(pod), Vec::new(), "started");
            objects[2].1["items"][0]["status"]["initContainerStatuses"] = init.clone();
            objects[3].1["status"]["initContainerStatuses"] = init;
            objects
        })
        .await
    };
    let rebooted = verdict(0).await;
    assert_eq!(rebooted.phase, VerificationPhase::Passed, "{}", message(&rebooted));
    let crashed = verdict(1).await;
    assert_eq!(crashed.phase, VerificationPhase::Inconclusive, "{}", message(&crashed));
}

#[tokio::test]
async fn warnings_of_a_sibling_whose_name_starts_the_same_are_not_counted() {
    let sibling = vec![warning("ReplicaSet", "search-exporter-5d8f7c6b9", "FailedCreate", "Error creating: pods \"search-exporter-5d8f7c6b9-\" is forbidden: exceeded quota", 3, at(150))];
    let verdict = replay(recorded(vec![user(1000)]), 20, |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), sibling.clone(), "started")).await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn pods_that_could_not_be_created_before_the_change_are_not_blamed_on_it() {
    let refused = |name: &str, last: i64| vec![warning("ReplicaSet", name, "FailedCreate", "Error creating: pods \"search-\" is forbidden: violates PodSecurity \"restricted:latest\"", 12, at(last))];
    let (ctx, policy, _root) = stage(cluster_with(&search_pod(977, "search:1"), None, refused("search-6d9f7c9b8", -60), ""), Some(PullState::Open)).await;
    let before = record(&ctx, &policy, &pending(), None, at(0)).await;
    let verdict = replay(Baseline { fields: vec![user(1000)], ..before }, 35, |minute| cluster_with(&hardened(), None, refused("search-7c4b5d6f9", minute * 60 - 10), "")).await;
    assert_ne!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
}

#[tokio::test]
async fn an_application_that_needs_three_minutes_to_start_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
        let created = at(30);
        let probes = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Startup probe failed: dial tcp: connection refused", count, at(last))];
        let starting = || PodState { ready: false, ..PodState::running(NEW_POD, created) };
        match minute {
            1 => cluster_with(&hardened(), Some(starting()), probes(1, 55), "started"),
            2 => cluster_with(&hardened(), Some(starting()), probes(7, 115), "started"),
            3 => cluster_with(&hardened(), Some(starting()), probes(13, 175), "started"),
            _ => cluster_with(&hardened(), Some(PodState::running(NEW_POD, created)), probes(16, 205), "started"),
        }
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn one_failed_probe_after_a_normal_start_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
        let probes = |count: i32, last: i64| vec![warning("Pod", NEW_POD, "Unhealthy", "Readiness probe failed: HTTP probe failed with statuscode: 503", count, at(last))];
        let events = if minute < 6 { probes(3, 60) } else { probes(4, 330) };
        cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), events, "started")
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_slow_container_an_admission_webhook_added_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |minute| {
        let mut objects = cluster_with(&hardened(), Some(PodState { ready: minute > 3, ..PodState::running(NEW_POD, at(30)) }), Vec::new(), "started");
        let state = if minute > 3 { json!({"terminated": {"exitCode": 0, "reason": "Completed"}}) } else { json!({"waiting": {"reason": "ImagePullBackOff"}}) };
        let mut pod = objects[3].1.clone();
        pod["spec"]["initContainers"] = json!([{"name": "provide-timezone", "image": "quay.io/k8tz/k8tz:0.22.0"}]);
        pod["status"]["initContainerStatuses"] = json!([{"name": "provide-timezone", "image": "k8tz", "imageID": "", "ready": minute > 3, "restartCount": 0, "state": state}]);
        if minute <= 3 {
            pod["status"]["containerStatuses"][0]["state"] = json!({"waiting": {"reason": "PodInitializing"}});
        }
        objects[2].1["items"] = json!([pod.clone()]);
        objects[3].1 = pod;
        objects
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[test]
fn a_change_applied_just_before_the_deadline_gets_time_to_start() {
    let verdict = follow(baseline(), |minute| match minute {
        1..=28 => facts(Rollout::Pending(STUCK.into()), vec![rollout(&["/securityContext/seccompProfile/type is missing"], vec![running_pod(OLD_POD, false)])]),
        29..=33 => applied(vec![WorkloadFacts { progress: Some((false, "1/1 updated, 0 ready, 0 available".into())), ..rollout(&[], vec![failing_pod(NEW_POD, "CrashLoopBackOff")]) }]),
        _ => applied(vec![live()]),
    });
    assert_eq!((verdict.phase, verdict.applied_at), (VerificationPhase::Passed, Some(stamp(minutes(29)))));
}

#[tokio::test]
async fn a_slow_start_has_until_the_deadline() {
    for crashed in [None, Some(at(770))] {
        let verdict = async |until: i64| {
            let pod = |minute: i64| {
                let ended = crashed.filter(|_| minute > 12);
                PodState { ready: minute >= 25, restarts: i32::from(ended.is_some()), ended, ..PodState::running(NEW_POD, at(30)) }
            };
            replay(recorded(vec![user(1000)]), until, |minute| cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started")).await
        };
        let waiting = verdict(20).await;
        assert_eq!(waiting.phase, VerificationPhase::Running, "{}", message(&waiting));
        let passed = verdict(40).await;
        assert_eq!((passed.phase, passed.live_since), (VerificationPhase::Passed, Some(stamp(minutes(25)))), "{:?}", passed.message);
    }
}

#[tokio::test]
async fn a_workload_without_a_ready_pod_at_the_end_does_not_pass() {
    let verdict = replay(recorded(vec![user(1000)]), 31, |minute| {
        if minute < 5 {
            return cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
        }
        let replaced = "search-7c4b5d6f9-zzzzz";
        let events = vec![warning("Pod", replaced, "FailedScheduling", "0/5 nodes are available: 5 Insufficient memory.", 1, at(60 * minute))];
        let mut objects = cluster_with(&hardened(), Some(PodState::waiting(replaced, at(300), "ContainerCreating")), events, "");
        let mut pod = objects[3].1.clone();
        pod["status"]["conditions"][1]["status"] = json!("False");
        pod["status"]["containerStatuses"] = json!([]);
        objects[2].1["items"] = json!([pod.clone()]);
        objects[3].1 = pod;
        objects
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
}

#[test]
fn a_daemonset_pod_on_a_node_that_went_down_is_not_blamed_on_the_change() {
    let down = || PodFacts { ready: false, ..running_pod("search-node-5", true) };
    let verdict = follow(baseline(), |_| applied(vec![WorkloadFacts { progress: Some((false, "5/5 updated, 4 ready, 4 available".into())), ..rollout(&[], vec![running_pod(NEW_POD, true), down()]) }]));
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
}

#[tokio::test]
async fn a_quiet_rollout_passes() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started")).await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn pods_a_node_shutdown_left_behind_do_not_count() {
    let verdict = replay(recorded(vec![user(1000)]), 20, |_| {
        let mut objects = cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
        let mut ended = objects[3].1.clone();
        ended["metadata"]["name"] = json!("search-7c4b5d6f9-gone1");
        ended["metadata"]["uid"] = json!("gone1");
        ended["status"] = json!({"phase": "Failed", "reason": "Terminated", "conditions": [{"type": "Ready", "status": "False"}]});
        objects[2].1["items"].as_array_mut().unwrap().push(ended);
        objects
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}
