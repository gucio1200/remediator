use super::*;

#[tokio::test]
async fn a_pull_request_that_keeps_an_earlier_change_keeps_the_fields_of_that_change() {
    let earlier = Baseline { rendered: "1 changed pod template fields in 1 workloads".into(), ..recorded(vec![user(1000)]) };
    let (ctx, policy, _root) = stage(search_objects(OLD_POD, &search_pod(977, "search:1"), false), Some(PullState::Open)).await;
    let kept = record(&ctx, &policy, &pending(), Some(&earlier), at(0)).await;
    assert_eq!((&kept.change, &kept.fields, &kept.rendered), (&earlier.change, &earlier.fields, &earlier.rendered));
    assert!(kept.before && kept.leaves[0].rendered, "{kept:?}");
    assert_eq!(matching(kept.clone(), None), kept);
}

#[tokio::test]
async fn a_crash_next_to_another_change_of_the_pod_template_is_not_reverted() {
    let crashing = |image: &str| search_objects(NEW_POD, &search_pod(1000, image), true);
    let alone = replay(recorded(vec![user(1000)]), 31, |_| crashing("search:1")).await;
    let stalled = format!("the rollout did not finish within 30 minutes: {SEARCH} pods: not ready: {NEW_POD} app: CrashLoopBackOff; 1/1 updated, 1 ready, 1 available");
    assert_eq!((alone.phase, message(&alone)), (VerificationPhase::Failed, format!("after the change: {stalled}").as_str()));
    assert_eq!(alone.completed_at.as_deref(), Some(stamp(minutes(31)).as_str()));
    let burst = replay(recorded(vec![user(1000)]), 31, |_| crashing("search:2")).await;
    assert_eq!((burst.phase, message(&burst)), (VerificationPhase::Inconclusive, format!("{stalled}, but other changes reached {SEARCH} too (/containers/app/image)").as_str()));
    let healthy = replay(recorded(vec![user(1000)]), 15, |_| search_objects(NEW_POD, &search_pod(1000, "search:2"), false)).await;
    assert_eq!(healthy.phase, VerificationPhase::Passed, "{}", message(&healthy));
    for verdict in [burst, healthy] {
        assert!(verdict.evidence.contains(&format!("other changes reached {SEARCH} too (/containers/app/image)")), "{:?}", verdict.evidence);
    }
}

#[tokio::test]
async fn a_change_replaced_before_the_merge_is_judged_by_its_pods() {
    let hardened = |user: i64, read_only: bool| json!({"containers": [{"name": "app", "image": "search:1", "securityContext": {"runAsUser": user, "readOnlyRootFilesystem": read_only}}]});
    let known = || {
        let workload = Workload { pod: hardened(977, false), ..search(&hardened(977, false)) };
        let leaves = vec![TemplateLeaves { workload: SEARCH.into(), rendered: true, leaves: workload.prints(), recent: None }];
        Baseline { leaves, templates: vec![format!("{SEARCH}={}", fingerprint(&workload.pod.to_string()))], ..recorded(vec![user(568)]) }
    };
    let change = ValueChange { key: "spec.values.defaultPodOptions.containers.app.securityContext.runAsUser".into(), ..ValueChange::default() };
    let plan = ProposalSpec { changes: vec![change], ..ProposalSpec::default() };
    let crashing = |user: i64, read_only: bool| search_objects(NEW_POD, &hardened(user, read_only), true);
    let stale = replay_of(Some(&plan), known(), 5, |_| crashing(1000, false)).await;
    assert_eq!((stale.phase, message(&stale)), (VerificationPhase::Running, format!("waiting for the change to go live: {SEARCH} change: /containers/app/securityContext/runAsUser is 1000, expected 568").as_str()));
    let replaced = || matching(known(), Some("99aa88bb77cc"));
    let failed = replay_of(Some(&plan), replaced(), 31, |_| crashing(1000, false)).await;
    assert_eq!(failed.phase, VerificationPhase::Failed, "{}", message(&failed));
    for (user, read_only) in [(1000, true), (977, true)] {
        let mixed = replay_of(Some(&plan), replaced(), 31, |_| crashing(user, read_only)).await;
        assert_eq!(mixed.phase, VerificationPhase::Inconclusive, "{}", message(&mixed));
        let others = format!("other changes reached {SEARCH} too (/containers/app/securityContext/readOnlyRootFilesystem)");
        assert!(mixed.evidence.contains(&others), "{:?}", mixed.evidence);
    }
}

#[test]
fn a_replaced_change_drops_the_expected_fields() {
    let known = recorded(vec![user(568)]);
    assert_eq!(matching(known.clone(), Some("0a1b2c3d4e5f")), known);
    assert_eq!(matching(known.clone(), None), known);
    let undated = Baseline { change: String::new(), ..known.clone() };
    assert_eq!(matching(undated.clone(), Some("99aa88bb77cc")), undated);
    let replaced = matching(known.clone(), Some("99aa88bb77cc"));
    assert!(replaced.fields.is_empty() && !replaced.leaves[0].rendered && replaced.before);
    assert_eq!((replaced.change.as_str(), replaced.rendered.as_str()), ("99aa88bb77cc", "not rendered: the change was replaced after the baseline"));
    assert_eq!((&replaced.pods, &replaced.leaves[0].leaves), (&known.pods, &known.leaves[0].leaves));
}

#[test]
fn without_a_rendering_only_the_named_fields_and_images_belong_to_the_change() {
    let running = |image: &str, user: i64| search(&search_pod(user, image));
    let found = |workload: &Workload, baseline: &Baseline, images: &[ImageTarget], markers: &[Vec<String>]| others(workload, baseline, SEARCH, &own_images(workload, &[], images), markers);
    let rendered = recorded(vec![user(1000)]);
    assert!(found(&running("search:1", 1000), &rendered, &[], &[]).is_empty());
    assert_eq!(found(&running("search:2", 1000), &rendered, &[], &[]), ["/containers/app/image"]);
    assert!(others(&running("search:2", 1000), &rendered, "Deployment office/redis", &BTreeSet::new(), &[]).is_empty());
    let late = Baseline { before: false, ..rendered.clone() };
    assert!(found(&running("search:2", 1000), &late, &[], &[]).is_empty());
    let unrendered = matching(rendered, Some("99aa88bb77cc"));
    let markers = [vec!["runAsUser".to_string()]];
    assert!(found(&running("search:1", 1000), &unrendered, &[], &markers).is_empty());
    assert_eq!(found(&running("search:1", 1000), &unrendered, &[], &[]), ["/containers/app/securityContext/runAsUser"]);
    assert_eq!(found(&running("search:2", 1000), &unrendered, &[], &markers), ["/containers/app/image"]);
    let wanted = ImageTarget { name: "search".into(), tag: Some("2".into()), digest: None };
    assert!(found(&running("search:2", 1000), &unrendered, &[wanted], &markers).is_empty());
}

#[test]
fn fields_beyond_the_limit_are_known_but_not_checked() {
    let workload = pending().spec.workloads.remove(0);
    let pod = |count: usize, value: &str| {
        let env: Vec<Value> = (0..count).map(|index| json!({"name": format!("V{index:03}"), "value": value})).collect();
        json!({"containers": [{"name": "app", "env": env}]})
    };
    let compared = |count: usize| Comparison {
        renders: 1,
        workloads: vec![workload.clone()],
        pairs: vec![Pair { workload: workload.clone(), release: None, control: pod(count, "a"), candidate: pod(count, "b") }],
        metadata: vec![MetadataChange { workload: workload.clone(), field: LABELS, key: "version".into() }],
        invalid: Vec::new(),
    };
    let found = Expected::of(compared(60));
    assert_eq!((found.fields.len(), found.fields.iter().filter(|field| field.value.is_some()).count()), (61, template::FIELD_LIMIT));
    assert_eq!(found.fields.last().map(|field| field.path.as_str()), Some("/metadata/labels/version"));
    assert_eq!((found.known, found.summary.as_str()), (BTreeSet::from([SEARCH.to_string()]), "60 changed pod template fields in 1 workloads, the first 40 are checked"));
    let large = Expected::of(compared(template::PATH_LIMIT));
    assert_eq!((large.fields.len(), large.known.len()), (template::FIELD_LIMIT, 0));
}

#[test]
fn a_workload_the_change_does_not_touch_does_not_fail_it() {
    let redis = |pod: PodFacts| WorkloadFacts { label: "Deployment office/a-redis".into(), touches: false, ..rollout(&[], vec![pod]) };
    for broken in [1, 4] {
        let pod = |minute: i64| if minute < broken { running_pod("a-redis-0", true) } else { failing_pod("a-redis-0", "CrashLoopBackOff") };
        let verdict = follow(baseline(), |minute| applied(vec![live(), redis(pod(minute))]));
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).ends_with("but the change does not touch Deployment office/a-redis"), "{}", message(&verdict));
    }
}

#[tokio::test]
async fn a_change_rolled_out_minutes_before_the_baseline_is_not_blamed_on_the_next_one() {
    let bumped = |user: i64| search_pod(user, "search:2");
    let (ctx, policy, _root) = stage(cluster_with(&bumped(977), Some(PodState::running(OLD_POD, at(-240))), Vec::new(), "started"), Some(PullState::Open)).await;
    let last = record(&ctx, &policy, &pending(), None, at(-60)).await;
    let leaves = last.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
    let verdict = replay(Baseline { fields: vec![user(1000)], leaves, ..last }, 35, |minute| {
        let pod = match minute {
            1..=3 => PodState::running(NEW_POD, at(30)),
            _ => PodState { restarts: i32::try_from(minute).unwrap() - 2, ended: Some(at(minute * 60 - 20)), ..PodState::waiting(NEW_POD, at(30), "CrashLoopBackOff") },
        };
        cluster_with(&bumped(1000), Some(pod), Vec::new(), "started")
    })
    .await;
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).ends_with(&format!("but the pods of {SEARCH} ran only since 2026-12-13T22:46:00Z when the baseline was recorded")), "{}", message(&verdict));
}
