use super::*;

#[tokio::test]
async fn a_baseline_from_an_earlier_version_says_that_custom_resources_were_not_checked() {
    let cluster = |_| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started");
    let earlier = replay(Baseline { survey: None, ..recorded(vec![user(1000)]) }, 20, cluster).await;
    let current = replay(recorded(vec![user(1000)]), 20, cluster).await;
    assert_eq!((earlier.phase, current.phase), (VerificationPhase::Passed, VerificationPhase::Passed), "{}", message(&earlier));
    assert!(earlier.evidence.contains(&UNSURVEYED.to_string()), "{:?}", earlier.evidence);
    assert!(current.evidence.iter().all(|line| !line.starts_with("custom resources")), "{:?}", current.evidence);
}

#[test]
fn broken_dependents_and_webhooks_fail_once_they_persist() {
    let first = judge(&started(watched()), dependents(&[TLS]), &spec(), minutes(2));
    let second = judge(&first, dependents(&[TLS]), &spec(), minutes(14));
    assert_eq!((first.phase, second.phase), (VerificationPhase::Running, VerificationPhase::Running));
    let failed = judge(&second, dependents(&[TLS]), &spec(), minutes(15));
    assert_eq!(failed.phase, VerificationPhase::Failed);
    assert_eq!(message(&failed), format!("after the change: dependents: {TLS} is no longer ready: Issuing certificate as Secret does not exist (since 2026-12-13T22:52:00Z)"));
    let recovered = judge(&first, dependents(&[]), &spec(), minutes(11));
    let again = judge(&recovered, dependents(&[TLS]), &spec(), minutes(13));
    assert_eq!(judge(&again, dependents(&[TLS]), &spec(), minutes(15)).phase, VerificationPhase::Running);
    let hooked = || {
        let mut found = applied(vec![live()]);
        found.webhooks = vec![format!("webhook {WEBHOOK} has no ready endpoints behind service issuer/issuer-webhook")];
        found
    };
    let first = judge(&started(watched()), hooked(), &spec(), minutes(2));
    assert!(first.checks.iter().any(|check| check.name == WEBHOOKS_CHECK && !check.passed));
    assert_eq!(judge(&first, hooked(), &spec(), minutes(14)).phase, VerificationPhase::Running);
    let failed = judge(&first, hooked(), &spec(), minutes(15));
    assert_eq!(failed.phase, VerificationPhase::Failed);
    assert!(message(&failed).starts_with("after the change: webhooks: webhook webhook.issuer.io has no ready endpoints"));
}

#[test]
fn dependents_count_once_the_rollout_is_finished() {
    let verdict = follow(watched(), |minute| {
        let broken = dependents(if minute < 21 { &[TLS] } else { &[] });
        let pulling = PodFacts { ready: false, ..running_pod(NEW_POD, true) };
        if minute < 20 { Facts { workloads: vec![rollout(&[], vec![pulling])], ..broken } } else { broken }
    });
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 30), "{}", message(&verdict));
}

#[test]
fn a_problem_seen_late_in_the_soak_holds_the_verdict_until_it_settles() {
    let logged = |facts: Facts| soaked(facts, quiet(2));
    let first = judge(&started(watched()), dependents(&[]), &spec(), minutes(2));
    let late = judge(&first, logged(dependents(&[TLS])), &spec(), minutes(12));
    assert_eq!(late.phase, VerificationPhase::Running);
    assert!(message(&late).starts_with(&format!("watching whether this lasts: dependents: {TLS} is no longer ready")), "{}", message(&late));
    assert_eq!(judge(&late, logged(dependents(&[])), &spec(), minutes(13)).phase, VerificationPhase::Passed);
    let lasted = judge(&late, logged(dependents(&[TLS])), &spec(), minutes(15));
    assert_eq!(lasted.phase, VerificationPhase::Inconclusive);
    assert!(message(&lasted).ends_with(", but it stayed ready for 10 minutes after the change went live"), "{}", message(&lasted));
}

const SHOP: &str = "shop.example.io";

fn operator_cluster() -> Cluster {
    let cluster = Cluster::default();
    for kind in ["Queue", "Worker"] {
        cluster.kind(SHOP, kind, "Namespaced", "status");
    }
    cluster.readable(SHOP);
    cluster.grant(&account("office", "default"), None, SHOP, "*/status", "patch");
    cluster.put("Queue", vec![object("shop", "web", "False")]);
    cluster.state().fixed.extend(cluster_with(&search_pod(977, "search:1"), Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
    cluster.put("Worker", vec![object("shop", "web", "True"), object("data", "api", "True"), object("data", "worker", "False")]);
    cluster
}

async fn operated(cluster: &Cluster, changed: &Value) -> VerificationStatus {
    let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
    (ctx.client, ctx.started) = (cluster.client().await, DateTime::default());
    let Baseline { survey, ready, unsteady, unread, .. } = record(&ctx, &policy, &pending(), None, at(-300)).await;
    cluster.asked("");
    cluster.state().fixed.extend(cluster_with(changed, Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"));
    let verification = Verification::new("search", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
    let fields = template::changed_fields(SEARCH, &search_pod(977, "search:1"), changed);
    let mut status = started(Baseline { survey, ready, unsteady, unread, ..recorded(fields) });
    for minute in 1..=30 {
        if minute == 3 {
            cluster.put("Worker", vec![object("shop", "web", "False"), object("data", "api", "True"), object("data", "worker", "False")]);
        }
        let facts = observe(&ctx, &policy, &verification, None, &status, minutes(minute)).await;
        status = judge(&status, facts, &verification.spec, minutes(minute));
        if status.phase.finished() {
            break;
        }
    }
    status
}

#[tokio::test]
async fn an_object_that_breaks_under_the_changed_operator_fails_the_change() {
    let pod = |settings: &[(&str, Value)]| {
        let mut pod = hardened();
        settings.iter().for_each(|(name, value)| pod[name] = value.clone());
        pod
    };
    let cases = [("the same account", pod(&[])), ("no token any more", pod(&[("automountServiceAccountToken", json!(false))])), ("an account without rights", pod(&[("serviceAccountName", json!("web"))]))];
    for (name, changed) in cases {
        let cluster = operator_cluster();
        let verdict = operated(&cluster, &changed).await;
        assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{name}: {}", message(&verdict));
        assert_eq!(message(&verdict), "after the change: dependents: Worker shop/web is no longer ready: Checked: the last check (since 2026-12-13T22:53:00Z)", "{name}");
        assert_eq!(verdict.unready, BTreeMap::from([("Worker shop/web".to_string(), stamp(minutes(3)))]), "{name}");
        assert!(["review", "rules"].iter().all(|request| cluster.asked(request).is_empty()), "{name}");
    }
}

fn reported_at(mut found: Value, status_minute: i64, edited: Option<i64>) -> Value {
    let mut fields = vec![json!({"manager": "operator", "operation": "Update", "apiVersion": format!("{SHOP}/v1"), "subresource": "status", "time": stamp(minutes(status_minute))})];
    fields.extend(edited.map(|minute| json!({"manager": "delivery", "operation": "Apply", "apiVersion": format!("{SHOP}/v1"), "time": stamp(minutes(minute))})));
    found["metadata"]["managedFields"] = json!(fields);
    found
}

fn worker(namespace: &str, name: &str, ready: &str, queue: Option<&str>) -> Value {
    let mut found = object(namespace, name, ready);
    if let Some(queue) = queue {
        found["spec"] = json!({"queueRef": {"kind": "Queue", "name": queue, "namespace": "shop"}});
    }
    found
}

async fn soaked_with(cluster: &Cluster, until: i64, change: impl Fn(&Cluster, i64)) -> VerificationStatus {
    let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
    (ctx.client, ctx.started) = (cluster.client().await, DateTime::default());
    let Baseline { survey, ready, unsteady, records_checks, unread, .. } = record(&ctx, &policy, &pending(), None, at(-300)).await;
    cluster.state().fixed.extend(cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), "started"));
    let verification = Verification::new("search", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
    let fields = template::changed_fields(SEARCH, &search_pod(977, "search:1"), &hardened());
    let mut status = started(Baseline { survey, ready, unsteady, records_checks, unread, ..recorded(fields) });
    for minute in 1..=until {
        change(cluster, minute);
        status = polled_on(&ctx, &policy, &verification, status, minute).await;
        if status.phase.finished() {
            break;
        }
    }
    status
}

async fn polled_on(ctx: &Context, policy: &RemediationPolicy, verification: &Verification, status: VerificationStatus, minute: i64) -> VerificationStatus {
    let facts = observe(ctx, policy, verification, None, &status, minutes(minute)).await;
    let judged = judge(&status, facts, &verification.spec, minutes(minute));
    scheduled(Some(&status), judged, Some(POLL), minutes(minute)).unwrap_or(status)
}

#[tokio::test]
async fn objects_broken_through_something_else_are_not_blamed_on_the_change() {
    let cases = [
        ("another writer breaks the store only", Some((Some(4), "False")), "True"),
        ("another writer breaks the store and its users stop working", Some((Some(4), "False")), "False"),
        ("the server behind the store is down", Some((None, "False")), "False"),
        ("the server behind the objects is down for ten minutes", None, "False"),
    ];
    for references in [false, true] {
        for (name, store, state) in cases {
            let cluster = operator_cluster();
            let queue = references.then_some("store");
            cluster.put("Queue", vec![reported_at(object("shop", "store", "True"), 5, None)]);
            cluster.put("Worker", vec![reported_at(worker("store", "web", "True", queue), 5, None)]);
            let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                if minute == 5 {
                    if let Some((edited, ready)) = store {
                        cluster.put("Queue", vec![reported_at(object("shop", "store", ready), 5, edited)]);
                    }
                    cluster.put("Worker", vec![reported_at(worker("store", "web", state, queue), 5, None)]);
                }
                if minute == 15 {
                    cluster.put("Queue", vec![reported_at(object("shop", "store", "True"), 5, None)]);
                    cluster.put("Worker", vec![reported_at(worker("store", "web", "True", queue), 5, None)]);
                }
            })
            .await;
            assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Inconclusive, 14), "{name} {references}: {}", message(&verdict));
            assert!(message(&verdict).starts_with("dependents: "), "{name}: {}", message(&verdict));
        }
    }
}

#[tokio::test]
async fn an_object_broken_right_after_the_new_pods_took_over_is_blamed_unless_its_store_was_edited() {
    let cases = [
        ("the store was edited", Some((Some(2), "False")), "False", VerificationPhase::Inconclusive),
        ("the store broke without an edit", Some((None, "False")), "False", VerificationPhase::Failed),
        ("only the users broke", None, "False", VerificationPhase::Failed),
    ];
    for references in [false, true] {
        for (name, store, state, phase) in cases {
            let cluster = operator_cluster();
            let queue = references.then_some("store");
            cluster.put("Queue", vec![object("shop", "store", "True")]);
            cluster.put("Worker", vec![worker("store", "web", "True", queue)]);
            let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                if minute == 2 {
                    if let Some((edited, ready)) = store {
                        cluster.put("Queue", vec![reported_at(object("shop", "store", ready), 2, edited)]);
                    }
                    cluster.put("Worker", vec![worker("store", "web", state, queue)]);
                }
            })
            .await;
            assert_eq!((verdict.phase, since_minute(&verdict)), (phase, 14), "{name} {references}: {}", message(&verdict));
        }
    }
}

#[tokio::test]
async fn a_version_that_cannot_do_its_work_fails_with_few_and_many_objects() {
    for count in [3, 300] {
        let workers = |ready: &str, store: Option<&str>| (0..count).map(|index| worker("store", &format!("web-{index:03}"), ready, store)).collect::<Vec<Value>>();
        for (name, store) in [("unreachable provider", Some("store")), ("crash on one kind", None)] {
            let cluster = operator_cluster();
            let queues = |ready: &str| if store.is_some() { vec![object("shop", "store", ready)] } else { vec![object("shop", "store", "True"), object("shop", "other", "True")] };
            cluster.put("Queue", queues("True"));
            cluster.put("Worker", workers("True", store));
            let verdict = soaked_with(&cluster, 60, |cluster, minute| {
                if minute == 2 {
                    cluster.put("Queue", queues("False").into_iter().map(|queue| reported_at(queue, 2, None)).collect());
                    cluster.put("Worker", workers("False", store));
                }
            })
            .await;
            assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{name} {count}: {}", message(&verdict));
        }
        let cluster = operator_cluster();
        cluster.put("Worker", workers("True", Some("store")));
        cluster.put("Queue", vec![object("shop", "store", "True")]);
        let unwritten = soaked_with(&cluster, 60, |_, _| {}).await;
        assert_eq!(unwritten.phase, VerificationPhase::Passed, "{count}: {}", message(&unwritten));
    }
}

#[tokio::test]
async fn a_workload_does_not_answer_for_objects_it_only_reads_or_that_may_not_be_listed() {
    let reader = operator_cluster();
    reader.state().rights.retain(|(holder, _, _)| holder == "self");
    reader.grant(&account("office", "default"), None, SHOP, "workers", "*");
    reader.grant(&account("office", "default"), None, SHOP, "workers/status", "get");
    let verdict = operated(&reader, &hardened()).await;
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
    assert!(verdict.evidence.iter().all(|line| !line.starts_with("custom resources")), "{:?}", verdict.evidence);

    let blind = operator_cluster();
    blind.state().rights.retain(|(holder, _, _)| holder != "self");
    let verdict = operated(&blind, &hardened()).await;
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
    let told: Vec<&String> = verdict.evidence.iter().filter(|line| line.starts_with("custom resources")).collect();
    assert_eq!(told, [&format!("custom resources: not checked, because they may not be listed: queues, workers of {SHOP}")]);
    assert!(blind.asked("list").is_empty());
}

#[tokio::test]
async fn the_rights_are_reviewed_once_a_day_and_kept_in_the_baseline() {
    let cluster = operator_cluster();
    let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
    ctx.client = cluster.client().await;
    let mut baseline: Option<Baseline> = None;
    let mut seen = Vec::new();
    let day = 24 * 60;
    for (minute, account, served) in [(0, "default", true), (5, "default", true), (day - 1, "default", true), (day, "default", false), (day + 5, "default", true), (day + 10, "web", true), (day + 15, "web", true)] {
        let mut pod = search_pod(977, "search:1");
        pod["serviceAccountName"] = json!(account);
        cluster.state().fixed.extend(cluster_with(&pod, Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
        if served {
            cluster.state().fixed.remove("/apis");
        } else {
            cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
        }
        let recorded = record(&ctx, &policy, &pending(), baseline.as_ref(), minutes(minute)).await;
        let survey = recorded.survey.clone().unwrap();
        let reviewed = !cluster.asked("rules").is_empty();
        seen.push((reviewed, survey.kinds.len(), recorded.ready.len(), survey.notes.len() + recorded.unread.len()));
        baseline = Some(recorded);
    }
    let expected = [(true, 2, 2, 0), (false, 2, 2, 0), (false, 2, 2, 0), (false, 2, 0, 1), (true, 2, 2, 0), (true, 0, 0, 0), (false, 0, 0, 0)];
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn a_baseline_without_a_review_says_why_and_asks_again() {
    let cluster = operator_cluster();
    let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
    ctx.client = cluster.client().await;
    cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
    let first = record(&ctx, &policy, &pending(), None, minutes(0)).await;
    let notes = first.survey.clone().unwrap().notes;
    assert!(first.ready.is_empty() && notes.len() == 1 && notes[0].starts_with("they could not be checked: reading the served kinds: "), "{notes:?}");
    cluster.state().fixed.remove("/apis");
    let second = record(&ctx, &policy, &pending(), Some(&first), minutes(5)).await;
    assert_eq!((second.ready.len(), second.survey.unwrap().notes.len()), (2, 0));

    let quiet = operator_cluster();
    let mut pod = search_pod(977, "search:1");
    pod["automountServiceAccountToken"] = json!(false);
    quiet.state().fixed.extend(cluster_with(&pod, Some(PodState::running(OLD_POD, at(-86400))), Vec::new(), "started"));
    ctx.client = quiet.client().await;
    let without = record(&ctx, &policy, &pending(), None, minutes(0)).await;
    assert_eq!((without.survey, without.ready.len(), quiet.asked("").len()), (Some(Survey::default()), 0, 0));
}

#[tokio::test]
async fn a_baseline_remembers_for_an_hour_which_objects_were_not_ready() {
    let cluster = operator_cluster();
    let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
    ctx.client = cluster.client().await;
    let mut baseline: Option<Baseline> = None;
    let mut seen = Vec::new();
    for (minute, state) in [(0, "False"), (5, "True"), (10, "Unknown"), (15, "True"), (60, "True"), (65, "True")] {
        cluster.put("Worker", vec![object("shop", "web", state), object("shop", "api", "True")]);
        let recorded = record(&ctx, &policy, &pending(), baseline.as_ref(), minutes(minute)).await;
        seen.push((recorded.ready.len(), recorded.unsteady.get("Worker shop/web").cloned()));
        baseline = Some(recorded);
    }
    let first = Some(stamp(minutes(0)));
    assert_eq!(seen, [(1, first.clone()), (2, first.clone()), (1, first.clone()), (2, first.clone()), (2, first), (2, None)]);
}

#[test]
fn objects_that_stop_being_ready_in_turns_do_not_fail_the_change() {
    let turns = |until: i64| follow(watched(), |minute| if minute < until { dependents(&[if minute % 2 == 0 { "Worker shop/web" } else { "Worker shop/api" }]) } else { dependents(&[]) });
    let verdict = turns(20);
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 20), "{}", message(&verdict));
    let verdict = turns(60);
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    let verdict = follow(watched(), |minute| dependents(if minute % 2 == 0 { &["Worker shop/web", "Worker shop/api"] } else { &["Worker shop/web"] }));
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Failed, 14), "{}", message(&verdict));
}

#[test]
fn an_object_with_another_possible_cause_never_fails_the_change_but_does_not_hide_one_without() {
    let broken = |name: &str| Dependent { label: name.into(), ..Dependent::default() };
    let found = |items: Vec<Dependent>| Facts { dependents: items, ..applied(vec![live()]) };
    let doubted = || Dependent { changed: Some(("delivery".into(), at(30))), ..broken("Worker shop/api") };
    let alone = follow(watched(), |_| found(vec![doubted()]));
    let reason = "dependents: Worker shop/api is no longer ready (since 2026-12-13T22:51:00Z), but delivery changed it at 2026-12-13T22:50:30Z";
    assert_eq!((alone.phase, message(&alone), since_minute(&alone)), (VerificationPhase::Inconclusive, reason, 14));
    let both = follow(watched(), |minute| found(if minute < 3 { vec![doubted()] } else { vec![doubted(), broken("Worker shop/web")] }));
    let reason = "after the change: dependents: Worker shop/web is no longer ready, Worker shop/api is no longer ready (since 2026-12-13T22:53:00Z)";
    assert_eq!((both.phase, message(&both), since_minute(&both)), (VerificationPhase::Failed, reason, 14));
    let healed = follow(watched(), |minute| found(if minute == 14 { vec![doubted(), broken("Worker shop/web")] } else { vec![doubted()] }));
    assert_eq!((healed.phase, since_minute(&healed)), (VerificationPhase::Inconclusive, 14), "{}", message(&healed));
}
