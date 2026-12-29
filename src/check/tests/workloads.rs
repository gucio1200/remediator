use super::*;

const OTHER: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

#[test]
fn workload_progress_compares_with_the_desired_count() {
    assert_eq!(deployment(3, 3, 2).progress.verdict(), (true, "2/2 updated, 2 ready, 2 available".to_string()));
    assert_eq!(deployment(4, 3, 2).progress.verdict(), (false, "generation 4 is not observed yet".to_string()));
    assert_eq!(deployment(3, 3, 1).progress.verdict(), (false, "2/2 updated, 1 ready, 1 available".to_string()));
    let statefulset = Workload::read(&json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {"name": "db", "namespace": "database", "generation": 1},
        "spec": {"replicas": 3, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {"spec": {"containers": [{"name": "db"}]}}},
        "status": {"observedGeneration": 1, "replicas": 3, "updatedReplicas": 3, "readyReplicas": 3, "availableReplicas": 2}
    }));
    assert_eq!(statefulset.unwrap().progress.verdict(), (false, "3/3 updated, 3 ready, 2 available".to_string()));
    let daemonset = Workload::read(&json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": "agent", "namespace": "monitoring", "generation": 2},
        "spec": {"selector": {"matchLabels": {"app": "agent"}}, "template": {"spec": {"containers": [{"name": "agent"}]}}},
        "status": {"observedGeneration": 2, "currentNumberScheduled": 4, "desiredNumberScheduled": 4, "numberMisscheduled": 0, "numberReady": 4, "numberAvailable": 4, "updatedNumberScheduled": 4}
    }));
    assert_eq!(daemonset.unwrap().progress.verdict(), (true, "4/4 updated, 4 ready, 4 available".to_string()));
    let workload = deployment(1, 1, 2);
    assert_eq!(workload.labels, BTreeMap::from([("app.kubernetes.io/name".to_string(), "shop".to_string())]));
    assert_eq!(workload.pod["containers"][0]["name"], "app");
    assert!(workload.cron.is_none());
}

#[test]
fn cronjobs_read_their_schedule_and_job_template() {
    let cronjob = Workload::read(&json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "report", "namespace": "monitoring", "uid": "c0ffee"},
        "spec": {
            "schedule": "*/5 * * * *",
            "jobTemplate": {"spec": {"template": {
                "metadata": {"labels": {"app.kubernetes.io/name": "report"}},
                "spec": {"restartPolicy": "OnFailure", "containers": [{"name": "smartctl", "image": "ghcr.io/example/smartctl:7.5"}]}
            }}}
        }
    }));
    let workload = cronjob.unwrap();
    let schedule = workload.cron.unwrap();
    assert_eq!((schedule.schedule.as_str(), schedule.suspended, schedule.uid.as_str()), ("*/5 * * * *", false, "c0ffee"));
    assert_eq!(workload.pod["containers"][0]["name"], "smartctl");
    assert_eq!(workload.labels.get("app.kubernetes.io/name").map(String::as_str), Some("report"));
    assert_eq!(workload.progress, Progress::default());
}

#[test]
fn containers_that_wait_for_an_image_of_others_are_not_failing() {
    let facts = |pod: &Pod, images: &[&str]| {
        let found = pod_facts(pod, true, &images.iter().map(ToString::to_string).collect());
        (found.failing, found.blocked, found.errors)
    };
    assert_eq!(facts(&pod("shop-1", None, Some("CrashLoopBackOff")), &[]), (true, false, vec!["shop-1 app: CrashLoopBackOff".to_string()]));
    let pulling = pod("shop-2", Some("ErrImagePull"), Some("PodInitializing"));
    assert_eq!(facts(&pulling, &["/containers/app/image"]), (false, false, vec!["shop-2 init: ErrImagePull".to_string()]));
    assert!(facts(&pulling, &["/initContainers/init/image"]).0);
    assert_eq!(facts(&pod("shop-3", None, Some("ContainerCreating")), &[]), (true, false, Vec::new()));
    assert_eq!(facts(&pod("shop-4", None, None), &[]), (false, false, Vec::new()));
    assert!(facts(&pod("shop-5", None, Some("CreateContainerConfigError")), &[]).1);
}

#[test]
fn only_recent_restarts_are_problems() {
    let restarted_pod: Pod = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": OLD_POD, "namespace": "office"},
        "status": {
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{
                "name": "app", "image": "search", "imageID": "", "ready": true, "restartCount": 3,
                "state": {"running": {}},
                "lastState": {"terminated": {"exitCode": 1, "finishedAt": "2026-12-13T22:30:00Z"}}
            }]
        }
    }))
    .unwrap();
    assert_eq!((restarts(&restarted_pod), restarted(&restarted_pod)), (3, parse_time("2026-12-13T22:30:00Z")));
    let workload = pending().spec.workloads.remove(0);
    let problems = |now| examine(&workload, &deployment(1, 1, 2), std::slice::from_ref(&restarted_pod), now);
    assert_eq!(problems(at(0)), [format!("{SEARCH}: pod {OLD_POD} restarted at 2026-12-13T22:30:00Z, 3 restarts")]);
    assert!(problems(minutes(41)).is_empty());
    let unfinished = examine(&workload, &deployment(1, 1, 1), &[], at(0));
    assert_eq!(unfinished, [format!("{SEARCH}: 2/2 updated, 1 ready, 1 available")]);
}

#[test]
fn expected_images_match_by_digest_or_else_by_tag() {
    let deployed = ImageRef::parse(&format!("{NAME}:4.0.0-patched@{DIGEST}")).unwrap();
    let wanted = |tag: Option<&str>, digest: Option<&str>| ImageTarget { name: NAME.into(), tag: tag.map(Into::into), digest: digest.map(Into::into) };
    assert!(deployed_as(&wanted(Some("4.0.0"), Some(DIGEST)), &deployed));
    assert!(!deployed_as(&wanted(Some("4.0.0-patched"), Some(OTHER)), &deployed));
    assert!(deployed_as(&wanted(Some("4.0.0-patched"), None), &deployed));
    assert!(!deployed_as(&wanted(Some("4.0.0"), None), &deployed));
    let upstream = ImageTarget { name: "ghcr.io/example/shop".into(), tag: None, digest: Some(DIGEST.into()) };
    assert!(!deployed_as(&upstream, &deployed));
    let python = ImageTarget { name: "docker.io/library/python".into(), tag: Some("3.15-alpine".into()), digest: None };
    assert!(deployed_as(&python, &ImageRef::parse("python:3.15-alpine").unwrap()));
}

#[test]
fn missing_images_are_named() {
    let template = deployment(1, 1, 2).template;
    assert!(missing_images(Some(&template), &[expected()]).is_empty());
    let init = ImageTarget { name: "busybox".into(), tag: Some("1.37".into()), digest: None };
    assert!(missing_images(Some(&template), &[init]).is_empty());
    let old = ImageTarget { name: "ghcr.io/example/shop".into(), tag: Some("4.0.0".into()), digest: None };
    assert_eq!(missing_images(Some(&template), &[old]), ["ghcr.io/example/shop:4.0.0"]);
}

#[test]
fn pod_selectors_combine_labels_and_expressions() {
    let selector: LabelSelector = serde_json::from_value(json!({
        "matchLabels": {"app": "shop"},
        "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]
    }))
    .unwrap();
    assert_eq!(pod_selector(selector).unwrap().to_string(), "app=shop,tier in (web)");
    assert!(pod_selector(LabelSelector::default()).is_err());
}

#[test]
fn workloads_are_checked_once() {
    let workload = |api_version: &str, kind: &str, container: Option<&str>| WorkloadRef {
        api_version: api_version.into(),
        kind: kind.into(),
        namespace: "store".into(),
        name: "shop".into(),
        container: container.map(Into::into),
    };
    let distinct = unique(&[workload("apps/v1", "Deployment", Some("app")), workload("apps/v1", "Deployment", Some("sidecar")), workload("apps/v1", "Deployment", None)]);
    assert_eq!(distinct, [workload("apps/v1", "Deployment", None)]);
    assert_eq!(label(&workload("apps/v1", "DaemonSet", None)), "DaemonSet store/shop");
    let extra = Baseline { workloads: vec![workload("apps/v1", "Deployment", None), workload("apps/v1", "StatefulSet", None)], ..Baseline::default() };
    let spec = VerificationSpec { workloads: vec![workload("apps/v1", "Deployment", Some("app"))], ..VerificationSpec::default() };
    assert_eq!(checked_workloads(&spec, &extra), [workload("apps/v1", "Deployment", None), workload("apps/v1", "StatefulSet", None)]);
}

#[test]
fn only_the_second_crash_of_a_container_that_is_not_ready_counts() {
    let ended = |last: Value, restarts: i32, ready: bool, state: Value| {
        let container = json!({"name": "app", "image": "search", "imageID": "", "ready": ready, "restartCount": restarts, "state": state, "lastState": {"terminated": last}});
        let starting = json!({"name": "metrics", "image": "metrics", "imageID": "", "ready": false, "restartCount": 0, "state": {"running": {}}});
        crashed_again(&serde_json::from_value(json!({"apiVersion": "v1", "kind": "Pod", "metadata": {}, "status": {"containerStatuses": [container, starting]}})).unwrap())
    };
    let crashed = |restarts: i32, ready: bool, state: Value| ended(json!({"exitCode": 1, "finishedAt": stamp(at(680))}), restarts, ready, state);
    let waiting = |reason: &str| json!({"waiting": {"reason": reason}});
    let running = || json!({"running": {}});
    assert_eq!(ended(json!({"exitCode": 255, "reason": "Unknown", "finishedAt": stamp(at(680))}), 2, false, running()), None);
    assert_eq!(ended(json!({"exitCode": 255, "reason": "Error", "finishedAt": stamp(at(680))}), 2, false, running()), Some(at(680)));
    assert_eq!(ended(json!({"exitCode": 0, "reason": "Completed", "finishedAt": stamp(at(680))}), 2, false, running()), Some(at(680)));
    assert_eq!(crashed(1, false, waiting("CrashLoopBackOff")), Some(at(680)));
    assert_eq!(crashed(2, false, running()), Some(at(680)));
    assert_eq!(crashed(1, false, running()), None);
    assert_eq!(crashed(0, false, waiting("ContainerCreating")), None);
    assert_eq!(crashed(2, true, running()), None);
}

async fn shop(status: StatusCode, object: &Value, ready: bool) -> (Context, tempfile::TempDir) {
    let kinds = json!([{"name": "workers", "singularName": "worker", "namespaced": true, "kind": "Worker", "verbs": ["get"]}]);
    let pod = json!({
        "metadata": {"name": "web-1", "namespace": "shop", "creationTimestamp": "2026-12-13T22:30:00Z"},
        "spec": {"containers": [{"name": "app"}]},
        "status": {"conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}
    });
    let list = |items: Vec<Value>| json!({"metadata": {}, "items": items});
    let (client, _) = storage(vec![
        ("/apis/example.com/v1", StatusCode::OK, json!({"groupVersion": "example.com/v1", "resources": kinds})),
        ("/apis/example.com/v1/namespaces/shop/workers/web", status, object.clone()),
        ("/apis/apps/v1/namespaces/shop/deployments/web", status, object.clone()),
        ("/apis/apps/v1/namespaces/shop/statefulsets/web", StatusCode::FORBIDDEN, refusal(StatusCode::FORBIDDEN)),
        ("/apis/apps/v1/namespaces/shop/daemonsets/web", StatusCode::INTERNAL_SERVER_ERROR, refusal(StatusCode::INTERNAL_SERVER_ERROR)),
        ("/api/v1/namespaces/shop/pods", StatusCode::OK, list(vec![pod])),
        ("/apis/events.k8s.io/v1/namespaces/shop/events", StatusCode::OK, list(Vec::new())),
    ])
    .await;
    let root = tempfile::tempdir().unwrap();
    let mut ctx = context(root.path(), "exit 0");
    ctx.client = client;
    (ctx, root)
}

fn web(api_version: &str, kind: &str) -> WorkloadRef {
    WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "shop".into(), name: "web".into(), container: None }
}

fn web_object(spec: Value, status: Value) -> Value {
    let mut object = json!({"metadata": {"name": "web", "namespace": "shop", "generation": 2}, "spec": {"selector": {"matchLabels": {"app": "web"}}}, "status": status});
    object["spec"].as_object_mut().unwrap().extend(spec.as_object().unwrap().clone());
    object
}

fn rolled_out() -> Value {
    web_object(json!({"template": {"spec": {"containers": [{"name": "app"}]}}}), json!({"observedGeneration": 2, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}))
}

fn refusal(status: StatusCode) -> Value {
    json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "no", "reason": "no", "code": status.as_u16()})
}

#[tokio::test]
async fn other_kinds_are_followed_like_a_deployment_or_skipped_with_the_reason() {
    let outcome = async |workload: &WorkloadRef, status: StatusCode, object: &Value, known: bool| {
        let (ctx, _root) = shop(status, object, true).await;
        let leaves = known.then(|| TemplateLeaves { workload: label(workload), ..TemplateLeaves::default() });
        let previous = started(Baseline { leaves: leaves.into_iter().collect(), ..Baseline::default() });
        let facts = inspect(&ctx, workload, &VerificationSpec::default(), &previous, &[], &mut Events::default(), at(0)).await.0;
        let pods: Vec<String> = facts.pods.into_iter().map(|pod| pod.name).collect();
        (facts.progress.map(|progress| (progress, pods)), facts.skipped, facts.problem)
    };
    let (deployment, worker) = (web("apps/v1", "Deployment"), web("example.com/v1", "Worker"));
    let followed = (Some(((true, "1/1 updated, 1 ready, 1 available".to_string()), vec!["web-1".to_string()])), None, None);
    for (workload, known) in [(&deployment, false), (&worker, false), (&worker, true)] {
        assert_eq!(outcome(workload, StatusCode::OK, &rolled_out(), known).await, followed, "{} {known}", workload.kind);
    }
    let uncounted = web_object(json!({"template": {"spec": {"containers": [{"name": "app"}]}}}), json!({"observedGeneration": 2}));
    let bare = web_object(json!({"containers": [{"name": "app"}]}), json!({"observedGeneration": 2}));
    let mut unselected = rolled_out();
    unselected["spec"]["selector"] = Value::Null;
    let unread = [
        (StatusCode::OK, uncounted, "it has no update strategy and no count of updated pods"),
        (StatusCode::OK, bare, "it has no pod template"),
        (StatusCode::OK, unselected, "the pod selector is empty"),
        (StatusCode::FORBIDDEN, refusal(StatusCode::FORBIDDEN), "the operator may not get workers.example.com"),
        (StatusCode::NOT_FOUND, refusal(StatusCode::NOT_FOUND), "not found"),
    ];
    for (status, object, reason) in unread {
        assert_eq!(outcome(&worker, status, &object, false).await, (None, Some(format!("not checked: {reason}")), None), "new to the baseline: {reason}");
        assert_eq!(outcome(&worker, status, &object, true).await, (None, None, Some(reason.to_string())), "known to the baseline: {reason}");
    }
    for (status, reason) in [(StatusCode::FORBIDDEN, "the operator may not get deployments.apps"), (StatusCode::NOT_FOUND, "not found")] {
        assert_eq!(outcome(&deployment, status, &refusal(status), false).await, (None, None, Some(reason.to_string())));
    }
    let broken = StatusCode::INTERNAL_SERVER_ERROR;
    let (_, skipped, problem) = outcome(&worker, broken, &refusal(broken), false).await;
    assert_eq!(skipped, None);
    assert!(problem.as_ref().is_some_and(|problem| problem.starts_with("could not be read: reading Worker shop/web: ")), "{problem:?}");
}

#[tokio::test]
async fn only_workloads_that_could_be_checked_are_healthy() {
    let (deployment, worker, unserved) = (web("apps/v1", "Deployment"), web("example.com/v1", "Worker"), web("example.com/v1", "Database"));
    let (forbidden, broken) = (web("apps/v1", "StatefulSet"), web("apps/v1", "DaemonSet"));
    let gone = WorkloadRef { name: "api".into(), ..deployment.clone() };
    let cases = [
        ("a custom kind", vec![&worker], true, true),
        ("a pod that is not ready", vec![&worker], false, false),
        ("only a kind the cluster does not serve", vec![&unserved], true, false),
        ("a kind the cluster does not serve next to a healthy workload", vec![&deployment, &unserved], true, true),
        ("a workload that is gone next to a healthy one", vec![&deployment, &gone], true, false),
        ("a built-in kind the operator may not read next to a healthy workload", vec![&deployment, &forbidden], true, false),
        ("an error of the API next to a healthy workload", vec![&deployment, &broken], true, false),
    ];
    for (case, workloads, ready, expected) in cases {
        let (ctx, _root) = shop(StatusCode::OK, &rolled_out(), ready).await;
        let workloads: Vec<WorkloadRef> = workloads.into_iter().cloned().collect();
        assert_eq!(healthy(&ctx, &workloads).await, expected, "{case}");
    }
}
