use super::*;
use crate::api::LateWatch;
use crate::check::late::{PAUSE, begin, look};

const NO_TEMPORARY: &str = "FileNotFoundError: [Errno 2] No usable temporary directory found in ['/tmp', '/var/tmp', '/usr/tmp', '/config']";
const PASSED_AT: i64 = 11;
const WEEK: i64 = 7 * 24 * 60;

fn app(image: &str, mut context: Value) -> Value {
    context["runAsUser"] = context.get("runAsUser").cloned().unwrap_or_else(|| json!(977));
    json!({"containers": [{"name": "app", "image": image, "securityContext": context, "volumeMounts": [{"name": "config", "mountPath": "/config"}]}]})
}

fn read_only() -> Value {
    json!({"readOnlyRootFilesystem": true})
}

fn dropped() -> Value {
    json!({"capabilities": {"drop": ["ALL"]}})
}

fn checked() -> VerificationSpec {
    VerificationSpec { merged_sha: "0748786".into(), ..pending().spec }
}

fn passed(context: Value) -> VerificationStatus {
    changed(&app("search:1", json!({})), &app("search:1", context))
}

fn changed(before: &Value, after: &Value) -> VerificationStatus {
    let (before, after) = (search(before), search(after));
    let leaves = vec![TemplateLeaves { workload: SEARCH.into(), rendered: true, leaves: before.prints(), recent: None }];
    let baseline = Baseline { fields: template::changed_fields(SEARCH, &before.pod, &after.pod), leaves, phrases: lines::phrases(), ..baseline() };
    let (applied_at, live_since, completed_at) = (Some(stamp(at(0))), Some(stamp(at(0))), Some(stamp(minutes(PASSED_AT))));
    let checks = vec![GateCheck { name: LOGS_CHECK.into(), passed: true, message: "no new permission errors in 2 log reads".into(), since: None }];
    VerificationStatus { phase: VerificationPhase::Passed, applied_at, live_since, completed_at, checks, ..started(baseline) }
}

fn watching(context: Value) -> VerificationStatus {
    let status = begin(passed(context), None, 7, minutes(PASSED_AT));
    assert!(status.watch.is_some(), "{:?}", status.baseline);
    status
}

fn running(spec: &Value, log: &[(i64, &str)]) -> Vec<(String, Value)> {
    cluster_with(spec, Some(PodState::running(NEW_POD, at(30))), Vec::new(), &logged(log))
}

async fn looked(status: VerificationStatus, minute: i64, objects: Vec<(String, Value)>) -> (VerificationStatus, Option<Duration>) {
    let (ctx, _policy, _root) = stage_at(objects, Some(PullState::Merged), minutes(minute)).await;
    look(&ctx, &checked(), status, 7, minutes(minute)).await
}

async fn fails(status: VerificationStatus, spec: &Value, log: &[(i64, &str)]) -> bool {
    let (seen, wait) = looked(status, 40, running(spec, log)).await;
    assert_eq!((seen.phase == VerificationPhase::Failed, seen.watch.is_some(), seen.phase == VerificationPhase::Passed), (wait.is_none(), true, wait == Some(PAUSE)), "{}", message(&seen));
    seen.phase == VerificationPhase::Failed
}

fn change(key: &str, value: &str) -> ProposalSpec {
    ProposalSpec { changes: vec![ValueChange { key: key.into(), value: value.into(), ..ValueChange::default() }], ..ProposalSpec::default() }
}

#[tokio::test]
async fn an_error_the_app_meets_first_hours_later_fails_the_change() {
    let spec = app("search:1", read_only());
    let (quiet, wait) = looked(watching(read_only()), 1190, running(&spec, &[(40, "ready")])).await;
    assert_eq!((quiet.phase, wait), (VerificationPhase::Passed, Some(PAUSE)));
    assert_eq!(quiet.watch.as_ref().map(|watch| (watch.looked_at.clone(), watch.until.clone())), Some((stamp(minutes(1190)), stamp(minutes(PASSED_AT + WEEK)))));
    let (failed, wait) = looked(quiet, 1220, running(&spec, &[(40, "ready"), (1195 * 60, NO_TEMPORARY)])).await;
    let problem = format!("1 new permission error line: {NO_TEMPORARY}");
    assert_eq!((failed.phase, wait, message(&failed)), (VerificationPhase::Failed, None, format!("20 hours after the change: permission errors: {problem}").as_str()));
    assert_eq!(failed.completed_at, Some(stamp(minutes(1220))));
    let logs: Vec<(bool, &str)> = failed.checks.iter().filter(|check| check.name == LOGS_CHECK).map(|check| (check.passed, check.message.as_str())).collect();
    assert_eq!(logs, [(false, problem.as_str())]);
    assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(failed)), minutes(1250)), None);
}

#[tokio::test]
async fn the_time_since_the_change_is_told_in_plain_words() {
    let spec = app("search:1", read_only());
    for (minute, told) in [(41, "41 minutes"), (119, "119 minutes"), (120, "2 hours"), (47 * 60 + 59, "47 hours"), (48 * 60, "2 days"), (WEEK, "7 days")] {
        let (failed, _) = looked(watching(read_only()), minute, running(&spec, &[(minute * 60 - 30, NO_TEMPORARY)])).await;
        assert!(message(&failed).starts_with(&format!("{told} after the change: permission errors: ")), "{}", message(&failed));
    }
}

#[tokio::test]
async fn only_the_errors_a_change_can_cause_count_against_it() {
    let read_only_errors = [
        NO_TEMPORARY,
        "Could not find a temporary directory",
        "OSError: [Errno 30] Read-only file system: '/app/cache'",
        "could not save the state: EROFS",
        "sqlite3.OperationalError: attempt to write a readonly database",
        "sqlite3.OperationalError: unable to open database file",
        "ENOENT: no such file or directory, mkdir '/app/cache/fonts'",
    ];
    for line in read_only_errors {
        assert!(fails(watching(read_only()), &app("search:1", read_only()), &[(1500, line)]).await, "{line}");
    }
    let others = ["login failed: permission denied for user search", "setgroups: Operation not permitted", "EACCES: open '/app/cache'"];
    for line in others {
        assert!(!fails(watching(read_only()), &app("search:1", read_only()), &[(1500, line)]).await, "{line}");
    }
    let settings = [dropped(), json!({"runAsUser": 1000}), json!({"allowPrivilegeEscalation": false}), json!({"seccompProfile": {"type": "RuntimeDefault"}})];
    for setting in settings {
        for line in others.iter().chain(&read_only_errors) {
            assert!(fails(watching(setting.clone()), &app("search:1", setting.clone()), &[(1500, line)]).await, "{setting}: {line}");
        }
    }
}

#[tokio::test]
async fn errors_from_before_the_change_or_about_a_volume_do_not_count() {
    let spec = app("search:1", read_only());
    let mut known = watching(read_only());
    known.baseline.as_mut().unwrap().permission_errors = lines::shapes(&lines::permission_lines(NO_TEMPORARY, OLD_POD, 0, &[])).into_iter().collect();
    assert!(!fails(known, &spec, &[(1500, NO_TEMPORARY)]).await);
    assert!(!fails(watching(read_only()), &spec, &[(300, NO_TEMPORARY)]).await, "the check before the watch has read this line");
    let lines = [
        ("OSError: [Errno 30] Read-only file system: '/config/cache'", false),
        ("OSError: [Errno 30] Read-only file system: '/configuration'", true),
        ("EROFS: read-only file system, rename '/app/index' -> '/config/index'", false),
        ("sysctl: error writing /proc/sys/net/core/somaxconn: Read-only file system", false),
        ("cannot write /etc/hosts: Read-only file system", false),
        ("cannot write /etc/resolv.conf: Read-only file system", true),
        ("unable to open database file: /config/search.db", false),
        ("{\"msg\":\"no such file or directory, mkdir\",\"path\":\"/config/fonts\"}", false),
        ("open /app/index: read-only file system", true),
    ];
    for (line, counts) in lines {
        assert_eq!(fails(watching(read_only()), &spec, &[(1500, line)]).await, counts, "{line}");
    }
}

#[tokio::test]
async fn in_doubt_only_a_line_that_proves_the_read_only_root_counts() {
    const DENIED_ONCE: &[(i64, &str)] = &[(1500, "open /app/index: permission denied")];
    const DENIED_TWICE: &[(i64, &str)] = &[(1500, "open /app/index: permission denied"), (1700, "open /app/index: permission denied")];
    let partly = |mut status: VerificationStatus| {
        status.baseline.as_mut().unwrap().whole_logs = BTreeMap::from([(SEARCH.to_string(), false)]);
        status
    };
    let recent = |mut status: VerificationStatus| {
        status.baseline.as_mut().unwrap().leaves[0].recent = Some(stamp(at(-300)));
        status
    };
    let spec = app("search:1", dropped());
    assert!(!fails(partly(watching(dropped())), &spec, DENIED_ONCE).await);
    assert!(fails(partly(watching(dropped())), &spec, DENIED_TWICE).await);
    assert!(!fails(recent(watching(dropped())), &spec, DENIED_TWICE).await);
    assert!(!fails(watching(dropped()), &app("search:2", dropped()), DENIED_TWICE).await);

    let lines = [
        (NO_TEMPORARY, true),
        ("OSError: [Errno 30] Read-only file system: '/app/cache'", true),
        ("could not save the state: read-only file system", false),
        ("sqlite3.OperationalError: unable to open database file", false),
    ];
    for (line, proven) in lines {
        let log = [(1500, line)];
        assert_eq!(fails(partly(watching(read_only())), &app("search:1", read_only()), &log).await, proven, "a part of the old logs: {line}");
        assert_eq!(fails(recent(watching(read_only())), &app("search:1", read_only()), &log).await, proven, "young old pods: {line}");
        assert_eq!(fails(watching(read_only()), &app("search:2", read_only()), &log).await, proven, "a later update: {line}");
        assert!(!fails(watching(dropped()), &app("search:2", dropped()), &log).await, "a writable root and a later update: {line}");
    }
}

#[tokio::test]
async fn only_the_part_of_the_change_that_is_still_there_is_blamed() {
    let both = json!({"readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}});
    let denied = [(1500, "bind: Permission denied")];
    assert!(fails(watching(both.clone()), &app("search:1", both.clone()), &denied).await);
    assert!(!fails(watching(both.clone()), &app("search:1", read_only()), &denied).await);
    assert!(fails(watching(both), &app("search:1", read_only()), &[(1500, NO_TEMPORARY)]).await);
}

#[tokio::test]
async fn the_watch_ends_quietly_after_its_days_or_once_the_change_is_gone() {
    let (spec, broken) = (app("search:1", read_only()), [(1500, NO_TEMPORARY), ((PASSED_AT + WEEK) * 60, NO_TEMPORARY)]);
    let ended = |(status, wait): (VerificationStatus, Option<Duration>)| {
        assert_eq!((status.phase, status.watch, wait), (VerificationPhase::Passed, None, None));
        assert_eq!((status.message, status.completed_at), (None, Some(stamp(minutes(PASSED_AT)))));
    };
    ended(looked(watching(read_only()), PASSED_AT + WEEK, running(&spec, &[(40, "ready")])).await);
    let (last, _) = looked(watching(read_only()), PASSED_AT + WEEK + 1, running(&spec, &broken)).await;
    assert_eq!(last.phase, VerificationPhase::Failed, "the last look covers the time since the one before");
    ended(looked(watching(read_only()), 40, running(&app("search:1", json!({})), &broken)).await);
    ended(looked(watching(read_only()), 40, Vec::new()).await);
    let (ctx, _policy, _root) = stage(running(&spec, &broken), Some(PullState::Merged)).await;
    ended(look(&ctx, &checked(), watching(read_only()), 0, minutes(40)).await);
}

#[tokio::test]
async fn a_missing_temporary_directory_is_no_sign_when_the_app_has_one_on_a_volume() {
    for (path, counts) in [("/tmp", false), ("/var/tmp", false), ("/data", true)] {
        let mut spec = app("search:1", read_only());
        spec["containers"][0]["volumeMounts"].as_array_mut().unwrap().push(json!({"name": "scratch", "mountPath": path}));
        let status = begin(changed(&app("search:1", json!({})), &spec), None, 7, minutes(PASSED_AT));
        assert_eq!(fails(status, &spec, &[(1500, NO_TEMPORARY)]).await, counts, "{path}");
    }
}

#[tokio::test]
async fn only_the_containers_that_the_change_touches_are_blamed() {
    let pod = |own: Value, shared: Value| {
        let mut spec = app("search:1", own);
        spec["containers"].as_array_mut().unwrap().push(json!({"name": "proxy", "image": "proxy:1", "volumeMounts": [{"name": "scratch", "mountPath": "/tmp"}]}));
        spec["securityContext"] = shared;
        spec
    };
    let (own, shared) = (pod(read_only(), json!({})), pod(json!({}), json!({"runAsGroup": 1000})));
    let cases = [(&own, "app", NO_TEMPORARY, true), (&own, "proxy", NO_TEMPORARY, false), (&shared, "app", "bind: Permission denied", true), (&shared, "proxy", "bind: Permission denied", true)];
    for (after, container, line, counts) in cases {
        let status = begin(changed(&pod(json!({}), json!({})), after), None, 7, minutes(PASSED_AT));
        let (mut ctx, _policy, _root) = stage(Vec::new(), Some(PullState::Merged)).await;
        let (objects, own) = (running(after, &[(1500, line)]), format!("container={container}&"));
        let objects = objects.iter().map(|(path, body)| (path.as_str(), StatusCode::OK, body.clone())).collect();
        (ctx.client, _) = serving(objects, move |log, query| if format!("{query}&").contains(&own) { served(log, query, minutes(40)) } else { Vec::new() }).await;
        let (seen, _) = look(&ctx, &checked(), status, 7, minutes(40)).await;
        assert_eq!(seen.phase == VerificationPhase::Failed, counts, "{container}: {}", message(&seen));
    }
}

#[tokio::test]
async fn only_pods_that_carry_the_change_are_read() {
    let spec = app("search:1", read_only());
    let mut leaving = running(&spec, &[(1500, NO_TEMPORARY)]);
    let old = app("search:1", json!({}));
    leaving[2].1["items"][0]["spec"] = old.clone();
    leaving[3].1["spec"] = old;
    for objects in [leaving, cluster_with(&spec, None, Vec::new(), "")] {
        let (kept, wait) = looked(watching(read_only()), 40, objects).await;
        assert_eq!((kept.phase, kept.watch.is_some(), wait), (VerificationPhase::Passed, true, Some(PAUSE)), "{}", message(&kept));
    }
}

#[test]
fn only_changes_that_can_fail_late_are_watched() {
    let root = "spec.values.controllers.search.containers.app.securityContext.readOnlyRootFilesystem";
    let patch = r#"{"kustomize": {"patches": [{"target": {"kind": "Deployment"}, "patch": "[{\"op\": \"add\", \"path\": \"/spec/template/spec/containers/0/securityContext\", \"value\": {\"readOnlyRootFilesystem\": true}}]"}]}}"#;
    let update = ProposalSpec { replacements: vec![Default::default()], ..ProposalSpec::default() };
    let cases = [
        (Some(change(root, "true")), 7, true),
        (Some(change("spec.postRenderers[+]", patch)), 7, true),
        (None, 7, true),
        (None, u32::MAX, true),
        (Some(change(root, "true")), 0, false),
        (Some(update), 7, false),
        (Some(change("spec.values.controllers.search.containers.app.image.tag", "2.0.0")), 7, false),
        (Some(change("spec.values.controllers.search.containers.app.probes.liveness.enabled", "true")), 7, false),
    ];
    for (change, days, watched) in cases {
        let status = begin(passed(read_only()), change.as_ref(), days, minutes(PASSED_AT));
        assert_eq!(status.watch.as_ref().is_some_and(|watch| parse_time(&watch.until).is_some()), watched, "{change:?} for {days} days");
        assert_eq!(VerificationStatus { watch: None, ..status }, passed(read_only()));
    }
    for phase in [VerificationPhase::Running, VerificationPhase::Failed, VerificationPhase::Inconclusive] {
        assert_eq!(begin(VerificationStatus { phase, ..passed(read_only()) }, None, 7, minutes(PASSED_AT)).watch, None, "{phase:?}");
    }
    let phrases = |context: Value| watching(context).watch.unwrap().phrases;
    assert_eq!((phrases(dropped()), phrases(read_only()).len()), (lines::phrases(), 7));
    let without = |baseline: Baseline| begin(VerificationStatus { baseline: Some(baseline), ..passed(read_only()) }, None, 7, minutes(PASSED_AT)).watch;
    let known = passed(read_only()).baseline.unwrap();
    assert_eq!(without(Baseline { fields: vec![user(1000)], ..known.clone() }).unwrap().phrases, known.phrases);
    assert_eq!(without(Baseline { fields: Vec::new(), ..known.clone() }), None);
    assert_eq!(without(unproven(known.clone())), None);
    assert_eq!(without(Baseline { whole_logs: BTreeMap::new(), ..known.clone() }), None, "the old logs could not be read");
    assert_eq!(without(Baseline { phrases: vec!["permission denied".into()], ..known }), None, "the old logs were never searched for these errors");
}

#[tokio::test]
async fn a_look_that_misses_something_is_repeated_from_the_same_point() {
    let spec = app("search:1", read_only());
    let mut silent = running(&spec, &[]);
    silent.retain(|(path, _)| !path.ends_with("/log"));
    let (kept, wait) = looked(watching(read_only()), 40, silent).await;
    assert_eq!((kept, wait), (watching(read_only()), Some(PAUSE)));

    let (mut ctx, _policy, _root) = stage(Vec::new(), Some(PullState::Merged)).await;
    let objects = running(&spec, &[(1500, NO_TEMPORARY)]);
    let refused = objects.iter().map(|(path, body)| (path.as_str(), StatusCode::INTERNAL_SERVER_ERROR, body.clone())).collect();
    (ctx.client, _) = storage(refused).await;
    let (kept, wait) = look(&ctx, &checked(), watching(read_only()), 7, minutes(40)).await;
    assert_eq!((&kept, wait), (&watching(read_only()), Some(PAUSE)));
    let (failed, _) = looked(kept, 70, objects).await;
    assert_eq!(failed.phase, VerificationPhase::Failed, "{}", message(&failed));
}

#[tokio::test]
async fn an_error_before_a_restart_of_the_container_is_found_in_its_earlier_log() {
    let spec = app("search:1", read_only());
    let crashed = logged(&[(1500, NO_TEMPORARY)]);
    let cases = [
        (1, StatusCode::OK, VerificationPhase::Failed, true),
        (1, StatusCode::BAD_REQUEST, VerificationPhase::Passed, true),
        (1, StatusCode::NOT_FOUND, VerificationPhase::Passed, true),
        (1, StatusCode::INTERNAL_SERVER_ERROR, VerificationPhase::Passed, false),
        (0, StatusCode::OK, VerificationPhase::Passed, true),
    ];
    for (restarts, status, phase, moves_on) in cases {
        let pod = PodState { restarts, ended: (restarts > 0).then(|| at(1501)), ..PodState::running(NEW_POD, at(30)) };
        let objects: Arc<BTreeMap<String, Value>> = Arc::new(cluster_with(&spec, Some(pod), Vec::new(), "ready").into_iter().collect());
        let crashed = crashed.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (objects, crashed) = (objects.clone(), crashed.clone());
            async move {
                let failure = |code: StatusCode| (code, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "refused", "code": code.as_u16()}).to_string());
                match objects.get(uri.path()) {
                    Some(Value::String(_)) if uri.query().is_some_and(|query| query.contains("previous=true")) => if status.is_success() { (status, crashed) } else { failure(status) },
                    Some(Value::String(log)) => (StatusCode::OK, log.clone()),
                    Some(object) => (StatusCode::OK, object.to_string()),
                    None => failure(StatusCode::NOT_FOUND),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let (mut ctx, _policy, _root) = stage(Vec::new(), Some(PullState::Merged)).await;
        ctx.client = kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap();
        let (seen, _) = look(&ctx, &checked(), watching(read_only()), 7, minutes(40)).await;
        assert_eq!(seen.phase, phase, "{restarts} {status}: {}", message(&seen));
        let looked_at = if moves_on && phase == VerificationPhase::Passed { minutes(40) } else { minutes(PASSED_AT) };
        assert_eq!(seen.watch.unwrap().looked_at, stamp(looked_at), "{restarts} {status}");
    }
}

#[tokio::test]
async fn the_jobs_of_a_cronjob_are_read_once_they_run_with_the_change() {
    const REPORT: &str = "CronJob monitoring/report";
    let workload = WorkloadRef { api_version: "batch/v1".into(), kind: "CronJob".into(), namespace: "monitoring".into(), name: "report".into(), container: None };
    let spec = app("report:1", read_only());
    let cluster = |created: i64| {
        let mut pod = running(&spec, &[])[3].1.clone();
        pod["metadata"] = json!({"name": "report-1-x7k2p", "namespace": "monitoring", "uid": "p"});
        pod["status"]["phase"] = json!("Succeeded");
        let owner = json!([{"apiVersion": "batch/v1", "kind": "CronJob", "name": "report", "uid": "c"}]);
        let job = json!({"metadata": {"name": "report-1", "namespace": "monitoring", "creationTimestamp": stamp(at(created)), "ownerReferences": owner}, "spec": {"template": {"spec": spec}}});
        let template = json!({"spec": {"template": {"spec": spec}}});
        let cronjob = json!({"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "report", "namespace": "monitoring", "uid": "c"}, "spec": {"schedule": "0 3 * * *", "jobTemplate": template}});
        let list = |kind: &str, item: Value| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": [item]});
        let (batch, core) = ("/apis/batch/v1/namespaces/monitoring", "/api/v1/namespaces/monitoring/pods");
        vec![
            (format!("{batch}/cronjobs/report"), cronjob),
            (format!("{batch}/jobs"), list("JobList", job)),
            (core.to_string(), list("PodList", pod.clone())),
            (format!("{core}/report-1-x7k2p"), pod),
            (format!("{core}/report-1-x7k2p/log"), json!(logged(&[(1500, NO_TEMPORARY)]))),
        ]
    };
    let relabel = |mut status: VerificationStatus| {
        let baseline = status.baseline.as_mut().unwrap();
        baseline.fields.iter_mut().for_each(|field| field.workload = REPORT.into());
        baseline.leaves.clear();
        baseline.whole_logs = BTreeMap::from([(REPORT.to_string(), true)]);
        status
    };
    let status = begin(relabel(passed(read_only())), None, 7, minutes(PASSED_AT));
    let watched = VerificationSpec { workloads: vec![workload], ..checked() };
    for (created, expected) in [(1400, VerificationPhase::Failed), (-3600, VerificationPhase::Passed)] {
        let (ctx, _policy, _root) = stage_at(cluster(created), Some(PullState::Merged), minutes(40)).await;
        let (seen, _) = look(&ctx, &watched, status.clone(), 7, minutes(40)).await;
        assert_eq!((seen.phase, seen.watch.is_some()), (expected, true), "{}", message(&seen));
    }
}

async fn serving_everything(verification: &Verification, days: u32, objects: Vec<(String, Value)>) -> (Context, Served, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let mut policy = RemediationPolicy::new("default", RemediationPolicySpec::default());
    policy.spec.limits.verification_watch_days = days;
    let mut proposal = Proposal::new("search", change("spec.values.securityContext.readOnlyRootFilesystem", "true"));
    proposal.metadata.generation = Some(1);
    proposal.status = Some(ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Merged, ..ProposalStatus::default() });
    let served = Served::default();
    let place = |kind: String, name: &str| format!("{kind}/{name}");
    let own = place(Verification::url_path(&(), Some("remediator")), "search");
    served.put(&place(RemediationPolicy::url_path(&(), Some("remediator")), "default"), serde_json::to_value(&policy).unwrap());
    served.put(&place(Proposal::url_path(&(), Some("remediator")), "search"), serde_json::to_value(&proposal).unwrap());
    served.put(&format!("{own}/status"), serde_json::to_value(verification).unwrap());
    objects.into_iter().for_each(|(path, object)| served.put(&path, object));
    let mut ctx = context(root.path(), "exit 0");
    ctx.client = served.client().await;
    with_forge(&ctx, &policy, Arc::new(Pull(Some(PullState::Merged)))).await;
    (ctx, served, root)
}

fn written(served: &Served) -> Vec<VerificationStatus> {
    let writes = served.writes.lock().unwrap();
    writes.iter().filter(|(_, path, _, _)| path.ends_with("/verifications/search/status")).map(|(_, _, _, body)| serde_json::from_value(body["status"].clone()).unwrap()).collect()
}

#[tokio::test]
async fn a_verified_change_is_looked_at_every_half_hour_also_after_a_restart() {
    let now = Utc::now();
    let ago = |minutes: i64| Some(stamp(now - TimeDelta::minutes(minutes)));
    let soaking = VerificationStatus { phase: VerificationPhase::Running, started_at: ago(13), applied_at: ago(12), live_since: ago(12), completed_at: None, ..passed(read_only()) };
    let mut checked = verification(2, "0748786", Some(5050), Some(soaking));
    checked.spec.workloads = pending().spec.workloads;
    let app = |log: &str| {
        let mut objects = running(&app("search:1", read_only()), &[]);
        objects[4].1 = json!(log);
        objects
    };
    let (ctx, served, _root) = serving_everything(&checked, 0, app("ready")).await;
    assert_eq!(verify(&ctx, &checked).await.unwrap(), Action::await_change());
    let [unwatched] = &written(&served)[..] else { panic!("{:?}", written(&served)) };
    assert_eq!((unwatched.phase, &unwatched.watch, &unwatched.retry_at), (VerificationPhase::Passed, &None, &None), "{}", message(unwatched));

    let (ctx, served, _root) = serving_everything(&checked, 7, app("ready")).await;
    assert_eq!(verify(&ctx, &checked).await.unwrap(), Action::requeue(PAUSE));
    let status = written(&served).pop().unwrap();
    let LateWatch { until, looked_at, phrases } = status.watch.clone().unwrap();
    let time = |at: &str| parse_time(at).unwrap();
    assert_eq!((status.phase, time(&until) - time(&looked_at), phrases.len()), (VerificationPhase::Passed, TimeDelta::days(7), 7));
    assert_eq!(time(status.retry_at.as_deref().unwrap()) - time(&looked_at), TimeDelta::minutes(30));

    checked.status = Some(status.clone());
    let reads = served.reads.lock().unwrap().len();
    let left = verify(&ctx, &checked).await.unwrap();
    assert!(left != Action::requeue(PAUSE) && left != Action::await_change(), "{left:?}");
    assert_eq!((written(&served).len(), served.reads.lock().unwrap().len()), (1, reads), "the next look waits for its time");

    let due = VerificationStatus { retry_at: ago(1), watch: Some(LateWatch { looked_at: ago(31).unwrap(), until, phrases }), ..status };
    checked.status = Some(due);
    assert_eq!(verify(&ctx, &checked).await.unwrap(), Action::requeue(PAUSE));
    let second = written(&served).pop().unwrap();
    assert_eq!((written(&served).len(), second.phase), (2, VerificationPhase::Passed));
    assert!(time(&second.watch.unwrap().looked_at) >= time(&looked_at));

    let (ctx, served, _root) = serving_everything(&checked, 7, app(NO_TEMPORARY)).await;
    assert_eq!(verify(&ctx, &checked).await.unwrap(), Action::await_change());
    let failed = written(&served).pop().unwrap();
    assert_eq!((failed.phase, failed.retry_at.clone()), (VerificationPhase::Failed, None));
    assert!(message(&failed).starts_with("12 minutes after the change: permission errors: "), "{}", message(&failed));
    checked.status = Some(failed);
    assert_eq!(verify(&ctx, &checked).await.unwrap(), Action::await_change());
    assert_eq!(written(&served).len(), 1);
}

#[test]
fn a_check_an_older_version_finished_is_read_and_gets_no_watch() {
    let stored = json!({
        "apiVersion": "remediation.gucio1200.github.io/v1alpha1",
        "kind": "Verification",
        "metadata": {"name": "search", "namespace": "remediator", "generation": 2},
        "spec": {"remediation": "search", "proposal": "search", "mergedSha": "0748786", "pullRequest": 5050, "expectedImages": [], "workloads": [], "deadlineMinutes": 30, "soakMinutes": 10},
        "status": {
            "observedGeneration": 2,
            "phase": "Passed",
            "message": "the change is live since 2026-12-13T22:52:00Z and healthy after 10 minutes",
            "checks": [{"name": "permission errors", "passed": true, "message": "no new permission errors in 2 log reads"}],
            "baseline": {
                "at": "2026-12-13T22:45:00Z",
                "pullRequest": 5050,
                "before": true,
                "complete": true,
                "fields": [{"workload": SEARCH, "path": "/containers/app/securityContext/readOnlyRootFilesystem", "value": "true"}],
                "wholeLogs": {SEARCH: true},
                "phrases": ["permission denied", "read-only file system"]
            },
            "appliedAt": "2026-12-13T22:52:00Z",
            "liveSince": "2026-12-13T22:52:00Z",
            "completedAt": "2026-12-13T23:02:00Z"
        }
    });
    let finished: Verification = serde_json::from_value(stored.clone()).unwrap();
    let status = finished.status.clone().unwrap();
    assert_eq!((status.phase, &status.watch, &finished.spec.decision), (VerificationPhase::Passed, &None, &None));
    assert!(status.baseline.as_ref().unwrap().pages.is_empty());
    assert_eq!(resume(&finished, minutes(60)), None);
    assert_eq!(serde_json::to_value(&finished).unwrap(), stored);
    let watched = VerificationStatus { observed_generation: Some(2), ..watching(read_only()) };
    assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(watched.clone())), minutes(60)), Some(watched.clone()));
    let next = resume(&verification(3, "", Some(5051), Some(watched)), minutes(60)).unwrap();
    assert_eq!((next.phase, next.watch, next.baseline), (VerificationPhase::Pending, None, None));
}
