use super::*;

#[tokio::test]
async fn new_log_lines_count_once_they_cannot_be_old() {
    const KNOWN: &str = "chown: /etc/search/settings.yml: Operation not permitted";
    const NEW: &str = "mkdir /etc/search/cache: permission denied";
    let found = async |baseline: &Baseline, log: &[(i64, &str)]| reading(baseline, log).await.fresh.into_iter().map(|found| (found.line, found.doubt)).collect::<Vec<_>>();
    let whole = Baseline { permission_errors: lines::shapes(&lines::permission_lines(KNOWN, OLD_POD, 0, &[])).into_iter().collect(), ..baseline() };
    assert_eq!(found(&whole, &[(31, KNOWN), (32, NEW), (33, NEW)]).await, [(NEW.to_string(), None)]);
    let rotated = Baseline { whole_logs: BTreeMap::from([(SEARCH.to_string(), false)]), ..whole.clone() };
    let doubt = format!("only a part of the logs of {SEARCH} from before the change is known");
    assert_eq!(found(&rotated, &[(31, KNOWN), (32, NEW), (33, NEW)]).await, [(NEW.to_string(), Some(doubt))]);
    assert_eq!(found(&rotated, &[(32, NEW), (212, NEW)]).await, [(NEW.to_string(), None)]);
    let unread = Baseline { whole_logs: BTreeMap::new(), ..whole.clone() };
    assert_eq!(found(&unread, &[(32, NEW), (212, NEW)]).await, [(NEW.to_string(), Some(format!("no logs of {SEARCH} from before the change exist to compare with")))]);
    let fewer = Baseline { phrases: vec!["operation not permitted".into()], ..whole };
    assert_eq!(found(&fewer, &[(32, NEW), (40, "setgroups: Operation not permitted")]).await, [("setgroups: Operation not permitted".to_string(), None)]);
}

#[tokio::test]
async fn new_permission_errors_after_the_change_fail_it() {
    const KNOWN: (i64, &str) = (761, "2026-12-13 23:02:41 chown: /etc/search/settings.yml: Operation not permitted");
    const NEW: (i64, &str) = (762, "2026-12-13 23:02:42 mkdir /etc/search/cache: permission denied");
    let verdict = async |baseline: Baseline, log: &[(i64, &str)]| {
        let logs = reading(&baseline, log).await;
        let first = judge(&started(baseline), applied(vec![live()]), &spec(), minutes(2));
        judge(&first, soaked(applied(vec![live()]), logs), &spec(), minutes(13))
    };
    let failed = verdict(baseline(), &[KNOWN, NEW]).await;
    assert_eq!(failed.phase, VerificationPhase::Failed);
    let excerpt = "1 new permission error line: 2026-12-13 23:02:42 mkdir /etc/search/cache: permission denied";
    assert_eq!(message(&failed), format!("after the change: permission errors: {excerpt}"));
    assert!(failed.checks.iter().any(|check| check.name == LOGS_CHECK && !check.passed && check.message == excerpt));
    assert_eq!(verdict(baseline(), &[KNOWN]).await.phase, VerificationPhase::Passed);

    let rotated = || Baseline { whole_logs: BTreeMap::from([(SEARCH.to_string(), false)]), ..baseline() };
    let once = verdict(rotated(), &[KNOWN, NEW]).await;
    assert_eq!((once.phase, message(&once)), (VerificationPhase::Inconclusive, format!("permission errors: {excerpt}, but only a part of the logs of {SEARCH} from before the change is known").as_str()));
    let repeated = verdict(rotated(), &[(200, "mkdir /var/cache: permission denied"), (300, NEW.1), (600, NEW.1)]).await;
    assert_eq!((repeated.phase, message(&repeated)), (VerificationPhase::Failed, format!("after the change: permission errors: {excerpt}").as_str()));

    let shared = || WorkloadFacts { others: vec!["/containers/app/image".into()], ..live() };
    let logs = reading(&baseline(), &[NEW]).await;
    let first = judge(&started(baseline()), applied(vec![shared()]), &spec(), minutes(2));
    let mixed = judge(&first, soaked(applied(vec![shared()]), logs), &spec(), minutes(13));
    assert_eq!((mixed.phase, message(&mixed)), (VerificationPhase::Inconclusive, format!("permission errors: {excerpt}, but other changes reached {SEARCH} too (/containers/app/image)").as_str()));
}

#[tokio::test]
async fn a_permission_error_an_older_build_did_not_look_for_is_not_new() {
    let log = logged(&[(-86375, "sqlite3.OperationalError: attempt to write a readonly database")]);
    let logging = |user: i64, pod: &'static str, created: i64| cluster_with(&search_pod(user, "search:1"), Some(PodState::running(pod, at(created))), Vec::new(), &log);
    let stored = |phrases: &[&str]| Baseline { phrases: phrases.iter().map(ToString::to_string).collect(), whole_logs: if phrases.is_empty() { BTreeMap::new() } else { baseline().whole_logs }, ..recorded(vec![user(1000)]) };
    let verdict = async |baseline: Baseline| replay(baseline, 20, |_| logging(1000, NEW_POD, 30)).await.phase;
    let (ctx, policy, _root) = stage(logging(977, OLD_POD, -86400), Some(PullState::Open)).await;
    let refreshed = record(&ctx, &policy, &pending(), Some(&stored(&[])), at(0)).await;
    assert_eq!((refreshed.permission_errors.len(), refreshed.whole_logs.get(SEARCH), refreshed.phrases.clone()), (2, Some(&true), lines::phrases()));
    assert_eq!(verdict(refreshed).await, VerificationPhase::Passed);
    assert_eq!(verdict(stored(&["permission denied", "operation not permitted"])).await, VerificationPhase::Passed);
    assert_eq!(verdict(stored(&[])).await, VerificationPhase::Inconclusive);
    assert_eq!(verdict(recorded(vec![user(1000)])).await, VerificationPhase::Failed);
}

#[tokio::test]
async fn a_permission_error_that_began_after_the_first_baseline_is_not_new() {
    const LINE: &str = "cp: /data/cache: Permission denied";
    const UNREADABLE: &str = "unreadable";
    let logging = |user: i64, pod: &'static str, created: i64, log: &str| cluster_with(&search_pod(user, "search:1"), Some(PodState::running(pod, at(created))), Vec::new(), log);
    let recorded_at = async |pod: &'static str, log: &str, earlier: Option<&Baseline>, second: i64| {
        let (mut ctx, policy, _root) = stage(Vec::new(), Some(PullState::Open)).await;
        let mut objects = logging(977, pod, -86400, log);
        objects.retain(|(path, _)| log != UNREADABLE || !path.ends_with("/log"));
        let (client, requests) = storage(objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).collect()).await;
        ctx.client = client;
        let baseline = record(&ctx, &policy, &pending(), earlier, at(second)).await;
        let reads: Vec<String> = requests.lock().unwrap().iter().filter(|request| request.contains("/log?")).cloned().collect();
        (baseline, reads)
    };
    let (first, reads) = recorded_at(OLD_POD, &logged(&[(-86375, "started")]), None, -7200).await;
    assert_eq!((first.permission_errors.len(), first.whole_logs.get(SEARCH), reads.len()), (0, Some(&true), 1));
    assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
    let (last, reads) = recorded_at(OLD_POD, &logged(&[(-6500, LINE)]), Some(&first), -60).await;
    assert_eq!((last.permission_errors.len(), last.whole_logs.get(SEARCH), reads.len()), (1, Some(&true), 1));
    assert!(reads[0].contains("sinceSeconds=7200"), "{reads:?}");
    let (quiet, _) = recorded_at(OLD_POD, "", Some(&last), 0).await;
    assert_eq!(quiet.permission_errors, last.permission_errors);
    let verdict = replay(quiet, 20, |_| logging(1000, NEW_POD, 30, &logged(&[(55, LINE)]))).await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    let (missed, _) = recorded_at(OLD_POD, UNREADABLE, Some(&last), 0).await;
    assert_eq!((&missed.permission_errors, missed.whole_logs.get(SEARCH)), (&last.permission_errors, None));
    let (again, reads) = recorded_at(OLD_POD, &logged(&[(-86375, "started")]), Some(&missed), 300).await;
    assert_eq!((again.permission_errors.len(), again.whole_logs.get(SEARCH)), (1, Some(&true)));
    assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
    let (moved, reads) = recorded_at(NEW_POD, &logged(&[(-6500, "ready")]), Some(&last), 0).await;
    assert_eq!((&moved.permission_errors, moved.whole_logs.get(SEARCH)), (&last.permission_errors, Some(&false)));
    assert!(!reads[0].contains("sinceSeconds"), "{reads:?}");
    let word = |index: usize| index.to_string().bytes().map(|digit| char::from(digit + b'g' - b'0')).collect::<String>();
    let lines: Vec<String> = (0..=SHAPES).map(|index| format!("open /data/{}: permission denied", word(index))).collect();
    let many = |count: usize| logged(&lines.iter().take(count).map(|line| (-86375, line.as_str())).collect::<Vec<_>>());
    let (full, _) = recorded_at(OLD_POD, &many(SHAPES), None, 0).await;
    assert_eq!((full.permission_errors.len(), full.whole_logs.get(SEARCH)), (SHAPES, Some(&true)));
    let (over, _) = recorded_at(OLD_POD, &many(SHAPES + 1), None, 0).await;
    assert_eq!((over.permission_errors.len(), over.whole_logs.get(SEARCH)), (SHAPES, Some(&false)));
}

#[tokio::test]
async fn a_log_line_with_the_name_of_its_pod_is_not_new() {
    let line = |pod: &str| format!(r#"{{"level":50,"time":1797202260000,"pid":1,"hostname":"{pod}","msg":"EACCES: permission denied, mkdir '/app/.cache'"}}"#);
    let logging = |user: i64, pod: &'static str, created: i64| cluster_with(&search_pod(user, "search:1"), Some(PodState::running(pod, at(created))), Vec::new(), &line(pod));
    let (ctx, policy, _root) = stage(logging(977, OLD_POD, -86400), Some(PullState::Open)).await;
    let known = record(&ctx, &policy, &pending(), None, at(0)).await;
    assert_eq!(known.permission_errors.len(), 1, "the baseline knows the line");
    let verdict = replay(known, 20, |_| logging(1000, NEW_POD, 30)).await;
    assert_ne!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_start_line_the_old_pod_lost_to_log_rotation_is_not_new() {
    const LINE: &str = "chown: /config: Operation not permitted";
    let logging = |user: i64, pod: &'static str, created: i64, log: &str| cluster_with(&search_pod(user, "search:1"), Some(PodState::running(pod, at(created))), Vec::new(), log);
    let (ctx, policy, _root) = stage(logging(977, OLD_POD, -30 * 86400, &logged(&[(-3600, "GET /search 200")])), Some(PullState::Open)).await;
    let known = record(&ctx, &policy, &pending(), None, at(0)).await;
    let once = replay(known.clone(), 20, |_| logging(1000, NEW_POD, 30, &logged(&[(51, LINE)]))).await;
    assert_eq!(once.phase, VerificationPhase::Inconclusive, "{}", message(&once));
    assert!(message(&once).contains("only a part of the logs"), "{}", message(&once));
    let lasting = Baseline { fields: vec![user(1000)], ..known };
    let lasting = replay(Baseline { leaves: lasting.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect(), ..lasting }, 20, |_| logging(1000, NEW_POD, 30, &logged(&[(51, LINE), (351, LINE)]))).await;
    assert_eq!(lasting.phase, VerificationPhase::Failed, "{}", message(&lasting));
}

#[tokio::test]
async fn every_changed_workload_is_compared_with_its_own_logs() {
    const LINE: &str = "chown: /config: Operation not permitted";
    let cache = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "cache".into(), name: "a-cache".into(), container: None };
    let cluster = |user: i64, pod: &'static str, created: i64| {
        let mut objects = cluster_with(&search_pod(user, "search:1"), Some(PodState::running(pod, at(created))), Vec::new(), LINE);
        let template = json!({"containers": [{"name": "app", "image": "redis:8"}]});
        let names: Vec<String> = (1..=6).map(|index| format!("a-cache-5f6d7c8b9-{index}")).collect();
        let items: Vec<Value> = names
            .iter()
            .map(|name| {
                let mut item = objects[3].1.clone();
                item["metadata"] = json!({"name": name, "namespace": "cache", "creationTimestamp": "2026-12-01T00:00:00Z"});
                item["spec"] = template.clone();
                item
            })
            .collect();
        let mut deployment = objects[0].1.clone();
        deployment["metadata"] = json!({"name": "a-cache", "namespace": "cache", "generation": 1});
        deployment["spec"] = json!({"replicas": 6, "selector": {"matchLabels": {"app": "a-cache"}}, "template": {"metadata": {"labels": {"app": "a-cache"}}, "spec": template}});
        deployment["status"] = json!({"observedGeneration": 1, "replicas": 6, "updatedReplicas": 6, "readyReplicas": 6, "availableReplicas": 6});
        objects.push(("/apis/apps/v1/namespaces/cache/deployments/a-cache".into(), deployment));
        objects.push(("/apis/events.k8s.io/v1/namespaces/cache/events".into(), json!({"apiVersion": "v1", "kind": "EventList", "metadata": {"resourceVersion": "1"}, "items": []})));
        objects.push(("/api/v1/namespaces/cache/pods".into(), json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"resourceVersion": "1"}, "items": items.clone()})));
        for (name, item) in names.iter().zip(items) {
            objects.push((format!("/api/v1/namespaces/cache/pods/{name}"), item));
            let log = if user == 977 { "Ready to accept connections" } else { "open /data/dump.rdb: Permission denied" };
            objects.push((format!("/api/v1/namespaces/cache/pods/{name}/log"), json!(log)));
        }
        objects
    };
    let mut verification = pending();
    verification.spec.workloads.push(cache);
    let (ctx, policy, _root) = stage(cluster(977, OLD_POD, -86400), Some(PullState::Open)).await;
    let known = record(&ctx, &policy, &verification, None, at(0)).await;
    let leaves = known.leaves.into_iter().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
    let mut status = started(Baseline { fields: vec![user(1000)], leaves, ..known });
    verification.spec.merged_sha = "0748786".into();
    for minute in 1..=20 {
        let (ctx, policy, _root) = stage(cluster(1000, NEW_POD, 30), Some(PullState::Merged)).await;
        let facts = observe(&ctx, &policy, &verification, None, &status, minutes(minute)).await;
        status = judge(&status, facts, &verification.spec, minutes(minute));
        if status.phase.finished() {
            break;
        }
    }
    assert_eq!(status.phase, VerificationPhase::Passed, "{}", message(&status));
}

fn lasting(from: i64, to: i64, every: usize, text: &str) -> String {
    (from..to).step_by(every).map(|second| logged(&[(second, &format!("{text} {second}"))])).collect()
}

async fn compared_logs(old: &str, new: &str) -> VerificationStatus {
    let until = |log: &str, now: i64| log.split_inclusive('\n').filter(|line| line.split_once(' ').and_then(|(written, _)| parse_time(written)).is_none_or(|written| written <= at(now))).collect::<String>();
    let mut known: Option<Baseline> = None;
    for second in [-300, 0] {
        let old_pod = PodState { state: json!({"running": {"startedAt": stamp(at(-86_400))}}), ..PodState::running(OLD_POD, at(-86_420)) };
        let objects = cluster_with(&search_pod(977, "search:1"), Some(old_pod), Vec::new(), &until(old, second));
        let (ctx, policy, _root) = stage_at(objects, Some(PullState::Open), at(second)).await;
        known = Some(record(&ctx, &policy, &pending(), known.as_ref(), at(second)).await);
    }
    let known = known.unwrap();
    let leaves = known.leaves.iter().cloned().map(|entry| TemplateLeaves { rendered: true, ..entry }).collect();
    replay(Baseline { fields: vec![user(1000)], leaves, ..known }, 20, |minute| cluster_with(&hardened(), Some(PodState::running(NEW_POD, at(30))), Vec::new(), &until(new, minute * 60))).await
}

const REQUEST: &str = "INFO GET /search?q=weather&language=en 200 12ms upstream=searx-engine-duckduckgo agent=Mozilla/5.0";

#[tokio::test]
async fn an_error_in_a_part_of_the_old_log_that_was_not_read_is_not_new() {
    let new = logged(&[(50, "INFO ready"), (300, DENIED)]);
    let quiet = lasting(-86_395, 0, 600, "INFO ready");
    assert_eq!(compared_logs(&quiet, &new).await.phase, VerificationPhase::Failed);
    let middle = format!("{}{}{}", lasting(-86_395, -43_200, 10, REQUEST), logged(&[(-43_200, DENIED)]), lasting(-43_190, 0, 10, REQUEST));
    let burst: String = (0..6000).map(|line| logged(&[(-290 + line / 22, if line == 3000 { DENIED } else { REQUEST })])).collect();
    for old in [middle, format!("{}{burst}", lasting(-86_395, -300, 600, "INFO ready"))] {
        let verdict = compared_logs(&old, &new).await;
        assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
        assert!(message(&verdict).ends_with(&format!("but only a part of the logs of {SEARCH} from before the change is known")), "{}", message(&verdict));
    }
}

#[tokio::test]
async fn a_line_cut_by_the_byte_limit_is_not_new() {
    let spam = |entry: i64| format!("WARN cache: could not write entry {entry}: EACCES: permission denied, mkdir '/app/.cache/fontconfig/{entry}' (retry in a second)");
    let old = format!("{}{}", logged(&[(-86_395, "INFO ready")]), (-3600..0).step_by(60).map(|second| logged(&[(second, &spam(second + 4000))])).collect::<String>());
    for lead in [0, 60, 120] {
        let new: String = logged(&[(50, &format!("INFO ready{}", "x".repeat(lead)))]) + &(0..3600).map(|line| logged(&[(51 + line / 6, &spam(line % 100 + 100))])).collect::<String>();
        let verdict = compared_logs(&old, &new).await;
        assert_eq!(verdict.phase, VerificationPhase::Passed, "{lead} more bytes: {}", message(&verdict));
    }
}

#[tokio::test]
async fn a_log_cut_inside_a_character_is_still_read() {
    let quiet = lasting(-86_395, 0, 600, "INFO ready");
    for lead in ["", "x"] {
        let new: String = logged(&[(50, &format!("INFO ready{lead}")), (51, DENIED)]) + &(0..6000).map(|line| logged(&[(52 + line / 11, &"ż".repeat(40))])).collect::<String>();
        let verdict = compared_logs(&quiet, &new).await;
        assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
    }
    let requests: String = (0..3000).map(|line| logged(&[(52 + line / 11, "INFO GET /")])).collect();
    let huge = format!("{}{requests}{}", logged(&[(50, "INFO ready"), (51, &"x".repeat(300_000))]), logged(&[(330, DENIED)]));
    let verdict = compared_logs(&quiet, &huge).await;
    assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
}
