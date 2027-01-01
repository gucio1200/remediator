use octocrab::models::pulls::PullRequest;

use super::*;
use super::checks::{combine, run_result, status_result};
use super::commits::{Commit, WEB_FLOW};
use super::diff::unpatch;
use super::files::escaped;
use super::graphql::graphql_error;
use crate::modules::forges::LABEL;

#[test]
fn check_runs_map_to_results() {
    assert_eq!(run_result("completed", Some("success")), Checks::Success);
    assert_eq!(run_result("completed", Some("skipped")), Checks::Success);
    assert_eq!(run_result("completed", Some("failure")), Checks::Failure);
    assert_eq!(run_result("completed", Some("cancelled")), Checks::Failure);
    assert_eq!(run_result("completed", Some("action_required")), Checks::Pending);
    assert_eq!(run_result("in_progress", None), Checks::Pending);
    assert_eq!(run_result("queued", None), Checks::Pending);
    assert_eq!(status_result("success"), Checks::Success);
    assert_eq!(status_result("pending"), Checks::Pending);
    assert_eq!(status_result("error"), Checks::Failure);
}

#[test]
fn failure_wins_then_pending_then_success() {
    assert_eq!(combine(&[]), Checks::None);
    assert_eq!(combine(&[Checks::Success, Checks::Success]), Checks::Success);
    assert_eq!(combine(&[Checks::Success, Checks::Pending]), Checks::Pending);
    assert_eq!(combine(&[Checks::Pending, Checks::Failure, Checks::Success]), Checks::Failure);
}

#[test]
fn only_operator_branches_of_the_owner_count() {
    assert!(operator_branch(Some("gucio1200:remediation/shop-0a1b"), "remediation/shop-0a1b", "Gucio1200", "remediation/"));
    assert!(!operator_branch(Some("someone:remediation/shop-0a1b"), "remediation/shop-0a1b", "gucio1200", "remediation/"));
    assert!(!operator_branch(Some("gucio1200:renovate/shop"), "renovate/shop", "gucio1200", "remediation/"));
    assert!(!operator_branch(None, "remediation/shop-0a1b", "gucio1200", "remediation/"));
    assert!(!operator_branch(Some("gucio1200:feature"), "feature", "gucio1200", ""));
}

#[tokio::test]
async fn a_used_up_limit_is_a_reason_to_wait_and_a_missing_right_is_not() {
    use crate::tools::endpoint::tests::reply;
    use crate::tools::unavailable::unavailable;
    let reset = (chrono::Utc::now().timestamp() + 1_800).to_string();
    let used = [("content-type", "application/json"), ("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", reset.as_str())];
    let limit = r#"{"message":"API rate limit exceeded for 192.0.2.7."}"#;
    let (github, requests) = recording(vec![reply("403 Forbidden", &used, limit)]).await;
    let error = github.head().await.unwrap_err().context("read the repository");
    let wait = unavailable(&error).and_then(|cause| cause.wait).expect("the limit is recognised").as_secs();
    assert!((1_700..=1_801).contains(&wait), "{wait}");
    assert!(!format!("{error:#}").contains("192.0.2.7"), "{error:#}");
    assert_eq!(requests.lock().unwrap().len(), 1);

    let refused = r#"{"message":"Resource not accessible by integration"}"#;
    let error = forge(vec![reply("403 Forbidden", &used, refused)]).await.head().await.unwrap_err();
    assert!(unavailable(&error).is_none(), "{error:#}");
    assert!(error.downcast_ref::<Refused>().is_some(), "{error:#}");
}

fn pull_json(number: u64) -> String {
    json!({"url": format!("https://api.github.com/repos/o/n/pulls/{number}"), "id": number, "number": number, "locked": false, "html_url": format!("https://github.com/o/n/pull/{number}"), "head": {"ref": "remediation/app", "sha": "abc"}, "base": {"ref": "main", "sha": "def"}, "labels": [{"id": 1, "node_id": "l1", "url": "https://api.github.com/repos/o/n/labels/remediator", "name": LABEL, "color": "5319e7", "default": false}]}).to_string()
}

fn mergeable_json(number: u64, mergeable: &Value) -> String {
    let mut pull: Value = serde_json::from_str(&pull_json(number)).unwrap();
    pull["mergeable"] = mergeable.clone();
    pull.to_string()
}

async fn forge(responses: Vec<String>) -> GitHub {
    recording(responses).await.0
}

pub async fn recording(responses: Vec<String>) -> (GitHub, Arc<std::sync::Mutex<Vec<String>>>) {
    let (address, requests) = crate::tools::endpoint::tests::recorded(responses).await;
    (reached(address), requests)
}

fn reached(address: std::net::SocketAddr) -> GitHub {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = client::build_at(Credentials::Anonymous, Some(&format!("http://{address}"))).unwrap();
    GitHub {
        app: Some(App { client: client.clone(), installation: 5.into() }),
        client,
        owner: "o".into(),
        name: "n".into(),
        base: "main".into(),
        prefix: String::new(),
        branch_prefix: "remediation/".into(),
    }
}

fn draft() -> Draft {
    Draft { branch: "remediation/app".into(), base_sha: "abc".into(), title: "Bump app".into(), commit: "Body".into(), body: "Body".into(), ..Draft::default() }
}

#[tokio::test]
async fn a_workflow_runs_on_the_default_branch_of_its_repository() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let found = json!({"default_branch": "trunk"}).to_string();
    let inputs = [("image", "ghcr.io/o/builds/app:1.0")];
    let run = "https://github.com/o/builds/actions/runs/42";
    let started = json!({"workflow_run_id": 42, "html_url": run}).to_string();
    let answers = [(reply("200 OK", &json, &started), run), (reply("204 No Content", &json, ""), "https://github.com/o/builds/actions/workflows/create.yaml")];
    for (answer, link) in answers {
        let (github, requests) = recording(vec![reply("200 OK", &json, &found), answer]).await;
        assert_eq!(github.run_workflow("https://github.com/o/builds/", "create.yaml", &inputs).await.unwrap(), link);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/builds", "POST /repos/o/builds/actions/workflows/create.yaml/dispatches"]);
    }

    let missing = reply("404 Not Found", &json, r#"{"message":"Not Found"}"#);
    let (github, _) = recording(vec![reply("200 OK", &json, &found), missing]).await;
    let error = github.run_workflow("https://github.com/o/builds", "create.yaml", &inputs).await.unwrap_err();
    assert!(error.is::<Refused>(), "{error:#}");
    assert_eq!(error.to_string(), "GitHub refused to run the workflow create.yaml of https://github.com/o/builds: 404 Not Found");

    for (repository, workflow) in [("", "create.yaml"), ("https://example.com/o/builds", "create.yaml"), ("https://github.com/o/builds/pulls", "create.yaml"), ("https://github.com/o/builds", "../x")] {
        let (github, requests) = recording(Vec::new()).await;
        let error = github.run_workflow(repository, workflow, &inputs).await.unwrap_err();
        assert!(error.is::<Refused>() && requests.lock().unwrap().is_empty(), "{error:#}");
    }
}

#[tokio::test]
async fn a_workflow_answers_with_its_run_and_a_ticket_opens_nothing_else() {
    use crate::tools::endpoint::tests::{body, exchanged, reply};
    let json = [("content-type", "application/json")];
    let ok = |answer: Value| reply("200 OK", &json, &answer.to_string());
    let shelf = json!({"id": 3, "upload_url": "https://uploads.github.com/repos/o/builds/releases/3/assets{?name,label}", "assets": []});
    let answers = vec![ok(json!({"default_branch": "trunk"})), ok(json!({})), ok(json!({"id": 9})), ok(shelf), ok(json!({"token": "limited", "permissions": {"contents": "write"}}))];
    let (address, bodies) = exchanged(answers, body).await;
    let github = reached(address);
    github.run_workflow("https://github.com/o/builds", "publish.yaml", &[("image", "ghcr.io/o/builds/app:1.0")]).await.unwrap();
    github.ticket("https://github.com/o/builds", "publish.yaml", "0a1b2c3d.tar").await.unwrap();
    let sent = |place: usize| serde_json::from_str::<Value>(&bodies.lock().unwrap()[place]).unwrap();
    assert_eq!(sent(1), json!({"ref": "trunk", "inputs": {"image": "ghcr.io/o/builds/app:1.0"}, "return_run_details": true}));
    assert_eq!(sent(4), json!({"repositories": ["builds"], "permissions": {"contents": "write"}}));
}

#[tokio::test]
async fn a_workflow_run_reports_its_result() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let run = "https://github.com/o/builds/actions/runs/42";
    let cases = [
        (json!({"status": "queued", "conclusion": null}), Checks::Pending),
        (json!({"status": "completed", "conclusion": "success"}), Checks::Success),
        (json!({"status": "completed", "conclusion": "failure"}), Checks::Failure),
    ];
    for (answer, result) in cases {
        let (github, requests) = recording(vec![reply("200 OK", &json, &answer.to_string())]).await;
        assert_eq!(github.workflow_run(run).await.unwrap(), result);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/builds/actions/runs/42"]);
    }
    for unknown in ["", "https://github.com/o/builds/actions/workflows/create.yaml", "https://github.com/o/builds/actions/runs/../42", "https://example.com/o/builds/actions/runs/42"] {
        let (github, requests) = recording(Vec::new()).await;
        assert_eq!(github.workflow_run(unknown).await.unwrap(), Checks::None);
        assert!(requests.lock().unwrap().is_empty(), "{unknown}");
    }
}

#[tokio::test]
async fn a_ticket_writes_one_file_to_one_repository() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let asset = |id: u64, hours: i64| json!({"id": id, "name": format!("{id}.tar"), "created_at": (chrono::Utc::now() - chrono::TimeDelta::hours(hours)).to_rfc3339()});
    let shelf = |assets: Vec<Value>| json!({"id": 3, "upload_url": "https://uploads.github.com/repos/o/builds/releases/3/assets{?name,label}", "assets": assets}).to_string();
    let workflow = || reply("200 OK", &json, r#"{"id": 9}"#);
    let token = || reply("201 Created", &json, r#"{"token": "limited", "permissions": {"contents": "write"}}"#);
    let missing = || reply("404 Not Found", &json, r#"{"message":"Not Found"}"#);
    let repository = "https://github.com/o/builds";

    let first = vec![workflow(), missing(), reply("201 Created", &json, &shelf(Vec::new())), token()];
    let (github, requests) = recording(first).await;
    let ticket = github.ticket(repository, "publish.yaml", "0a1b2c3d.tar").await.unwrap();
    assert_eq!((ticket.method.as_str(), ticket.url.as_str()), ("POST", "https://uploads.github.com/repos/o/builds/releases/3/assets?name=0a1b2c3d.tar"));
    assert_eq!(ticket.authorization, "Bearer limited");
    let asked = ["GET /repos/o/builds/actions/workflows/publish.yaml", "GET /repos/o/builds/releases/tags/handover", "POST /repos/o/builds/releases", "POST /app/installations/5/access_tokens"];
    assert_eq!(*requests.lock().unwrap(), asked);

    let later = vec![workflow(), reply("200 OK", &json, &shelf(vec![asset(7, 25), asset(8, 23)])), reply("204 No Content", &json, ""), token()];
    let (github, requests) = recording(later).await;
    github.ticket(repository, "publish.yaml", "0a1b2c3d.tar").await.unwrap();
    assert_eq!(requests.lock().unwrap()[1..], ["GET /repos/o/builds/releases/tags/handover", "DELETE /repos/o/builds/releases/assets/7", "POST /app/installations/5/access_tokens"]);

    let (github, requests) = recording(vec![missing()]).await;
    let error = github.ticket(repository, "publish.yaml", "0a1b2c3d.tar").await.err().unwrap();
    assert!(error.is::<Refused>(), "{error:#}");
    assert_eq!(error.to_string(), "GitHub refused to hand a file over to the workflow publish.yaml of https://github.com/o/builds: 404 Not Found");
    assert_eq!(requests.lock().unwrap().len(), 1);

    let (github, requests) = recording(Vec::new()).await;
    let error = GitHub { app: None, ..github }.ticket(repository, "publish.yaml", "0a1b2c3d.tar").await.err().unwrap();
    assert!(error.is::<Refused>() && error.to_string().ends_with("only the key of a GitHub App can be limited to that repository"), "{error:#}");
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn operator_pull_requests_get_its_label() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let added = || reply("200 OK", &json, "[]");
    let pull = |labels: Value| {
        let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
        pull["title"] = json!("Bump app");
        pull["body"] = json!("Body");
        pull["node_id"] = json!("p7");
        pull["labels"] = labels;
        pull
    };
    let found = |pull: Value| Some(serde_json::from_value::<PullRequest>(pull).unwrap());

    let (github, requests) = recording(vec![reply("201 Created", &json, &pull(json!([])).to_string()), added()]).await;
    assert_eq!(github.upsert_pull(&draft(), None).await.unwrap().number, 7);
    assert_eq!(*requests.lock().unwrap(), ["POST /repos/o/n/pulls", "POST /repos/o/n/issues/7/labels"]);

    let (github, requests) = recording(vec![added()]).await;
    github.upsert_pull(&draft(), found(pull(json!([])))).await.unwrap();
    assert_eq!(*requests.lock().unwrap(), ["POST /repos/o/n/issues/7/labels"]);

    let labels = serde_json::from_str::<Value>(&pull_json(7)).unwrap()["labels"].clone();
    let (github, requests) = recording(Vec::new()).await;
    github.upsert_pull(&draft(), found(pull(labels))).await.unwrap();
    assert!(requests.lock().unwrap().is_empty());

    let refused = reply("403 Forbidden", &json, r#"{"message":"Resource not accessible by integration"}"#);
    let (github, _) = recording(vec![refused]).await;
    assert_eq!(github.upsert_pull(&draft(), found(pull(json!([])))).await.unwrap().number, 7);

    let reverted = json!({"data": {"revertPullRequest": {"revertPullRequest": {"number": 9, "url": "https://github.com/o/n/pull/9", "headRefOid": "abc"}}}});
    let (github, requests) = recording(vec![reply("200 OK", &json, &pull(json!([])).to_string()), reply("200 OK", &json, &reverted.to_string()), added()]).await;
    assert_eq!(github.revert(7, "Revert it", "Body").await.unwrap().number, 9);
    assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/n/pulls/7", "POST /graphql", "POST /repos/o/n/issues/9/labels"]);
}

#[tokio::test]
async fn a_failed_create_finds_the_pull_request_it_opened() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let failed = reply("502 Bad Gateway", &json, r#"{"message":"Server Error"}"#);
    let github = forge(vec![failed, reply("200 OK", &json, &format!("[{}]", pull_json(7)))]).await;
    assert_eq!(github.upsert_pull(&draft(), None).await.unwrap().number, 7);
    let refused = reply("422 Unprocessable Entity", &json, r#"{"message":"Validation Failed"}"#);
    let github = forge(vec![refused, reply("200 OK", &json, "[]")]).await;
    let error = github.upsert_pull(&draft(), None).await.unwrap_err();
    assert!(error.downcast_ref::<Refused>().is_some());
    assert_eq!(format!("{error:#}"), "GitHub refused to open the pull request: 422 Validation Failed");
}

#[tokio::test]
async fn a_change_the_pull_request_already_has_makes_no_commit_unless_it_conflicts() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let draft = Draft { files: [("app.yaml".to_string(), Some("a: 1\n".to_string()))].into(), ..draft() };
    let open = |title: &str| {
        let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
        pull["head"]["sha"] = json!("head1");
        pull["title"] = json!(title);
        pull["body"] = json!("Body");
        pull["user"] = account(OPERATOR, "Bot");
        reply("200 OK", &json, &json!([pull]).to_string())
    };
    let commits = || reply("200 OK", &json, &json!([written("head1", OPERATOR, WEB_FLOW, "Bump app")]).to_string());
    let blob = || reply("201 Created", &json, r#"{"url":"https://api.github.com/repos/o/n/git/blobs/b1","sha":"b1"}"#);
    let commit = |sha: &str, tree: &str, parents: &[&str]| {
        let parents: Vec<Value> = parents.iter().map(|parent| json!({"sha": parent})).collect();
        reply("200 OK", &json, &json!({"sha": sha, "tree": {"sha": tree}, "parents": parents}).to_string())
    };
    let tree = |sha: &str| reply("201 Created", &json, &json!({"sha": sha}).to_string());
    let compared = [
        "GET /repos/o/n/pulls",
        "GET /repos/o/n/pulls/7/commits",
        "POST /repos/o/n/git/blobs",
        "GET /repos/o/n/git/commits/head1",
        "GET /repos/o/n/git/commits/base0",
        "POST /repos/o/n/git/trees",
    ];

    let same = || vec![commits(), blob(), commit("head1", "t1", &["base0"]), commit("base0", "t0", &[]), tree("t1")];
    let asked = "GET /repos/o/n/pulls/7";

    for mergeable in [json!(true), json!(null)] {
        let responses = [vec![open("Bump app")], same(), vec![reply("200 OK", &json, &mergeable_json(7, &mergeable))]].concat();
        let (github, requests) = recording(responses).await;
        let pull = github.propose(&draft).await.unwrap();
        assert_eq!((pull.number, pull.head_sha.as_str()), (7, "head1"));
        assert_eq!(*requests.lock().unwrap(), [&compared[..], &[asked]].concat(), "{mergeable}");
    }

    let newest = vec![open("Bump app"), commits(), blob(), commit("head1", "t1", &["abc"]), commit("abc", "t0", &[]), tree("t1")];
    let (github, requests) = recording(newest).await;
    assert_eq!(github.propose(&draft).await.unwrap().head_sha, "head1");
    assert_eq!(requests.lock().unwrap().iter().filter(|request| request.as_str() == asked).count(), 0);

    let reference = |sha: &str| {
        let url = format!("https://api.github.com/repos/o/n/git/commits/{sha}");
        json!({"ref": "refs/heads/remediation/app", "node_id": "r1", "url": "https://api.github.com/repos/o/n/git/refs/heads/remediation/app", "object": {"type": "commit", "sha": sha, "url": url}})
    };
    let pushed = || {
        vec![
            commit("abc", "t3", &["base0"]),
            tree("t4"),
            reply("201 Created", &json, r#"{"sha":"c5"}"#),
            reply("200 OK", &json, &json!([reference("head1")]).to_string()),
            reply("200 OK", &json, &reference("c5").to_string()),
        ]
    };
    let moved = [
        "GET /repos/o/n/git/commits/abc",
        "POST /repos/o/n/git/trees",
        "POST /repos/o/n/git/commits",
        "GET /repos/o/n/git/matching-refs/heads/remediation/app",
        "PATCH /repos/o/n/git/refs/heads/remediation/app",
    ];

    let other = vec![open("Old title"), commits(), blob(), commit("head1", "t1", &["base0"]), commit("base0", "t0", &[]), tree("t2")];
    let (github, requests) = recording([other, pushed(), vec![reply("200 OK", &json, &pull_json(7))]].concat()).await;
    let pull = github.propose(&draft).await.unwrap();
    assert_eq!((pull.number, pull.head_sha.as_str()), (7, "c5"));
    assert_eq!(*requests.lock().unwrap(), [&compared[..], &moved, &["PATCH /repos/o/n/pulls/7"]].concat());

    let conflict = vec![reply("200 OK", &json, &mergeable_json(7, &json!(false)))];
    let (github, requests) = recording([vec![open("Bump app")], same(), conflict, pushed()].concat()).await;
    let pull = github.propose(&draft).await.unwrap();
    assert_eq!((pull.number, pull.head_sha.as_str()), (7, "c5"));
    assert_eq!(*requests.lock().unwrap(), [&compared[..], &[asked], &moved].concat());
}

#[tokio::test]
async fn a_pull_request_conflicts_only_once_the_host_is_sure_of_it() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    for (mergeable, state, conflicting) in [(json!(false), "open", true), (json!(true), "open", false), (json!(null), "open", false), (json!(false), "closed", false)] {
        let mut pull: Value = serde_json::from_str(&mergeable_json(7, &mergeable)).unwrap();
        pull["state"] = json!(state);
        let answers = vec![reply("200 OK", &json, &pull.to_string()), reply("200 OK", &json, "{}"), reply("200 OK", &json, "{}")];
        assert_eq!(forge(answers).await.pull_request(7).await.unwrap().conflicting, conflicting, "{mergeable} {state}");
    }
}

#[tokio::test]
async fn a_commit_message_has_its_own_text() {
    use crate::tools::endpoint::tests::{body, exchanged, reply};
    let ok = |answer: Value| reply("200 OK", &[("content-type", "application/json")], &answer.to_string());
    let commit = json!({"type": "commit", "sha": "c5", "url": "https://api.github.com/repos/o/n/git/commits/c5"});
    let reference = json!({"ref": "refs/heads/remediation/app", "node_id": "r1", "url": "https://api.github.com/repos/o/n/git/refs/heads/remediation/app", "object": commit});
    let answers = vec![ok(json!({"sha": "abc", "tree": {"sha": "t1"}, "parents": []})), ok(json!({"sha": "t2"})), ok(json!({"sha": "c5"})), ok(json!([reference])), ok(reference)];
    let (address, bodies) = exchanged(answers, body).await;
    let draft = Draft { commit: "Solution:\n- Updated along: musl".into(), body: "| Package |".into(), ..draft() };
    assert_eq!(reached(address).push(&draft, None).await.unwrap(), "c5");
    let sent: Value = serde_json::from_str(&bodies.lock().unwrap()[2]).unwrap();
    assert_eq!(sent["message"], "Bump app\n\nSolution:\n- Updated along: musl\n");
}

#[tokio::test]
async fn a_branch_someone_else_committed_to_is_not_overwritten() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let draft = Draft { files: [("app.yaml".to_string(), Some("a: 1\n".to_string()))].into(), ..draft() };
    let by = |sha: &str, author: &str, committer: &str| written(sha, author, committer, "Bump app");
    let merge = || {
        let mut commit = by("c9", "owner", WEB_FLOW);
        commit["parents"] = json!([{"sha": "c1"}, {"sha": "c8"}]);
        commit
    };
    let unknown = || json!({"sha": "c1", "commit": {"message": "Bump app"}, "author": null, "committer": null});
    let cases = [
        (vec![by("c1", OPERATOR, WEB_FLOW)], false),
        (vec![by("c1", OPERATOR, "owner")], false),
        (vec![by("c1", OPERATOR, WEB_FLOW), merge()], false),
        (Vec::new(), false),
        (vec![by("c1", OPERATOR, WEB_FLOW), by("c2", "owner", "owner")], true),
        (vec![by("c1", OPERATOR, WEB_FLOW), merge(), by("c2", "owner", "owner")], true),
        (vec![by("c1", OPERATOR, WEB_FLOW), by("c2", OPERATOR, WEB_FLOW)], true),
        (vec![by("c2", "owner", "owner")], true),
        (vec![unknown()], true),
    ];
    for (commits, left) in cases {
        let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
        pull["user"] = account(OPERATOR, "Bot");
        let unavailable = reply("502 Bad Gateway", &json, r#"{"message":"Server Error"}"#);
        let (github, requests) = recording(vec![reply("200 OK", &json, &json!([pull]).to_string()), reply("200 OK", &json, &json!(commits).to_string()), unavailable]).await;
        let error = github.propose(&draft).await.unwrap_err();
        assert_eq!(error.downcast_ref::<Refused>().is_some(), left, "{commits:?}: {error:#}");
        assert_eq!(requests.lock().unwrap().iter().any(|request| request.starts_with("POST")), !left, "{commits:?}");
        if left {
            assert_eq!(error.to_string(), "someone else committed to the branch of PR #7, so the operator no longer changes it");
        }
    }
}

#[tokio::test]
async fn reads_are_retried_after_server_errors() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let failed = reply("503 Service Unavailable", &json, r#"{"message":"Unavailable"}"#);
    let github = forge(vec![failed, reply("200 OK", &json, &format!("[{}]", pull_json(9)))]).await;
    assert_eq!(github.find_pull("remediation/app").await.unwrap().map(|pull| pull.number), Some(9));
}

#[tokio::test]
async fn comparisons_are_retried_and_unknown_commits_are_not_contained() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let failed = reply("503 Service Unavailable", &json, r#"{"message":"Unavailable"}"#);
    let github = forge(vec![failed, reply("200 OK", &json, r#"{"behind_by":0,"ahead_by":3}"#)]).await;
    assert!(github.contains("bbb", "aaa").await.unwrap());
    let github = forge(vec![reply("200 OK", &json, r#"{"behind_by":2,"ahead_by":3}"#)]).await;
    assert!(!github.contains("bbb", "aaa").await.unwrap());
    let github = forge(vec![reply("404 Not Found", &json, r#"{"message":"Not Found"}"#)]).await;
    assert!(!github.contains("bbb", "aaa").await.unwrap());
}

#[tokio::test]
async fn only_open_operator_pull_requests_are_closed_with_a_comment() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let pull = |label: &str, state: &str| {
        let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
        pull["head"]["label"] = json!(label);
        pull["state"] = json!(state);
        pull.to_string()
    };
    let (open, closed) = (pull("o:remediation/app", "open"), pull("o:remediation/app", "closed"));
    let mut merged: Value = serde_json::from_str(&closed).unwrap();
    merged["merged_at"] = json!("2026-12-15T23:03:02Z");
    let merged = merged.to_string();
    let closing = ["GET /repos/o/n/pulls/7", "POST /repos/o/n/issues/7/comments", "PATCH /repos/o/n/pulls/7"];
    let cases = [
        (&open, Some(&closed), Withdrawal::Done),
        (&open, Some(&merged), Withdrawal::WasMerged),
        (&closed, None, Withdrawal::WasClosed),
        (&merged, None, Withdrawal::WasMerged),
    ];
    for (before, after, found) in cases {
        let mut replies = vec![reply("200 OK", &json, before)];
        replies.extend(after.into_iter().flat_map(|after| [reply("201 Created", &json, r#"{"id":1}"#), reply("200 OK", &json, after)]));
        let sent = replies.len();
        let (github, requests) = recording(replies).await;
        assert_eq!(github.close(7, "Closing").await.unwrap(), found);
        assert_eq!(*requests.lock().unwrap(), closing[..sent]);
    }
    let github = forge(vec![reply("200 OK", &json, &pull("someone:feature", "open"))]).await;
    let error = github.close(7, "Closing").await.unwrap_err();
    assert_eq!(error.to_string(), "PR #7 is not on an operator branch under remediation/");
}

#[test]
fn graphql_refusals_name_the_action() {
    let forbidden = [json!({"type": "FORBIDDEN", "message": "Resource not accessible by integration"})];
    let error = graphql_error("revert PR #5", &forbidden);
    assert!(error.downcast_ref::<Refused>().is_some());
    assert_eq!(format!("{error:#}"), "GitHub refused to revert PR #5: FORBIDDEN Resource not accessible by integration");
    let limited = [json!({"type": "RATE_LIMITED", "message": "API rate limit exceeded"}), json!({"message": "Something went wrong"})];
    let error = graphql_error("revert PR #5", &limited);
    assert!(error.downcast_ref::<Refused>().is_none());
    assert_eq!(format!("{error:#}"), "revert PR #5: GitHub GraphQL answered API rate limit exceeded; Something went wrong");
}

#[test]
fn reverts_of_the_owner_are_found_by_branch() {
    assert!(reverts(Some("gucio1200:revert-5-remediation/shop-0a1b"), "revert-5-remediation/shop-0a1b", "Gucio1200", 5));
    assert!(!reverts(Some("gucio1200:revert-55-remediation/shop-0a1b"), "revert-55-remediation/shop-0a1b", "gucio1200", 5));
    assert!(!reverts(Some("someone:revert-5-remediation/shop-0a1b"), "revert-5-remediation/shop-0a1b", "gucio1200", 5));
    assert!(!reverts(Some("gucio1200:remediation/shop-0a1b"), "remediation/shop-0a1b", "gucio1200", 5));
}

const BEFORE: &str = "kind: HelmRelease\nspec:\n  values:\n    webhook:\n      replicaCount: 1\n    cainjector:\n      replicaCount: 1\n    prometheus:\n      enabled: false\n";
const AFTER: &str = "kind: HelmRelease\nspec:\n  values:\n    webhook:\n      replicaCount: 1\n      containerSecurityContext:\n        runAsGroup: 1000\n    cainjector:\n      replicaCount: 1\n    prometheus:\n      enabled: true\n";
const PATCH: &str = "@@ -3,4 +3,6 @@ spec:\n   values:\n     webhook:\n       replicaCount: 1\n+      containerSecurityContext:\n+        runAsGroup: 1000\n     cainjector:\n@@ -8,2 +10,2 @@ spec:\n     prometheus:\n-      enabled: false\n+      enabled: true";

#[test]
fn diffs_are_undone_on_the_file_they_produced() {
    assert_eq!(unpatch(AFTER, PATCH).as_deref(), Some(BEFORE));
    assert_eq!(unpatch("a: 1\nb: 2\n", "@@ -0,0 +1,2 @@\n+a: 1\n+b: 2").as_deref(), Some(""));
    assert_eq!(unpatch("", "@@ -1,2 +0,0 @@\n-a: 1\n-b: 2\n\\ No newline at end of file").as_deref(), Some("a: 1\nb: 2\n"));
    assert_eq!(unpatch("a: 1\n\nc: 3\n", "@@ -1,3 +1,3 @@\n a: 1\n\n-c: 2\n+c: 3").as_deref(), Some("a: 1\n\nc: 2\n"));
    assert_eq!(unpatch(&AFTER.replace("runAsGroup: 1000", "runAsGroup: 2000"), PATCH), None);
    assert_eq!(unpatch(AFTER, &PATCH.replace("+3,6", "+3,7")), None);
    assert_eq!(unpatch(AFTER, &PATCH.replace("-8,2", "-9,2")), None);
    assert_eq!(unpatch(AFTER, "diff --git a/x b/x"), None);
    assert_eq!(unpatch(AFTER, &PATCH.replace("@@ -8,2 +10,2 @@", "@@ -1,2 +1,2 @@")), None);
}

#[test]
fn only_merges_from_the_own_branch_count() {
    assert!(own_branch(Some("gucio1200:remediation/app-0a1b"), "remediation/app-0a1b", "Gucio1200", "remediation/app-0a1b"));
    assert!(!own_branch(Some("someone:remediation/app-0a1b"), "remediation/app-0a1b", "gucio1200", "remediation/app-0a1b"));
    assert!(!own_branch(Some("gucio1200:remediation/app-0a1b-other"), "remediation/app-0a1b-other", "gucio1200", "remediation/app-0a1b"));
    assert!(!own_branch(Some("gucio1200:revert-5-remediation/app-0a1b"), "revert-5-remediation/app-0a1b", "gucio1200", "revert-5-remediation/app-0a1b"));
    assert!(!own_branch(Some("gucio1200:remediation/app-0a1b-revert"), "remediation/app-0a1b-revert", "gucio1200", "remediation/app-0a1b-revert"));
    assert_eq!(escaped("k8s/apps/a b/values.yaml"), "k8s/apps/a%20b/values.yaml");
}

const OPERATOR: &str = "remediator[bot]";

fn account(login: &str, kind: &str) -> Value {
    let url = format!("https://api.github.com/users/{login}");
    json!({
        "login": login, "id": 1, "node_id": "u1", "gravatar_id": "", "type": kind, "site_admin": false,
        "avatar_url": url, "url": url, "html_url": url, "followers_url": url, "following_url": url, "gists_url": url, "starred_url": url,
        "subscriptions_url": url, "organizations_url": url, "repos_url": url, "events_url": url, "received_events_url": url
    })
}

fn written(sha: &str, author: &str, committer: &str, message: &str) -> Value {
    json!({"sha": sha, "commit": {"message": message}, "author": account(author, "User"), "committer": account(committer, "User")})
}

fn closed(number: u64, label: &str, merged: Option<&str>) -> Value {
    let mut pull: Value = serde_json::from_str(&pull_json(number)).unwrap();
    pull["user"] = account(OPERATOR, "Bot");
    let branch = label.split_once(':').map_or(label, |(_, branch)| branch);
    pull["head"] = json!({"label": label, "ref": branch, "sha": format!("head{number}")});
    pull["state"] = json!("closed");
    pull["merged_at"] = json!(merged);
    pull
}

#[test]
fn only_commits_the_operator_wrote_count_as_its_own() {
    let pull = |author: Option<Value>| -> PullRequest {
        let mut pull = closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z"));
        pull["title"] = json!("Set runAsGroup");
        pull["body"] = json!("Issue:\n- No group is set\n");
        pull["user"] = json!(author);
        serde_json::from_value(pull).unwrap()
    };
    let commit = |author: &str, committer: &str, message: &str| -> Commit { serde_json::from_value(written("c1", author, committer, message)).unwrap() };
    let message = "Set runAsGroup\n\nIssue:\n- No group is set\n";
    let app = pull(Some(account(OPERATOR, "Bot")));
    assert!(commit(OPERATOR, WEB_FLOW, message).written_for(&app));
    assert!(commit(OPERATOR, OPERATOR, "An older title").written_for(&app));
    assert!(!commit("owner", WEB_FLOW, message).written_for(&app));
    assert!(!commit(OPERATOR, "owner", message).written_for(&app));
    let user = pull(Some(account("owner", "User")));
    assert!(commit("owner", "owner", message).written_for(&user));
    assert!(commit("owner", "owner", &format!("{message}\nSolution:\n- Set 1000\n")).written_for(&user));
    assert!(!commit("owner", "owner", "Set runAsGroup\n\nSolution:\n- Set 1000\n").written_for(&user));
    assert!(!commit("owner", "owner", "Fix the group by hand").written_for(&user));
    assert!(!commit(OPERATOR, WEB_FLOW, message).written_for(&pull(None)));
    let unknown: Commit = serde_json::from_value(json!({"sha": "c1", "commit": {"message": message}, "author": null, "committer": null})).unwrap();
    assert!(!unknown.written_for(&app));
}

#[tokio::test]
async fn merged_pull_requests_of_the_operator_are_found_by_what_they_name() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let page = |heads: &[(&str, bool)], next: Option<&str>| {
        let nodes: Vec<Value> = heads.iter().map(|(head, foreign)| json!({"headRefName": head, "isCrossRepository": foreign})).collect();
        json!({"data": {"search": {"pageInfo": {"hasNextPage": next.is_some(), "endCursor": next}, "nodes": nodes}}}).to_string()
    };
    let (github, requests) = recording(vec![
        reply("200 OK", &json, &page(&[("remediation/a", false), ("remediation/b", true), ("other/remediation/c", false)], Some("next"))),
        reply("200 OK", &json, &page(&[("remediation/d", false), ("remediation/a", false)], None)),
    ])
    .await;
    let found = github.merged_branches("remediation/", "readOnlyRootFilesystem").await.unwrap();
    assert_eq!(found, ["remediation/a".to_string(), "remediation/d".to_string()].into());
    assert_eq!(requests.lock().unwrap().len(), 2);

    let refused = json!({"errors": [{"type": "FORBIDDEN", "message": "Resource not accessible"}]}).to_string();
    let error = forge(vec![reply("200 OK", &json, &refused)]).await.merged_branches("remediation/", "readOnlyRootFilesystem").await.unwrap_err();
    assert!(error.downcast_ref::<Refused>().is_some(), "{error:#}");
}

#[tokio::test]
async fn merged_pull_requests_bring_the_files_of_the_commit_the_operator_pushed() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let pulls = json!([
        closed(9, "o:remediation/app", Some("2026-12-15T00:40:00Z")),
        closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")),
        closed(8, "o:remediation/app", None),
        closed(6, "someone:remediation/app", Some("2026-12-15T00:20:00Z")),
        closed(5, "o:revert-7-remediation/app", Some("2026-12-15T00:50:00Z")),
    ]);
    let first = written("c1", OPERATOR, WEB_FLOW, "Set runAsGroup");
    let mut pushed = first.clone();
    pushed["files"] = json!([
        {"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH},
        {"filename": "k8s/app/kustomization.yaml", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
    ]);
    let (github, requests) = recording(vec![
        reply("200 OK", &json, &pulls.to_string()),
        reply("200 OK", &json, &json!([first]).to_string()),
        reply("200 OK", &json, &pushed.to_string()),
        reply("200 OK", &[("content-type", "text/plain")], AFTER),
        reply("200 OK", &json, &json!([written("c2", "owner", "owner", "Change it by hand")]).to_string()),
    ])
    .await;
    let merged = github.merged("remediation/app", &["k8s/app/helmrelease.yaml".to_string()]).await.unwrap();
    let file = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
    assert_eq!(merged, vec![Merged { number: 7, merged_at: "2026-12-15T00:30:00Z".into(), files: vec![file] }]);
    assert_eq!(
        *requests.lock().unwrap(),
        vec![
            "GET /repos/o/n/pulls",
            "GET /repos/o/n/pulls/7/commits",
            "GET /repos/o/n/commits/c1",
            "GET /repos/o/n/contents/k8s/app/helmrelease.yaml",
            "GET /repos/o/n/pulls/9/commits"
        ]
    );

    let changed = AFTER.replace("runAsGroup: 1000", "runAsGroup: 2000");
    let github = forge(vec![
        reply("200 OK", &json, &json!([closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z"))]).to_string()),
        reply("200 OK", &json, &json!([first]).to_string()),
        reply("200 OK", &json, &pushed.to_string()),
        reply("200 OK", &[("content-type", "text/plain")], &changed),
    ])
    .await;
    let error = github.merged("remediation/app", &["k8s/app/helmrelease.yaml".to_string()]).await.unwrap_err();
    assert_eq!(format!("{error:#}"), "the diff of k8s/app/helmrelease.yaml in PR #7 does not match the file");
}

#[tokio::test]
async fn the_state_of_a_pull_request_takes_one_request() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let open: Value = serde_json::from_str(&pull_json(7)).unwrap();
    for (pull, state) in [(open, PullState::Open), (closed(7, "o:remediation/app", None), PullState::Closed), (closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")), PullState::Merged)] {
        let (github, requests) = recording(vec![reply("200 OK", &json, &pull.to_string())]).await;
        assert_eq!(github.state(7).await.unwrap(), state);
        assert_eq!(*requests.lock().unwrap(), vec!["GET /repos/o/n/pulls/7"]);
    }
}

fn timeline(items: &[Value]) -> String {
    json!({"data": {"repository": {"pullRequest": {"timelineItems": {"nodes": items}}}}}).to_string()
}

fn commented(body: &str) -> Value {
    json!({"__typename": "IssueComment", "body": body})
}

fn closed_by(actor: Value) -> Value {
    json!({"__typename": "ClosedEvent", "actor": actor})
}

#[tokio::test]
async fn pull_requests_a_person_closed_bring_their_files_before_and_after() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let person = || closed_by(json!({"__typename": "User"}));
    let files = json!([
        {"filename": "README.md", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
        {"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH},
        {"filename": "k8s/app/new.yaml", "status": "added", "patch": "@@ -0,0 +1 @@\n+a: 1"},
    ]);
    let (mut github, requests) = recording(vec![
        reply("200 OK", &json, &closed(7, "o:remediation/app", None).to_string()),
        reply("200 OK", &json, &timeline(&[person()])),
        reply("200 OK", &json, &files.to_string()),
        reply("200 OK", &[("content-type", "text/plain")], AFTER),
        reply("200 OK", &[("content-type", "text/plain")], "a: 1\n"),
    ])
    .await;
    github.prefix = "k8s/".into();
    let changed = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
    let added = MergedFile { path: "k8s/app/new.yaml".into(), before: None, after: Some("a: 1\n".into()) };
    assert_eq!(github.closed("remediation/app", 7, &[]).await.unwrap(), Some(Closed { declined: true, files: vec![changed, added] }));
    let read = ["GET /repos/o/n/pulls/7", "POST /graphql", "GET /repos/o/n/pulls/7/files", "GET /repos/o/n/contents/k8s/app/helmrelease.yaml", "GET /repos/o/n/contents/k8s/app/new.yaml"];
    assert_eq!(*requests.lock().unwrap(), read);

    let mut reopened = closed(7, "o:remediation/app", None);
    reopened["state"] = json!("open");
    let changed = json!([{"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH}]);
    let (github, requests) = recording(vec![reply("200 OK", &json, &reopened.to_string()), reply("200 OK", &json, &changed.to_string()), reply("200 OK", &[("content-type", "text/plain")], AFTER)]).await;
    let file = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
    assert_eq!(github.changes(7).await.unwrap(), vec![file]);
    assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/n/pulls/7", "GET /repos/o/n/pulls/7/files", "GET /repos/o/n/contents/k8s/app/helmrelease.yaml"]);
    for other in [reopened, closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")), closed(7, "o:remediation/other", None), closed(7, "someone:remediation/app", None)] {
        let github = forge(vec![reply("200 OK", &json, &other.to_string())]).await;
        assert_eq!(github.closed("remediation/app", 7, &[]).await.unwrap(), None, "{other}");
    }

    let hidden = json!([{"filename": "app.yaml", "status": "modified"}]);
    let replies = vec![reply("200 OK", &json, &closed(7, "o:remediation/app", None).to_string()), reply("200 OK", &json, &timeline(&[person()])), reply("200 OK", &json, &hidden.to_string())];
    let error = forge(replies).await.closed("remediation/app", 7, &[]).await.unwrap_err();
    assert!(error.downcast_ref::<Refused>().is_some(), "{error:#}");
    assert_eq!(format!("{error:#}"), "PR #7 shows no diff of app.yaml");
}

#[tokio::test]
async fn only_a_person_declines_a_pull_request() {
    use crate::tools::endpoint::tests::reply;
    let json = [("content-type", "application/json")];
    let (person, bot) = (|| closed_by(json!({"__typename": "User"})), || closed_by(json!({"__typename": "Bot"})));
    let (preview, withdrawal, reason) = (commented("### Preview"), commented("Nothing is left to change. Bye"), commented("Closing: the app needs this capability"));
    let cases = [
        (vec![preview.clone(), person()], true),
        (vec![preview.clone(), reason, person(), preview.clone()], true),
        (vec![withdrawal.clone(), bot(), person()], true),
        (vec![person(), withdrawal.clone()], true),
        (vec![closed_by(Value::Null)], true),
        (Vec::new(), true),
        (vec![withdrawal.clone(), bot(), preview.clone()], false),
        (vec![person(), preview.clone(), bot()], false),
        (vec![withdrawal, preview, person()], false),
    ];
    for (items, declined) in cases {
        let replies = [closed(7, "o:remediation/app", None).to_string(), timeline(&items), "[]".into()].map(|body| reply("200 OK", &json, &body));
        let read = forge(replies.to_vec()).await.closed("remediation/app", 7, &["Nothing is left to change"]).await.unwrap();
        assert_eq!(read, Some(Closed { declined, files: Vec::new() }), "{items:?}");
    }
}
