mod change;
mod crashes;
mod cronjobs;
mod dependents;
mod logs;
mod power_cut;
mod pull_request;
mod rollouts;
mod webhooks;
mod workloads;

use axum::http::StatusCode;
use kube::Resource;
use serde_json::json;

use super::*;
use std::collections::BTreeMap;

use anyhow::{Context as _, bail};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use serde_json::Value;

use super::baseline::{SHAPES, record, unproven};
use super::expected::{Expected, NOT_RENDERED, checked_workloads, matching};
use super::facts::{Facts, JobFacts, Logs, PodFacts, WorkloadFacts};
use super::inspect::{UNFIXABLE, inspect, others, own_images, pod_facts};
use super::live::{Events, Workload, crashed_again, deployed_as, examine, healthy, missing_images, pod_selector, restarted, restarts};
use super::observe::{UNSURVEYED, compare, involves, markers, observe};
use super::pull_request::{Fate, Step, fate, resume, step_for};
use super::signals::events::{FailedCalls, Seen, failures};
use super::signals::jobs::JobState;
use super::signals::{lines, parse_time, template};
use super::verdict::{CALLS_CHECK, LOGS_CHECK, NO_BASELINE, WEBHOOKS_CHECK, judge};
use crate::api::{
    Baseline, ExpectedField, FileChange, ImageTarget, Platform as PlatformKind, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicy,
    RemediationPolicySpec, Survey, TemplateLeaves, ValueChange, VerificationSpec,
};
use crate::context::tests::{context, with_forge};
use crate::modules::forges::{Draft, Forge, PullRequestState, PullState, Withdrawal};
use crate::modules::platforms::Rollout;
use crate::modules::sources::kubescape::tests::{serving, storage};
use crate::r#try::proposal::trials::{Comparison, LABELS, MetadataChange, Pair};
use crate::tools::dependents::Dependent;
use crate::tools::dependents::tests::{Cluster, account, object};
use crate::tools::image::ImageRef;
use crate::tools::repo::Files;
use crate::tools::text::fingerprint;
use crate::tools::trial;
use crate::tools::workload::Progress;

const NAME: &str = "ghcr.io/gucio1200/patched/ghcr.io/example/shop";
const DIGEST: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
const SEARCH: &str = "Deployment office/search";
const OLD_POD: &str = "search-6d9f7c9b8-x2k4p";
const NEW_POD: &str = "search-7c4b5d6f9-q8w3z";
const STUCK: &str = "Kustomization flux-system/search is applying 0748786";

fn deployment(generation: i64, observed: i64, ready: i32) -> Workload {
    Workload::read(&json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "shop", "namespace": "store", "generation": generation},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app.kubernetes.io/name": "shop"}},
            "template": {
                "metadata": {"labels": {"app.kubernetes.io/name": "shop"}},
                "spec": {
                    "initContainers": [{"name": "init", "image": "busybox:1.37"}],
                    "containers": [{"name": "app", "image": format!("{NAME}:4.0.0-patched@{DIGEST}")}]
                }
            }
        },
        "status": {"observedGeneration": observed, "replicas": 2, "updatedReplicas": 2, "readyReplicas": ready, "availableReplicas": ready}
    }))
    .unwrap()
}

fn pod(name: &str, init: Option<&str>, app: Option<&str>) -> Pod {
    let container = |container: &str, waiting: Option<&str>| {
        let state = match waiting {
            Some(reason) => json!({"waiting": {"reason": reason}}),
            None => json!({"running": {}}),
        };
        json!({"name": container, "image": "app", "imageID": "", "ready": waiting.is_none(), "restartCount": 0, "state": state})
    };
    serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "store"},
        "status": {"initContainerStatuses": [container("init", init)], "containerStatuses": [container("app", app)]}
    }))
    .unwrap()
}

fn expected() -> ImageTarget {
    ImageTarget { name: NAME.into(), tag: Some("4.0.0-patched".into()), digest: Some(DIGEST.into()) }
}

fn at(seconds: i64) -> DateTime<Utc> {
    parse_time("2026-12-13T22:50:00Z").unwrap() + TimeDelta::seconds(seconds)
}

fn minutes(count: i64) -> DateTime<Utc> {
    at(count * 60)
}

fn spec() -> VerificationSpec {
    VerificationSpec {
        remediation: "search".into(),
        proposal: "search".into(),
        merged_sha: "0748786".into(),
        pull_request: Some(5050),
        deadline_minutes: 30,
        soak_minutes: 10,
        ..VerificationSpec::default()
    }
}

fn baseline() -> Baseline {
    let old = "2026-12-13 22:31:07 chown: /etc/search/settings.yml: Operation not permitted";
    Baseline {
        at: stamp(at(-300)),
        pull_request: Some(5050),
        before: true,
        fields: vec![ExpectedField { workload: SEARCH.into(), path: "/securityContext/seccompProfile/type".into(), value: Some("\"RuntimeDefault\"".into()) }],
        rendered: "1 changed pod template fields in 1 workloads".into(),
        pods: vec![format!("office/{OLD_POD}")],
        whole_logs: BTreeMap::from([(SEARCH.to_string(), true)]),
        phrases: trial::phrases(),
        permission_errors: lines::shapes(&lines::permission_lines(old, OLD_POD, 0, &[])).into_iter().collect(),
        survey: Some(Survey::default()),
        ..Baseline::default()
    }
}

fn started(baseline: Baseline) -> VerificationStatus {
    VerificationStatus { observed_generation: Some(2), phase: VerificationPhase::Running, started_at: Some(stamp(at(0))), baseline: Some(baseline), ..VerificationStatus::default() }
}

fn running_pod(name: &str, carries: bool) -> PodFacts {
    PodFacts { name: name.into(), uid: name.into(), carries, ready: true, ..PodFacts::default() }
}

fn failing_pod(name: &str, reason: &str) -> PodFacts {
    PodFacts { ready: false, failing: true, errors: vec![format!("{name} app: {reason}")], ..running_pod(name, true) }
}

fn rollout(missing: &[&str], pods: Vec<PodFacts>) -> WorkloadFacts {
    WorkloadFacts {
        label: SEARCH.into(),
        touches: true,
        missing: missing.iter().map(ToString::to_string).collect(),
        progress: Some((true, "1/1 updated, 1 ready, 1 available".into())),
        pods,
        ..WorkloadFacts::default()
    }
}

fn live() -> WorkloadFacts {
    rollout(&[], vec![running_pod(NEW_POD, true)])
}

fn facts(owner: Rollout, workloads: Vec<WorkloadFacts>) -> Facts {
    Facts { owners: vec![("flux rollout".into(), owner)], workloads, ..Facts::default() }
}

fn applied(workloads: Vec<WorkloadFacts>) -> Facts {
    facts(Rollout::Applied, workloads)
}

fn soaked(mut facts: Facts, logs: Logs) -> Facts {
    facts.logs = Some(logs);
    facts
}

fn quiet(read: usize) -> Logs {
    Logs { read, ..Logs::default() }
}

fn message(status: &VerificationStatus) -> &str {
    status.message.as_deref().unwrap_or_default()
}

fn follow(baseline: Baseline, found: impl Fn(i64) -> Facts) -> VerificationStatus {
    let mut status = started(baseline);
    for minute in 1..=60 {
        status = judge(&status, soaked(found(minute), quiet(2)), &spec(), minutes(minute));
        if status.phase.finished() {
            break;
        }
    }
    status
}

fn logged(lines: &[(i64, &str)]) -> String {
    lines.iter().map(|(second, line)| format!("{} {line}\n", at(*second).to_rfc3339_opts(SecondsFormat::Nanos, true))).collect()
}

async fn reading(baseline: &Baseline, log: &[(i64, &str)]) -> Logs {
    let lines = lines::permission_lines(&logged(log), NEW_POD, 1, &baseline.phrases);
    Logs { read: 2, fresh: compare(baseline, SEARCH, lines).await }
}

fn verification(generation: i64, merged_sha: &str, pull_request: Option<u64>, status: Option<VerificationStatus>) -> Verification {
    let spec = VerificationSpec { merged_sha: merged_sha.into(), pull_request, ..spec() };
    let mut verification = Verification::new("search", spec);
    verification.metadata.generation = Some(generation);
    verification.status = status;
    verification
}

#[test]
fn markers_name_the_changed_keys_and_added_objects() {
    let change = |key: &str| ValueChange { file: "k8s/apps/office/search/app/helmrelease.yaml".into(), key: key.into(), value: "x".into(), ..ValueChange::default() };
    let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: search\nspec:\n  podSelector: {}\n";
    let proposal = ProposalSpec {
        changes: vec![change("spec.values.defaultPodOptions.securityContext.seccompProfile.type"), change("spec.values.controllers.search.containers.app.securityContext.runAsUser")],
        files: vec![FileChange { path: "k8s/apps/office/search/app/networkpolicy.yaml".into(), content: Some(policy.into()) }],
        ..ProposalSpec::default()
    };
    let found = markers(&proposal);
    assert_eq!(found, [vec!["NetworkPolicy/", "search"], vec!["runAsUser"], vec!["seccompProfile", "type"]]);
    assert!(involves("Deployment.apps \"search\" is invalid: spec.template.spec.securityContext.seccompProfile.type: Unsupported value", &found));
    assert!(involves("NetworkPolicy/office/search dry-run failed: field not declared in schema", &found));
    assert!(!involves("Deployment/office/search status: 'InProgress'", &found));
    assert!(!involves("NetworkPolicy/office/other dry-run failed", &found));
    assert!(!involves("NetworkPolicy/office/search dry-run failed: Internal error occurred: failed calling webhook \"validate.guard.svc-fail\": no endpoints available", &found));
    let tag = markers(&ProposalSpec { changes: vec![change("spec.values.controllers.search.containers[0].image.tag")], ..ProposalSpec::default() });
    assert_eq!(tag, [["image", "tag"]]);
    assert!(!involves("Helm upgrade failed: values don't meet the specifications of the schema(s): persistence: Additional property config is not allowed", &tag));
}

#[test]
fn a_common_word_of_a_key_names_the_change_only_inside_a_path() {
    let of = |key: &str, value: &str| markers(&ProposalSpec { changes: vec![ValueChange { key: key.into(), value: value.into(), ..ValueChange::default() }], ..ProposalSpec::default() });
    let digest = of("spec.values.controllers.search.containers.app.image.digest", DIGEST);
    assert!(!involves("HelmRelease office/search: ArtifactFailed: Could not load chart: computed digest doesn't match provided 'sha256:0f95'", &digest));
    assert!(involves("HelmRelease office/search: UpgradeFailed: values don't meet the specifications of the schema(s): at '/controllers/search/containers/app/image/digest': got null, want string", &digest));
    let building = |file: &str| format!("Kustomization flux-system/search: BuildFailed: kustomize build failed: accumulating resources: accumulation err='accumulating resources from '{file}': no such file or directory'");
    for path in ["./networkpolicy.yaml", "networkpolicy.yaml"] {
        let added = of("resources[+]", path);
        assert!(!involves(&building("./httproute.yaml"), &added));
        assert!(involves(&building(path), &added));
    }
    assert_eq!(of("replicaCount", "2"), [["replicaCount"]]);
    assert_eq!(of("spec.values.securityContext.capabilities.drop[+]", "NET_RAW"), [["capabilities", "drop"]]);
    let privileged = of("spec.values.securityContext.privileged", "false");
    assert!(!involves("HelmRelease office/search: UpgradeFailed: admission webhook denied the request: privileged ports are not allowed", &privileged));
    assert!(involves("Deployment.apps \"search\" is invalid: spec.template.spec.containers[0].securityContext.privileged: Forbidden: disallowed by cluster policy", &privileged));
    let drop = of("spec.values.controllers.search.containers.app.securityContext.capabilities.drop", "[\"ALL\"]");
    assert!(involves("Deployment/office/search dry-run failed: .spec.template.spec.containers[name=\"app\"].securityContext.capabilities.drop: expected list, got string", &drop));
    let chart = of("spec.chart.spec.version", "5.4.0");
    assert!(!involves("HelmRelease office/search: UpgradeFailed: Helm upgrade failed for release office/search with chart common@5.4.0: timeout waiting for: [Deployment/office/search status: 'InProgress']", &chart));
}

struct Pull(Option<PullState>);

#[async_trait::async_trait]
impl Forge for Pull {
    async fn head(&self) -> anyhow::Result<String> {
        Ok("c0ffee".into())
    }

    async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
        Ok(Files::new())
    }

    async fn open_pull_requests(&self) -> anyhow::Result<u32> {
        bail!("not used")
    }

    async fn propose(&self, _draft: &Draft) -> anyhow::Result<PullRequestRef> {
        bail!("not used")
    }

    async fn pull_request(&self, _number: u64) -> anyhow::Result<PullRequestState> {
        bail!("not used")
    }

    async fn state(&self, _number: u64) -> anyhow::Result<PullState> {
        self.0.context("the forge did not answer")
    }

    async fn ready(&self, _number: u64) -> anyhow::Result<()> {
        bail!("not used")
    }

    async fn revert(&self, _number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
        bail!("not used")
    }

    async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
        bail!("not used")
    }

    async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
        bail!("not used")
    }

    async fn contains(&self, _sha: &str, _ancestor: &str) -> anyhow::Result<bool> {
        bail!("not used")
    }

    async fn close(&self, _number: u64, _comment: &str) -> anyhow::Result<Withdrawal> {
        bail!("not used")
    }
}

fn search_pod(user: i64, image: &str) -> Value {
    json!({"containers": [{"name": "app", "image": image, "securityContext": {"runAsUser": user}}]})
}

fn search_objects(name: &str, spec: &Value, crashing: bool) -> Vec<(String, Value)> {
    let namespace = "/api/v1/namespaces/office";
    let state = if crashing { json!({"waiting": {"reason": "CrashLoopBackOff"}}) } else { json!({"running": {}}) };
    let ready = if crashing { "False" } else { "True" };
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "office", "uid": name, "creationTimestamp": "2026-12-13T22:30:00Z"},
        "spec": spec,
        "status": {
            "conditions": [{"type": "Ready", "status": ready}, {"type": "PodScheduled", "status": "True"}],
            "containerStatuses": [{"name": "app", "image": "search", "imageID": "", "ready": !crashing, "restartCount": 0, "state": state}]
        }
    });
    let deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "search", "namespace": "office", "generation": 1},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "search"}}, "template": {"metadata": {"labels": {"app": "search"}}, "spec": spec}},
        "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}
    });
    let list = |kind: &str, items: Vec<Value>| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": items});
    vec![
        ("/apis/apps/v1/namespaces/office/deployments/search".into(), deployment),
        ("/apis/events.k8s.io/v1/namespaces/office/events".into(), list("EventList", Vec::new())),
        (format!("{namespace}/pods"), list("PodList", vec![pod.clone()])),
        (format!("{namespace}/pods/{name}"), pod),
        (format!("{namespace}/pods/{name}/log"), json!("started")),
    ]
}

fn served(log: &str, query: &str, now: DateTime<Utc>) -> Vec<u8> {
    let asked = |name: &str| query.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('=')?.parse::<i64>().ok());
    let since = asked("sinceSeconds").map(|seconds| now - TimeDelta::seconds(seconds));
    let written = |line: &str| line.split_once(' ').and_then(|(at, _)| parse_time(at));
    let lines: Vec<&str> = log.split_inclusive('\n').collect();
    let first = asked("tailLines").map_or(0, |tail| lines.len().saturating_sub(usize::try_from(tail).unwrap()));
    let mut body: Vec<u8> = lines[first..].iter().filter(|line| since.is_none_or(|since| written(line).is_none_or(|at| at >= since))).flat_map(|line| line.bytes()).collect();
    body.truncate(asked("limitBytes").map_or(usize::MAX, |limit| usize::try_from(limit).unwrap()));
    body
}

async fn stage(objects: Vec<(String, Value)>, state: Option<PullState>) -> (Context, RemediationPolicy, tempfile::TempDir) {
    stage_at(objects, state, at(0)).await
}

async fn stage_at(objects: Vec<(String, Value)>, state: Option<PullState>, now: DateTime<Utc>) -> (Context, RemediationPolicy, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let policy = RemediationPolicy::new("default", RemediationPolicySpec { platform: PlatformKind::Flux, ..RemediationPolicySpec::default() });
    let mut ctx = context(root.path(), "exit 0");
    let objects = objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).collect();
    (ctx.client, _) = serving(objects, move |log, query| served(log, query, now)).await;
    with_forge(&ctx, &policy, Arc::new(Pull(state))).await;
    (ctx, policy, root)
}

fn pending() -> Verification {
    let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "office".into(), name: "search".into(), container: None };
    Verification::new("search", VerificationSpec { merged_sha: String::new(), workloads: vec![workload], ..spec() })
}

#[test]
fn a_change_without_known_workloads_is_not_judged_healthy() {
    let waiting = judge(&started(baseline()), facts(Rollout::Pending("applying".into()), Vec::new()), &spec(), minutes(1));
    assert_eq!(waiting.phase, VerificationPhase::Running);
    let judged = judge(&waiting, facts(Rollout::Applied, Vec::new()), &spec(), minutes(2));
    assert_eq!((judged.phase, message(&judged)), (VerificationPhase::Inconclusive, "the change is applied, but none of its workloads is known, so its rollout was not checked"));
}

type Write = (String, String, String, Value);

#[derive(Clone, Default)]
struct Served {
    objects: Arc<std::sync::Mutex<BTreeMap<String, Value>>>,
    reads: Arc<std::sync::Mutex<Vec<String>>>,
    writes: Arc<std::sync::Mutex<Vec<Write>>>,
    refused: Option<StatusCode>,
}

impl Served {
    fn put(&self, path: &str, object: Value) {
        self.objects.lock().unwrap().insert(path.into(), object);
    }

    async fn client(&self) -> kube::Client {
        let served = self.clone();
        let app = axum::Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri, headers: axum::http::HeaderMap, body: axum::body::Bytes| {
            let served = served.clone();
            async move {
                let path = uri.path().to_string();
                let found = served.objects.lock().unwrap().get(&path).cloned();
                let reading = method == axum::http::Method::GET;
                if reading {
                    served.reads.lock().unwrap().push(path.clone());
                } else {
                    let kind = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or_default().to_string();
                    served.writes.lock().unwrap().push((method.to_string(), path, kind, serde_json::from_slice(&body).unwrap_or_default()));
                }
                let failure = |code: StatusCode| (code, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "refused", "code": code.as_u16()}));
                let (code, answer) = match (found, served.refused) {
                    (None, _) => failure(StatusCode::NOT_FOUND),
                    (Some(_), Some(code)) if !reading => failure(code),
                    (Some(found), _) => (StatusCode::OK, found),
                };
                (code, [(axum::http::header::CONTENT_TYPE, "application/json")], answer.to_string())
            }
        });
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap()
    }
}

fn leftover() -> Verification {
    let mut verification = Verification::new("web", VerificationSpec { remediation: "web".into(), proposal: "web".into(), ..pending().spec });
    verification.metadata.uid = Some("c0ffee-uid".into());
    verification.metadata.resource_version = Some("41".into());
    verification.metadata.generation = Some(1);
    let baseline = Baseline { pull_request: Some(5050), ..baseline() };
    let message = "the pull request was closed, no baseline is recorded".to_string();
    verification.status = Some(VerificationStatus { observed_generation: Some(1), message: Some(message), baseline: Some(baseline), ..VerificationStatus::default() });
    verification
}

async fn settled_leftover(proposal: Option<Proposal>, refused: Option<StatusCode>) -> (Action, Vec<String>, Vec<Write>) {
    let root = tempfile::tempdir().unwrap();
    let policy = RemediationPolicy::new("default", RemediationPolicySpec { platform: PlatformKind::Flux, ..RemediationPolicySpec::default() });
    let served = Served { refused, ..Served::default() };
    let place = |kind: String, name: &str| format!("{kind}/{name}");
    let checked = place(Verification::url_path(&(), Some("remediator")), "web");
    served.put(&place(RemediationPolicy::url_path(&(), Some("remediator")), "default"), serde_json::to_value(&policy).unwrap());
    served.put(&checked, serde_json::to_value(leftover()).unwrap());
    served.put(&format!("{checked}/status"), serde_json::to_value(leftover()).unwrap());
    if let Some(proposal) = proposal {
        served.put(&place(Proposal::url_path(&(), Some("remediator")), "web"), serde_json::to_value(&proposal).unwrap());
    }
    let mut ctx = context(root.path(), "exit 0");
    ctx.client = served.client().await;
    with_forge(&ctx, &policy, Arc::new(Pull(Some(PullState::Merged)))).await;
    let action = verify(&ctx, &leftover()).await.unwrap();
    let reads = served.reads.lock().unwrap().clone();
    let writes = served.writes.lock().unwrap().clone();
    (action, reads, writes)
}

fn recorded(fields: Vec<ExpectedField>) -> Baseline {
    let workload = search(&search_pod(977, "search:1"));
    Baseline {
        change: "0a1b2c3d4e5f".into(),
        fields,
        templates: vec![format!("{SEARCH}={}", fingerprint(&workload.pod.to_string()))],
        leaves: vec![TemplateLeaves { workload: SEARCH.into(), rendered: true, leaves: workload.prints(), recent: None }],
        ..baseline()
    }
}

fn user(value: i64) -> ExpectedField {
    ExpectedField { workload: SEARCH.into(), path: "/containers/app/securityContext/runAsUser".into(), value: Some(value.to_string()) }
}

fn search(spec: &Value) -> Workload {
    Workload::read(&search_objects(NEW_POD, spec, false)[0].1).unwrap()
}

#[test]
fn a_stuck_owner_and_a_change_that_never_went_live_is_inconclusive() {
    let missing = "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"";
    let stuck = || facts(Rollout::Pending(STUCK.into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
    let waiting = judge(&started(baseline()), stuck(), &spec(), minutes(5));
    assert_eq!(waiting.phase, VerificationPhase::Running);
    assert_eq!(message(&waiting), format!("waiting for the change to go live: flux rollout: {STUCK}"));
    assert_eq!((waiting.applied_at.as_deref(), waiting.live_since.as_deref()), (None, None));
    assert_eq!(judge(&waiting, stuck(), &spec(), minutes(29)).phase, VerificationPhase::Running);
    let late = judge(&waiting, stuck(), &spec(), minutes(30));
    assert_eq!(late.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&late), format!("the change never became live within 30 minutes: flux rollout: {STUCK}"));
    assert_eq!(late.completed_at.as_deref(), Some("2026-12-13T23:20:00Z"));
    assert_eq!(
        late.evidence,
        [
            "baseline at 2026-12-13T22:45:00Z (before the change): owners and pods healthy",
            "baseline logs: 1 permission error shape",
            "expected fields: 1 changed pod template fields in 1 workloads",
            "the change never reached the workloads",
        ]
    );
    let names: Vec<(&str, bool)> = late.checks.iter().map(|check| (check.name.as_str(), check.passed)).collect();
    assert_eq!(names, [("flux rollout", false), ("Deployment office/search change", false), ("Deployment office/search pods", false), ("Deployment office/search containers", true)]);
    assert_eq!(late.checks[1].message, missing);
}

#[test]
fn a_change_live_in_the_pods_is_judged_even_when_the_owner_lags() {
    let first = judge(&started(baseline()), facts(Rollout::Pending(STUCK.into()), vec![live()]), &spec(), minutes(2));
    assert_eq!(first.phase, VerificationPhase::Running);
    assert_eq!((first.applied_at.as_deref(), first.live_since.as_deref()), (Some("2026-12-13T22:52:00Z"), Some("2026-12-13T22:52:00Z")));
    assert_eq!(message(&first), "soaking: live since 2026-12-13T22:52:00Z, 0 of 10 minutes");
    let owner_waits = judge(&first, soaked(facts(Rollout::Pending(STUCK.into()), vec![live()]), quiet(2)), &spec(), minutes(12));
    assert_eq!(owner_waits.phase, VerificationPhase::Running);
    assert_eq!(message(&owner_waits), format!("the workloads are healthy, waiting for flux rollout: {STUCK}"));
    let passed = judge(&owner_waits, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(13));
    assert_eq!(passed.phase, VerificationPhase::Passed);
    let late = judge(&owner_waits, soaked(facts(Rollout::Pending(STUCK.into()), vec![live()]), quiet(2)), &spec(), minutes(32));
    assert_eq!(late.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&late), format!("the workloads stayed healthy with the change, but flux rollout did not finish: {STUCK}"));
}

#[test]
fn a_live_change_soaks_before_it_passes() {
    let first = judge(&started(baseline()), applied(vec![live()]), &spec(), minutes(2));
    assert_eq!(first.phase, VerificationPhase::Running);
    assert_eq!(message(&first), "soaking: live since 2026-12-13T22:52:00Z, 0 of 10 minutes");
    assert_eq!(first.restarts, BTreeMap::from([(NEW_POD.to_string(), 0)]));
    let soaking = judge(&first, applied(vec![live()]), &spec(), minutes(7));
    assert_eq!(message(&soaking), "soaking: live since 2026-12-13T22:52:00Z, 5 of 10 minutes");
    let reading = judge(&soaking, applied(vec![live()]), &spec(), minutes(12));
    assert_eq!((reading.phase, message(&reading)), (VerificationPhase::Running, "reading the logs of the new pods"));
    let passed = judge(&soaking, soaked(applied(vec![live()]), quiet(2)), &spec(), minutes(12));
    assert_eq!(passed.phase, VerificationPhase::Passed);
    assert_eq!(message(&passed), "the change is live since 2026-12-13T22:52:00Z and healthy after 10 minutes");
    assert_eq!(passed.completed_at.as_deref(), Some("2026-12-13T23:02:00Z"));
    let names: Vec<&str> = passed.checks.iter().map(|check| check.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "flux rollout",
            "Deployment office/search change",
            "Deployment office/search pods",
            "Deployment office/search containers",
            "Deployment office/search restarts",
            "dependents",
            "permission errors"
        ]
    );
    assert!(passed.checks.iter().all(|check| check.passed), "{:?}", passed.checks);
    assert_eq!(passed.checks[1].message, "the pod template carries the change");
    assert_eq!(passed.checks[6].message, "no new permission errors in 2 log reads");
    assert_eq!(passed.evidence.last().map(String::as_str), Some("change applied at 2026-12-13T22:52:00Z, live since 2026-12-13T22:52:00Z"));
}

fn restarted_pod(name: &str, restarts: i32, last: i64) -> PodFacts {
    PodFacts { restarts, resumed: Some(at(last)), ..running_pod(name, true) }
}

#[test]
fn warnings_explain_a_failure_but_never_decide_alone() {
    let event = format!("Unhealthy on Pod {NEW_POD} (x4): Readiness probe failed: Get \"http://pod:8080/healthz\": context deadline exceeded");
    let warned = |pod: PodFacts| applied(vec![WorkloadFacts { events: vec![event.clone()], ..rollout(&[], vec![pod]) }]);
    let passed = follow(baseline(), |_| warned(running_pod(NEW_POD, true)));
    assert_eq!(passed.phase, VerificationPhase::Passed, "{}", message(&passed));
    assert!(passed.evidence.contains(&format!("warnings about {SEARCH}: {event}")), "{:?}", passed.evidence);
    let unready = || PodFacts { ready: false, failing: true, ..running_pod(NEW_POD, true) };
    let failed = follow(baseline(), |minute| warned(if minute < 5 { running_pod(NEW_POD, true) } else { unready() }));
    assert_eq!((failed.phase, message(&failed)), (VerificationPhase::Failed, format!("after the change: {SEARCH} containers: not ready: {NEW_POD} (since 2026-12-13T22:55:00Z); {event}").as_str()));
}

#[test]
fn an_owner_failure_that_names_the_change_fails_at_once() {
    let failure = "Kustomization flux-system/search: Deployment.apps \"search\" is invalid: spec.template.spec.securityContext.seccompProfile.type: Unsupported value";
    let missing = "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"";
    let mut found = facts(Rollout::Failed(failure.into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
    found.involved = Some(("flux rollout".into(), failure.into()));
    let failed = judge(&started(baseline()), found, &spec(), minutes(3));
    assert_eq!(failed.phase, VerificationPhase::Failed);
    assert_eq!(message(&failed), format!("after the change: flux rollout: the change could not be applied: {failure}"));
    let unrelated = facts(Rollout::Failed("Kustomization flux-system/search: dependency 'flux-system/issuer' is not ready".into()), vec![rollout(&[missing], vec![running_pod(OLD_POD, false)])]);
    assert_eq!(judge(&started(baseline()), unrelated, &spec(), minutes(3)).phase, VerificationPhase::Running);
}

#[test]
fn an_owner_failing_while_the_change_stays_healthy_is_inconclusive() {
    let failure = "Kustomization flux-system/search: health check failed after 5m0s: timeout waiting for: [Deployment/office/redis status: 'InProgress']";
    let first = judge(&started(baseline()), facts(Rollout::Failed(failure.into()), vec![live()]), &spec(), minutes(2));
    assert_eq!(first.phase, VerificationPhase::Running);
    let result = judge(&first, soaked(facts(Rollout::Failed(failure.into()), vec![live()]), quiet(2)), &spec(), minutes(12));
    assert_eq!(result.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&result), format!("the workloads stayed healthy with the change, but flux rollout failed: {failure}"));
}

const WEBHOOK: &str = "webhook.issuer.io";
const TLS: &str = "Certificate office/search-tls";

fn watched() -> Baseline {
    Baseline { ready: vec![TLS.into(), "Worker shop/api".into(), "Worker shop/web".into()], webhooks: vec![WEBHOOK.into()], ..baseline() }
}

fn unready(label: &str) -> Dependent {
    Dependent { label: label.into(), message: "Issuing certificate as Secret does not exist".into(), ..Dependent::default() }
}

fn dependents(broken: &[&str]) -> Facts {
    let state = |label: &String| if broken.contains(&label.as_str()) { unready(label) } else { Dependent { ready: true, ..unready(label) } };
    Facts { dependents: watched().ready.iter().map(state).collect(), ..applied(vec![live()]) }
}

#[test]
fn trouble_from_before_the_change_was_applied_is_not_blamed_on_it() {
    let unrendered = || Baseline { fields: Vec::new(), rendered: "0 changed pod template fields in 0 workloads".into(), ..baseline() };
    let broken = |reason: &str, owner: Rollout| {
        let pod = PodFacts { blocked: reason == UNFIXABLE[0], ..failing_pod(OLD_POD, reason) };
        facts(owner, vec![WorkloadFacts { touches: false, ..rollout(&[], vec![pod]) }])
    };
    let pending = || Rollout::Pending(STUCK.into());
    for reason in ["CrashLoopBackOff", UNFIXABLE[0]] {
        let applied_late = follow(unrendered(), |minute| broken(reason, if minute < 3 { pending() } else { Rollout::Applied }));
        assert_eq!((applied_late.phase, applied_late.applied_at.as_deref()), (VerificationPhase::Inconclusive, Some(stamp(minutes(3)).as_str())), "{}", message(&applied_late));
        let never = follow(unrendered(), |_| broken(reason, pending()));
        assert_eq!((never.phase, never.applied_at.as_deref()), (VerificationPhase::Inconclusive, None), "{}", message(&never));
    }
    let healthy = || facts(Rollout::Applied, vec![WorkloadFacts { touches: false, ..rollout(&[], vec![running_pod(OLD_POD, true)]) }]);
    let after = follow(unrendered(), |minute| if minute < 3 { healthy() } else { broken("CrashLoopBackOff", Rollout::Applied) });
    assert_eq!(after.phase, VerificationPhase::Failed, "{}", message(&after));
}

#[test]
fn without_a_baseline_from_before_the_change_nothing_is_reverted() {
    let after_merge = || Baseline { fields: Vec::new(), pods: Vec::new(), rendered: format!("{NOT_RENDERED}: the merge came before the baseline"), ..unproven(Baseline { before: false, ..baseline() }) };
    let crashing = || applied(vec![rollout(&[], vec![failing_pod(NEW_POD, "CrashLoopBackOff")])]);
    let verdict = follow(after_merge(), |minute| if minute < 3 { applied(vec![live()]) } else { crashing() });
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).ends_with(&format!(", but {NO_BASELINE}")), "{}", message(&verdict));
    let stuck = follow(after_merge(), |_| crashing());
    assert_eq!(stuck.phase, VerificationPhase::Inconclusive, "{}", message(&stuck));
    let refused = follow(Baseline { ready: vec![TLS.into()], ..after_merge() }, |_| dependents(&[TLS]));
    assert_eq!(refused.phase, VerificationPhase::Inconclusive, "{}", message(&refused));
}

struct PodState {
    name: &'static str,
    created: DateTime<Utc>,
    ready: bool,
    state: Value,
    restarts: i32,
    ended: Option<DateTime<Utc>>,
    by_node: bool,
}

impl PodState {
    fn running(name: &'static str, created: DateTime<Utc>) -> PodState {
        PodState { name, created, ready: true, state: json!({"running": {"startedAt": stamp(created + TimeDelta::seconds(20))}}), restarts: 0, ended: None, by_node: false }
    }

    fn waiting(name: &'static str, created: DateTime<Utc>, reason: &str) -> PodState {
        PodState { ready: false, state: json!({"waiting": {"reason": reason}}), ..PodState::running(name, created) }
    }
}

fn warning(kind: &str, name: &str, reason: &str, note: &str, count: i32, last: DateTime<Utc>) -> Value {
    json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": format!("{name}.{reason}").to_lowercase(), "namespace": "office", "creationTimestamp": stamp(last)},
        "type": "Warning",
        "reason": reason,
        "note": note,
        "regarding": {"kind": kind, "name": name, "namespace": "office"},
        "deprecatedCount": count,
        "deprecatedLastTimestamp": stamp(last)
    })
}

fn cluster_with(template: &Value, pod: Option<PodState>, events: Vec<Value>, log: &str) -> Vec<(String, Value)> {
    let ready = i32::from(pod.as_ref().is_some_and(|pod| pod.ready));
    let updated = i32::from(pod.is_some());
    let mut objects = search_objects(pod.as_ref().map_or(NEW_POD, |pod| pod.name), template, false);
    objects[0].1["status"] = json!({"observedGeneration": 1, "replicas": updated, "updatedReplicas": updated, "readyReplicas": ready, "availableReplicas": ready});
    objects[1].1["items"] = json!(events);
    match pod {
        Some(pod) => {
            let mut item = objects[3].1.clone();
            item["metadata"]["creationTimestamp"] = json!(stamp(pod.created));
            item["status"]["conditions"][0]["status"] = json!(if pod.ready { "True" } else { "False" });
            let container = &mut item["status"]["containerStatuses"][0];
            container["ready"] = json!(pod.ready);
            container["state"] = pod.state;
            container["restartCount"] = json!(pod.restarts);
            if let Some(ended) = pod.ended {
                let (code, reason) = if pod.by_node { (255, "Unknown") } else { (1, "Error") };
                container["lastState"] = json!({"terminated": {"exitCode": code, "reason": reason, "finishedAt": stamp(ended)}});
            }
            objects[2].1["items"] = json!([item.clone()]);
            objects[3].1 = item;
            objects[4].1 = json!(log);
        }
        None => {
            objects[2].1["items"] = json!([]);
            objects.truncate(3);
        }
    }
    objects
}

async fn replay(baseline: Baseline, until: i64, cluster: impl Fn(i64) -> Vec<(String, Value)>) -> VerificationStatus {
    replay_of(None, baseline, until, cluster).await
}

async fn replay_of(plan: Option<&ProposalSpec>, baseline: Baseline, until: i64, cluster: impl Fn(i64) -> Vec<(String, Value)>) -> VerificationStatus {
    let mut status = started(baseline);
    for minute in 1..=until {
        status = polled(status, plan, DateTime::default(), minute, cluster(minute)).await;
        if status.phase.finished() {
            break;
        }
    }
    status
}

async fn polled(status: VerificationStatus, plan: Option<&ProposalSpec>, operator: DateTime<Utc>, minute: i64, objects: Vec<(String, Value)>) -> VerificationStatus {
    let now = minutes(minute);
    let verification = Verification::new("search", VerificationSpec { merged_sha: "0748786".into(), ..pending().spec });
    let (mut ctx, policy, _root) = stage_at(objects, Some(PullState::Merged), now).await;
    ctx.started = operator;
    let facts = observe(&ctx, &policy, &verification, plan, &status, now).await;
    let judged = judge(&status, facts, &verification.spec, now);
    scheduled(Some(&status), judged, Some(POLL), now).unwrap_or(status)
}

fn hardened() -> Value {
    search_pod(1000, "search:1")
}

#[test]
fn changes_that_were_not_checked_do_not_pass() {
    let skipped = follow(baseline(), |_| applied(vec![WorkloadFacts { label: "Cluster database/postgres".into(), skipped: Some("not checked".into()), ..WorkloadFacts::default() }]));
    let idle = || WorkloadFacts { progress: Some((true, "0/0 updated, 0 ready, 0 available".into())), ..rollout(&[], Vec::new()) };
    let asleep = follow(baseline(), |_| applied(vec![idle()]));
    assert_eq!((skipped.phase, asleep.phase), (VerificationPhase::Inconclusive, VerificationPhase::Inconclusive), "{} {}", message(&skipped), message(&asleep));
    let untouched = || WorkloadFacts { label: "Deployment office/valkey".into(), touches: false, ..live() };
    let neighbour = follow(baseline(), |_| applied(vec![idle(), untouched()]));
    assert_eq!((neighbour.phase, message(&neighbour)), (VerificationPhase::Inconclusive, "the change is live, but its workloads run no pods, so its rollout was not checked"));
    let outside = follow(baseline(), |_| applied(vec![WorkloadFacts { touches: false, ..idle() }, untouched()]));
    assert_eq!(outside.phase, VerificationPhase::Passed, "{}", message(&outside));
}

#[test]
fn a_change_that_is_gone_after_it_was_live_is_inconclusive() {
    let verdict = follow(baseline(), |minute| applied(vec![if minute < 5 { live() } else { rollout(&["/securityContext/seccompProfile/type is not set"], vec![running_pod(OLD_POD, false)]) }]));
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive);
    assert_eq!(message(&verdict), format!("the change was live, but it is gone from the workloads: {SEARCH} change: /securityContext/seccompProfile/type is not set"));
}

const FOREVER: i64 = 10_000_000;

fn judged(pod: impl Fn(i64) -> PodState) -> VerificationStatus {
    follow(baseline(), |minute| {
        let objects = cluster_with(&hardened(), Some(pod(minute)), Vec::new(), "started");
        let pod: Pod = serde_json::from_value(objects[3].1.clone()).unwrap();
        applied(vec![rollout(&[], vec![pod_facts(&pod, true, &BTreeSet::new())])])
    })
}

fn since_minute(status: &VerificationStatus) -> i64 {
    (status.completed_at.as_deref().and_then(parse_time).unwrap() - at(0)).num_minutes()
}

const DENIED: &str = "cp: cannot create regular file '/data/cache/index': Permission denied";
