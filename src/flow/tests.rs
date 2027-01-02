use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri, header};
use chrono::SecondsFormat;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::{Client, Resource};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::*;
use super::deciding::{analysis_reason, trigger};
use super::pull_request::NO_PULL;
use super::trying::UNOBSERVED;
use crate::api::{AllowedKey, Candidate, LateWatch, Trial, TrialPhase, TrialStatus, WritableDirectory};
use crate::base::hosts::HOSTS_UNKNOWN;
use crate::base::log::tests::{captured, named};
use crate::base::metrics::DecisionLabels;
use crate::base::settings::Settings;
use crate::context::tests::{context, with_forge, with_hosts};
use crate::decide::investigate::{files_hash, investigate};
use crate::decide::plan::{Plan, plan};
use crate::modules::forges::{Checks, Closed, Draft, Forge, MergedFile, PullRequestState, PullState, Refused, Withdrawal};
use crate::r#try::proposal::gate::Gate;
use crate::r#try::proposal::tests::submit;
use crate::r#try::{proposal, rejections};
use crate::tools::repo::Files;
use crate::tools::unavailable::unavailable;

const NAMESPACE: &str = "remediator";
const HARDENING: &str = "harden:C-0016+C-0013";
const BUILD: &str = "patch:1.0.0#0a1b2c3d";
const EARLIER_BUILD: &str = "patch:1.0.0#ffffffff";
const IMAGE: &str = "ghcr.io/example/catalog";
const PATCHED: &str = "ghcr.io/gucio1200/patched";
const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
const NEW: &str = "sha256:736df3c558c88ead5bcb132e7325855c58434ff3254a9dbc514a3501788a7a3c";
const ENTERED: &str = "2026-12-01T10:00:00Z";

fn finding(name: &str, critical: u32) -> Finding {
    Finding { name: name.into(), source: "kubescape".into(), severities: Severities { critical, ..Severities::default() }, ..Finding::default() }
}

#[test]
fn research_triggers_explain_themselves() {
    let findings = [finding("a", 1), finding("b", 2)];
    let fresh = RemediationStatus::default();
    let new = trigger(Cause::Start, &fresh, None, &findings, &[]);
    assert_eq!((new.reason, new.detail.as_str()), ("new", "2 findings name this target"));
    let restarted = RemediationStatus { reason: Some(Reason::Starting), message: Some("The change did not pass the checks: yaml".into()), seed: Some("s".into()), ..RemediationStatus::default() };
    let retry = trigger(Cause::Start, &restarted, None, &findings, &[]);
    assert_eq!((retry.reason, retry.detail.as_str()), ("retry", "The change did not pass the checks: yaml"));
    let settled = RemediationStatus {
        reason: Some(Reason::NoFix),
        seed: Some("s".into()),
        known: Some(Known::default()),
        next_evaluation: Some("2026-12-12T10:00:00Z".into()),
        ..RemediationStatus::default()
    };
    let moved = ResearchSpec { findings: vec!["a".into(), "c".into()], ..ResearchSpec::default() };
    let mut failing = findings.clone();
    failing[1].controls.push(FailedControl { id: "C-0017".into(), ..FailedControl::default() });
    let changed = trigger(Cause::Changed, &settled, Some(&moved), &failing, &[]);
    assert_eq!((changed.reason, changed.detail.as_str()), ("findings-changed", "new failed controls: C-0017"));
    assert_eq!((changed.added, changed.removed), (vec!["b".to_string()], vec!["c".to_string()]));
    let same = ResearchSpec { findings: vec!["a".into(), "b".into()], ..ResearchSpec::default() };
    let older = RemediationStatus { known: None, ..settled.clone() };
    assert_eq!(trigger(Cause::Changed, &older, Some(&same), &findings, &[]).reason, "operator-updated");
    let rejected = trigger(Cause::Changed, &settled, Some(&same), &findings, &["bump-1.1.0".into()]);
    assert_eq!((rejected.reason, rejected.detail.as_str()), ("option-rejected", "rejected bump-1.1.0"));
    let due = trigger(Cause::Due, &settled, Some(&same), &findings, &[]);
    assert_eq!((due.reason, due.detail.as_str()), ("re-evaluation", "the evaluation planned for 2026-12-12T10:00:00Z is due"));
    assert_eq!(trigger(Cause::Missing, &settled, None, &findings, &[]).reason, "research-missing");
    assert_eq!(trigger(Cause::Mode, &settled, None, &findings, &[]).reason, "policy-changed");
    let unseeded = RemediationStatus { reason: Some(Reason::ResearchFailed), ..RemediationStatus::default() };
    assert_eq!(trigger(Cause::Changed, &unseeded, None, &findings, &[]).reason, "new");
}

#[test]
fn analyses_are_reused_only_for_unchanged_evidence() {
    let analysis = |hash: &str, phase: Option<StepPhase>| {
        let mut object = Analysis::new("app", AnalysisSpec { remediation: "app".into(), research: "app".into(), evidence_hash: hash.into() });
        object.metadata.generation = Some(1);
        object.status = phase.map(|phase| AnalysisStatus { observed_generation: Some(1), phase, ..AnalysisStatus::default() });
        object
    };
    assert_eq!(analysis_reason(None, "h1"), "first");
    assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Completed))), "h1"), "evidence-unchanged");
    assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Completed))), "h2"), "evidence-changed");
    assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Failed))), "h1"), "previous-failed");
    assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Running))), "h1"), "in-progress");
    assert_eq!(analysis_reason(Some(&analysis("h1", None)), "h1"), "in-progress");
}

#[test]
fn target_slugs_are_readable_and_stable() {
    let image = Target::image("ghcr.io/example/catalog");
    let slug = image.slug();
    assert!(slug.starts_with("catalog-"));
    assert_eq!(slug, Target::image("ghcr.io/example/catalog").slug());
    assert_ne!(slug, Target::image("docker.io/example/catalog").slug());
    let workload = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "store".into(), name: "Shop_App".into(), container: Some("app".into()) });
    let slug = workload.slug();
    assert!(slug.starts_with("store-shop-app-"), "{slug}");
    assert!(slug.len() <= 63);
}

#[derive(Default)]
struct Cluster {
    objects: Mutex<BTreeMap<String, Value>>,
    requests: Mutex<Vec<String>>,
}

impl Cluster {
    fn put<K: Resource<DynamicType = ()> + Serialize>(&self, object: &K) {
        let path = format!("{}/{}", K::url_path(&(), object.meta().namespace.as_deref()), object.meta().name.clone().unwrap_or_default());
        self.objects.lock().unwrap().insert(path, serde_json::to_value(object).unwrap());
    }

    fn get<K: Resource<DynamicType = ()> + DeserializeOwned>(&self, name: &str) -> K {
        let path = format!("{}/{name}", K::url_path(&(), Some(NAMESPACE)));
        let object = self.objects.lock().unwrap().get(&path).cloned().unwrap_or_else(|| panic!("{path} is missing"));
        serde_json::from_value(object).unwrap()
    }

    fn raw(&self, path: &str) -> Option<Value> {
        self.objects.lock().unwrap().get(path).cloned()
    }

    fn has<K: Resource<DynamicType = ()>>(&self, name: &str) -> bool {
        self.raw(&format!("{}/{name}", K::url_path(&(), Some(NAMESPACE)))).is_some()
    }

    fn remove<K: Resource<DynamicType = ()>>(&self, name: &str) {
        self.objects.lock().unwrap().remove(&format!("{}/{name}", K::url_path(&(), Some(NAMESPACE))));
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn writes(&self) -> Vec<String> {
        self.requests().into_iter().filter(|request| !request.starts_with("GET ")).collect()
    }

    fn answer(&self, method: &Method, path: &str, body: &[u8]) -> (StatusCode, Value) {
        self.requests.lock().unwrap().push(format!("{method} {path}"));
        let sent: Value = serde_json::from_slice(body).unwrap_or_default();
        let mut objects = self.objects.lock().unwrap();
        match *method {
            Method::GET => match objects.get(path) {
                Some(object) => (StatusCode::OK, object.clone()),
                None => {
                    let prefix = format!("{path}/");
                    let items: Vec<Value> = objects
                        .iter()
                        .filter(|(key, _)| key.strip_prefix(&prefix).is_some_and(|rest| !rest.contains('/')))
                        .map(|(_, object)| object.clone())
                        .collect();
                    if items.is_empty() { missing() } else { (StatusCode::OK, json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})) }
                }
            },
            Method::PATCH => match path.strip_suffix("/status") {
                Some(owner) => match objects.get_mut(owner) {
                    Some(object) => {
                        object["status"] = sent["status"].clone();
                        (StatusCode::OK, object.clone())
                    }
                    None => missing(),
                },
                None => {
                    let stored = objects.entry(path.to_string()).or_default();
                    let generation = stored["metadata"]["generation"].as_i64().unwrap_or_default() + i64::from(stored["spec"] != sent["spec"]);
                    let mut object = sent;
                    object["metadata"]["generation"] = json!(generation);
                    object["metadata"]["uid"] = stored["metadata"].get("uid").cloned().unwrap_or_else(|| json!(path));
                    object["status"] = stored["status"].clone();
                    *stored = object.clone();
                    (StatusCode::OK, object)
                }
            },
            Method::POST => {
                objects.insert(format!("{path}/{}", sent["metadata"]["name"].as_str().unwrap_or_default()), sent.clone());
                (StatusCode::CREATED, sent)
            }
            Method::DELETE => objects.remove(path).map_or_else(missing, |object| (StatusCode::OK, object)),
            _ => (StatusCode::METHOD_NOT_ALLOWED, Value::Null),
        }
    }
}

fn missing() -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "NotFound", "code": 404}))
}

async fn handle(State(cluster): State<Arc<Cluster>>, method: Method, uri: Uri, body: Bytes) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    let (status, value) = cluster.answer(&method, uri.path(), &body);
    (status, [(header::CONTENT_TYPE, "application/json")], serde_json::to_vec(&value).unwrap())
}

async fn serve(cluster: Arc<Cluster>) -> Client {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(handle).with_state(cluster);
    tokio::spawn(async move { axum::serve(listener, app).await });
    Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap()
}

#[derive(Default)]
struct Repository {
    files: Files,
    own: Option<PullRequestRef>,
    state: Option<PullState>,
    states: Mutex<Vec<PullState>>,
    proposed: Mutex<Vec<Draft>>,
    closed: Mutex<Vec<(u64, String)>>,
    unmerged: BTreeMap<u64, Closed>,
    changes: Vec<MergedFile>,
    unreadable: Option<fn(Option<u64>) -> Option<anyhow::Error>>,
    unclosable: bool,
    taken_over: bool,
    conflicting: bool,
    reads: Mutex<Vec<(String, u64)>>,
}

impl Repository {
    fn found(&self) -> PullState {
        self.states.lock().unwrap().pop().or(self.state).unwrap_or(PullState::Open)
    }
}

#[async_trait::async_trait]
impl Forge for Repository {
    async fn head(&self) -> anyhow::Result<String> {
        Ok("c0ffee".into())
    }

    async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
        Ok(self.files.clone())
    }

    async fn open_pull_requests(&self) -> anyhow::Result<u32> {
        Ok(0)
    }

    async fn propose(&self, draft: &Draft) -> anyhow::Result<PullRequestRef> {
        if self.taken_over {
            return Err(Refused("someone else committed to the branch of PR #7, so the operator no longer changes it".into()).into());
        }
        self.proposed.lock().unwrap().push(draft.clone());
        Ok(PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), ..PullRequestRef::default() })
    }

    async fn pull_request(&self, number: u64) -> anyhow::Result<PullRequestState> {
        anyhow::ensure!(number == 7, "pull request {number} is not known");
        let url = "https://github.com/example/gitops/pull/7".into();
        let state = self.found();
        let merged_sha = (state == PullState::Merged).then(|| "c0ffee".into());
        let conflicting = self.conflicting && self.proposed.lock().unwrap().is_empty();
        Ok(PullRequestState { number, url, state, draft: true, conflicting, head_sha: "c0ffee".into(), merged_sha, checks: Checks::Pending })
    }

    async fn ready(&self, _number: u64) -> anyhow::Result<()> {
        Ok(())
    }

    async fn revert(&self, number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
        anyhow::bail!("pull request {number} cannot be reverted")
    }

    async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
        Ok(self.own.clone())
    }

    async fn close(&self, number: u64, comment: &str) -> anyhow::Result<Withdrawal> {
        anyhow::ensure!(!self.unclosable, "the forge answered 502");
        Ok(match self.found() {
            PullState::Open => {
                self.closed.lock().unwrap().push((number, comment.to_string()));
                Withdrawal::Done
            }
            PullState::Merged => Withdrawal::WasMerged,
            PullState::Closed => Withdrawal::WasClosed,
        })
    }

    async fn contains(&self, _sha: &str, _ancestor: &str) -> anyhow::Result<bool> {
        anyhow::bail!("not used")
    }

    async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
        anyhow::bail!("not used")
    }

    async fn closed(&self, branch: &str, number: u64, withdrawals: &[&str]) -> anyhow::Result<Option<Closed>> {
        assert!(withdrawals.contains(&rejections::REFRESHED) && withdrawals.contains(&rejections::DROPPED));
        self.reads.lock().unwrap().push((branch.to_string(), number));
        match self.unreadable.and_then(|error| error(Some(number))) {
            Some(error) => Err(error),
            None => Ok(self.unmerged.get(&number).cloned()),
        }
    }

    async fn changes(&self, number: u64) -> anyhow::Result<Vec<MergedFile>> {
        match self.unreadable.and_then(|error| error(Some(number))) {
            Some(error) => Err(error),
            None => Ok(self.changes.clone()),
        }
    }
}

fn policy(dry_run: bool, adjust: impl FnOnce(&mut ActionsSpec)) -> RemediationPolicy {
    let mut actions = ActionsSpec {
        image_bump: Mode::DryRun,
        image_patch: Mode::DryRun,
        chart_bump: Mode::DryRun,
        values_image_override: Mode::DryRun,
        hardening: Mode::Propose,
        exception: Mode::DryRun,
        apply_exceptions: false,
    };
    adjust(&mut actions);
    let repository = RepositorySpec {
        owner: "example".into(),
        name: "gitops".into(),
        base_branch: "main".into(),
        path_prefix: "k8s/".into(),
        branch_prefix: "remediation/".into(),
        ..RepositorySpec::default()
    };
    let mut policy = RemediationPolicy::new("default", RemediationPolicySpec { dry_run, repository, actions, ..RemediationPolicySpec::default() });
    policy.metadata.namespace = Some(NAMESPACE.into());
    policy.metadata.uid = Some("policy-uid".into());
    policy.metadata.generation = Some(3);
    policy
}

fn meta(name: &str, generation: i64) -> ObjectMeta {
    ObjectMeta { name: Some(name.into()), namespace: Some(NAMESPACE.into()), generation: Some(generation), ..ObjectMeta::default() }
}

fn change(field: &str, value: &str) -> ValueChange {
    ValueChange {
        file: "k8s/apps/store/shop/app/helmrelease.yaml".into(),
        document: Some("HelmRelease/shop".into()),
        key: format!("spec.values.controllers.shop.containers.app.securityContext.{field}"),
        value: value.into(),
        reason: String::new(),
    }
}

struct Case {
    cluster: Arc<Cluster>,
    name: String,
    decision: Decision,
    files: Files,
    build: Option<String>,
    kustomize: PathBuf,
    scanner: &'static str,
}

impl Case {
    fn new(target: Target, option: RemediationOption, decision: Decision, evidence: Evidence) -> Case {
        Case::found(target, Finding { source: "kubescape".into(), ..Finding::default() }, option, decision, evidence)
    }

    fn found(target: Target, finding: Finding, option: RemediationOption, decision: Decision, evidence: Evidence) -> Case {
        let cluster = Arc::new(Cluster::default());
        let name = target.slug();
        let found = Finding { name: format!("{name}-kubescape"), ..finding };
        let round = Round::next(None, std::slice::from_ref(&found), &[]);
        let research = Research {
            metadata: meta(&name, 1),
            spec: ResearchSpec { remediation: name.clone(), target: target.clone(), findings: vec![found.name.clone()], seed: round.seed.clone(), rejected: Vec::new() },
            status: Some(ResearchStatus { observed_generation: Some(1), phase: StepPhase::Completed, options: vec![option.clone()], option_count: 1, evidence, ..ResearchStatus::default() }),
        };
        let analysis = Analysis {
            metadata: meta(&name, 1),
            spec: AnalysisSpec { remediation: name.clone(), research: name.clone(), evidence_hash: "0123456789abcdef".into() },
            status: Some(AnalysisStatus {
                observed_generation: Some(1),
                phase: StepPhase::Completed,
                analyst: Some("proxy".into()),
                decision: Some(decision.clone()),
                attempts: 1,
                ..AnalysisStatus::default()
            }),
        };
        let status = RemediationStatus {
            since: Some(ENTERED.into()),
            serious: Some(serious(std::slice::from_ref(&found))),
            known: Some(round.known),
            seed: Some(round.seed),
            research: Some(name.clone()),
            analysis: Some(name.clone()),
            decision: Some(DecisionSummary { action: option.action, option: option.id.clone(), risk: decision.risk, target: None, analyst: Some("proxy".into()) }),
            next_evaluation: Some((Utc::now() + chrono::Duration::hours(20)).to_rfc3339_opts(SecondsFormat::Secs, true)),
            ..RemediationStatus::default()
        };
        let mut remediation = Remediation::new(&name, RemediationSpec { target, findings: Some(vec![found]), suspend: false });
        remediation.metadata = ObjectMeta { uid: Some(format!("{name}-uid")), ..meta(&name, 1) };
        remediation.status = Some(status);
        cluster.put(&research);
        cluster.put(&analysis);
        cluster.put(&remediation);
        Case { cluster, name, decision, files: Files::new(), build: None, kustomize: "kustomize".into(), scanner: "exit 0" }
    }

    fn hardening() -> Case {
        let target = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "store".into(), name: "shop".into(), container: None });
        let allowed = AllowedKey {
            file: SHOP.into(),
            document: Some("HelmRelease/shop".into()),
            key: "spec.values.controllers.shop.containers.app.securityContext".into(),
            ..AllowedKey::default()
        };
        let option = RemediationOption { id: HARDENING.into(), action: ActionKind::Hardening, requires_analyst: true, rank: 40, allowed_keys: vec![allowed], ..RemediationOption::default() };
        let decision = Decision {
            option: HARDENING.into(),
            action: ActionKind::Hardening,
            risk: Risk::Medium,
            changes: vec![change("allowPrivilegeEscalation", "false"), change("runAsNonRoot", "true")],
            rationale: "The container runs as a fixed user and never escalates".into(),
            summary: "Tighten the security context".into(),
            ..Decision::default()
        };
        Case::new(target, option, decision, Evidence::default())
    }

    fn exception() -> Case {
        let option = RemediationOption { id: format!("exception:{IMAGE}"), action: ActionKind::Exception, requires_analyst: true, rank: 90, ..RemediationOption::default() };
        let decision = Decision {
            option: option.id.clone(),
            action: ActionKind::Exception,
            exception_days: Some(14),
            justification: Some("vulnerable_code_not_in_execute_path".into()),
            rationale: "The vulnerable package is never loaded".into(),
            ..Decision::default()
        };
        let advisory = Advisory { id: "VULN-1".into(), severity: "High".into(), package: "busybox".into(), package_type: "apk".into(), ..Advisory::default() };
        Case::new(Target::image(IMAGE), option, decision, Evidence { advisories: vec![advisory], ..Evidence::default() })
    }

    fn patched() -> Case {
        let running = ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: Some(OLD.into()) };
        let option = RemediationOption {
            id: BUILD.into(),
            action: ActionKind::ImagePatch,
            base: Some(running.clone()),
            target: Some(ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: None }),
            rank: 30,
            ..RemediationOption::default()
        };
        let decision = Decision { option: option.id.clone(), action: ActionKind::ImagePatch, ..Decision::default() };
        let finding = Finding { source: "kubescape".into(), image: Some(running.clone()), ..Finding::default() };
        let mut case = Case::found(Target::image(IMAGE), finding, option, decision, Evidence::default());
        case.files = [("k8s/apps/default/catalog/app/helmrelease.yaml".to_string(), format!("image: {IMAGE}:1.0.0@{OLD}\n"))].into();
        let built = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: Some(NEW.into()) };
        let status = PatchStatus { observed_generation: Some(1), phase: PatchPhase::Succeeded, patched: Some(built), ..PatchStatus::default() };
        let spec = PatchSpec { remediation: case.name.clone(), option: BUILD.into(), base: running, target: format!("{PATCHED}/{IMAGE}:1.0.0-patched"), replaces: None };
        case.cluster.put(&Patch { metadata: meta(&case.name, 1), spec, status: Some(status) });
        case
    }

    fn settle(&self, reason: Reason, message: &str) {
        self.change_status(|status| {
            (status.phase, status.reason, status.message) = (Some(reason.phase()), Some(reason), Some(message.into()));
            status.history = vec![Transition { at: now(), phase: format!("{:?}", reason.phase()), reason: format!("{reason:?}"), message: message.into() }];
        });
    }

    fn propose(&self, dry_run: bool, generation: i64, status: ProposalStatus) {
        let spec = ProposalSpec {
            remediation: self.name.clone(),
            action: self.decision.action,
            title: "Set the security context of shop".into(),
            body: "Issue:\n- shop has security context settings to update\n".into(),
            branch: format!("remediation/{}", self.name),
            changes: self.decision.changes.clone(),
            dry_run,
            ..ProposalSpec::default()
        };
        let observed = status.observed_generation.or(Some(generation));
        self.cluster.put(&Proposal { metadata: meta(&self.name, generation), spec, status: Some(ProposalStatus { observed_generation: observed, ..status }) });
    }

    fn report(&self, status: ProposalStatus) {
        let mut proposal = self.proposal();
        proposal.status = Some(status);
        self.cluster.put(&proposal);
    }

    fn remediation(&self) -> Remediation {
        self.cluster.get(&self.name)
    }

    async fn connect(&self, policy: &RemediationPolicy, forge: Arc<Repository>) -> (Context, tempfile::TempDir) {
        self.cluster.put(policy);
        let root = tempfile::tempdir().unwrap();
        let base = context(root.path(), self.scanner);
        let settings = Settings { build: self.build.clone(), kustomize: self.kustomize.clone(), ..base.settings.clone() };
        let ctx = Context::new(serve(self.cluster.clone()).await, settings, base.metrics.clone());
        with_forge(&ctx, policy, forge).await;
        with_hosts(&ctx, Some(Default::default())).await;
        (ctx, root)
    }

    async fn step(&self, ctx: &Context) {
        advance(ctx, &self.remediation()).await.unwrap();
    }

    async fn clear_proposal(&self, ctx: &Context, policy: &RemediationPolicy) {
        let (remediation, findings) = (self.remediation(), self.findings());
        Orchestrator::new(ctx, policy, &remediation, &findings).clear_stale_proposal(&self.name).await.unwrap();
    }

    async fn evaluate(&self, policy: &RemediationPolicy, forge: Arc<Repository>) {
        let (ctx, _root) = self.connect(policy, forge).await;
        proposal::step(&ctx, &self.proposal()).await.unwrap();
    }

    fn proposal(&self) -> Proposal {
        self.cluster.get(&self.name)
    }

    async fn reconcile(&self, policy: &RemediationPolicy) -> (RemediationStatus, Arc<Repository>) {
        let forge = Arc::new(Repository { files: self.files.clone(), ..Repository::default() });
        (self.reconcile_on(policy, forge.clone()).await, forge)
    }

    async fn reconcile_on(&self, policy: &RemediationPolicy, forge: Arc<Repository>) -> RemediationStatus {
        let (ctx, _root) = self.connect(policy, forge).await;
        self.step(&ctx).await;
        self.remediation().status.unwrap_or_default()
    }

    fn touched(&self, plural: &str) -> Vec<String> {
        self.cluster.requests().into_iter().filter(|request| request.contains(&format!("/{plural}/"))).collect()
    }

    fn open_pull(&self, build: Option<&str>) {
        self.settle(Reason::Open, "PR #7 waits for checks");
        let mut remediation = self.remediation();
        let status = remediation.status.get_or_insert_default();
        status.pull_request = Some(7);
        status.pull_request_url = Some(opened().url);
        status.proposal = Some(self.name.clone());
        status.build = build.map(String::from);
        self.cluster.put(&remediation);
        let message = Some("PR #7 waits for checks".into());
        self.propose(false, 1, ProposalStatus { phase: ProposalPhase::Draft, message, pull_request: Some(opened()), ..ProposalStatus::default() });
        let pending = VerificationSpec { remediation: self.name.clone(), proposal: self.name.clone(), pull_request: Some(7), ..VerificationSpec::default() };
        self.cluster.put(&Verification { metadata: meta(&self.name, 1), spec: pending, status: None });
    }

    fn option(&self) -> RemediationOption {
        let research: Research = self.cluster.get(&self.name);
        research.status.unwrap_or_default().options.remove(0)
    }

    fn change_status(&self, change: impl FnOnce(&mut RemediationStatus)) -> RemediationStatus {
        let mut remediation = self.remediation();
        let status = remediation.status.get_or_insert_default();
        change(status);
        self.cluster.put(&remediation);
        remediation.status.unwrap_or_default()
    }

    fn findings(&self) -> Vec<Finding> {
        self.remediation().spec.findings.unwrap_or_default()
    }

    fn await_first_scan(&self) {
        let mut remediation = self.remediation();
        remediation.spec.findings = None;
        self.cluster.put(&remediation);
    }

    fn observe(&self, change: impl FnOnce(&mut Vec<Finding>)) {
        let mut remediation = self.remediation();
        change(remediation.spec.findings.get_or_insert_default());
        self.cluster.put(&remediation);
    }

    fn fail(&self, control: &str) {
        self.observe(|findings| findings[0].controls.push(FailedControl { id: control.into(), ..FailedControl::default() }));
    }

    fn pass(&self, control: &str) {
        self.observe(|findings| findings[0].controls.retain(|failed| failed.id != control));
    }

    fn know_the_findings(&self) {
        let round = Round::next(None, &self.findings(), &[]);
        self.change_status(|status| (status.known, status.seed) = (Some(round.known), Some(round.seed)));
    }

    async fn plan(&self, policy: &RemediationPolicy, forge: &Arc<Repository>, options: Vec<RemediationOption>, decision: Decision) -> RemediationStatus {
        let researching = self.reconcile_on(policy, forge.clone()).await;
        assert_eq!(researching.reason, Some(Reason::Researching), "{:?}", researching.message);
        self.researched(completed(false, options, EVIDENCE));
        assert_eq!(self.reconcile_on(policy, forge.clone()).await.reason, Some(Reason::Analyzing));
        self.analysed(decision);
        self.reconcile_on(policy, forge.clone()).await
    }

    fn researched(&self, status: ResearchStatus) {
        let mut research: Research = self.cluster.get(&self.name);
        research.status = Some(ResearchStatus { observed_generation: research.metadata.generation, ..status });
        self.cluster.put(&research);
    }

    fn analysed(&self, decision: Decision) {
        let mut analysis: Analysis = self.cluster.get(&self.name);
        let status = AnalysisStatus { observed_generation: analysis.metadata.generation, phase: StepPhase::Completed, decision: Some(decision), attempts: 1, ..AnalysisStatus::default() };
        analysis.status = Some(AnalysisStatus { analyst: Some("proxy".into()), ..status });
        self.cluster.put(&analysis);
    }

    async fn check_again(&self, policy: &RemediationPolicy, research: ResearchStatus) -> (Vec<Value>, RemediationStatus, Arc<Repository>) {
        let ((researching, _), logs) = captured(self.reconcile(policy)).await;
        assert_eq!(researching.message.as_deref(), Some("Checking PR #7 again: collecting evidence and remediation options"));
        assert_eq!((researching.reason, researching.pull_request, researching.refreshing), (Some(Reason::Researching), Some(7), true));
        self.researched(research);
        let (status, forge) = self.reconcile(policy).await;
        (named(&logs, "research.requested").into_iter().cloned().collect(), status, forge)
    }
}

const EVIDENCE: &str = "0123456789abcdef";

fn plain(status: RemediationStatus) -> RemediationStatus {
    RemediationStatus { serious: None, updated_at: None, ..status }
}

fn analysed() -> RemediationPolicy {
    let mut allowed = policy(false, |_| {});
    allowed.spec.analysts = vec![AnalystSpec { name: "proxy".into(), endpoint: "http://proxy.ai.svc:4000".into(), ..AnalystSpec::default() }];
    allowed
}

fn completed(clean: bool, options: Vec<RemediationOption>, evidence_hash: &str) -> ResearchStatus {
    let location = Location { platform: "flux".into(), path: SHOP.into(), ..Location::default() };
    let option_count = u32::try_from(options.len()).unwrap_or_default();
    ResearchStatus { phase: StepPhase::Completed, clean, evidence_hash: Some(evidence_hash.into()), locations: vec![location], options, option_count, ..ResearchStatus::default() }
}

#[tokio::test]
async fn a_dry_run_opens_its_pull_request_once_the_policy_allows_it() {
    let case = Case::hardening();
    case.settle(Reason::DryRun, "Would open: Set the security context of shop");
    case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
    let before = case.remediation().status.unwrap_or_default();
    let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
    let proposal = case.proposal();
    assert!(!proposal.spec.dry_run);
    assert_eq!(proposal.spec.changes, case.decision.changes);
    assert_eq!(proposal.spec.title, "Set the security context of shop");
    assert_eq!(proposal.spec.branch, format!("remediation/{}", case.name));
    assert_eq!(proposal.metadata.generation, Some(2));
    let message = "Policy now allows Hardening pull requests; Checking the change before opening a pull request";
    assert_eq!((status.phase, status.reason), (Some(Phase::Trying), Some(Reason::Testing)));
    assert_eq!(status.message.as_deref(), Some(message));
    assert_eq!(status.history, before.history);
    assert_eq!(status.decision, before.decision);
    assert_eq!(status.next_evaluation, before.next_evaluation);
    let writes = case.cluster.writes();
    let researches = format!("{}/{}", Research::url_path(&(), Some(NAMESPACE)), case.name);
    let analyses = format!("{}/{}", Analysis::url_path(&(), Some(NAMESPACE)), case.name);
    assert_eq!(case.cluster.requests().iter().filter(|request| request.ends_with(&researches) || request.ends_with(&analyses)).count(), 2);
    assert!(writes.iter().all(|write| !write.contains("/researches") && !write.contains("/analyses") && !write.contains("/patches")), "{writes:?}");
    assert_eq!(writes.iter().filter(|write| write.starts_with("PATCH ") && write.contains("/proposals/")).count(), 1, "{writes:?}");
    assert!(forge.proposed.lock().unwrap().is_empty());

    let (again, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(again, status);
    assert_eq!(case.cluster.writes(), writes);
}

#[tokio::test]
async fn an_unchanged_mode_makes_no_writes() {
    let dry_runs = [policy(true, |_| {}), policy(false, |actions| actions.hardening = Mode::DryRun)];
    for policy in &dry_runs {
        let case = Case::hardening();
        case.settle(Reason::DryRun, "Would open: Set the security context of shop");
        case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        let before = case.remediation().status;
        case.reconcile(policy).await;
        assert!(case.cluster.writes().is_empty(), "{:?}", case.cluster.writes());
        assert!(case.touched("researches").is_empty() && case.touched("analyses").is_empty(), "{:?}", case.cluster.requests());
        assert_eq!(case.remediation().status, before);
    }

    let disabled = Case::hardening();
    disabled.settle(Reason::Disabled, "Hardening is disabled in the policy");
    disabled.reconcile(&policy(false, |actions| actions.hardening = Mode::Disabled)).await;
    assert!(disabled.cluster.writes().is_empty(), "{:?}", disabled.cluster.writes());

    let exception = Case::exception();
    exception.settle(Reason::DryRun, "Would apply Exception in the cluster; set actions.applyExceptions to apply it");
    exception.reconcile(&policy(false, |actions| actions.exception = Mode::Propose)).await;
    assert!(exception.cluster.writes().is_empty(), "{:?}", exception.cluster.writes());
}

#[tokio::test]
async fn a_waiting_proposal_turns_into_a_dry_run_when_the_policy_no_longer_allows_it() {
    let cases = [
        (
            policy(true, |_| {}),
            "Policy no longer allows Hardening pull requests, checking the change as a dry run",
            Reason::DryRun,
            "Would open: Set the security context of shop",
        ),
        (
            policy(false, |actions| actions.hardening = Mode::Disabled),
            "Hardening is disabled in the policy, withdrawing the change",
            Reason::Disabled,
            "Hardening is disabled in the policy",
        ),
    ];
    for (policy, withdrawing, phase, message) in cases {
        let case = Case::hardening();
        case.settle(Reason::Testing, "Waiting for a free pull request slot");
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Gated, message: Some("Waiting for a free pull request slot".into()), ..ProposalStatus::default() });
        let waiting = case.proposal();
        let (status, forge) = case.reconcile(&policy).await;
        assert_eq!(status.reason, Some(Reason::Testing));
        assert_eq!(status.message.as_deref(), Some(withdrawing));
        let proposal = case.proposal();
        assert!(proposal.spec.dry_run);
        assert_eq!(proposal.metadata.generation, Some(3));
        assert_eq!(serde_json::to_value(ProposalSpec { dry_run: false, ..proposal.spec.clone() }).unwrap(), serde_json::to_value(&waiting.spec).unwrap());
        let gate = Gate { checks: Vec::new(), changed: Files::new(), diff: None, notes: Vec::new(), hostnames: false };
        let mut evaluated = ProposalStatus { observed_generation: Some(3), ..ProposalStatus::default() };
        submit(&proposal.spec, &gate, "c0ffee", 5, forge.as_ref(), &mut evaluated).await.unwrap();
        assert_eq!(evaluated.phase, ProposalPhase::DryRun);
        assert!(forge.proposed.lock().unwrap().is_empty());
        let (again, _) = case.reconcile(&policy).await;
        assert_eq!(again, status);
        assert_eq!(case.touched("proposals").iter().filter(|request| request.starts_with("PATCH ")).count(), 1);
        case.report(evaluated);
        let (settled, _) = case.reconcile(&policy).await;
        assert_eq!(settled.reason, Some(phase));
        assert_eq!(settled.message.as_deref(), Some(message));
    }

    let open = Case::hardening();
    open.settle(Reason::Testing, "Checking the change before opening a pull request");
    let pull = PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), checks: "pending".into(), ..PullRequestRef::default() };
    open.propose(false, 2, ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(pull.clone()), ..ProposalStatus::default() });
    let (status, _) = open.reconcile(&policy(true, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Open));
    assert_eq!(status.pull_request, Some(7));
    assert!(!open.proposal().spec.dry_run);
    assert!(open.touched("proposals").iter().all(|request| request.starts_with("GET ")), "{:?}", open.cluster.requests());

    let opening = Case::hardening();
    opening.settle(Reason::Testing, "Checking the change before opening a pull request");
    opening.propose(false, 3, ProposalStatus { observed_generation: Some(2), phase: ProposalPhase::Draft, pull_request: Some(pull), ..ProposalStatus::default() });
    let (status, _) = opening.reconcile(&policy(true, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Testing));
    assert!(!opening.proposal().spec.dry_run);
    assert!(opening.cluster.writes().is_empty(), "{:?}", opening.cluster.writes());
}

#[tokio::test]
async fn an_exception_in_dry_run_is_applied_once_the_policy_allows_it() {
    let case = Case::exception();
    case.settle(Reason::DryRun, "Would apply Exception in the cluster; set actions.applyExceptions to apply it");
    let before = case.remediation().status.unwrap_or_default();
    let (status, _) = case
        .reconcile(&policy(false, |actions| {
            actions.exception = Mode::Propose;
            actions.apply_exceptions = true;
        }))
        .await;
    let path = format!("/apis/kubescape.io/v1beta1/clustersecurityexceptions/remediator-{}", case.name);
    let exception = case.cluster.raw(&path).unwrap_or_else(|| panic!("{path} was not applied: {:?}", case.cluster.requests()));
    assert_eq!(exception["spec"]["vulnerabilities"][0]["vulnerability"]["id"], "VULN-1");
    assert_eq!(exception["spec"]["vulnerabilities"][0]["justification"], "vulnerable_code_not_in_execute_path");
    assert_eq!(exception["metadata"]["labels"][LABEL_REMEDIATION], case.name.as_str());
    assert_eq!(status.reason, Some(Reason::Excepted));
    let message = status.message.clone().unwrap_or_default();
    assert!(message.starts_with("Policy now allows Exception in the cluster; Exception until "), "{message}");
    assert!(message.ends_with(" for catalog"), "{message}");
    assert_eq!(status.history.last().map(|last| (last.phase.as_str(), last.reason.as_str())), Some(("Done", "Excepted")));
    assert_eq!(status.next_evaluation, before.next_evaluation);
    let writes = case.cluster.writes();
    assert!(writes.iter().all(|write| !write.contains("/researches") && !write.contains("/analyses") && !write.contains("/proposals")), "{writes:?}");
}

#[tokio::test]
async fn a_built_patch_opens_its_pull_request_only_when_the_policy_allows_it() {
    for (mode, dry_run) in [(Mode::Propose, Some(false)), (Mode::DryRun, Some(true)), (Mode::Disabled, None)] {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        let mut policy = policy(false, |actions| actions.image_patch = mode);
        policy.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
        let (status, forge) = case.reconcile(&policy).await;
        let proposal = case.cluster.raw(&format!("{}/{}", Proposal::url_path(&(), Some(NAMESPACE)), case.name));
        assert_eq!(proposal.and_then(|proposal| proposal["spec"]["dryRun"].as_bool()), dry_run, "{mode:?}: {:?}", status.message);
        assert!(forge.proposed.lock().unwrap().is_empty());
        if dry_run.is_some() {
            assert_eq!(status.reason, Some(Reason::Testing));
            assert_eq!(case.proposal().spec.title, "Update catalog 1.0.0 OS packages");
        } else {
            assert_eq!(status.reason, Some(Reason::Disabled));
            assert_eq!(status.message.as_deref(), Some("ImagePatch is disabled in the policy"));
        }
    }
}

fn building_allowed() -> RemediationPolicy {
    let mut allowed = policy(false, |actions| actions.image_patch = Mode::Propose);
    allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
    allowed
}

fn waiting_patch(waiting_for: PatchWait, message: &str) -> PatchStatus {
    PatchStatus { phase: PatchPhase::Pending, waiting_for: Some(waiting_for), message: Some(message.into()), ..PatchStatus::default() }
}

#[tokio::test]
async fn a_waiting_build_says_what_it_waits_for_and_when_a_person_is_needed() {
    for (waiting_for, message, helped) in [(PatchWait::PullRequest, "Waiting for a free pull request slot", false), (PatchWait::Settings, "Waiting for the Secret builds/push", true)] {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        finish_patch(&case, waiting_patch(waiting_for, message));
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Patching), Some(message)));
        assert_eq!(status.problem.as_deref(), helped.then_some(message));
        assert!(case.cluster.has::<Patch>(&case.name));
    }
}

#[tokio::test]
async fn a_waiting_build_that_nobody_needs_any_more_is_dropped() {
    let slot = || waiting_patch(PatchWait::PullRequest, "Waiting for a free pull request slot");
    let case = Case::patched();
    case.settle(Reason::Patching, "Building the patched image");
    finish_patch(&case, slot());
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Starting), Some("The policy no longer builds patched images, checking the options again")));
    assert!(status.patch.is_none() && !case.cluster.has::<Patch>(&case.name));

    let case = Case::patched();
    case.settle(Reason::Patching, "Building the patched image");
    finish_patch(&case, slot());
    let mut moved = building_allowed();
    moved.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": "registry.example/patched"})).unwrap());
    let (status, _) = case.reconcile(&moved).await;
    assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Starting), Some("The policy names another registry for patched images, checking the options again")));
    assert!(!case.cluster.has::<Patch>(&case.name));

    for (waits, status) in [(true, slot()), (false, built())] {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        finish_patch(&case, status);
        case.observe(Vec::clear);
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!((status.reason, status.message.as_deref(), status.seed), (Some(Reason::Clean), Some(GONE), None));
        assert_eq!(case.cluster.has::<Patch>(&case.name), !waits);
    }

    for phase in [PatchPhase::Building, PatchPhase::Publishing, PatchPhase::Scanning] {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        finish_patch(&case, PatchStatus { phase, ..PatchStatus::default() });
        case.observe(Vec::clear);
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!(status.reason, Some(Reason::Patching));
        assert!(case.cluster.has::<Patch>(&case.name));
    }
}

#[tokio::test]
async fn a_build_that_waits_for_its_turn_is_checked_again_when_it_is_due() {
    for (waiting_for, again) in [(PatchWait::Build, true), (PatchWait::PullRequest, true), (PatchWait::Retry, false), (PatchWait::Settings, false)] {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        finish_patch(&case, waiting_patch(waiting_for, "the reason"));
        assert_eq!(case.reconcile(&building_allowed()).await.0.reason, Some(Reason::Patching));
        case.change_status(|status| status.next_evaluation = Some("2026-12-12T10:00:00Z".into()));
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!(status.reason, Some(if again { Reason::Researching } else { Reason::Patching }), "{waiting_for:?}");
        assert_eq!(case.cluster.has::<Patch>(&case.name), !again);
    }
}

#[tokio::test]
async fn a_failed_build_rules_out_the_same_build_and_a_failed_trial_the_version() {
    let outcomes = [
        (BUILD, PatchPhase::Failed, BUILD),
        (BUILD, PatchPhase::NothingToPatch, BUILD),
        (BUILD, PatchPhase::Unsupported, "patch:1.0.0"),
        ("patch:1.0.0", PatchPhase::Failed, "patch:1.0.0#unknown"),
    ];
    for (option, phase, rejected) in outcomes {
        let case = Case::patched();
        case.settle(Reason::Patching, "Building the patched image");
        case.change_status(|status| status.decision.as_mut().unwrap().option = option.into());
        finish_patch(&case, PatchStatus { phase, message: Some("the outcome".into()), ..PatchStatus::default() });
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Starting), Some("Patching did not help: the outcome")));
        assert_eq!(status.rejected, [rejected], "{option} {phase:?}");
    }
    for (phase, reason, rejected) in [(ProposalPhase::Blocked, Reason::Starting, BUILD), (ProposalPhase::TrialFailed, Reason::TrialFailed, "patch:1.0.0")] {
        let case = Case::patched();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        case.propose(false, 1, ProposalStatus { phase, message: Some("the outcome".into()), ..ProposalStatus::default() });
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!((status.reason, status.rejected.as_slice()), (Some(reason), &[rejected.to_string()][..]));
    }
}

#[tokio::test]
async fn a_finished_image_is_used_again_only_while_it_has_nothing_to_fix() {
    const SCANNED: &str = r#"printf '{"matches":[]}'"#;
    const FOUND: &str = r#"printf '{"matches":[{"vulnerability":{"id":"VULN-1","severity":"High","fix":{"state":"fixed","versions":["2"]}},"artifact":{"name":"busybox","type":"apk"}}]}'"#;
    const BROKEN: &str = r#"[ "$1" = db ] && exit 0
echo "no such image" >&2
exit 1"#;
    for (scanner, used) in [(SCANNED, true), (FOUND, false), (BROKEN, false)] {
        let mut case = Case::patched();
        case.scanner = scanner;
        let mut patch: Patch = case.cluster.get(&case.name);
        patch.spec.option = EARLIER_BUILD.into();
        case.cluster.put(&patch);
        case.settle(Reason::Analyzing, "Weighing 1 options");
        let (status, _) = case.reconcile(&building_allowed()).await;
        assert_eq!(status.reason, Some(Reason::Patching), "{:?}", status.message);
        let patch: Patch = case.cluster.get(&case.name);
        assert_eq!((patch.spec.option.as_str(), patch.metadata.generation), if used { (EARLIER_BUILD, Some(1)) } else { (BUILD, Some(2)) }, "{scanner}");
    }
}

#[tokio::test]
async fn a_patch_in_a_registry_that_the_cluster_serves_opens_its_pull_request() {
    let case = Case::patched();
    let target = format!("registry.example/patched/{IMAGE}");
    let mut patch: Patch = case.cluster.get(&case.name);
    patch.status = Some(PatchStatus { observed_generation: Some(1), patched: Some(ImageTarget { name: target.clone(), ..built().patched.unwrap_or_default() }), ..built() });
    case.cluster.put(&patch);
    case.settle(Reason::Patching, "Building the patched image");
    let mut allowed = policy(false, |actions| actions.image_patch = Mode::Propose);
    allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": "registry.example/patched"})).unwrap());
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
    with_hosts(&ctx, Some(["registry.example", "ghcr.io", "web.shop"].into_iter().collect())).await;
    case.step(&ctx).await;
    assert_eq!(case.proposal().spec.names, [IMAGE, target.as_str()]);
    proposal::step(&ctx, &case.proposal()).await.unwrap();
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!(status.phase, ProposalPhase::Draft, "{:?}", status.message);
    let drafts = forge.proposed.lock().unwrap().clone();
    assert!(drafts.len() == 1 && drafts[0].body.contains(&target), "{drafts:?}");
}

#[tokio::test]
async fn a_pull_request_opened_while_the_policy_withdrew_it_is_followed() {
    let case = Case::hardening();
    case.settle(Reason::Testing, "Waiting for a free pull request slot");
    case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Gated, message: Some("Waiting for a free pull request slot".into()), ..ProposalStatus::default() });
    let in_flight = case.proposal();
    let dry_run = policy(true, |_| {});
    let (status, forge) = case.reconcile(&dry_run).await;
    assert_eq!(status.reason, Some(Reason::Testing));
    assert!(case.proposal().spec.dry_run);
    let gate = Gate { checks: Vec::new(), changed: Files::new(), diff: None, notes: Vec::new(), hostnames: false };
    let mut opened = ProposalStatus { observed_generation: in_flight.metadata.generation, ..ProposalStatus::default() };
    submit(&in_flight.spec, &gate, "c0ffee", 5, forge.as_ref(), &mut opened).await.unwrap();
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    case.report(opened);
    let (waiting, _) = case.reconcile(&dry_run).await;
    assert_eq!(waiting.reason, Some(Reason::Testing));
    assert_eq!(waiting.pull_request, None);

    case.evaluate(&dry_run, forge.clone()).await;
    let followed = case.proposal().status.unwrap_or_default();
    assert_eq!((followed.observed_generation, followed.phase), (Some(3), ProposalPhase::Draft));
    assert_eq!(followed.pull_request.as_ref().map(|pull| pull.number), Some(7));
    let (status, _) = case.reconcile(&dry_run).await;
    assert_eq!(status.reason, Some(Reason::Open));
    assert_eq!(status.pull_request, Some(7));
    assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));

    let mut changed = case.proposal();
    assert!(changed.spec.dry_run);
    changed.spec.title = "Set the security context of shop again".into();
    changed.metadata.generation = Some(4);
    case.cluster.put(&changed);
    case.evaluate(&dry_run, forge.clone()).await;
    let kept = case.proposal().status.unwrap_or_default();
    assert_eq!((kept.observed_generation, kept.phase), (Some(4), ProposalPhase::Draft));
    assert_eq!(kept.pull_request.as_ref().map(|pull| pull.number), Some(7));
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
}

const SHOP: &str = "k8s/apps/store/shop/app/helmrelease.yaml";
const SHOP_RELEASE: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            securityContext:\n              runAsNonRoot: true\n";

fn opened() -> PullRequestRef {
    PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), checks: "pending".into(), ..PullRequestRef::default() }
}

fn followed(phase: ProposalPhase, earlier_change: bool) -> ProposalStatus {
    let message = Some("PR #7 waits for checks".into());
    ProposalStatus { observed_generation: Some(2), phase, message, pull_request: Some(opened()), earlier_change, ..ProposalStatus::default() }
}

fn superseded(case: &Case, status: ProposalStatus) -> Arc<Repository> {
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    case.propose(false, 3, status);
    Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() })
}

#[tokio::test]
async fn an_open_pull_request_gets_the_new_change_of_its_proposal() {
    for before in [followed(ProposalPhase::Draft, false), followed(ProposalPhase::Blocked, true)] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        let forge = superseded(&case, before);
        let allowed = policy(false, |_| {});
        case.evaluate(&allowed, forge.clone()).await;
        let proposal = case.proposal();
        let status = proposal.status.clone().unwrap_or_default();
        assert_eq!((status.observed_generation, status.phase), (Some(3), ProposalPhase::Draft));
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.number), Some(7));
        assert!(!status.earlier_change);
        assert!(status.gate.iter().all(|check| check.passed), "{:?}", status.gate);
        let drafts = forge.proposed.lock().unwrap().clone();
        assert_eq!(drafts.len(), 1);
        assert_eq!((drafts[0].branch.as_str(), drafts[0].title.as_str()), (proposal.spec.branch.as_str(), proposal.spec.title.as_str()));
        let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
        assert!(release.contains("runAsNonRoot: true") && release.contains("allowPrivilegeEscalation: false"), "{release}");

        let (remediation, _) = case.reconcile(&allowed).await;
        assert_eq!(remediation.reason, Some(Reason::Open));
        assert_eq!(remediation.pull_request, Some(7));
        assert_eq!(remediation.message.as_deref(), Some("PR #7 waits for checks"));
    }
}

#[tokio::test]
async fn an_open_pull_request_stays_tracked_when_its_new_change_cannot_go_out() {
    let cases = [
        (Files::new(), policy(false, |_| {}), ProposalPhase::Blocked, "values: "),
        (
            [(SHOP.to_string(), SHOP_RELEASE.to_string())].into(),
            policy(true, |_| {}),
            ProposalPhase::DryRun,
            "Dry run: the policy does not allow Hardening pull requests",
        ),
        (
            [(SHOP.to_string(), SHOP_RELEASE.to_string())].into(),
            policy(false, |_| {}),
            ProposalPhase::Failed,
            "someone else committed to the branch of PR #7",
        ),
    ];
    for (files, policy, phase, kept) in cases {
        let mut case = Case::hardening();
        case.files = files;
        let forge = superseded(&case, followed(ProposalPhase::Draft, false));
        let forge = Arc::new(Repository { files: forge.files.clone(), own: forge.own.clone(), taken_over: phase == ProposalPhase::Failed, ..Repository::default() });
        case.evaluate(&policy, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.observed_generation, status.phase), (Some(3), phase));
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.number), Some(7));
        assert!(status.earlier_change);
        let message = status.message.clone().unwrap_or_default();
        assert!(message.starts_with(kept), "{message}");

        let (remediation, _) = case.reconcile(&policy).await;
        assert_eq!(remediation.reason, Some(Reason::Open), "{:?}", remediation.message);
        assert_eq!(remediation.pull_request, Some(7));
        assert_eq!(remediation.message, Some(format!("PR #7 keeps the previous change: {message}")));
        assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
        assert!(case.cluster.writes().iter().all(|write| !write.contains("/proposals/") || write.ends_with("/status")), "{:?}", case.cluster.writes());

        case.evaluate(&policy, forge.clone()).await;
        let watched = case.proposal().status.unwrap_or_default();
        assert_eq!((watched.phase, watched.message.as_deref(), watched.earlier_change), (phase, Some(message.as_str()), true));
        assert_eq!(watched.pull_request.as_ref().map(|pull| (pull.number, pull.head_sha.as_str())), Some((7, "c0ffee")));
        let (ctx, _root) = case.connect(&policy, forge.clone()).await;
        case.clear_proposal(&ctx, &policy).await;
        assert_eq!(case.proposal().status.and_then(|status| status.pull_request).map(|pull| pull.number), Some(7));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn an_earlier_change_the_repository_already_has_closes_its_pull_request() {
    let allowed = policy(false, |_| {});
    let bare = SHOP_RELEASE.replace("              runAsNonRoot: true\n", "              privileged: false\n");
    let changes = vec![MergedFile { path: SHOP.into(), before: Some(bare.clone()), after: Some(SHOP_RELEASE.into()) }];
    let failing: fn(Option<u64>) -> Option<anyhow::Error> = |_| Some(anyhow::anyhow!("the forge answered 502"));
    let cases = [
        (SHOP_RELEASE, true, PullState::Open, None, true),
        (bare.as_str(), true, PullState::Open, None, false),
        (SHOP_RELEASE, false, PullState::Open, None, false),
        (SHOP_RELEASE, true, PullState::Open, Some(failing), false),
        (SHOP_RELEASE, true, PullState::Closed, None, false),
    ];
    for (base, earlier, state, unreadable, closes) in cases {
        let case = Case::hardening();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        let message = "Candidate strict could not be tried in the cluster: the pod uses the host network";
        let kept = ProposalStatus { observed_generation: Some(3), message: Some(message.into()), ..followed(ProposalPhase::Inconclusive, earlier) };
        case.propose(false, 3, kept);
        let files = [(SHOP.to_string(), base.to_string())].into();
        let forge = Arc::new(Repository { files, own: Some(opened()), changes: changes.clone(), unreadable, state: Some(state), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        let closed = forge.closed.lock().unwrap().clone();
        if state == PullState::Closed {
            assert_eq!((status.phase, closed.len()), (ProposalPhase::Closed, 0));
            continue;
        }
        assert_eq!((status.phase, status.pull_request.is_none()), (ProposalPhase::Inconclusive, closes), "{base} {earlier}");
        if !closes {
            assert_eq!((status.message.as_deref(), status.earlier_change, closed.len()), (Some(message), earlier, 0));
            continue;
        }
        assert!(!status.earlier_change);
        let reason = "Candidate strict could not be tried in the cluster: the pod uses the host network; PR #7 was closed, the repository already has its change";
        assert_eq!(status.message.as_deref(), Some(reason));
        assert_eq!(closed, [(7, format!("{}.", rejections::APPLIED))]);
        let (remediation, _) = case.reconcile(&allowed).await;
        assert_eq!((remediation.reason, remediation.pull_request), (Some(Reason::Inconclusive), None), "{:?}", remediation.message);
        assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
    }
}

async fn ended_with_an_earlier_change(allowed: &RemediationPolicy, state: PullState) -> Case {
    let case = Case::hardening();
    let image = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some(NEW.into()) };
    case.researched(completed(false, vec![RemediationOption { target: Some(image), ..case.option() }], EVIDENCE));
    case.open_pull(None);
    let forge = superseded(&case, followed(ProposalPhase::Draft, false));
    case.evaluate(allowed, forge).await;
    let (kept, _) = case.reconcile(allowed).await;
    assert_eq!(kept.reason, Some(Reason::Open));
    case.evaluate(allowed, Arc::new(Repository { state: Some(state), ..Repository::default() })).await;
    let phase = if state == PullState::Merged { ProposalPhase::Merged } else { ProposalPhase::Closed };
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!((status.phase, status.earlier_change), (phase, true));
    case
}

#[tokio::test]
async fn a_merged_earlier_change_is_verified_and_rejects_no_option() {
    let allowed = policy(false, |_| {});
    for (verdict, phase) in [(VerificationPhase::Passed, Reason::Verified), (VerificationPhase::Inconclusive, Reason::Unverified), (VerificationPhase::Failed, Reason::Reverting)] {
        let case = ended_with_an_earlier_change(&allowed, PullState::Merged).await;
        let (verifying, _) = case.reconcile(&allowed).await;
        assert_eq!((verifying.reason, verifying.message.as_deref()), (Some(Reason::Verifying), Some("PR #7 merged with an earlier change, checking the rollout")));
        let verification: Verification = case.cluster.get(&case.name);
        assert_eq!((verification.spec.pull_request, verification.spec.merged_sha.as_str()), (Some(7), "c0ffee"));
        assert!(verification.spec.expected_images.is_empty(), "{:?}", verification.spec.expected_images);

        case.cluster.put(&verified(&case, verdict, "the outcome"));
        let (judged, _) = case.reconcile(&allowed).await;
        assert_eq!(judged.reason, Some(phase));
        if phase == Reason::Reverting {
            let mut revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
            assert_eq!((revert.spec.revert_of, revert.spec.title.as_str()), (Some(7), "Revert PR #7"));
            revert.status = Some(ProposalStatus { observed_generation: revert.metadata.generation, phase: ProposalPhase::Merged, ..ProposalStatus::default() });
            case.cluster.put(&revert);
            assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Reverted));
        }
        let ((again, _), logs) = captured(case.reconcile(&allowed)).await;
        assert_eq!(again.reason, Some(Reason::Researching));
        assert_eq!(named(&logs, "research.requested")[0]["fields"]["reason"], "re-evaluation");
        assert!(again.rejected.is_empty(), "{:?}", again.rejected);
    }
}

#[tokio::test]
async fn a_pull_request_closed_with_an_earlier_change_checks_the_findings_again() {
    let allowed = policy(false, |_| {});
    let case = ended_with_an_earlier_change(&allowed, PullState::Closed).await;
    let forge = Arc::new(Repository { unmerged: unmerged(7), ..Repository::default() });
    let restarted = case.reconcile_on(&allowed, forge.clone()).await;
    assert_eq!((restarted.reason, restarted.message.as_deref()), (Some(Reason::Starting), Some("PR #7 with an earlier change was closed, checking the findings again")));
    assert!(restarted.rejected.is_empty(), "{:?}", restarted.rejected);
    assert_eq!(restarted.rejections, [closed_with(7, &HARDENED)]);
    assert_eq!(restarted.verification, None);
    assert!(!case.cluster.has::<Verification>(&case.name));
    let (ctx, _root) = case.connect(&allowed, forge).await;
    case.clear_proposal(&ctx, &allowed).await;
    assert!(!case.cluster.has::<Proposal>(&case.name));

    let case = Case::hardening();
    case.settle(Reason::Open, "PR #7 waits for checks");
    case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(opened()), ..ProposalStatus::default() });
    case.evaluate(&allowed, Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() })).await;
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Closed, false));
    let (rejected, _) = case.reconcile(&allowed).await;
    assert_eq!(rejected.reason, Some(Reason::Rejected));
    assert_eq!(rejected.message, Some(format!("PR #7 was closed, option {HARDENING} will not be proposed again")));
    assert_eq!(rejected.rejected, vec![HARDENING.to_string()]);
    assert_eq!(rejected.verification, None);
}

fn rechecked(phase: ProposalPhase, earlier_change: bool) -> Case {
    let case = Case::hardening();
    case.open_pull(None);
    let mut remediation = case.remediation();
    let status = remediation.status.get_or_insert_default();
    (status.reason, status.refreshing) = (Some(Reason::Testing), true);
    case.cluster.put(&remediation);
    case.propose(false, 2, followed(phase, earlier_change));
    case
}

#[tokio::test]
async fn a_change_merged_while_its_plan_was_checked_again_is_verified_and_reverted_once() {
    let allowed = policy(false, |_| {});
    let forge = Arc::new(Repository { state: Some(PullState::Merged), ..Repository::default() });
    let verdicts = [(VerificationPhase::Passed, Reason::Verified), (VerificationPhase::Inconclusive, Reason::Unverified), (VerificationPhase::Failed, Reason::Reverted)];
    for earlier in [false, true] {
        for (verdict, phase) in verdicts {
            let case = rechecked(ProposalPhase::Merged, earlier);
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Verifying));
            case.cluster.put(&verified(&case, verdict, "the outcome"));
            let mut settled = case.reconcile_on(&allowed, forge.clone()).await;
            if verdict == VerificationPhase::Failed {
                let mut revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
                revert.status = Some(ProposalStatus { observed_generation: revert.metadata.generation, phase: ProposalPhase::Merged, ..ProposalStatus::default() });
                case.cluster.put(&revert);
                settled = case.reconcile_on(&allowed, forge.clone()).await;
            }
            assert_eq!(settled.reason, Some(phase), "{:?}", settled.message);
            assert_eq!(settled.rejected.is_empty(), earlier || verdict != VerificationPhase::Failed, "{:?}", settled.rejected);
        }
    }
    assert!(forge.closed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pull_request_closed_while_its_plan_was_checked_again_is_closed_once() {
    let allowed = policy(false, |_| {});
    for (earlier, phase, next) in [(false, Reason::Rejected, Reason::Rejected), (true, Reason::Starting, Reason::Researching)] {
        let forge = Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() });
        let case = rechecked(ProposalPhase::Closed, earlier);
        let ended = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!(ended.reason, Some(phase), "{:?}", ended.message);
        let after = if earlier { case.reconcile_on(&allowed, forge.clone()).await } else { ended };
        assert_eq!((after.reason, after.pull_request.is_none()), (Some(next), earlier), "{:?}", after.message);
        assert!(forge.closed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_pull_request_closed_before_its_new_change_went_out_rejects_only_what_it_contained() {
    let allowed = policy(false, |_| {});
    let closings = [(unmerged(7), vec![closed_with(7, &HARDENED)]), ([(7, Closed::default())].into(), Vec::new())];
    for (unmerged, rejections) in closings {
        for phase in [ProposalPhase::Trialing, ProposalPhase::Gated, ProposalPhase::Pending] {
            let case = rechecked(phase, true);
            let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: unmerged.clone(), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Closed, true), "{phase:?}: {:?}", status.message);
            let restarted = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((restarted.reason, &restarted.rejections), (Some(Reason::Starting), &rejections), "{phase:?}: {:?}", restarted.message);
            assert!(restarted.rejected.is_empty(), "{:?}", restarted.rejected);
            assert_eq!(*forge.reads.lock().unwrap(), [(format!("remediation/{}", case.name), 7)]);
            assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn a_pull_request_the_operator_closed_leaves_no_pending_verification() {
    let allowed = policy(false, |_| {});
    let ended = [
        ProposalPhase::Blocked,
        ProposalPhase::DryRun,
        ProposalPhase::Failed,
        ProposalPhase::TrialFailed,
        ProposalPhase::Inconclusive,
        ProposalPhase::Unneeded,
        ProposalPhase::Repeated,
    ];
    for phase in ended {
        for merged in [false, true] {
            let case = Case::hardening();
            case.open_pull(None);
            if merged {
                case.cluster.put(&verified(&case, VerificationPhase::Passed, "an earlier change"));
            }
            case.report(ProposalStatus { observed_generation: Some(1), phase, message: Some("PR #7 was closed".into()), ..ProposalStatus::default() });
            case.reconcile(&allowed).await;
            assert_eq!(case.cluster.has::<Verification>(&case.name), merged, "{phase:?}");
        }
    }
}

#[tokio::test]
async fn a_merged_pull_request_does_not_verify_a_later_plan() {
    for dry_run in [false, true] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        let (option, decision) = (case.option(), case.decision.clone());
        let mut allowed = analysed();
        allowed.spec.dry_run = dry_run;
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let planned = case.plan(&allowed, &forge, vec![option.clone()], decision.clone()).await;
        assert_eq!(planned.reason, Some(Reason::Testing), "{:?}", planned.message);
        let merged = case.proposal();
        case.report(ProposalStatus { observed_generation: merged.metadata.generation, phase: ProposalPhase::Merged, pull_request: Some(opened()), ..ProposalStatus::default() });
        case.settle(Reason::Verified, "PR #7 is live");
        case.change_status(|status| status.next_evaluation = Some("2026-12-11T10:00:00Z".into()));

        let again = case.plan(&allowed, &forge, vec![option], decision).await;
        assert_eq!(again.reason, Some(Reason::Testing), "{:?}", again.message);
        let (proposed, spec) = (case.proposal(), |proposal: &Proposal| serde_json::to_value(&proposal.spec).unwrap());
        assert_eq!((spec(&proposed), proposed.status.is_none()), (spec(&merged), true));
        assert_eq!(case.reconcile_on(&allowed, forge).await.reason, Some(Reason::Testing));
    }
}

#[test]
fn a_target_keeps_the_time_it_entered_its_phase() {
    let at = |reason: Reason, refreshing: bool, since: Option<&str>| RemediationStatus { reason: Some(reason), refreshing, since: since.map(Into::into), ..RemediationStatus::default() };
    let cases = [
        (at(Reason::NoFix, false, Some("earlier")), at(Reason::Researching, false, None), Some("now")),
        (at(Reason::Researching, false, Some("earlier")), at(Reason::Analyzing, false, None), Some("earlier")),
        (at(Reason::Researching, false, None), at(Reason::Analyzing, false, None), Some("now")),
        (at(Reason::Testing, false, Some("earlier")), at(Reason::Open, false, None), Some("now")),
        (at(Reason::Open, false, Some("earlier")), at(Reason::Researching, true, None), Some("earlier")),
        (at(Reason::Testing, true, Some("earlier")), at(Reason::Open, false, None), Some("earlier")),
        (at(Reason::Testing, true, Some("earlier")), at(Reason::NoFix, false, None), Some("now")),
        (at(Reason::NoFix, false, None), at(Reason::Deferred, false, None), None),
    ];
    for (before, after, since) in cases {
        assert_eq!(super::status::since(&before, &after, "now".into()).as_deref(), since, "{before:?} {after:?}");
    }
}

#[tokio::test]
async fn an_open_pull_request_is_checked_again_when_its_findings_change() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.open_pull(None);
    let option = case.option();
    case.fail("C-0017");
    let allowed = analysed();

    let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option], "fedcba9876543210")).await;
    assert_eq!(requested.len(), 1);
    assert_eq!((&requested[0]["fields"]["reason"], &requested[0]["fields"]["detail"]), (&json!("findings-changed"), &json!("new failed controls: C-0017")));
    assert_eq!((analyzing.reason, analyzing.pull_request, analyzing.refreshing), (Some(Reason::Analyzing), Some(7), true));
    let decision = Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..case.decision.clone() };
    case.analysed(decision.clone());
    let (proposing, _) = case.reconcile(&allowed).await;
    assert_eq!(proposing.reason, Some(Reason::Testing), "{:?}", proposing.message);
    let proposal = case.proposal();
    assert_eq!((proposal.metadata.generation, proposal.spec.changes), (Some(2), decision.changes));

    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
    case.evaluate(&allowed, forge.clone()).await;
    let drafts = forge.proposed.lock().unwrap().clone();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].branch, format!("remediation/{}", case.name));
    let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
    assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("runAsUser"), "{release}");

    let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
    let (remediation, findings) = (case.remediation(), case.findings());
    let mut orchestrator = Orchestrator::new(&ctx, &allowed, &remediation, &findings);
    orchestrator.following(&plan::round(&orchestrator.status, &findings)).await.unwrap();
    assert_eq!(orchestrator.status.state(), Reason::Open);
    assert!(orchestrator.notice.is_none());
    let (proposed, forge) = case.reconcile(&allowed).await;
    assert_eq!(proposed.reason, Some(Reason::Open));
    assert_eq!(proposed.message.as_deref(), Some("PR #7 waits for checks"));
    assert_eq!((proposed.pull_request, proposed.refreshing, proposed.since.as_deref()), (Some(7), false, Some(ENTERED)));
    assert!(proposed.rejected.is_empty(), "{:?}", proposed.rejected);
    assert!(forge.closed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_open_pull_request_is_checked_again_when_some_of_its_findings_are_gone() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.fail("C-0017");
    case.know_the_findings();
    case.open_pull(Some("b1"));
    case.build = Some("b1".into());
    let (option, allowed) = (case.option(), analysed());
    assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Open));

    case.pass("C-0017");
    let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option], EVIDENCE)).await;
    assert_eq!(requested.len(), 1);
    assert_eq!((&requested[0]["fields"]["reason"], &requested[0]["fields"]["detail"]), (&json!("findings-changed"), &json!("controls that no longer fail: C-0017")));
    assert_eq!((analyzing.reason, analyzing.pull_request, analyzing.refreshing), (Some(Reason::Analyzing), Some(7), true));
}

#[tokio::test]
async fn a_plan_opens_nothing_once_some_of_its_findings_are_gone() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.fail("C-0017");
    case.know_the_findings();
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    case.build = Some("b1".into());
    case.change_status(|status| status.build = Some("b1".into()));
    case.propose(false, 1, ProposalStatus { phase: ProposalPhase::Gated, ..ProposalStatus::default() });
    let allowed = analysed();
    let (ctx, _root) = case.connect(&allowed, Arc::new(Repository { files: case.files.clone(), ..Repository::default() })).await;
    assert!(!matches!(plan(&ctx, &allowed, &case.proposal()).await.unwrap(), Plan::Outdated));
    case.pass("C-0017");
    assert!(matches!(plan(&ctx, &allowed, &case.proposal()).await.unwrap(), Plan::Outdated));
}

#[tokio::test]
async fn a_pull_request_that_ends_while_its_new_change_is_built_is_followed_to_its_end() {
    let allowed = analysed();
    for (ended, phase) in [(ProposalPhase::Merged, Reason::Verifying), (ProposalPhase::Closed, Reason::Rejected)] {
        for changed in [false, true] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            let (option, decision) = (case.option(), case.decision.clone());
            let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), unmerged: unmerged(7), ..Repository::default() });
            case.build = Some("b1".into());
            case.plan(&allowed, &forge, vec![option.clone()], decision.clone()).await;
            let reported = |phase| ProposalStatus { observed_generation: Some(1), phase, pull_request: Some(opened()), ..ProposalStatus::default() };
            assert_eq!(case.proposal().metadata.generation, Some(1));
            case.report(reported(ProposalPhase::Open));
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Open));

            case.build = Some("b2".into());
            assert!(case.reconcile_on(&allowed, forge.clone()).await.refreshing);
            case.researched(completed(false, vec![option], EVIDENCE));
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Analyzing));
            case.analysed(if changed { Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..decision } } else { decision });
            case.report(reported(ended));
            let resumed = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((resumed.reason, resumed.pull_request, resumed.refreshing), (Some(Reason::Open), Some(7), false), "{:?}", resumed.message);
            assert_eq!(case.proposal().metadata.generation, Some(1));
            let next = case.reconcile_on(&allowed, forge).await;
            assert_eq!(next.reason, Some(phase), "{:?}", next.message);
        }
    }
}

#[tokio::test]
async fn an_open_pull_request_is_checked_again_after_an_operator_update() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.open_pull(Some("b0"));
    let option = case.option();
    let allowed = analysed();

    case.build = Some("b0".into());
    case.reconcile(&allowed).await;
    assert!(case.cluster.writes().is_empty(), "{:?}", case.cluster.writes());

    let mut upserts = Vec::new();
    for build in ["b1", "b2"] {
        case.build = Some(build.into());
        let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option.clone()], EVIDENCE)).await;
        assert_eq!(requested[0]["fields"]["reason"], "operator-updated");
        assert_eq!(analyzing.reason, Some(Reason::Analyzing));
        let (proposing, _) = case.reconcile(&allowed).await;
        assert_eq!((proposing.reason, proposing.build.as_deref()), (Some(Reason::Testing), Some(build)));
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        upserts.push((case.proposal().metadata.generation, forge.proposed.lock().unwrap().len()));
        let (proposed, _) = case.reconcile(&allowed).await;
        assert_eq!((proposed.reason, proposed.pull_request, proposed.refreshing), (Some(Reason::Open), Some(7), false));
        assert_eq!(proposed.message.as_deref(), Some("PR #7 waits for checks"));
        assert!(proposed.rejected.is_empty(), "{:?}", proposed.rejected);
    }
    assert_eq!(upserts, vec![(Some(2), 1), (Some(2), 0)]);

    let writes = case.cluster.writes();
    let (unchanged, _) = case.reconcile(&allowed).await;
    assert_eq!(unchanged.reason, Some(Reason::Open));
    assert_eq!(case.cluster.writes(), writes);

    case.build = Some("b3".into());
    let (ctx, _root) = case.connect(&allowed, Arc::new(Repository::default())).await;
    let status = case.remediation().status.unwrap_or_default();
    let stale = |findings: &[Finding]| plan::stale(&ctx, &allowed, &status, findings, &plan::round(&status, findings));
    assert_eq!((stale(&case.findings()), stale(&[])), (Some(Cause::Rebuilt), None));
}

fn nodes_apply_seccomp(mut policy: RemediationPolicy) -> RemediationPolicy {
    policy.spec.sources.seccomp_default = true;
    policy
}

fn seccomp_only() -> Case {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.decision.changes = vec![change("seccompProfile.type", "RuntimeDefault")];
    case.analysed(case.decision.clone());
    case
}

#[tokio::test]
async fn a_change_that_only_sets_a_seccomp_profile_opens_no_pull_request_once_the_nodes_apply_one() {
    let queued = TrialResult { candidate: "change".into(), workload: "Deployment store/shop".into(), trial: "store-shop-0123456789".into(), phase: TrialPhase::Pending, ..TrialResult::default() };
    let trialing = ProposalStatus { phase: ProposalPhase::Trialing, trials: vec![queued.clone()], ..ProposalStatus::default() };
    for (before, seccomp_default) in [(ProposalStatus::default(), true), (trialing, true), (ProposalStatus::default(), false)] {
        let case = seccomp_only();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        case.propose(false, 1, before.clone());
        let trial = format!("{}/{}", Trial::url_path(&(), Some(NAMESPACE)), queued.trial);
        for record in &before.trials {
            let mut queued = Trial::new(&record.trial, TrialSpec::default());
            queued.metadata.namespace = Some(NAMESPACE.into());
            case.cluster.put(&queued);
        }
        let mut allowed = policy(false, |_| {});
        allowed.spec.sources.seccomp_default = seccomp_default;
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        let drafts = forge.proposed.lock().unwrap().clone();
        let (remediation, _) = case.reconcile(&allowed).await;
        assert!(case.cluster.raw(&trial).is_none());
        assert!(forge.closed.lock().unwrap().is_empty());
        if !seccomp_default {
            assert_eq!((status.phase, drafts.len()), (ProposalPhase::Draft, 1));
            let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
            assert!(release.contains("seccompProfile:"), "{release}");
            assert_eq!((remediation.reason, remediation.pull_request), (Some(Reason::Open), Some(7)));
            continue;
        }
        assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(rejections::UNNEEDED), None));
        assert!(status.trials.is_empty() && drafts.is_empty(), "{drafts:?}");
        assert_eq!((remediation.reason, remediation.message.as_deref()), (Some(Reason::Clean), Some(rejections::UNNEEDED)));
        assert_eq!((remediation.pull_request, remediation.refreshing), (None, false));
        assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
    }
}

#[tokio::test]
async fn a_mixed_change_opens_its_pull_request_without_the_seccomp_profile() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.decision.changes = vec![change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")];
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    case.propose(false, 1, ProposalStatus::default());
    let nodes = nodes_apply_seccomp(policy(false, |_| {}));
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    case.evaluate(&nodes, forge.clone()).await;
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!((status.phase, status.pull_request.as_ref().map(|pull| pull.number)), (ProposalPhase::Draft, Some(7)));
    assert!(status.diff.as_deref().is_some_and(|diff| diff.contains("allowPrivilegeEscalation") && !diff.contains("seccomp")), "{:?}", status.diff);
    let drafts = forge.proposed.lock().unwrap().clone();
    assert_eq!(drafts.len(), 1);
    let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
    assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("seccomp"), "{release}");
    assert_eq!(drafts[0].body, "Issue:\n- shop has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false`");
    let (remediation, _) = case.reconcile(&nodes).await;
    assert_eq!((remediation.reason, remediation.pull_request), (Some(Reason::Open), Some(7)));
}

#[tokio::test]
async fn nothing_is_published_before_the_hostnames_of_the_cluster_are_known() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.settle(Reason::DryRun, "Would open: Set the security context of web");
    case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
    let allowed = policy(false, |_| {});
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
    with_hosts(&ctx, None).await;
    let before = case.remediation();
    let reason = unpublishable(&advance(&ctx, &before).await.unwrap_err()).unwrap_or_default();
    assert!(reason.starts_with(HOSTS_UNKNOWN), "{reason}");
    assert!(case.proposal().spec.dry_run);
    let (noted, known) = (case.remediation().status.unwrap_or_default(), before.status.unwrap_or_default());
    assert_eq!(noted.problem, Some(reason.clone()));
    assert_eq!(RemediationStatus { problem: None, updated_at: known.updated_at.clone(), ..noted }, known);
    let writes = case.cluster.writes();
    assert!(advance(&ctx, &case.remediation()).await.is_err());
    assert_eq!(case.cluster.writes(), writes);

    with_hosts(&ctx, Some(Default::default())).await;
    case.step(&ctx).await;
    assert!(!case.proposal().spec.dry_run);
    let status = case.remediation().status.unwrap_or_default();
    let message = "Policy now allows Hardening pull requests; Checking the change before opening a pull request";
    assert_eq!((status.message.as_deref(), status.problem), (Some(message), None));
    with_hosts(&ctx, None).await;
    proposal::step(&ctx, &case.proposal()).await.unwrap();
    let held = case.proposal().status.unwrap_or_default();
    assert_eq!(held.phase, ProposalPhase::Pending);
    assert!(held.message.as_deref().is_some_and(|message| message.starts_with(&format!("Retrying in 5 minutes: {reason}"))), "{held:?}");
    assert!(forge.proposed.lock().unwrap().is_empty());

    with_hosts(&ctx, Some(["web.shop"].into_iter().collect())).await;
    case.report(ProposalStatus { retry_at: None, ..held });
    proposal::step(&ctx, &case.proposal()).await.unwrap();
    assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn no_milder_change_is_written_before_the_hostnames_of_the_cluster_are_known() {
    use crate::api::{DEFAULT_CANDIDATE, TrialPhase, TrialResult};
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.analysed(Decision { changes: vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false")], ..case.decision.clone() });
    let mut research: Research = case.cluster.get(&case.name);
    research.status.get_or_insert_default().options[0].base = Some(ImageTarget { name: "registry.example/team/web".into(), ..ImageTarget::default() });
    case.cluster.put(&research);
    case.settle(Reason::Open, "PR #7 waits for checks");
    let failed = TrialResult { candidate: DEFAULT_CANDIDATE.into(), phase: TrialPhase::Failed, reason: Some("the candidate never became ready".into()), ..TrialResult::default() };
    case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Open, pull_request: Some(opened()), trials: vec![failed], ..ProposalStatus::default() });
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&policy(false, |_| {}), forge).await;
    with_hosts(&ctx, None).await;
    let reason = unpublishable(&advance(&ctx, &case.remediation()).await.unwrap_err()).unwrap_or_default();
    let status = case.remediation().status.unwrap_or_default();
    assert_eq!((status.message.as_deref(), status.problem), (Some("PR #7 waits for checks"), Some(reason)));
    let kept = case.proposal();
    assert!(kept.metadata.generation == Some(2) && kept.spec.candidate.is_empty() && kept.spec.failed_candidates.is_empty(), "{kept:?}");

    with_hosts(&ctx, Some(Default::default())).await;
    case.step(&ctx).await;
    let milder = case.proposal().spec;
    assert!(!milder.candidate.is_empty() && !milder.fallbacks.is_empty(), "{milder:?}");
    assert_eq!(milder.failed_candidates, [DEFAULT_CANDIDATE]);
    assert_eq!(milder.names, ["registry.example/team/web"]);
}

#[tokio::test]
async fn a_right_the_analysis_waits_for_shows_in_the_remediation_until_the_analyst_is_asked() {
    let case = Case::hardening();
    case.settle(Reason::Analyzing, "Weighing 1 options");
    let before = case.remediation().status.unwrap_or_default();
    let report = |observed_generation: Option<i64>, phase: StepPhase, message: &str| {
        let mut analysis: Analysis = case.cluster.get(&case.name);
        analysis.status = Some(AnalysisStatus { observed_generation, phase, message: Some(message.into()), ..AnalysisStatus::default() });
        case.cluster.put(&analysis);
    };
    let reason = format!("{HOSTS_UNKNOWN}: the operator has no right to list services in all namespaces");
    report(Some(1), StepPhase::Pending, &reason);
    let (waiting, _) = case.reconcile(&analysed()).await;
    assert_eq!(waiting.problem, Some(reason));
    assert_eq!(RemediationStatus { problem: None, ..plain(waiting) }, plain(before.clone()));
    let writes = case.cluster.writes();
    case.reconcile(&analysed()).await;
    assert_eq!(case.cluster.writes(), writes);

    report(None, StepPhase::Running, "Asking proxy");
    let (asking, _) = case.reconcile(&analysed()).await;
    assert_eq!(plain(asking), plain(before));
}

#[tokio::test]
async fn an_open_pull_request_that_only_sets_a_seccomp_profile_is_closed_once_the_nodes_apply_one() {
    let mut case = seccomp_only();
    case.build = Some("b1".into());
    case.open_pull(Some("b1"));
    let planned = analysed().spec.sources.fingerprint();
    let mut remediation = case.remediation();
    remediation.status.get_or_insert_default().sources = Some(planned.clone());
    case.cluster.put(&remediation);
    case.report(ProposalStatus { sources: Some(planned), ..case.proposal().status.unwrap_or_default() });
    let nodes = nodes_apply_seccomp(analysed());

    let (requested, analyzing, _) = case.check_again(&nodes, completed(false, vec![case.option()], EVIDENCE)).await;
    assert_eq!(requested[0]["fields"]["reason"], "sources-changed");
    assert_eq!(analyzing.reason, Some(Reason::Analyzing));
    let (proposing, _) = case.reconcile(&nodes).await;
    assert_eq!((proposing.reason, proposing.refreshing), (Some(Reason::Testing), true));
    assert_eq!(proposing.sources, Some(nodes.spec.sources.fingerprint()));

    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
    case.evaluate(&nodes, forge.clone()).await;
    let status = case.proposal().status.unwrap_or_default();
    let closed = format!("{}; PR #7 was closed", rejections::UNNEEDED);
    assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(closed.as_str()), None));
    assert_eq!(*forge.closed.lock().unwrap(), vec![(7, format!("{}.", rejections::UNNEEDED))]);
    assert!(forge.proposed.lock().unwrap().is_empty());

    let (settled, again) = case.reconcile(&nodes).await;
    assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Clean), Some(closed.as_str())));
    assert_eq!((settled.pull_request, settled.refreshing), (Some(7), false));
    assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
    assert!(again.closed.lock().unwrap().is_empty());
    let writes = case.cluster.writes();
    case.reconcile(&nodes).await;
    assert_eq!(case.cluster.writes(), writes);
}

#[tokio::test]
async fn an_open_pull_request_planned_before_the_nodes_applied_seccomp_drops_its_profile_on_its_own() {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.decision.changes = vec![change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")];
    case.open_pull(Some("b1"));
    let nodes = nodes_apply_seccomp(policy(false, |_| {}));
    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
    case.evaluate(&nodes, forge.clone()).await;
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!((status.phase, status.pull_request.as_ref().map(|pull| pull.number)), (ProposalPhase::Draft, Some(7)));
    assert_eq!(status.sources, Some(nodes.spec.sources.fingerprint()));
    let drafts = forge.proposed.lock().unwrap().clone();
    let release = drafts.first().and_then(|draft| draft.files.get(SHOP).cloned().flatten()).unwrap_or_default();
    assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("seccomp"), "{release}");

    let followed = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
    case.evaluate(&nodes, followed.clone()).await;
    assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
    assert!(followed.proposed.lock().unwrap().is_empty() && followed.closed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_change_the_repository_already_has_opens_no_pull_request() {
    let applied = SHOP_RELEASE.replace("runAsNonRoot: true\n", "runAsNonRoot: true\n              allowPrivilegeEscalation: false\n");
    let allowed = policy(false, |_| {});
    for own in [None, Some(opened())] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), applied.clone())].into();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        let phase = if own.is_some() { ProposalPhase::Draft } else { ProposalPhase::Gated };
        case.propose(false, 2, ProposalStatus { observed_generation: own.as_ref().map(|_| 1), phase, pull_request: own.clone(), ..ProposalStatus::default() });
        let forge = Arc::new(Repository { files: case.files.clone(), own: own.clone(), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        let message = if own.is_some() { format!("{}; PR #7 was closed", rejections::APPLIED) } else { rejections::APPLIED.to_string() };
        assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(message.as_str()), None));
        assert!(forge.proposed.lock().unwrap().is_empty());
        let closed: Vec<(u64, String)> = own.iter().map(|pull| (pull.number, format!("{}.", rejections::APPLIED))).collect();
        assert_eq!(*forge.closed.lock().unwrap(), closed);

        let (settled, _) = case.reconcile(&allowed).await;
        assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Clean), Some(message.as_str())));
        assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);

        let Some(own) = own else {
            continue;
        };
        case.settle(Reason::Open, "PR #7 waits for checks");
        case.propose(false, 2, ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Draft, pull_request: Some(own.clone()), ..ProposalStatus::default() });
        let merged = Arc::new(Repository { files: case.files.clone(), own: None, state: Some(PullState::Merged), ..Repository::default() });
        case.evaluate(&allowed, merged.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.message.as_deref()), (ProposalPhase::Merged, Some("PR #7 was merged")));
        assert!(merged.closed.lock().unwrap().is_empty() && merged.proposed.lock().unwrap().is_empty());
        assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Verifying));
    }
}

#[tokio::test]
async fn a_pull_request_that_ended_before_its_new_change_went_out_gets_no_successor() {
    let allowed = policy(false, |_| {});
    for (state, ended) in [(PullState::Merged, ProposalPhase::Merged), (PullState::Closed, ProposalPhase::Closed)] {
        for (phase, planned_again) in [(ProposalPhase::Draft, true), (ProposalPhase::Pending, false), (ProposalPhase::Gated, false), (ProposalPhase::Trialing, false)] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            case.settle(Reason::Testing, "Checking the change before opening a pull request");
            let generation = if planned_again { 3 } else { 2 };
            case.propose(false, generation, followed(phase, !planned_again));
            let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.phase, status.earlier_change, status.observed_generation), (ended, true, Some(generation)), "{phase:?}: {:?}", status.message);
            assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn a_pull_request_that_ended_with_the_current_plan_has_no_earlier_change() {
    let allowed = policy(false, |_| {});
    for (state, ended) in [(PullState::Merged, ProposalPhase::Merged), (PullState::Closed, ProposalPhase::Closed)] {
        for (generation, earlier) in [(2, false), (3, true)] {
            let case = seccomp_only();
            case.settle(Reason::Open, "PR #7 waits for checks");
            let carried = ["relaxed", "the settings of the policy"].map(|text| Some(text.to_string()));
            let [candidate, sources] = carried.clone();
            case.propose(false, generation, ProposalStatus { candidate, sources, ..followed(ProposalPhase::Draft, false) });
            let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.phase, status.earlier_change), (ended, earlier), "{:?}", status.message);
            assert_eq!([status.candidate, status.sources], if earlier { [None, None] } else { carried });
            assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        }
    }
}

fn waiting_case(phase: ProposalPhase, own: Option<PullRequestRef>) -> (Case, RemediationPolicy) {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.build = Some("b1".into());
    let allowed = analysed();
    let planned = completed(false, vec![case.option()], EVIDENCE);
    case.researched(ResearchStatus { files_hash: files_hash(&case.files, &planned.locations), ..planned });
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    let mut remediation = case.remediation();
    let status = remediation.status.get_or_insert_default();
    status.build = case.build.clone();
    status.sources = Some(allowed.spec.sources.fingerprint());
    case.cluster.put(&remediation);
    case.propose(false, 1, ProposalStatus { phase, pull_request: own, ..ProposalStatus::default() });
    (case, allowed)
}

#[tokio::test]
async fn an_outdated_plan_is_made_again_before_its_pull_request_opens() {
    let moved = format!("{SHOP_RELEASE}    defaultPodOptions:\n      hostIPC: false\n");
    for reason in ["findings-changed", "sources-changed", "operator-updated", "files-changed"] {
        for still_needed in [false, true] {
            let (mut case, mut allowed) = waiting_case(ProposalPhase::Gated, None);
            let option = case.option();
            match reason {
                "findings-changed" => case.fail("C-0017"),
                "sources-changed" => allowed = nodes_apply_seccomp(allowed),
                "operator-updated" => case.build = Some("b2".into()),
                _ => case.files = [(SHOP.to_string(), moved.clone())].into(),
            }
            let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let waiting = case.proposal().status.unwrap_or_default();
            assert_eq!((waiting.phase, waiting.message.as_deref()), (ProposalPhase::Outdated, Some(proposal::OUTDATED)), "{reason}");

            let ((researching, _), logs) = captured(case.reconcile(&allowed)).await;
            assert_eq!(named(&logs, "research.requested")[0]["fields"]["reason"], reason);
            assert_eq!((researching.reason, researching.pull_request, researching.refreshing), (Some(Reason::Researching), None, false));
            case.evaluate(&allowed, forge.clone()).await;
            assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Outdated);
            assert!(forge.proposed.lock().unwrap().is_empty());

            if still_needed {
                let planned = completed(false, vec![option], EVIDENCE);
                case.researched(ResearchStatus { files_hash: files_hash(&case.files, &planned.locations), ..planned });
                case.reconcile(&allowed).await;
                let (proposing, _) = case.reconcile(&allowed).await;
                assert_eq!(proposing.reason, Some(Reason::Testing), "{:?}", proposing.message);
                case.evaluate(&allowed, forge.clone()).await;
                assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
                assert_eq!(forge.proposed.lock().unwrap().len(), 1);
                continue;
            }
            case.researched(completed(true, Vec::new(), EVIDENCE));
            let (settled, _) = case.reconcile(&allowed).await;
            assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Clean), Some("No serious findings remain")));
            assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
            case.evaluate(&allowed, forge.clone()).await;
            let dropped = case.proposal().status.unwrap_or_default();
            assert_eq!((dropped.phase, dropped.message.as_deref()), (ProposalPhase::Unneeded, Some(rejections::DROPPED)));
            assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn an_outdated_update_leaves_the_open_pull_request_alone_until_it_is_planned_again() {
    for state in [PullState::Open, PullState::Merged] {
        let (mut case, allowed) = waiting_case(ProposalPhase::Trialing, Some(opened()));
        let mut remediation = case.remediation();
        remediation.status.get_or_insert_default().pull_request = Some(7);
        case.cluster.put(&remediation);
        case.build = Some("b2".into());
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let waiting = case.proposal().status.unwrap_or_default();
        assert_eq!((waiting.phase, waiting.earlier_change), (ProposalPhase::Outdated, true));
        assert_eq!(waiting.message.as_deref(), Some(proposal::OUTDATED));
        assert_eq!(waiting.pull_request.map(|pull| pull.number), Some(7));
        let (researching, _) = case.reconcile(&allowed).await;
        assert_eq!(researching.message.as_deref(), Some("Checking PR #7 again: collecting evidence and remediation options"));
        assert_eq!((researching.reason, researching.refreshing), (Some(Reason::Researching), true));

        let later = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), state: Some(state), ..Repository::default() });
        case.evaluate(&allowed, later.clone()).await;
        let phase = if state == PullState::Merged { ProposalPhase::Merged } else { ProposalPhase::Outdated };
        assert_eq!(case.proposal().status.unwrap_or_default().phase, phase);
        for forge in [forge, later] {
            assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        }
    }
}

fn open_case(phase: ProposalPhase) -> (Case, RemediationPolicy) {
    let (case, allowed) = waiting_case(phase, Some(opened()));
    case.settle(Reason::Open, "PR #7 is ready for review");
    case.change_status(|status| status.pull_request = Some(7));
    (case, allowed)
}

#[tokio::test]
async fn a_pull_request_that_conflicts_with_the_base_branch_gets_its_change_on_the_latest_one() {
    for phase in [ProposalPhase::Draft, ProposalPhase::Open] {
        let (mut case, allowed) = open_case(phase);
        let option = case.option();
        let mut generations = Vec::new();
        for setting in ["hostIPC", "hostPID"] {
            case.files = [(SHOP.to_string(), format!("{SHOP_RELEASE}    defaultPodOptions:\n      {setting}: false\n"))].into();
            let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), conflicting: true, ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let waiting = case.proposal().status.unwrap_or_default();
            assert_eq!((waiting.phase, waiting.message.as_deref()), (ProposalPhase::Outdated, Some(proposal::OUTDATED)));
            assert!(waiting.pull_request.is_some_and(|pull| pull.number == 7 && pull.conflicting));

            let ((researching, _), logs) = captured(case.reconcile(&allowed)).await;
            assert_eq!(named(&logs, "research.requested")[0]["fields"]["reason"], "files-changed");
            assert_eq!((researching.reason, researching.pull_request, researching.refreshing), (Some(Reason::Researching), Some(7), true));
            let planned = completed(false, vec![option.clone()], EVIDENCE);
            case.researched(ResearchStatus { files_hash: files_hash(&case.files, &planned.locations), ..planned });
            case.reconcile(&allowed).await;
            let (testing, _) = case.reconcile(&allowed).await;
            assert_eq!(testing.reason, Some(Reason::Testing), "{:?}", testing.message);
            generations.push(case.proposal().metadata.generation);

            case.evaluate(&allowed, forge.clone()).await;
            let written = case.proposal().status.unwrap_or_default();
            assert_eq!((written.phase, written.earlier_change, written.message.as_deref()), (ProposalPhase::Draft, false, Some("PR #7 waits for checks")));
            let drafts = forge.proposed.lock().unwrap().clone();
            assert_eq!(drafts.len(), 1);
            let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
            assert!(release.contains(setting) && release.contains("allowPrivilegeEscalation: false"), "{release}");

            let (open, _) = case.reconcile(&allowed).await;
            assert_eq!((open.reason, open.pull_request, open.refreshing), (Some(Reason::Open), Some(7), false));
            case.evaluate(&allowed, forge.clone()).await;
            assert_eq!((case.proposal().status.unwrap_or_default().phase, forge.proposed.lock().unwrap().len()), (ProposalPhase::Draft, 1));
        }
        assert_eq!(generations, [Some(2), Some(2)]);
    }
}

#[tokio::test]
async fn a_conflict_is_only_named_where_the_operator_may_not_write() {
    for held in [policy(false, |actions| actions.hardening = Mode::Disabled), policy(true, |_| {})] {
        let (case, _) = open_case(ProposalPhase::Open);
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), conflicting: true, ..Repository::default() });
        case.evaluate(&held, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.message.as_deref()), (ProposalPhase::Open, Some("PR #7 conflicts with the base branch")));
        assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        let (remediation, _) = case.reconcile(&held).await;
        assert_eq!((remediation.reason, remediation.message.as_deref()), (Some(Reason::Open), Some("PR #7 conflicts with the base branch")));
    }

    let (case, allowed) = open_case(ProposalPhase::Open);
    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), conflicting: true, taken_over: true, ..Repository::default() });
    for _ in 0..2 {
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!(status.phase, ProposalPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("someone else committed to the branch of PR #7, so the operator no longer changes it"));
        assert!(status.pull_request.is_some_and(|pull| pull.conflicting));
    }
}

#[tokio::test]
async fn a_current_plan_opens_and_one_without_findings_does_not() {
    let (case, allowed) = waiting_case(ProposalPhase::Gated, None);
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    case.evaluate(&allowed, forge.clone()).await;
    assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);

    for own in [None, Some(opened())] {
        let (case, allowed) = waiting_case(ProposalPhase::Gated, own.clone());
        case.observe(Vec::clear);
        let forge = Arc::new(Repository { files: case.files.clone(), own: own.clone(), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        if own.is_some() {
            assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
            assert_eq!(forge.proposed.lock().unwrap().len(), 1);
            continue;
        }
        assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Outdated);
        let (settled, _) = case.reconcile(&allowed).await;
        assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Clean), Some(UNOBSERVED)));
        case.evaluate(&allowed, forge.clone()).await;
        assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Unneeded);
        assert!(forge.proposed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_check_that_finds_nothing_left_closes_the_pull_request_without_rejecting_it() {
    let ends = [(true, Reason::Clean, "PR #7 was closed; No serious findings remain"), (false, Reason::NoFix, "PR #7 was closed; No remediation option is available yet")];
    for (clean, phase, message) in ends {
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let (_, status, forge) = case.check_again(&analysed(), completed(clean, Vec::new(), EVIDENCE)).await;
        assert_eq!((status.reason, status.message.as_deref()), (Some(phase), Some(message)));
        assert_eq!(*forge.closed.lock().unwrap(), vec![(7, rejections::REFRESHED.to_string())]);
        assert_eq!((status.pull_request, status.refreshing, status.decision), (Some(7), false, None));
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
        assert!(!case.cluster.has::<Verification>(&case.name));
    }
}

#[tokio::test]
async fn a_pull_request_the_operator_closed_before_it_stopped_is_not_a_rejection() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.open_pull(Some("b1"));
    case.build = Some("b2".into());
    assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Researching));
    case.researched(completed(true, Vec::new(), EVIDENCE));
    let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: [(7, Closed::default())].into(), ..Repository::default() });
    let settled = case.reconcile_on(&allowed, forge.clone()).await;
    assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Clean), Some("PR #7 was closed; No serious findings remain")));
    assert_eq!((settled.refreshing, settled.rejected, settled.rejections), (false, Vec::new(), Vec::new()));
    assert!(forge.closed.lock().unwrap().is_empty() && !case.cluster.has::<Verification>(&case.name));
}

#[tokio::test]
async fn a_pull_request_merged_while_its_check_finds_nothing_left_is_still_verified() {
    let wait = RemediationOption { id: "wait".into(), action: ActionKind::Wait, rank: u32::MAX, ..RemediationOption::default() };
    let allowed = analysed();
    for (clean, options) in [(true, Vec::new()), (false, Vec::new()), (false, vec![wait])] {
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let (researching, _) = case.reconcile(&allowed).await;
        assert_eq!((researching.reason, researching.refreshing), (Some(Reason::Researching), true));
        case.researched(completed(clean, options, EVIDENCE));
        let merged = Arc::new(Repository { state: Some(PullState::Merged), ..Repository::default() });
        let (ctx, _root) = case.connect(&allowed, merged.clone()).await;
        case.step(&ctx).await;
        let status = case.remediation().status.unwrap_or_default();
        assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Open), Some("PR #7 was merged while it was checked again")));
        assert_eq!(status.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));
        assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
        assert!(merged.closed.lock().unwrap().is_empty());

        case.evaluate(&allowed, merged).await;
        let (verifying, _) = case.reconcile(&allowed).await;
        assert_eq!((verifying.reason, verifying.message.as_deref()), (Some(Reason::Verifying), Some("PR #7 merged, checking the rollout")));
        let verification: Verification = case.cluster.get(&case.name);
        assert_eq!((verification.spec.pull_request, verification.spec.merged_sha.as_str()), (Some(7), "c0ffee"));
    }
}

async fn patching(stored: bool) -> (Case, RemediationPolicy) {
    let image = |tag: &str, digest: Option<&str>| ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: digest.map(String::from) };
    let target = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), ..image("1.0.0-patched", None) };
    let patch = RemediationOption { id: BUILD.into(), action: ActionKind::ImagePatch, base: Some(image("1.0.0", Some(OLD))), target: Some(target), rank: 30, ..RemediationOption::default() };
    let mut allowed = analysed();
    allowed.spec.actions.image_patch = Mode::Propose;
    allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.open_pull(Some("b1"));
    case.build = Some("b2".into());
    case.check_again(&allowed, completed(false, vec![case.option(), patch.clone()], EVIDENCE)).await;
    case.analysed(Decision { option: patch.id.clone(), action: ActionKind::ImagePatch, ..Decision::default() });
    let (patching, _) = case.reconcile(&allowed).await;
    let options = [patching.decision, patching.proposed_decision].map(|decision| decision.map(|decision| decision.option));
    assert_eq!((patching.reason, options), (Some(Reason::Patching), [Some(patch.id), Some(HARDENING.to_string())]), "{:?}", patching.message);
    if stored {
        case.change_status(|status| status.proposed_decision = None);
    }
    (case, allowed)
}

fn built() -> PatchStatus {
    let patched = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: Some(NEW.into()) };
    PatchStatus { observed_generation: Some(1), phase: PatchPhase::Succeeded, patched: Some(patched), ..PatchStatus::default() }
}

fn finish_patch(case: &Case, status: PatchStatus) {
    let mut patch: Patch = case.cluster.get(&case.name);
    patch.status = Some(PatchStatus { observed_generation: patch.metadata.generation, ..status });
    case.cluster.put(&patch);
}

#[tokio::test]
async fn a_pull_request_that_ends_while_a_patch_is_built_keeps_its_own_option() {
    for stored in [false, true] {
        let own = (!stored).then(|| HARDENING.to_string());
        for (state, works) in [(PullState::Merged, false), (PullState::Merged, true), (PullState::Closed, false), (PullState::Closed, true)] {
            let (case, allowed) = patching(stored).await;
            finish_patch(&case, if works { built() } else { PatchStatus { phase: PatchPhase::Failed, ..PatchStatus::default() } });
            let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), unmerged: unmerged(7), ..Repository::default() });
            let kept = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((kept.reason, kept.decision.map(|decision| decision.option), kept.proposed_decision), (Some(Reason::Open), own.clone(), None), "{:?}", kept.message);

            case.evaluate(&allowed, forge.clone()).await;
            let mut ended = case.reconcile_on(&allowed, forge.clone()).await;
            if state == PullState::Merged {
                assert_eq!((ended.reason, ended.message.as_deref()), (Some(Reason::Verifying), Some("PR #7 merged, checking the rollout")));
                let verification: Verification = case.cluster.get(&case.name);
                assert!(verification.spec.expected_images.is_empty(), "{:?}", verification.spec.expected_images);
                case.cluster.put(&verified(&case, VerificationPhase::Failed, "the outcome"));
                ended = case.reconcile_on(&allowed, forge).await;
            } else {
                assert_eq!((ended.reason, ended.rejections.as_slice()), (Some(Reason::Rejected), &[closed_with(7, &HARDENED)][..]), "{:?}", ended.message);
            }
            assert_eq!(ended.rejected, own.iter().cloned().collect::<Vec<_>>(), "{:?}", ended.message);
        }
    }
}

#[tokio::test]
async fn a_pull_request_that_ends_while_its_next_build_waits_is_noticed_at_once() {
    for state in [PullState::Merged, PullState::Closed] {
        let (case, allowed) = patching(false).await;
        finish_patch(&case, waiting_patch(PatchWait::Build, "Waiting for another build to finish"));
        let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), unmerged: unmerged(7), ..Repository::default() });
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Patching));
        case.evaluate(&allowed, forge.clone()).await;
        let kept = case.reconcile_on(&allowed, forge).await;
        assert_eq!((kept.reason, kept.refreshing, kept.decision.map(|decision| decision.option).as_deref()), (Some(Reason::Open), false, Some(HARDENING)), "{:?}", kept.message);
        assert!(!case.cluster.has::<Patch>(&case.name));
    }
}

#[tokio::test]
async fn a_check_that_starts_again_keeps_the_option_of_the_open_pull_request() {
    for stored in [false, true] {
        let (case, allowed) = patching(stored).await;
        case.cluster.remove::<Patch>(&case.name);
        let (again, _) = case.reconcile(&allowed).await;
        let own = (!stored).then_some(HARDENING);
        assert_eq!((again.reason, again.refreshing, again.pull_request), (Some(Reason::Starting), true, Some(7)), "{:?}", again.message);
        assert_eq!(again.decision.as_ref().map(|decision| decision.option.as_str()), own);
        case.observe(Vec::clear);
        let (kept, _) = case.reconcile(&allowed).await;
        assert_eq!((kept.reason, kept.refreshing, kept.proposed_decision), (Some(Reason::Open), false, None), "{:?}", kept.message);
        assert_eq!(kept.decision.map(|decision| decision.option).as_deref(), own);
    }
}

#[tokio::test]
async fn a_dry_run_keeps_a_pull_request_whose_option_is_offered_or_not_known() {
    for stored in [false, true] {
        let (case, mut allowed) = patching(stored).await;
        allowed.spec.actions.image_patch = Mode::DryRun;
        finish_patch(&case, built());
        let (kept, forge) = case.reconcile(&allowed).await;
        assert_eq!((kept.reason, kept.message.as_deref()), (Some(Reason::Open), Some("PR #7 keeps its change: patch:1.0.0 is only checked as a dry run")));
        assert_eq!(kept.decision.map(|decision| decision.option).as_deref(), (!stored).then_some(HARDENING));
        assert!(forge.closed.lock().unwrap().is_empty() && !case.proposal().spec.dry_run);
    }
}

#[tokio::test]
async fn a_dry_run_keeps_the_pull_request_with_an_earlier_build_of_the_same_version() {
    let (case, mut allowed) = patching(false).await;
    allowed.spec.actions.image_patch = Mode::DryRun;
    let earlier = DecisionSummary { action: ActionKind::ImagePatch, option: EARLIER_BUILD.into(), ..DecisionSummary::default() };
    case.change_status(|status| status.proposed_decision = Some(earlier));
    finish_patch(&case, built());
    let (kept, forge) = case.reconcile(&allowed).await;
    assert_eq!((kept.reason, kept.message.as_deref()), (Some(Reason::Open), Some("PR #7 keeps its change: patch:1.0.0 is only checked as a dry run")));
    assert_eq!(kept.decision.map(|decision| decision.option).as_deref(), Some(EARLIER_BUILD));
    assert!(forge.closed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_option_of_a_pull_request_is_kept_only_until_its_proposal_changes() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.open_pull(Some("b1"));
    case.change_status(|status| status.decision = Some(DecisionSummary { action: ActionKind::ImageBump, option: BUMP.into(), ..DecisionSummary::default() }));
    case.build = Some("b2".into());
    let (_, analyzing, _) = case.check_again(&allowed, completed(false, vec![case.option()], EVIDENCE)).await;
    assert_eq!((analyzing.reason, analyzing.proposed_decision.map(|decision| decision.option).as_deref()), (Some(Reason::Analyzing), Some(BUMP)));
    case.analysed(case.decision.clone());
    let (proposing, _) = case.reconcile(&allowed).await;
    assert_eq!((proposing.reason, proposing.refreshing, proposing.proposed_decision), (Some(Reason::Testing), true, None), "{:?}", proposing.message);
    assert_eq!(proposing.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));

    let observed_generation = case.proposal().metadata.generation;
    case.report(ProposalStatus { observed_generation, phase: ProposalPhase::Blocked, message: Some("the outcome".into()), ..ProposalStatus::default() });
    let (blocked, _) = case.reconcile(&allowed).await;
    assert_eq!((blocked.reason, blocked.rejected), (Some(Reason::Starting), vec![HARDENING.to_string()]), "{:?}", blocked.message);
    case.observe(Vec::clear);
    let (again, _) = case.reconcile(&allowed).await;
    assert_eq!(again.rejected, [HARDENING], "{:?}", again.history);
}

#[tokio::test]
async fn a_merged_pull_request_is_expected_to_bring_only_the_image_it_contains() {
    let bumped = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some(NEW.into()) };
    let patched = built().patched.unwrap_or_default();
    let plans = [
        (ActionKind::ImageBump, "bump:1.1.0", "bump:1.1.0", bumped.clone(), bumped.clone()),
        (ActionKind::ValuesImageOverride, "override:1.1.0", "override:1.1.0", bumped.clone(), bumped),
        (ActionKind::ImagePatch, EARLIER_BUILD, BUILD, ImageTarget { digest: None, ..patched.clone() }, patched),
    ];
    for (action, id, found, offered, newest) in plans {
        for (contained, digest) in [(NEW, Some(NEW)), (OLD, None)] {
            let (case, allowed) = patching(false).await;
            let mut research: Research = case.cluster.get(&case.name);
            let option = RemediationOption { id: found.into(), action, target: Some(offered.clone()), ..RemediationOption::default() };
            research.status.get_or_insert_default().options.insert(0, option);
            case.cluster.put(&research);
            case.change_status(|status| status.proposed_decision = Some(DecisionSummary { action, option: id.into(), ..DecisionSummary::default() }));
            let replace = ImageTarget { digest: Some(contained.into()), ..newest.clone() }.to_string();
            let mut replacements = vec![Replacement { file: SHOP.into(), find: format!("{IMAGE}:1.0.0@{OLD}"), replace, count: 1 }];
            let mut changes = vec![ValueChange { key: "spec.values.image.tag".into(), value: format!("1.1.0@{contained}"), ..change("tag", "") }];
            if action == ActionKind::ValuesImageOverride { replacements.clear() } else { changes.clear() }
            let mut proposal = case.proposal();
            proposal.spec = ProposalSpec { action, changes, replacements, ..proposal.spec };
            case.cluster.put(&proposal);

            finish_patch(&case, built());
            let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Open));
            case.evaluate(&allowed, forge.clone()).await;
            let verifying = case.reconcile_on(&allowed, forge).await;
            assert_eq!(verifying.reason, Some(Reason::Verifying), "{:?}", verifying.message);
            let expected = ImageTarget { digest: digest.map(String::from), ..newest.clone() };
            assert_eq!(case.cluster.get::<Verification>(&case.name).spec.expected_images, [expected], "{id}");
        }
    }
}

#[tokio::test]
async fn a_check_that_turns_to_a_dry_run_keeps_or_closes_the_open_pull_request() {
    let image = |tag: &str, digest: &str| Some(ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: Some(digest.into()) });
    let bump = RemediationOption { id: "bump:1.1.0".into(), action: ActionKind::ImageBump, base: image("1.0.0", OLD), target: image("1.1.0", NEW), rank: 10, ..RemediationOption::default() };
    let release = SHOP_RELEASE.replace("          app:\n", &format!("          app:\n            image: {IMAGE}:1.0.0@{OLD}\n"));
    let allowed = analysed();
    for offered in [true, false] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), release.clone())].into();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let options = std::iter::once(bump.clone()).chain(offered.then(|| case.option())).collect();
        let (_, analyzing, _) = case.check_again(&allowed, completed(false, options, EVIDENCE)).await;
        assert_eq!(analyzing.reason, Some(Reason::Analyzing));
        case.analysed(Decision { option: bump.id.clone(), action: ActionKind::ImageBump, ..Decision::default() });
        let (status, forge) = case.reconcile(&allowed).await;
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
        assert!(!status.refreshing);
        if offered {
            assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Open), Some("PR #7 keeps its change: bump:1.1.0 is only checked as a dry run")));
            assert_eq!(status.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));
            assert_eq!(status.pull_request, Some(7));
            assert!(forge.closed.lock().unwrap().is_empty());
            assert!(!case.proposal().spec.dry_run && case.cluster.has::<Verification>(&case.name));
            case.evaluate(&allowed, Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() })).await;
            let (rejected, _) = case.reconcile(&allowed).await;
            assert_eq!((rejected.reason, rejected.rejected), (Some(Reason::Rejected), vec![HARDENING.to_string()]));
            continue;
        }
        assert_eq!(*forge.closed.lock().unwrap(), vec![(7, rejections::REFRESHED.to_string())]);
        assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Testing), Some("PR #7 was closed; Checking the change (dry run)")));
        assert_eq!((status.pull_request, status.pull_request_url), (None, None));
        assert!(!case.cluster.has::<Verification>(&case.name));

        let closed = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), ..Repository::default() });
        case.evaluate(&allowed, closed).await;
        let planned = case.proposal().status.unwrap_or_default();
        assert_eq!((planned.phase, planned.pull_request), (ProposalPhase::DryRun, None), "{:?}", planned.message);
        let (settled, _) = case.reconcile(&allowed).await;
        assert_eq!((settled.reason, settled.pull_request), (Some(Reason::DryRun), None));
        assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
    }
}

#[tokio::test]
async fn a_pull_request_that_ends_just_before_a_dry_run_replaces_it_is_still_followed() {
    let image = |tag: &str, digest: &str| Some(ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: Some(digest.into()) });
    let bump = RemediationOption { id: "bump:1.1.0".into(), action: ActionKind::ImageBump, base: image("1.0.0", OLD), target: image("1.1.0", NEW), rank: 10, ..RemediationOption::default() };
    let allowed = analysed();
    for (state, ended, phase, rejected) in [(PullState::Merged, "merged", Reason::Verifying, Vec::new()), (PullState::Closed, "closed", Reason::Rejected, vec![HARDENING.to_string()])] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        case.check_again(&allowed, completed(false, vec![bump.clone()], EVIDENCE)).await;
        case.analysed(Decision { option: bump.id.clone(), action: ActionKind::ImageBump, ..Decision::default() });
        let states = Mutex::new(vec![PullState::Open]);
        let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged: unmerged(7), ..Repository::default() });
        let kept = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((kept.reason, kept.message), (Some(Reason::Open), Some(format!("PR #7 was {ended} while it was checked again"))));
        assert_eq!((kept.pull_request, kept.refreshing, kept.decision.map(|decision| decision.option).as_deref()), (Some(7), false, Some(HARDENING)));
        assert!(!case.proposal().spec.dry_run && case.cluster.has::<Verification>(&case.name));
        case.evaluate(&allowed, forge.clone()).await;
        let after = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((after.reason, after.rejected), (Some(phase), rejected), "{:?}", after.message);
        assert!(forge.closed.lock().unwrap().is_empty() && forge.proposed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_check_that_fails_or_meets_a_merged_pull_request_keeps_following_it() {
    let failed = ResearchStatus { phase: StepPhase::Failed, message: Some("The repository could not be read".into()), ..ResearchStatus::default() };
    let mut disabled = analysed();
    disabled.spec.actions.hardening = Mode::Disabled;
    let unmanaged = ResearchStatus { locations: Vec::new(), ..completed(false, vec![Case::hardening().option()], EVIDENCE) };
    let held = [
        (analysed(), failed, "PR #7 keeps its change: The repository could not be read"),
        (analysed(), unmanaged, "PR #7 keeps its change: The target was not found in the repository"),
        (policy(false, |_| {}), completed(false, vec![Case::hardening().option()], EVIDENCE), "PR #7 keeps its change: The options need an analyst and none is configured"),
        (disabled, completed(false, vec![Case::hardening().option()], EVIDENCE), "PR #7 keeps its change: Hardening is disabled in the policy"),
    ];
    for (policy, research, message) in held {
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let (_, status, forge) = case.check_again(&policy, research).await;
        let status = if status.reason == Some(Reason::Analyzing) { case.reconcile(&policy).await.0 } else { status };
        assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Open), Some(message)));
        assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
        assert!(forge.closed.lock().unwrap().is_empty());
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
    }

    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.open_pull(Some("b1"));
    case.build = Some("b2".into());
    let option = case.option();
    let (_, analyzing, _) = case.check_again(&analysed(), completed(false, vec![option], EVIDENCE)).await;
    assert_eq!(analyzing.reason, Some(Reason::Analyzing));
    let merged = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
    let (ctx, _root) = case.connect(&analysed(), merged.clone()).await;
    case.step(&ctx).await;
    let status = case.remediation().status.unwrap_or_default();
    assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Open), Some("PR #7 was merged while it was checked again")));
    assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
    assert_eq!(case.proposal().metadata.generation, Some(1));
    assert!(merged.closed.lock().unwrap().is_empty() && merged.proposed.lock().unwrap().is_empty());

    let case = Case::hardening();
    case.settle(Reason::Researching, "Collecting evidence and remediation options");
    let (status, forge) = case.reconcile(&analysed()).await;
    assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::NotInRepository), Some("The target was not found in the repository")));
    assert!(forge.closed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_correction_of_an_own_change_needs_no_analyst() {
    let changes = vec![change("runAsNonRoot", "true")];
    for (ended, build, corrected) in [(Reason::Deferred, "b1", true), (Reason::Inconclusive, "b1", false), (Reason::Inconclusive, "b2", true)] {
        let mut case = Case::hardening();
        case.build = Some(build.into());
        let correction = RemediationOption { id: "harden:writable-tmp".into(), action: ActionKind::Hardening, changes: changes.clone(), corrects: vec![5101], rank: 5, ..RemediationOption::default() };
        case.researched(completed(false, vec![correction, case.option()], EVIDENCE));
        case.settle(ended, "The last round ended");
        case.change_status(|status| (status.phase, status.reason, status.build) = (Some(Phase::Deciding), Some(Reason::Researching), Some("b1".into())));
        let ((status, _), logs) = captured(case.reconcile(&analysed())).await;
        if !corrected {
            assert_eq!(status.reason, Some(Reason::Analyzing), "{ended:?} {build}: {:?}", status.message);
            assert!(named(&logs, "remediation.decision").is_empty());
            continue;
        }
        let decided = status.decision.unwrap_or_default();
        assert_eq!((status.reason, decided.option.as_str(), decided.analyst), (Some(Reason::Testing), "harden:writable-tmp", None), "{ended:?} {build}: {:?}", status.message);
        assert_eq!(case.proposal().spec.changes, changes);
        assert_eq!(named(&logs, "remediation.decision")[0]["fields"]["detail"], "It corrects PR #5101");
    }
}

#[tokio::test]
async fn a_dry_run_the_policy_forced_is_proposed_again_once_the_policy_allows_it() {
    let case = Case::hardening();
    case.settle(Reason::DryRun, "Would open: Set the security context of shop");
    case.propose(false, 2, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
    let allowed = policy(false, |_| {});
    let (status, forge) = case.reconcile(&allowed).await;
    assert_eq!(status.reason, Some(Reason::Testing));
    assert!(case.touched("proposals").iter().any(|request| request.starts_with("DELETE ")), "{:?}", case.cluster.requests());
    let proposal = case.proposal();
    assert!(!proposal.spec.dry_run);
    assert_eq!(proposal.metadata.generation, Some(1));
    assert!(proposal.status.is_none());
    assert!(forge.proposed.lock().unwrap().is_empty());
    let writes = case.cluster.writes();
    let (again, _) = case.reconcile(&allowed).await;
    assert_eq!(again, status);
    assert_eq!(case.cluster.writes(), writes);
}

#[tokio::test]
async fn replays_after_a_policy_change_are_logged_apart_from_decisions() {
    let case = Case::hardening();
    case.settle(Reason::Analyzing, "Weighing 1 options");
    let dry_run = policy(true, |_| {});
    let (ctx, _root) = case.connect(&dry_run, Arc::new(Repository::default())).await;
    let counted = || ctx.metrics.decisions.get_or_create(&DecisionLabels { action: "Hardening".into(), risk: "Medium".into(), decided_by: "analyst".into() }).get();

    let ((), decided) = captured(case.step(&ctx)).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::Testing));
    assert_eq!(named(&decided, "remediation.decision").len(), 1);
    assert!(named(&decided, "remediation.replayed").is_empty());
    assert_eq!(counted(), 1);

    case.report(ProposalStatus { observed_generation: case.proposal().metadata.generation, phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
    case.step(&ctx).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::DryRun));

    case.cluster.put(&policy(false, |_| {}));
    let ((), replayed) = captured(case.step(&ctx)).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::Testing));
    assert!(named(&replayed, "remediation.decision").is_empty());
    let replays = named(&replayed, "remediation.replayed");
    assert_eq!(replays.len(), 1);
    let fields = &replays[0]["fields"];
    assert_eq!((fields["from"].as_str(), fields["to"].as_str(), fields["mode"].as_str()), (Some("DryRun"), Some("Testing"), Some("Propose")));
    assert_eq!((fields["decided_by"].as_str(), fields["option"].as_str()), (Some("analyst"), Some(HARDENING)));
    assert_eq!(fields["note"], "Policy now allows Hardening pull requests");
    assert_eq!(counted(), 1);
    assert!(case.touched("analyses").iter().all(|request| request.starts_with("GET ")), "{:?}", case.cluster.requests());
}

#[tokio::test]
async fn a_policy_change_without_its_stored_decision_checks_the_target_again() {
    let case = Case::hardening();
    case.settle(Reason::DryRun, "Would open: Set the security context of shop");
    case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
    case.cluster.remove::<Analysis>(&case.name);
    let ((status, _), logs) = captured(case.reconcile(&policy(false, |_| {}))).await;
    assert_eq!((status.phase, status.reason), (Some(Phase::Deciding), Some(Reason::Researching)));
    let requested = named(&logs, "research.requested");
    assert_eq!((requested.len(), &requested[0]["fields"]["reason"]), (1, &json!("policy-changed")));
    assert!(case.touched("proposals").iter().all(|request| request.starts_with("GET ")), "{:?}", case.cluster.requests());

    let unchanged = Case::hardening();
    unchanged.settle(Reason::DryRun, "Would open: Set the security context of shop");
    unchanged.cluster.remove::<Analysis>(&unchanged.name);
    let (same, _) = unchanged.reconcile(&policy(true, |_| {})).await;
    assert_eq!(same.reason, Some(Reason::DryRun));
    assert!(unchanged.touched("researches").is_empty(), "{:?}", unchanged.cluster.requests());
}

#[tokio::test]
async fn a_failed_or_untested_trial_moves_the_open_pull_request_to_the_next_candidate() {
    use crate::api::{Candidate, TrialPhase, TrialResult};
    for (phase, problem) in [(TrialPhase::Failed, "failed its trial in the cluster"), (TrialPhase::Untested, "could not be tested in the cluster")] {
        let case = Case::hardening();
        case.settle(Reason::Open, "PR #7 waits for checks");
        let failed = TrialResult {
            candidate: "strict".into(),
            workload: "Deployment store/shop".into(),
            trial: "shop-0123456789".into(),
            phase,
            reason: Some("the candidate never became ready while the current version became ready after 9 s".into()),
            ..TrialResult::default()
        };
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Open, pull_request: Some(opened()), candidate: Some("strict".into()), trials: vec![failed], ..ProposalStatus::default() });
        let mut proposal = case.proposal();
        proposal.spec.candidate = "strict".into();
        proposal.spec.fallbacks = ["keep-startup-caps", "minimal"].map(|name| Candidate { name: name.into(), changes: proposal.spec.changes.clone(), ..Candidate::default() }).to_vec();
        case.cluster.put(&proposal);

        let (status, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.reason, Some(Reason::Open));
        assert_eq!(status.message.as_deref(), Some(format!("PR #7: candidate strict {problem}, trying keep-startup-caps").as_str()));
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
        let switched = case.proposal();
        assert_eq!(switched.metadata.generation, Some(3));
        assert_eq!(switched.spec.candidate, "keep-startup-caps");
        assert_eq!(switched.spec.fallbacks.iter().map(|candidate| candidate.name.as_str()).collect::<Vec<_>>(), ["minimal"]);
        assert_eq!(switched.spec.failed_candidates, ["strict"]);
        assert_eq!(switched.spec.branch, proposal.spec.branch);
    }
}

#[tokio::test]
async fn a_proposal_whose_candidates_fail_or_prove_nothing_opens_no_pull_request() {
    let failed = "No candidate passed its trial in the cluster (strict: Deployment store/shop: the candidate never became ready)";
    let unproven = "Candidate strict could not be tried in the cluster: Deployment store/shop: the current version never became ready in a trial pod";
    let kept = format!("PR #7 keeps the previous change: {failed}");
    let cases = [
        (ProposalPhase::TrialFailed, None, failed.to_string(), Reason::TrialFailed, format!("No pull request: {failed}"), vec![HARDENING.to_string()]),
        (ProposalPhase::Inconclusive, None, unproven.to_string(), Reason::Inconclusive, format!("No pull request: {unproven}"), Vec::new()),
        (ProposalPhase::Repeated, None, REPEATED.to_string(), Reason::Repeated, format!("No pull request: {REPEATED}"), Vec::new()),
        (ProposalPhase::TrialFailed, Some(opened()), failed.to_string(), Reason::Open, kept, Vec::new()),
    ];
    for (phase, pull, reason, settled, message, rejected) in cases {
        let case = Case::hardening();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        let earlier_change = pull.is_some();
        case.propose(false, 2, ProposalStatus { phase, message: Some(reason), pull_request: pull, earlier_change, ..ProposalStatus::default() });
        let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.reason, Some(settled));
        assert_eq!(status.message.as_deref(), Some(message.as_str()));
        assert!(status.rejections.is_empty(), "{:?}", status.rejections);
        assert_eq!(status.rejected, rejected);
        assert!(forge.proposed.lock().unwrap().is_empty());
        assert!(forge.closed.lock().unwrap().is_empty());
        if rejected.is_empty() {
            let (again, _) = case.reconcile(&policy(false, |_| {})).await;
            assert_eq!(again, status);
        }
    }
}

const REPEATED: &str = "The change repeats all of PR #5, which was closed without merging";
const UNHARDENED: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            securityContext:\n              capabilities:\n                add:\n                  - NET_BIND_SERVICE\n";
const HARDENED: [(&str, &str); 2] = [("allowPrivilegeEscalation", "false"), ("capabilities.drop", "ALL")];

const BUMP: &str = "bump:1.1.0";

fn unmerged(number: u64) -> BTreeMap<u64, Closed> {
    let after = format!("{UNHARDENED}                drop:\n                - ALL\n              allowPrivilegeEscalation: false\n");
    let file = MergedFile { path: SHOP.into(), before: Some(UNHARDENED.into()), after: Some(after) };
    [(number, Closed { declined: true, files: vec![file] })].into()
}

fn closed_with(number: u64, settings: &[(&str, &str)]) -> Rejection {
    let set = |(field, value): &(&str, &str)| {
        let ValueChange { file, document, key, .. } = change(field, value);
        RejectedChange { file, document, key, values: vec![value.to_string()], removed: Vec::new() }
    };
    Rejection { pull_request: number, changes: settings.iter().map(set).collect() }
}

fn hardening(changes: Vec<ValueChange>) -> Case {
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.decision.changes = changes;
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    case.propose(false, 2, ProposalStatus { observed_generation: Some(1), ..ProposalStatus::default() });
    case
}

fn closed_elsewhere(case: &Case, rejections: Vec<Rejection>) {
    let release = crate::api::ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("store".into()), name: "shop".into() };
    let target = Target::release(release);
    let name = target.slug();
    let mut other = Remediation::new(&name, RemediationSpec { target, findings: Some(Vec::new()), suspend: false });
    other.metadata = meta(&name, 1);
    other.status = Some(RemediationStatus { reason: Some(Reason::Rejected), rejected: vec![HARDENING.into()], rejections, ..RemediationStatus::default() });
    case.cluster.put(&other);
}

#[tokio::test]
async fn a_closed_change_does_not_return_under_another_option() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.open_pull(None);
    let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
    case.evaluate(&allowed, forge.clone()).await;
    let closed = case.reconcile_on(&allowed, forge.clone()).await;
    assert_eq!((closed.reason, closed.message.clone()), (Some(Reason::Rejected), Some(format!("PR #7 was closed, option {HARDENING} will not be proposed again"))));
    assert_eq!(closed.rejected, [HARDENING]);
    assert_eq!(closed.rejections, [closed_with(7, &HARDENED)]);

    let review = RemediationOption { id: "harden-review:C-0016+C-0013+C-0017".into(), ..case.option() };
    let changes = vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false"), change("privileged", "false"), change("seccompProfile.type", "RuntimeDefault")];
    let decision = Decision { option: review.id.clone(), changes, ..case.decision.clone() };
    assert_eq!(case.plan(&allowed, &forge, vec![review], decision).await.reason, Some(Reason::Testing));
    assert!(!case.proposal().spec.fallbacks.is_empty());

    case.evaluate(&allowed, forge.clone()).await;
    let refused = case.proposal().status.unwrap_or_default();
    let reason = REPEATED.replace("#5", "#7");
    assert_eq!((refused.phase, refused.message.as_deref()), (ProposalPhase::Repeated, Some(reason.as_str())));
    assert!(!refused.gate.is_empty() && refused.gate.iter().all(|check| check.passed), "{:?}", refused.gate);
    let settled = case.reconcile_on(&allowed, forge.clone()).await;
    let last = settled.history.last().cloned().unwrap_or_default();
    assert_eq!((last.phase.as_str(), last.reason.as_str(), last.message), ("Waiting", "Repeated", format!("No pull request: {reason}")));
    assert_eq!((settled.reason, &settled.rejected, &settled.rejections), (Some(Reason::Repeated), &closed.rejected, &closed.rejections));
    assert_eq!(case.reconcile_on(&allowed, forge.clone()).await, settled);
    assert!(forge.proposed.lock().unwrap().is_empty());
    assert_eq!(*forge.reads.lock().unwrap(), [(format!("remediation/{}", case.name), 7)]);
    assert!(case.touched("trials").is_empty(), "{:?}", case.cluster.requests());
}

#[tokio::test]
async fn closing_a_pull_request_rejects_its_change_and_not_the_dry_run_planned_since() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.open_pull(None);
    case.change_status(|status| status.decision = Some(DecisionSummary { action: ActionKind::ImageBump, option: BUMP.into(), ..DecisionSummary::default() }));
    let mut turned = case.proposal();
    turned.metadata.generation = Some(2);
    turned.spec = ProposalSpec { action: ActionKind::ImageBump, title: "Update shop to 1.1.0".into(), changes: Vec::new(), dry_run: true, ..turned.spec };
    case.cluster.put(&turned);
    let open = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    case.evaluate(&allowed, open.clone()).await;
    let stuck = case.reconcile_on(&allowed, open).await;
    assert_eq!((stuck.reason, stuck.message.as_deref()), (Some(Reason::Open), Some("PR #7 waits for checks")));

    let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
    case.evaluate(&allowed, forge.clone()).await;
    let closed = case.reconcile_on(&allowed, forge.clone()).await;
    assert_eq!((closed.reason, closed.message.as_deref()), (Some(Reason::Rejected), Some("PR #7 was closed, its change will not be proposed again")));
    assert!(closed.rejected.is_empty(), "{:?}", closed.rejected);
    assert_eq!(closed.rejections, [closed_with(7, &HARDENED)]);
    assert_eq!(case.reconcile_on(&allowed, forge.clone()).await, closed);

    case.change_status(|status| status.next_evaluation = None);
    let decision = Decision { changes: vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false")], ..case.decision.clone() };
    assert_eq!(case.plan(&allowed, &forge, vec![case.option()], decision).await.reason, Some(Reason::Testing));
    case.evaluate(&allowed, forge.clone()).await;
    let refused = case.proposal().status.unwrap_or_default();
    assert_eq!((refused.phase, refused.message), (ProposalPhase::Repeated, Some(REPEATED.replace("#5", "#7"))));
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pull_request_the_operator_closed_is_not_a_rejection() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.settle(Reason::NoFix, "No remediation option is available yet");
    case.change_status(|status| status.next_evaluation = None);
    let (option, decision) = (case.option(), Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..case.decision.clone() });
    let open = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    case.plan(&allowed, &open, vec![option.clone()], decision.clone()).await;
    case.evaluate(&allowed, open.clone()).await;
    assert_eq!(case.reconcile_on(&allowed, open.clone()).await.reason, Some(Reason::Open));

    let withdrawn = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: [(7, Closed::default())].into(), ..Repository::default() });
    case.evaluate(&allowed, withdrawn.clone()).await;
    let settled = case.reconcile_on(&allowed, withdrawn.clone()).await;
    assert_eq!((settled.reason, settled.message.as_deref()), (Some(Reason::Withdrawn), Some("No pull request: PR #7 was closed, but not by a person")));
    assert!(settled.rejected.is_empty() && settled.rejections.is_empty(), "{settled:?}");
    assert_eq!(case.reconcile_on(&allowed, withdrawn.clone()).await, settled);

    case.change_status(|status| status.next_evaluation = None);
    assert_eq!(case.plan(&allowed, &withdrawn, vec![option], decision).await.reason, Some(Reason::Testing));
    assert!(case.proposal().status.is_none());
    case.evaluate(&allowed, open.clone()).await;
    assert_eq!(case.reconcile_on(&allowed, open.clone()).await.reason, Some(Reason::Open));
    assert_eq!(open.proposed.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_change_closed_in_one_remediation_is_not_proposed_by_another() {
    let allowed = policy(false, |_| {});
    let passed = TrialResult { candidate: "change".into(), workload: "Deployment store/shop".into(), trial: "store-shop-0123456789".into(), phase: TrialPhase::Passed, ..TrialResult::default() };
    for tried in [false, true] {
        let case = hardening(vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")]);
        if tried {
            let sources = Some(allowed.spec.sources.fingerprint());
            case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Trialing, trials: vec![passed.clone()], sources, ..ProposalStatus::default() });
        }
        closed_elsewhere(&case, vec![closed_with(5, &HARDENED)]);
        let forge = Arc::new(Repository { files: case.files.clone(), unmerged: unmerged(5), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let refused = case.proposal().status.unwrap_or_default();
        assert_eq!((refused.phase, refused.message.as_deref()), (ProposalPhase::Repeated, Some(REPEATED)));
        assert!(forge.reads.lock().unwrap().is_empty());
        let status = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((status.reason, status.message), (Some(Reason::Repeated), Some(format!("No pull request: {REPEATED}"))));
        assert_eq!((status.rejected, status.rejections), (Vec::new(), Vec::new()));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_part_of_a_closed_change_or_another_value_may_be_proposed() {
    let proposals = [
        (vec![change("allowPrivilegeEscalation", "false")], vec!["allowPrivilegeEscalation: false"]),
        (vec![change("allowPrivilegeEscalation", "false"), change("capabilities.drop[+]", "NET_RAW")], vec!["allowPrivilegeEscalation: false", "NET_RAW"]),
        (vec![change("capabilities.drop", "[ALL]"), change("privileged", "false")], vec!["- ALL", "privileged: false"]),
    ];
    for (changes, expected) in proposals {
        let case = hardening(changes);
        closed_elsewhere(&case, vec![closed_with(5, &HARDENED)]);
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.evaluate(&policy(false, |_| {}), forge.clone()).await;
        let opened = case.proposal().status.unwrap_or_default();
        assert_eq!(opened.phase, ProposalPhase::Draft, "{:?}", opened.message);
        let drafts = forge.proposed.lock().unwrap().clone();
        let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
        assert!(drafts.len() == 1 && expected.iter().all(|text| release.contains(text)), "{release}");
    }
}

#[tokio::test]
async fn a_pull_request_a_person_closes_while_its_check_finds_nothing_left_is_rejected() {
    let allowed = analysed();
    let cases = [
        (true, false, Reason::Clean, "No serious findings remain"),
        (false, false, Reason::NoFix, "No remediation option is available yet"),
        (true, true, Reason::Clean, "No serious findings remain"),
    ];
    for (clean, earlier_change, phase, left) in cases {
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        case.report(ProposalStatus { earlier_change, ..case.proposal().status.unwrap_or_default() });
        let planned = case.remediation().status.and_then(|status| status.decision);
        assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Researching));
        case.change_status(|status| status.decision = planned);
        case.researched(completed(clean, Vec::new(), EVIDENCE));
        let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
        let status = case.reconcile_on(&allowed, forge.clone()).await;
        let (what, rejected) = if earlier_change { ("its change".to_string(), Vec::new()) } else { (format!("option {HARDENING}"), vec![HARDENING.to_string()]) };
        assert_eq!((status.reason, status.message), (Some(phase), Some(format!("PR #7 was closed, {what} will not be proposed again; {left}"))));
        assert_eq!((status.rejected, status.rejections), (rejected, vec![closed_with(7, &HARDENED)]));
        assert!(!status.refreshing && forge.closed.lock().unwrap().is_empty());
        assert!(case.touched("verifications").iter().any(|request| request.starts_with("DELETE ")), "{:?}", case.cluster.requests());
    }
}

#[tokio::test]
async fn a_patched_image_says_that_it_stays_while_the_repository_holds_it() {
    const STAYS: &str = "; the patched build stays until the upstream image has the same fixes";
    let mut allowed = analysed();
    allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
    let wait = RemediationOption { id: "wait".into(), action: ActionKind::Wait, rank: u32::MAX, ..RemediationOption::default() };
    let passed_over = RemediationOption { notes: vec!["Keep the version".into(), "1.2.0 closes 1 serious finding and brings 1 new one".into()], ..wait.clone() };
    let ends = [
        (true, Vec::new(), Reason::Clean, "No serious findings remain"),
        (false, vec![wait], Reason::NoFix, "Waiting for an upstream fix"),
        (false, vec![passed_over], Reason::NoFix, "Waiting for a better version: 1.2.0 closes 1 serious finding and brings 1 new one"),
    ];
    let (publisher, patched) = (IMAGE.to_string(), format!("{PATCHED}/{IMAGE}"));
    let cases = [(vec![&publisher], &publisher, ""), (vec![&patched], &patched, STAYS), (vec![&publisher, &patched], &patched, STAYS), (vec![&publisher, &patched], &publisher, "")];
    for (clean, options, reason, message) in ends {
        for (scanned, held, rest) in &cases {
            let mut case = Case::patched();
            case.files.values_mut().for_each(|text| *text = format!("image: {held}:1.0.0@{NEW}\n"));
            case.observe(|findings| {
                let found = |name: &&String| Finding { image: Some(ImageTarget { name: name.to_string(), tag: None, digest: Some(NEW.into()) }), ..findings[0].clone() };
                *findings = scanned.iter().map(found).collect();
            });
            assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Researching));
            case.researched(completed(clean, options.clone(), EVIDENCE));
            let (settled, _) = case.reconcile(&allowed).await;
            assert_eq!((settled.reason, settled.message), (Some(reason), Some(format!("{message}{rest}"))));
        }
    }
}

#[tokio::test]
async fn an_open_pull_request_does_not_take_over_a_closed_change() {
    let allowed = policy(false, |_| {});
    let kept = format!("PR #7 keeps the previous change: {REPEATED}");
    let retired = format!("{REPEATED}; PR #7 with a candidate that failed its trial was closed");
    let cases = [(Vec::new(), REPEATED.to_string(), Reason::Open, kept, 0), (vec!["strict".to_string()], retired.clone(), Reason::Repeated, format!("No pull request: {retired}"), 1)];
    for (failed, message, phase, note, closed) in cases {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
        let forge = superseded(&case, followed(ProposalPhase::Draft, false));
        let mut proposal = case.proposal();
        proposal.spec.failed_candidates = failed;
        case.cluster.put(&proposal);
        closed_elsewhere(&case, vec![closed_with(5, &HARDENED)]);
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.message), (ProposalPhase::Repeated, Some(message)));
        assert_eq!(status.pull_request.is_some(), closed == 0);
        let settled = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((settled.reason, settled.message), (Some(phase), Some(note)));
        assert!(forge.proposed.lock().unwrap().is_empty());
        assert_eq!(forge.closed.lock().unwrap().len(), closed);
    }
}

#[tokio::test]
async fn a_pull_request_merged_just_before_the_operator_closes_it_is_verified() {
    let allowed = policy(false, |_| {});
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
    superseded(&case, followed(ProposalPhase::Draft, false));
    let mut proposal = case.proposal();
    proposal.spec.failed_candidates = vec!["strict".into()];
    case.cluster.put(&proposal);
    closed_elsewhere(&case, vec![closed_with(5, &HARDENED)]);
    let states = Mutex::new(vec![PullState::Open]);
    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), states, state: Some(PullState::Merged), ..Repository::default() });
    case.evaluate(&allowed, forge.clone()).await;
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Merged, true), "{:?}", status.message);
    assert!(forge.states.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
    assert_eq!(case.reconcile_on(&allowed, forge).await.reason, Some(Reason::Verifying));
}

#[tokio::test]
async fn a_merge_just_before_closing_is_not_taken_for_a_plan_the_pull_request_never_had() {
    let allowed = policy(false, |_| {});
    let applied = SHOP_RELEASE.replace("runAsNonRoot: true\n", "runAsNonRoot: true\n              allowPrivilegeEscalation: false\n");
    let cases = [(3, followed(ProposalPhase::Draft, false), true), (2, followed(ProposalPhase::Pending, true), true), (2, followed(ProposalPhase::Pending, false), false)];
    for (generation, status, earlier) in cases {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), applied.clone())].into();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        case.propose(false, generation, status);
        let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let ended = case.proposal().status.unwrap_or_default();
        assert_eq!((ended.phase, ended.earlier_change), (ProposalPhase::Merged, earlier), "{:?}", ended.message);
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Verifying));
        case.cluster.put(&verified(&case, VerificationPhase::Failed, "the outcome"));
        let judged = case.reconcile_on(&allowed, forge).await;
        assert_eq!((judged.reason, judged.rejected.is_empty()), (Some(Reason::Reverting), earlier), "{:?}", judged.rejected);
    }
}

#[tokio::test]
async fn a_pull_request_a_person_closes_just_before_the_operator_is_remembered() {
    let allowed = policy(false, |_| {});
    let retired = format!("{REPEATED}; PR #7 with a candidate that failed its trial was closed");
    let cases = [
        (unmerged(7), ProposalPhase::Closed, "PR #7 was closed without merging".to_string(), Reason::Starting, vec![closed_with(7, &HARDENED)]),
        ([(7, Closed::default())].into(), ProposalPhase::Repeated, retired, Reason::Repeated, Vec::new()),
    ];
    for (unmerged, phase, message, settled, rejections) in cases {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
        superseded(&case, followed(ProposalPhase::Draft, false));
        let mut proposal = case.proposal();
        proposal.spec.failed_candidates = vec!["strict".into()];
        case.cluster.put(&proposal);
        closed_elsewhere(&case, vec![closed_with(5, &HARDENED)]);
        let states = Mutex::new(vec![PullState::Open]);
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), states, state: Some(PullState::Closed), unmerged, ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let ended = case.proposal().status.unwrap_or_default();
        assert_eq!((ended.phase, ended.message), (phase, Some(message)));
        let after = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((after.reason, after.rejections), (Some(settled), rejections), "{:?}", after.message);
        assert!(after.rejected.is_empty() && forge.closed.lock().unwrap().is_empty(), "{:?}", after.rejected);
    }
}

#[tokio::test]
async fn a_pull_request_that_could_not_be_closed_keeps_the_plan_it_carries() {
    for (generation, earlier) in [(2, false), (3, true)] {
        let case = seccomp_only();
        case.settle(Reason::Open, "PR #7 waits for checks");
        case.propose(false, generation, ProposalStatus { candidate: Some("change".into()), ..followed(ProposalPhase::Draft, false) });
        let nodes = nodes_apply_seccomp(policy(false, |_| {}));
        let offline = Arc::new(Repository { files: case.files.clone(), unclosable: true, ..Repository::default() });
        case.evaluate(&nodes, offline).await;
        let waiting = case.proposal().status.unwrap_or_default();
        let message = format!("Retrying in 5 minutes: PR #7 could not be closed: the forge answered 502; {}", rejections::UNNEEDED);
        assert_eq!((waiting.phase, waiting.message), (ProposalPhase::Pending, Some(message)));
        assert_eq!((waiting.earlier_change, waiting.pull_request.map(|pull| pull.number)), (earlier, Some(7)));

        case.evaluate(&nodes, Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() })).await;
        let ended = case.proposal().status.unwrap_or_default();
        let carried = (!earlier).then(|| "change".to_string());
        assert_eq!((ended.phase, ended.earlier_change, ended.candidate), (ProposalPhase::Merged, earlier, carried), "{:?}", ended.message);
    }
}

const DEPLOYMENT: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop, namespace: store}\nspec:\n  selector: {matchLabels: {app: shop}}\n  template:\n    metadata: {labels: {app: shop}}\n    spec:\n      containers:\n        - name: app\n          image: shop:1\n          securityContext:\n            runAsNonRoot: true\n";

fn printed_as_written() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let scratch = tempfile::tempdir().unwrap();
    let kustomize = scratch.path().join("kustomize");
    std::fs::write(&kustomize, "#!/bin/sh\ncat \"$3/deployment.yaml\"\n").unwrap();
    std::fs::set_permissions(&kustomize, std::fs::Permissions::from_mode(0o755)).unwrap();
    (scratch, kustomize)
}

struct Trying {
    case: Case,
    allowed: RemediationPolicy,
    forge: Arc<Repository>,
    _scratch: tempfile::TempDir,
}

impl Trying {
    fn new(candidates: &[(&str, &[(&str, &str)])]) -> Trying {
        let app = SHOP.trim_end_matches("/helmrelease.yaml");
        let file = format!("{app}/deployment.yaml");
        let (scratch, kustomize) = printed_as_written();
        let mut allowed = policy(false, |_| {});
        allowed.spec.trial.enabled = true;
        let mut case = Case::hardening();
        case.kustomize = kustomize;
        case.files = [(file.clone(), DEPLOYMENT.to_string()), (format!("{app}/kustomization.yaml"), "resources:\n  - deployment.yaml\n".to_string())].into();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        case.propose(false, 2, ProposalStatus::default());
        let set = |(field, value): &(&str, &str)| {
            let key = format!("spec.template.spec.containers[name=app].securityContext.{field}");
            ValueChange { file: file.clone(), document: None, key, value: value.to_string(), reason: "a finding".into() }
        };
        let mut proposal = case.proposal();
        let mut planned = candidates.iter().map(|(name, settings)| Candidate { name: name.to_string(), changes: settings.iter().map(set).collect(), ..Candidate::default() });
        let first = planned.next().unwrap();
        (proposal.spec.candidate, proposal.spec.changes, proposal.spec.fallbacks) = (first.name, first.changes, planned.collect());
        case.cluster.put(&proposal);
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        Trying { case, allowed, forge, _scratch: scratch }
    }

    async fn step(&self) -> ProposalStatus {
        self.case.evaluate(&self.allowed, self.forge.clone()).await;
        self.case.proposal().status.unwrap_or_default()
    }

    async fn end(&self, name: &str, status: TrialStatus) -> ProposalStatus {
        let trial: Trial = self.case.cluster.get(name);
        self.case.cluster.put(&Trial { status: Some(TrialStatus { untested: Some(Vec::new()), start_only: Some(Vec::new()), ..status }), ..trial });
        self.step().await
    }

    fn running(&self, status: &ProposalStatus) -> (String, String, Value) {
        assert_eq!(status.phase, ProposalPhase::Trialing, "{:?}", status.message);
        let [record] = &status.trials[..] else { panic!("{:?}", status.trials) };
        let trial: Trial = self.case.cluster.get(&record.trial);
        (record.candidate.clone(), record.trial.clone(), trial.spec.candidate_pod)
    }
}

fn wrote(paths: &[&str]) -> TrialStatus {
    let directories = paths.iter().map(|path| WritableDirectory { container: "app".into(), path: path.to_string() }).collect();
    TrialStatus { phase: TrialPhase::Failed, reason: Some("with a read-only root the app needs an empty volume".into()), directories, ..TrialStatus::default() }
}

fn mounted(pod: &Value) -> Vec<&str> {
    pod["containers"][0]["volumeMounts"].as_array().into_iter().flatten().filter_map(|mount| mount["mountPath"].as_str()).collect()
}

const READ_ONLY: (&str, &str) = ("readOnlyRootFilesystem", "true");
const NO_ESCALATION: (&str, &str) = ("allowPrivilegeEscalation", "false");

const DROP_ALL: (&str, &str) = ("capabilities.drop", "[ALL]");

#[tokio::test]
async fn a_hardened_pod_that_no_render_shows_opens_no_pull_request() {
    let app = SHOP.trim_end_matches("/helmrelease.yaml");
    for (left_out, dry_run) in [(false, false), (true, false), (false, true)] {
        let mut trying = Trying::new(&[("strict", &[READ_ONLY, NO_ESCALATION]), ("keep-writable-root", &[NO_ESCALATION])]);
        trying.case.files.remove(&format!("{app}/kustomization.yaml"));
        if left_out {
            let parent = app.trim_end_matches("/app");
            trying.case.files.insert(format!("{parent}/kustomization.yaml"), "resources:\n  - deployment.yaml\n".into());
            trying.case.files.insert(format!("{parent}/deployment.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other}\n".into());
        }
        let mut proposal = trying.case.proposal();
        proposal.spec.dry_run = dry_run;
        trying.case.cluster.put(&proposal);
        trying.forge = Arc::new(Repository { files: trying.case.files.clone(), ..Repository::default() });
        let status = trying.step().await;
        assert_eq!((status.phase, status.trials.len()), (ProposalPhase::Inconclusive, 0), "{:?}", status.message);
        assert!(status.message.unwrap().contains("no render of the repository shows this change in a pod") && trying.forge.proposed.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn without_trials_a_root_stays_writable() {
    let mut trying = Trying::new(&[("strict", &[READ_ONLY, NO_ESCALATION]), ("keep-writable-root", &[NO_ESCALATION])]);
    trying.allowed.spec.trial.enabled = false;
    let status = trying.step().await;
    assert_eq!((status.phase, status.candidate.as_deref()), (ProposalPhase::Draft, Some("keep-writable-root")), "{:?}", status.message);
}

#[tokio::test]
async fn an_update_that_brings_a_read_only_root_gets_no_volumes() {
    for enabled in [true, false] {
        let mut trying = Trying::new(&[("strict", &[READ_ONLY])]);
        trying.allowed.spec.actions.chart_bump = Mode::Propose;
        trying.allowed.spec.trial.enabled = enabled;
        let mut proposal = trying.case.proposal();
        let (file, find) = (proposal.spec.changes[0].file.clone(), "            runAsNonRoot: true".to_string());
        (proposal.spec.action, proposal.spec.candidate, proposal.spec.changes) = (ActionKind::ChartBump, String::new(), Vec::new());
        proposal.spec.replacements = vec![Replacement { file, replace: format!("{find}\n            readOnlyRootFilesystem: true"), find, count: 1 }];
        trying.case.cluster.put(&proposal);
        let mut status = trying.step().await;
        if enabled {
            let (_, name, pod) = trying.running(&status);
            let trial: Trial = trying.case.cluster.get(&name);
            assert!(mounted(&pod).is_empty() && !trial.spec.prove_root);
            status = trying.end(&name, TrialStatus { phase: TrialPhase::Passed, ..TrialStatus::default() }).await;
        }
        assert_eq!(status.phase, ProposalPhase::Draft, "{:?}", status.message);
        assert!(!trying.forge.proposed.lock().unwrap()[0].files.values().flatten().any(|text| text.contains("emptyDir")));
    }
}

#[tokio::test]
async fn a_closed_read_only_root_leaves_only_the_rungs_that_share_nothing_with_it() {
    let trying = || Trying::new(&[("strict", &[READ_ONLY, NO_ESCALATION, DROP_ALL]), ("keep-writable-root", &[NO_ESCALATION, DROP_ALL])]);
    let file = trying().case.proposal().spec.changes[0].file.clone();
    let made = |key: &str, value: &str| RejectedChange { file: file.clone(), document: Some("Deployment/shop".into()), key: format!("spec.template.spec.{key}"), values: vec![value.into()], removed: Vec::new() };
    let root = vec![made("containers[name=app].securityContext.readOnlyRootFilesystem", "true"), made("volumes[name=tmp].name", "tmp"), made("volumes[name=tmp].emptyDir", "{}")];
    let both = [root.clone(), vec![made("containers[name=app].securityContext.allowPrivilegeEscalation", "false")]].concat();
    for (changes, phase, message) in [(root, ProposalPhase::Trialing, "Trying candidate keep-writable-root in the cluster next to the current version"), (both, ProposalPhase::Repeated, REPEATED)] {
        let trying = trying();
        closed_elsewhere(&trying.case, vec![Rejection { pull_request: 5, changes }]);
        let status = trying.step().await;
        assert_eq!((status.phase, status.message.as_deref()), (phase, Some(message)));
        assert!(!status.gate.is_empty());
    }
}

#[tokio::test]
async fn an_open_read_only_root_that_was_never_looked_at_is_tried_again_and_withdrawn_when_it_breaks() {
    let mut trying = Trying::new(&[("strict", &[READ_ONLY])]);
    trying.case.settle(Reason::Open, "PR #7 waits for checks");
    let earlier = TrialResult { candidate: "strict".into(), workload: "Deployment store/shop".into(), trial: "store-shop-0123456789".into(), phase: TrialPhase::Passed, untested: Some(Vec::new()), start_only: Some(Vec::new()), ..TrialResult::default() };
    let mut proposal = trying.case.proposal();
    proposal.status = Some(ProposalStatus { candidate: Some("strict".into()), trials: vec![earlier], ..followed(ProposalPhase::Draft, false) });
    trying.case.cluster.put(&proposal);
    trying.forge = Arc::new(Repository { files: trying.case.files.clone(), own: Some(opened()), state: Some(PullState::Open), unmerged: unmerged(7), ..Repository::default() });
    let status = trying.step().await;
    let running: Vec<&TrialResult> = status.trials.iter().filter(|record| !record.phase.settled()).collect();
    let [running] = &running[..] else { panic!("{:?}", status.trials) };
    let name = running.trial.clone();
    let mut status = trying.end(&name, wrote(&["/tmp"])).await;
    for _ in 0..2 {
        if status.pull_request.is_some() {
            status = trying.step().await;
        }
    }
    assert_eq!((status.phase, status.pull_request), (ProposalPhase::Inconclusive, None), "{:?}", status.message);
    assert_eq!(trying.forge.closed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_trial_that_names_missing_directories_is_repeated_with_empty_volumes_there() {
    let trying = Trying::new(&[("strict", &[READ_ONLY, NO_ESCALATION]), ("keep-writable-root", &[NO_ESCALATION])]);
    let (candidate, first, pod) = trying.running(&trying.step().await);
    assert_eq!((candidate.as_str(), mounted(&pod)), ("strict", vec!["/tmp"]));
    let (candidate, second, pod) = trying.running(&trying.end(&first, wrote(&["/app/config"])).await);
    assert_eq!((candidate.as_str(), mounted(&pod)), ("strict", vec!["/app/config", "/tmp"]));
    assert_ne!(first, second);
    let open = trying.end(&second, TrialStatus { phase: TrialPhase::Passed, ..TrialStatus::default() }).await;
    assert_eq!((open.phase, open.candidate.as_deref()), (ProposalPhase::Draft, Some("strict")), "{:?}", open.message);
    assert_eq!(open.trials.iter().map(|record| (record.trial.as_str(), record.phase)).collect::<Vec<_>>(), [(second.as_str(), TrialPhase::Passed)]);
    let drafts = trying.forge.proposed.lock().unwrap().clone();
    let [draft] = &drafts[..] else { panic!("{} drafts", drafts.len()) };
    let written = draft.files.values().flatten().next().unwrap();
    let document: Value = serde_saphyr::from_str(written).unwrap();
    assert_eq!(mounted(&document["spec"]["template"]["spec"]), ["/app/config", "/tmp"], "{written}");
    assert!(draft.body.ends_with("- Mount empty volumes on `/app/config` and `/tmp`, because the root filesystem is read-only now\n"), "{}", draft.body);
    let delivered = proposal::delivered(&trying.case.proposal(), &trying.allowed.spec).unwrap();
    assert_eq!(delivered.changes.iter().filter(|change| change.key.ends_with("[+]")).count(), 4, "{:?}", delivered.changes);
}

#[tokio::test]
async fn a_trial_that_names_no_new_directory_moves_on_to_the_next_candidate() {
    for reported in [vec![], vec!["/tmp"]] {
        let trying = Trying::new(&[("strict", &[READ_ONLY, NO_ESCALATION]), ("keep-writable-root", &[NO_ESCALATION])]);
        let (_, first, _) = trying.running(&trying.step().await);
        let failed = trying.end(&first, wrote(&reported)).await;
        let records: Vec<(&str, TrialPhase)> = failed.trials.iter().map(|record| (record.candidate.as_str(), record.phase)).collect();
        assert_eq!(records, [("strict", TrialPhase::Failed), ("keep-writable-root", TrialPhase::Pending)], "{:?}", failed.message);
        let trial: Trial = trying.case.cluster.get(&failed.trials[1].trial);
        assert!(mounted(&trial.spec.candidate_pod).is_empty() && failed.added_changes.is_empty(), "{:?}", failed.added_changes);
        let open = trying.end(&failed.trials[1].trial, TrialStatus { phase: TrialPhase::Passed, ..TrialStatus::default() }).await;
        assert_eq!((open.phase, open.candidate.as_deref()), (ProposalPhase::Draft, Some("keep-writable-root")), "{:?}", open.message);
        assert!(!trying.forge.proposed.lock().unwrap()[0].body.contains("volume"));
    }
}

#[tokio::test]
async fn a_candidate_that_keeps_naming_directories_is_given_up_after_a_few_rounds() {
    let trying = Trying::new(&[("strict", &[READ_ONLY])]);
    let mut status = trying.step().await;
    let mut names = Vec::new();
    for round in 1..=3 {
        let (_, name, pod) = trying.running(&status);
        assert_eq!(mounted(&pod).len(), round);
        names.push(name.clone());
        status = trying.end(&name, wrote(&[&format!("/srv/{round}")])).await;
    }
    names.dedup();
    assert_eq!((names.len(), status.phase), (3, ProposalPhase::TrialFailed), "{:?}", status.message);
    assert!(trying.forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pull_request_that_ends_while_its_change_is_rendered_is_closed_only_when_it_is_still_open() {
    let app = SHOP.trim_end_matches("/helmrelease.yaml");
    let (_scratch, kustomize) = printed_as_written();
    let mut allowed = policy(false, |_| {});
    allowed.spec.trial.enabled = true;
    let cases = [
        (PullState::Open, unmerged(7), ProposalPhase::Blocked, Reason::Starting),
        (PullState::Merged, BTreeMap::new(), ProposalPhase::Merged, Reason::Verifying),
        (PullState::Closed, unmerged(7), ProposalPhase::Closed, Reason::Rejected),
        (PullState::Closed, [(7, Closed::default())].into(), ProposalPhase::Blocked, Reason::Starting),
    ];
    for (state, unmerged, phase, settled) in cases {
        let mut case = Case::hardening();
        case.kustomize = kustomize.clone();
        case.files = [(format!("{app}/deployment.yaml"), DEPLOYMENT.to_string()), (format!("{app}/kustomization.yaml"), "resources:\n  - deployment.yaml\n".to_string())].into();
        case.settle(Reason::Open, "PR #7 waits for checks");
        case.propose(false, 2, followed(ProposalPhase::Draft, false));
        let mut proposal = case.proposal();
        let find = "            runAsNonRoot: true".to_string();
        let replace = format!("{find}\n            allowPrivilegeEscalated: false");
        proposal.spec.changes = Vec::new();
        proposal.spec.replacements = vec![Replacement { file: format!("{app}/deployment.yaml"), find, replace, count: 1 }];
        case.cluster.put(&proposal);
        let states = Mutex::new(vec![PullState::Open]);
        let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged, ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let ended = case.proposal().status.unwrap_or_default();
        let blocked = phase == ProposalPhase::Blocked;
        assert_eq!((ended.phase, ended.earlier_change, ended.pull_request.is_none()), (phase, false, blocked), "{:?}", ended.message);
        assert_eq!(ended.gate.iter().any(|check| check.name == "schema" && !check.passed), blocked, "{:?}", ended.gate);
        let closed: Vec<(u64, String)> = (state == PullState::Open).then(|| (7, rejections::INVALID.to_string())).into_iter().collect();
        assert_eq!(*forge.closed.lock().unwrap(), closed);
        let after = case.reconcile_on(&allowed, forge).await;
        assert_eq!(after.reason, Some(settled), "{:?}", after.message);
    }
}

#[tokio::test]
async fn a_pull_request_that_ends_while_its_new_change_is_checked_gets_no_successor() {
    let allowed = policy(false, |_| {});
    for (state, phase, settled, rejections) in [
        (PullState::Merged, ProposalPhase::Merged, Reason::Verifying, Vec::new()),
        (PullState::Closed, ProposalPhase::Closed, Reason::Starting, vec![closed_with(7, &HARDENED)]),
    ] {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        superseded(&case, followed(ProposalPhase::Draft, false));
        let states = Mutex::new(vec![PullState::Open]);
        let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged: unmerged(7), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let ended = case.proposal().status.unwrap_or_default();
        assert!(forge.proposed.lock().unwrap().is_empty(), "{:?}", ended.message);
        assert_eq!((ended.phase, ended.earlier_change), (phase, true), "{:?}", ended.message);
        let after = case.reconcile_on(&allowed, forge).await;
        assert_eq!((after.reason, after.rejections), (Some(settled), rejections), "{:?}", after.message);
    }
}

#[tokio::test]
async fn a_change_that_cannot_be_tried_waits_for_the_next_evaluation() {
    for dry_run in [false, true] {
        let case = Case::hardening();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        let reason = "Candidate strict could not be tried in the cluster: DaemonSet store/shop: the pod cannot be tried safely";
        case.propose(dry_run, 2, ProposalStatus { phase: ProposalPhase::Inconclusive, message: Some(reason.into()), ..ProposalStatus::default() });
        let allowed = policy(dry_run, |_| {});
        let (waiting, _) = case.reconcile(&allowed).await;
        assert_eq!((waiting.reason, waiting.message), (Some(Reason::Inconclusive), Some(format!("No pull request: {reason}"))));
        assert!(waiting.next_evaluation.is_some());
        let (before, writes) = (case.remediation().status, case.cluster.writes());
        case.reconcile(&allowed).await;
        assert_eq!(case.remediation().status, before);
        assert_eq!(case.cluster.writes(), writes);
    }
}

#[tokio::test]
async fn only_a_change_refused_for_hostnames_of_the_cluster_is_not_rejected() {
    let reason = "public-text: the title has the internal hostname web.shop";
    for (dry_run, blocked_by_hostnames) in [(false, true), (true, true), (false, false), (true, false)] {
        let case = Case::hardening();
        case.settle(Reason::Testing, "Checking the change before opening a pull request");
        case.propose(dry_run, 2, ProposalStatus { phase: ProposalPhase::Blocked, message: Some(reason.into()), blocked_by_hostnames, ..ProposalStatus::default() });
        let allowed = policy(dry_run, |_| {});
        let (status, _) = case.reconcile(&allowed).await;
        if blocked_by_hostnames {
            assert_eq!((status.reason, status.message), (Some(Reason::Blocked), Some(format!("No pull request: {reason}"))));
            assert!(status.rejected.is_empty() && status.next_evaluation.is_some(), "{:?}", status.rejected);
            let writes = case.cluster.writes();
            case.reconcile(&allowed).await;
            assert_eq!(case.cluster.writes(), writes);
        } else {
            assert_eq!((status.reason, status.rejected), (Some(Reason::Starting), vec![HARDENING.to_string()]));
        }
        let (ctx, _root) = case.connect(&allowed, Arc::new(Repository::default())).await;
        case.clear_proposal(&ctx, &allowed).await;
        assert_eq!(case.cluster.has::<Proposal>(&case.name), !blocked_by_hostnames, "dry run {dry_run}");
    }
}

async fn evaluate_again(case: &Case, ctx: &Context, options: Vec<RemediationOption>) {
    case.change_status(|status| status.next_evaluation = Some("2026-12-01T10:00:00Z".into()));
    case.step(ctx).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::Researching));
    case.researched(completed(false, options, EVIDENCE));
    case.step(ctx).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::Analyzing));
    case.step(ctx).await;
}

#[tokio::test]
async fn a_change_refused_for_a_hostname_is_proposed_once_the_cluster_no_longer_has_it() {
    let template = Case::hardening();
    let target = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "shop".into(), name: "web.shop".into(), container: None });
    let mut case = Case::new(target, template.option(), template.decision.clone(), Evidence::default());
    case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
    case.settle(Reason::Analyzing, "Weighing 1 options");
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&analysed(), forge.clone()).await;
    let asked: Analysis = case.cluster.get(&case.name);
    with_hosts(&ctx, Some(["web.shop"].into_iter().collect())).await;
    case.step(&ctx).await;
    for round in 0..2 {
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        case.step(&ctx).await;
        let status = case.remediation().status.unwrap_or_default();
        assert_eq!(status.reason, Some(Reason::Blocked), "{round}: {:?}", status.message);
        assert!(status.message.as_deref().is_some_and(|message| message.starts_with(NO_PULL) && message.contains("the internal hostname web.shop")), "{:?}", status.message);
        assert!(status.rejected.is_empty() && forge.proposed.lock().unwrap().is_empty());
        if round == 1 {
            with_hosts(&ctx, Some(["web.other"].into_iter().collect())).await;
        }
        evaluate_again(&case, &ctx, vec![template.option()]).await;
        assert!(case.proposal().status.is_none(), "{:?}", case.proposal().status);
    }
    proposal::step(&ctx, &case.proposal()).await.unwrap();
    case.step(&ctx).await;
    let status = case.remediation().status.unwrap_or_default();
    assert_eq!((status.reason, status.pull_request), (Some(Reason::Open), Some(7)), "{:?}", status.message);
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    let kept: Analysis = case.cluster.get(&case.name);
    assert_eq!((kept.metadata.generation, kept.status), (asked.metadata.generation, asked.status));
}

#[tokio::test]
async fn a_patch_refused_for_a_hostname_is_not_built_again() {
    let case = Case::patched();
    let mut allowed = analysed();
    allowed.spec.actions.image_patch = Mode::Propose;
    allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    let reason = "public-files: the added lines have the internal hostname web.shop".to_string();
    case.propose(false, 1, ProposalStatus { phase: ProposalPhase::Blocked, message: Some(reason), blocked_by_hostnames: true, ..ProposalStatus::default() });
    let built: Patch = case.cluster.get(&case.name);
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
    case.step(&ctx).await;
    evaluate_again(&case, &ctx, vec![case.option()]).await;
    assert_eq!(case.remediation().status.unwrap_or_default().reason, Some(Reason::Patching));
    let kept: Patch = case.cluster.get(&case.name);
    assert_eq!((kept.metadata.generation, kept.status), (built.metadata.generation, built.status));
    case.step(&ctx).await;
    proposal::step(&ctx, &case.proposal()).await.unwrap();
    let status = case.proposal().status.unwrap_or_default();
    assert_eq!(status.phase, ProposalPhase::Draft, "{:?}", status.message);
}

fn verified(case: &Case, phase: VerificationPhase, message: &str) -> Verification {
    let spec = VerificationSpec { remediation: case.name.clone(), proposal: case.name.clone(), merged_sha: "0748786".into(), pull_request: Some(7), ..VerificationSpec::default() };
    let status = crate::api::VerificationStatus {
        observed_generation: Some(1),
        phase,
        message: Some(message.into()),
        evidence: vec!["baseline at 2026-12-13T22:45:00Z (before the change): owners and pods healthy".into(), "the change never reached the workloads".into()],
        ..crate::api::VerificationStatus::default()
    };
    Verification { metadata: meta(&case.name, 1), spec, status: Some(status) }
}

fn merged_case() -> Case {
    let case = Case::hardening();
    case.settle(Reason::Verifying, "PR #7 merged, checking the rollout");
    case.propose(false, 2, followed(ProposalPhase::Merged, false));
    let mut remediation = case.remediation();
    remediation.status.get_or_insert_default().pull_request = Some(7);
    case.cluster.put(&remediation);
    case
}

#[tokio::test]
async fn an_inconclusive_verification_settles_unverified_without_a_revert() {
    let case = merged_case();
    let reason = "the change never became live within 30 minutes: flux rollout: Kustomization flux-system/shop is applying 0748786";
    case.cluster.put(&verified(&case, VerificationPhase::Inconclusive, reason));
    let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Unverified));
    assert_eq!(status.message.as_deref(), Some(format!("Not verified, no revert: {reason}").as_str()));
    assert!(status.rejected.is_empty(), "{:?}", status.rejected);
    assert!(case.cluster.writes().iter().all(|write| !write.contains("-revert")), "{:?}", case.cluster.writes());
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_verification_opens_a_revert_and_rejects_the_option() {
    let case = merged_case();
    let reason = "after the change: permission errors: 1 new permission error line: mkdir /config/cache: permission denied";
    case.cluster.put(&verified(&case, VerificationPhase::Failed, reason));
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Reverting));
    assert_eq!(status.rejected, [HARDENING]);
    let revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
    assert_eq!((revert.spec.revert_of, revert.spec.title.as_str()), (Some(7), "Revert \"Set the security context of shop\""));
    assert_eq!(status.message.as_deref(), Some(format!("Rollout failed ({reason}), opening a revert").as_str()));
}

#[tokio::test]
async fn an_open_pull_request_records_a_baseline_until_it_closes() {
    let case = Case::hardening();
    case.settle(Reason::Open, "PR #7 waits for checks");
    case.propose(false, 2, followed(ProposalPhase::Open, false));
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Open));
    let pending: Verification = case.cluster.get(&case.name);
    assert_eq!((pending.spec.pull_request, pending.spec.merged_sha.as_str(), pending.spec.soak_minutes), (Some(7), "", 10));
    assert_eq!(pending.spec.proposal, case.name);
    let applies = |case: &Case| case.cluster.writes().iter().filter(|write| write.starts_with("PATCH ") && write.contains("/verifications/")).count();
    assert_eq!(applies(&case), 1);
    case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(applies(&case), 1);
    case.report(followed(ProposalPhase::Closed, false));
    let (closed, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(closed.reason, Some(Reason::Rejected));
    assert!(case.cluster.writes().iter().any(|write| write.starts_with("DELETE ") && write.contains("/verifications/")), "{:?}", case.cluster.writes());
}

#[tokio::test]
async fn a_merged_change_is_checked_on_the_workloads_of_its_pull_request_once_the_findings_are_gone() {
    let workload = Case::hardening().remediation().spec.target.workload.unwrap();
    for (number, workloads) in [(7, vec![workload.clone()]), (6, Vec::new())] {
        let case = Case::hardening();
        case.open_pull(None);
        let mut pending: Verification = case.cluster.get(&case.name);
        (pending.spec.pull_request, pending.spec.workloads) = (Some(number), vec![workload.clone(), workload.clone()]);
        case.cluster.put(&pending);
        case.observe(Vec::clear);
        case.report(ProposalStatus { observed_generation: Some(1), ..followed(ProposalPhase::Merged, false) });
        let (verifying, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(verifying.reason, Some(Reason::Verifying));
        let verification: Verification = case.cluster.get(&case.name);
        assert_eq!((verification.spec.pull_request, verification.spec.workloads), (Some(7), workloads));
    }
}

#[tokio::test]
async fn a_check_whose_findings_disappear_leaves_the_pull_request_followed() {
    let allowed = analysed();
    for (state, analyzing) in [(PullState::Open, false), (PullState::Open, true), (PullState::Merged, false), (PullState::Merged, true)] {
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let option = case.option();
        let workload = case.remediation().spec.target.workload.unwrap();
        let mut pending: Verification = case.cluster.get(&case.name);
        pending.spec.workloads = vec![workload.clone()];
        case.cluster.put(&pending);
        let forge = Arc::new(Repository { state: Some(state), ..Repository::default() });
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Researching));
        if analyzing {
            case.researched(completed(false, vec![option], EVIDENCE));
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.reason, Some(Reason::Analyzing));
        }
        let findings = case.findings();
        case.observe(Vec::clear);
        for _ in 0..2 {
            let kept = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((kept.reason, kept.refreshing, kept.pull_request), (Some(Reason::Open), false, Some(7)), "{:?}", kept.message);
            assert_eq!((kept.unobserved_since, kept.decision.map(|decision| decision.option).as_deref()), (None, Some(HARDENING)));
        }
        assert!(forge.closed.lock().unwrap().is_empty());
        if state == PullState::Open {
            case.observe(|observed| *observed = findings);
            let again = case.reconcile_on(&allowed, forge).await;
            assert_eq!((again.reason, again.refreshing, again.pull_request), (Some(Reason::Researching), true, Some(7)));
            continue;
        }
        case.evaluate(&allowed, forge.clone()).await;
        assert_eq!(case.reconcile_on(&allowed, forge).await.reason, Some(Reason::Verifying));
        let verification: Verification = case.cluster.get(&case.name);
        assert_eq!((verification.spec.merged_sha.as_str(), verification.spec.workloads), ("c0ffee", vec![workload]));
    }
}

#[tokio::test]
async fn a_closed_revert_keeps_the_change_and_forgets_its_rejection() {
    let case = merged_case();
    case.settle(Reason::Reverting, "Revert PR #7 is ready for review");
    let mut remediation = case.remediation();
    remediation.status.get_or_insert_default().rejected = vec![HARDENING.into()];
    case.cluster.put(&remediation);
    let revert = ProposalSpec { remediation: case.name.clone(), title: "Revert \"Set the security context of shop\"".into(), revert_of: Some(7), ..ProposalSpec::default() };
    let closed = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Closed, message: Some("PR #7 was closed without merging".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
    case.cluster.put(&Proposal { metadata: meta(&format!("{}-revert", case.name), 1), spec: revert, status: Some(closed) });
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!(status.reason, Some(Reason::Unverified));
    assert_eq!(status.message.as_deref(), Some("Revert PR #7 was closed, the change stays"));
    assert!(status.rejected.is_empty(), "{:?}", status.rejected);
}

#[tokio::test]
async fn open_reverts_are_followed_every_minute() {
    let case = merged_case();
    let revert = ProposalSpec { remediation: case.name.clone(), title: "Revert \"Set the security context of shop\"".into(), branch: format!("remediation/{}-revert", case.name), revert_of: Some(7), ..ProposalSpec::default() };
    let open = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Open, message: Some("PR #7 reverts PR #7".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
    let revert = Proposal { metadata: meta(&format!("{}-revert", case.name), 1), spec: revert, status: Some(open) };
    case.cluster.put(&revert);
    let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
    let (ctx, _root) = case.connect(&policy(false, |_| {}), forge).await;
    assert_eq!(proposal::step(&ctx, &revert).await.unwrap(), Action::requeue(Duration::from_secs(60)));
    let followed: Proposal = case.cluster.get(&format!("{}-revert", case.name));
    assert_eq!(followed.status.unwrap_or_default().phase, ProposalPhase::Open);

    let forge = Arc::new(Repository { files: case.files.clone(), conflicting: true, ..Repository::default() });
    let (ctx, _root) = case.connect(&policy(false, |_| {}), forge.clone()).await;
    assert_eq!(proposal::step(&ctx, &revert).await.unwrap(), Action::requeue(Duration::from_secs(60)));
    case.settle(Reason::Reverting, "Revert PR #7 is ready for review");
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!((status.reason, status.message.as_deref()), (Some(Reason::Reverting), Some("Revert PR #7 conflicts with the base branch")));
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_research_waits_until_the_first_scan_has_stored_the_findings() {
    for case in [Case::hardening(), Case::patched()] {
        case.await_first_scan();
        let (ctx, _root) = case.connect(&policy(false, |_| {}), Arc::new(Repository::default())).await;
        let research: Research = case.cluster.get(&case.name);
        let answer = investigate(&ctx, &research).await.map(|status| status.message);
        let waiting = answer.as_ref().err().and_then(unavailable).map(ToString::to_string);
        assert_eq!(waiting.as_deref(), Some("Waiting for the findings: no scan has stored them yet"), "{answer:?}");
    }
}

#[tokio::test]
async fn an_open_pull_request_and_its_rollout_do_not_wait_for_the_first_scan() {
    let allowed = policy(false, |_| {});
    let opened = Case::hardening();
    opened.open_pull(None);
    opened.report(ProposalStatus { observed_generation: Some(1), ..followed(ProposalPhase::Merged, false) });
    let broken = merged_case();
    broken.cluster.put(&verified(&broken, VerificationPhase::Failed, "Deployment store/shop crashes"));
    let settled = Case::hardening();
    settled.settle(Reason::NoFix, "No remediation option is available yet");
    for (case, reason) in [(opened, Reason::Verifying), (broken, Reason::Reverting), (settled, Reason::NoFix)] {
        let counted = Serious { critical: 2, high: 3 };
        case.change_status(|status| status.serious = Some(counted));
        case.await_first_scan();
        let (status, _) = case.reconcile(&allowed).await;
        assert_eq!((status.reason, status.serious), (Some(reason), Some(counted)), "{:?}", status.message);
    }
}

#[tokio::test]
async fn a_result_an_older_version_stored_is_no_news() {
    for reason in ["NoFix", ""] {
        let case = Case::hardening();
        let allowed = policy(false, |_| {});
        case.fail("C-0016");
        case.know_the_findings();
        case.settle(Reason::NoFix, "No remediation option is available yet");
        case.change_status(|status| {
            status.history[0].reason = reason.into();
            status.next_evaluation = Some("2026-12-12T10:00:00Z".into());
        });
        assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Researching));
        case.researched(completed(false, Vec::new(), EVIDENCE));
        let ((settled, _), logs) = captured(case.reconcile(&allowed)).await;
        assert_eq!((settled.reason, settled.history.len()), (Some(Reason::NoFix), 1), "{:?}", settled.history);
        assert_eq!(named(&logs, "remediation.phase")[0]["fields"]["news"], json!(false));
    }
}

#[tokio::test]
async fn a_pull_request_counts_as_opened_once() {
    let allowed = analysed();
    let mut case = Case::hardening();
    case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
    case.fail("C-0016");
    case.know_the_findings();
    case.open_pull(Some("b0"));
    case.build = Some("b0".into());
    let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
    let ready = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Open, message: Some("PR #7 is ready for review".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
    case.report(ready.clone());
    let followed = case.reconcile_on(&allowed, forge.clone()).await;
    assert_eq!((followed.message.as_deref(), followed.history.len()), (Some("PR #7 is ready for review"), 1));

    case.build = Some("b1".into());
    let testing = case.plan(&allowed, &forge, vec![case.option()], case.decision.clone()).await;
    assert_eq!((testing.reason, testing.refreshing), (Some(Reason::Testing), true), "{:?}", testing.message);
    case.report(ProposalStatus { observed_generation: case.proposal().metadata.generation, ..ready });
    let (again, logs) = captured(case.reconcile_on(&allowed, forge.clone())).await;
    assert_eq!((again.reason, again.pull_request, again.history.len()), (Some(Reason::Open), Some(7), 1), "{:?}", again.history);
    assert_eq!(named(&logs, "remediation.phase")[0]["fields"]["news"], json!(false));
}

#[tokio::test]
async fn a_renewed_exception_is_no_news() {
    let case = Case::exception();
    let mut allowed = analysed();
    allowed.spec.actions.exception = Mode::Propose;
    allowed.spec.actions.apply_exceptions = true;
    case.know_the_findings();
    let evidence = case.cluster.get::<Research>(&case.name).status.unwrap().evidence;
    let option = case.option();
    let yesterday = (Utc::now() + chrono::Duration::days(13)).format("%Y-%m-%d");
    case.settle(Reason::Excepted, &format!("Exception until {yesterday} for catalog"));
    case.change_status(|status| status.next_evaluation = Some("2026-12-12T10:00:00Z".into()));
    assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Researching));
    case.researched(ResearchStatus { evidence, ..completed(false, vec![option], EVIDENCE) });
    assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Analyzing));
    case.analysed(case.decision.clone());
    let ((settled, _), logs) = captured(case.reconcile(&allowed)).await;
    assert_eq!((settled.reason, settled.history.len()), (Some(Reason::Excepted), 1), "{:?}", settled.history);
    assert_eq!(named(&logs, "remediation.phase")[0]["fields"]["news"], json!(false));
}

#[tokio::test]
async fn a_target_nobody_reports_any_more_is_clean_and_is_checked_anew_when_it_returns() {
    let allowed = policy(false, |_| {});
    for known in [false, true] {
        let case = Case::hardening();
        case.know_the_findings();
        case.change_status(|status| {
            (status.phase, status.reason) = (Some(Phase::Deciding), Some(Reason::Researching));
            status.unobserved_since = known.then(now);
        });
        let findings = case.findings();
        case.observe(Vec::clear);
        let (gone, _) = case.reconcile(&allowed).await;
        assert_eq!((gone.phase, gone.reason, gone.unobserved_since.is_some()), (Some(Phase::Done), Some(Reason::Clean), true), "{:?}", gone.message);
        assert_eq!(gone.message.as_deref(), Some("No finding names this target any more"));
        case.observe(|observed| *observed = findings);
        let (back, _) = case.reconcile(&allowed).await;
        assert_eq!((back.reason, back.unobserved_since), (Some(Reason::Researching), None), "{:?}", back.message);
    }
}

#[tokio::test]
async fn a_settled_target_keeps_its_state_for_a_day_after_its_last_finding() {
    let planned = policy(true, |_| {});
    let gone = async |reason: Reason, hours: i64| {
        let case = Case::hardening();
        case.know_the_findings();
        case.settle(reason, "Waiting for an upstream fix");
        case.change_status(|status| {
            status.next_evaluation = Some((Utc::now() + chrono::Duration::hours(20)).to_rfc3339());
            status.unobserved_since = Some((Utc::now() - chrono::Duration::hours(hours)).to_rfc3339());
        });
        let findings = case.findings();
        case.observe(Vec::clear);
        let status = case.reconcile(&planned).await.0;
        case.observe(|observed| *observed = findings);
        (status, case.reconcile(&planned).await.0)
    };
    for reason in [Reason::NoFix, Reason::NotInRepository, Reason::DryRun, Reason::Rejected, Reason::ResearchFailed] {
        let (kept, back) = gone(reason, 23).await;
        assert_eq!((kept.reason, kept.unobserved_since.is_some()), (Some(reason), true), "{:?}", kept.message);
        assert_eq!((back.reason, back.unobserved_since), (Some(reason), None), "{:?}", back.message);
        let (clean, back) = gone(reason, 25).await;
        assert_eq!((clean.reason, clean.message.as_deref(), clean.history.len()), (Some(Reason::Clean), Some(GONE), 2), "{reason:?}");
        assert_eq!((back.reason, back.unobserved_since), (Some(Reason::Researching), None), "{reason:?} {:?}", back.message);
    }
    for reason in [Reason::Verified, Reason::Excepted, Reason::RevertFailed] {
        assert_eq!(gone(reason, 25).await.0.reason, Some(reason));
    }
}

const LATE: &str = "20 hours after the change: permission errors: 1 new permission error line: No usable temporary directory found";

fn watched(case: &Case, phase: VerificationPhase) -> Verification {
    let mut verification = verified(case, phase, LATE);
    verification.spec.decision = Some(DecisionSummary { action: ActionKind::Hardening, option: HARDENING.into(), ..DecisionSummary::default() });
    let watch = LateWatch { until: "2026-12-20T22:50:00Z".into(), looked_at: now(), phrases: vec!["no usable temporary directory".into()] };
    verification.status.get_or_insert_default().watch = Some(watch);
    verification
}

fn reverts(case: &Case) -> usize {
    case.cluster.writes().iter().filter(|write| write.starts_with("PATCH ") && write.ends_with("-revert")).count()
}

#[tokio::test]
async fn a_change_that_fails_days_after_its_check_passed_is_reverted_once() {
    let allowed = policy(false, |_| {});
    for (ending, settled, rejected) in [(ProposalPhase::Merged, Reason::Reverted, vec![HARDENING]), (ProposalPhase::Closed, Reason::Unverified, Vec::new())] {
        let case = Case::hardening();
        case.open_pull(None);
        case.report(ProposalStatus { observed_generation: Some(1), ..followed(ProposalPhase::Merged, false) });
        assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Verifying));
        let merged: Verification = case.cluster.get(&case.name);
        assert_eq!(merged.spec.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));
        case.cluster.put(&watched(&case, VerificationPhase::Passed));
        case.observe(Vec::clear);
        assert_eq!(case.reconcile(&allowed).await.0.reason, Some(Reason::Verified));
        let (resting, _) = case.reconcile(&allowed).await;
        assert_eq!((resting.reason, resting.unobserved_since.is_some(), reverts(&case)), (Some(Reason::Verified), true, 0));

        case.cluster.put(&watched(&case, VerificationPhase::Failed));
        let (status, _) = case.reconcile(&allowed).await;
        assert_eq!((status.reason, status.message), (Some(Reason::Reverting), Some(format!("Rollout failed ({LATE}), opening a revert"))));
        assert_eq!((status.rejected, status.pull_request, status.unobserved_since), (vec![HARDENING.to_string()], Some(7), None));
        let mut revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
        assert_eq!((revert.spec.revert_of, revert.spec.title.as_str()), (Some(7), "Revert \"Set the security context of shop\""));

        revert.status = Some(ProposalStatus { observed_generation: revert.metadata.generation, phase: ending, pull_request: Some(opened()), ..ProposalStatus::default() });
        case.cluster.put(&revert);
        for _ in 0..3 {
            let (after, _) = case.reconcile(&allowed).await;
            assert_eq!((after.reason, reverts(&case)), (Some(settled), 1), "{:?}", after.message);
            assert_eq!(after.rejected, rejected);
        }
    }
}

#[tokio::test]
async fn a_late_failure_reverts_its_own_pull_request_whatever_the_target_does_by_now() {
    let allowed = policy(false, |_| {});
    for reason in [Reason::Clean, Reason::DryRun, Reason::TrialFailed, Reason::Researching, Reason::Patching, Reason::Testing] {
        let case = Case::hardening();
        case.settle(reason, "Looking for the next change");
        case.change_status(|status| {
            status.verification = Some(case.name.clone());
            status.decision = Some(DecisionSummary { action: ActionKind::ImagePatch, option: BUILD.into(), ..DecisionSummary::default() });
        });
        case.propose(false, 3, ProposalStatus { phase: ProposalPhase::Trialing, ..ProposalStatus::default() });
        case.cluster.put(&watched(&case, VerificationPhase::Failed));
        let (status, _) = case.reconcile(&allowed).await;
        assert_eq!((status.reason, status.pull_request, &status.rejected), (Some(Reason::Reverting), Some(7), &vec![HARDENING.to_string()]), "{reason:?}: {:?}", status.message);
        let revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
        assert_eq!((revert.spec.revert_of, revert.spec.title.as_str(), revert.spec.action), (Some(7), "Revert PR #7", ActionKind::Hardening), "{reason:?}");
        assert_eq!(case.cluster.has::<Proposal>(&case.name), reason.phase() != Phase::Trying, "{reason:?}");
    }
}

#[tokio::test]
async fn a_new_pull_request_of_the_target_ends_the_watch_of_the_last_change() {
    let case = Case::hardening();
    case.settle(Reason::Testing, "Checking the change before opening a pull request");
    case.change_status(|status| status.verification = Some(case.name.clone()));
    case.propose(false, 3, ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(PullRequestRef { number: 8, ..opened() }), ..ProposalStatus::default() });
    case.cluster.put(&watched(&case, VerificationPhase::Failed));
    let (status, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!((status.reason, status.pull_request, reverts(&case)), (Some(Reason::Open), Some(8), 0), "{:?}", status.message);
    let next: Verification = case.cluster.get(&case.name);
    assert_eq!((next.spec.pull_request, next.spec.merged_sha.as_str()), (Some(8), ""));
    case.cluster.put(&watched(&case, VerificationPhase::Failed));
    let (after, _) = case.reconcile(&policy(false, |_| {})).await;
    assert_eq!((after.reason, after.pull_request, reverts(&case)), (Some(Reason::Open), Some(8), 0), "{:?}", after.message);
}

#[tokio::test]
async fn only_a_change_that_failed_after_its_check_passed_is_reverted_from_rest() {
    let allowed = policy(false, |_| {});
    let passing = |case: &Case| watched(case, VerificationPhase::Passed);
    let handled = |case: &Case| verified(case, VerificationPhase::Failed, "after the change: permission errors");
    let replaced = |case: &Case| Verification { metadata: meta(&case.name, 2), ..watched(case, VerificationPhase::Failed) };
    let unknown = |case: &Case| {
        let mut verification = watched(case, VerificationPhase::Failed);
        verification.spec.pull_request = None;
        verification
    };
    let cases: [&dyn Fn(&Case) -> Verification; 4] = [&passing, &handled, &replaced, &unknown];
    for (index, verification) in cases.into_iter().enumerate() {
        for reason in [Reason::Verified, Reason::Reverted] {
            let case = Case::hardening();
            case.know_the_findings();
            case.settle(reason, "At rest");
            case.change_status(|status| status.verification = Some(case.name.clone()));
            case.cluster.put(&verification(&case));
            let (status, _) = case.reconcile(&allowed).await;
            assert_eq!((status.reason, reverts(&case)), (Some(reason), 0), "{index}: {:?}", status.message);
        }
    }
}

#[tokio::test]
async fn a_target_nobody_reports_is_forgotten_only_after_its_change_was_watched() {
    let case = Case::hardening();
    case.settle(Reason::Verified, "Verified: the change is live");
    case.change_status(|status| status.unobserved_since = Some((Utc::now() - chrono::Duration::days(8)).to_rfc3339()));
    case.observe(Vec::clear);
    let (ctx, _root) = case.connect(&policy(false, |_| {}), Arc::new(Repository::default())).await;
    case.cluster.put(&watched(&case, VerificationPhase::Passed));
    case.step(&ctx).await;
    assert!(case.cluster.has::<Remediation>(&case.name));
    case.cluster.put(&verified(&case, VerificationPhase::Passed, "the change is live"));
    case.step(&ctx).await;
    assert!(!case.cluster.has::<Remediation>(&case.name));
}
