use std::sync::Mutex;

use super::*;
use std::ops::ControlFlow;
use std::path::Path;

use trials::{Outcome, Templates};

use super::attempt::{held_back, misconfigured, setback};
use super::candidates::{Attempt, exhausted, schema_gate};
use super::diff::{DIFF_LIMIT, DIFF_NOTE, cap, unified};
use super::gate::{Gate, applied, noted, path_problem, within};
use super::kustomize::{Broken, Kustomize, RENDER_TAIL, Render, app_directories, environmental, placeholders, relative, resolve, write_tree};
use super::opening::{RECHECK, SLOT_WAIT, admit, open};
use super::pull::{failed_before, poll};
use super::trials::Rendering;
use crate::api::{
    ActionKind, ActionsSpec, Candidate, FileChange, GateCheck, ImageTarget, Mode, PullRequestRef, RemediationOption, Replacement, RepositoryProvider, RepositorySpec,
    TrialPhase, TrialSettings, ValueChange,
};
use crate::decide::actions;
use crate::modules::forges::{self, Checks, Draft, Forge, PullRequestState, PullState, Refused, Withdrawal};
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};

pub async fn submit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    match admit(spec, gate, base, limit, forge, status).await? {
        ControlFlow::Break(wait) => Ok(wait),
        ControlFlow::Continue(()) => open(spec, gate, base, forge, status).await,
    }
}

const APP: &str = "k8s/apps/store/shop/app";
const HELMRELEASE: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    image:\n      repository: ghcr.io/example/shop\n      tag: 4.0.11\n";
const KUSTOMIZATION: &str = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ./helmrelease.yaml\n";

#[derive(Default)]
struct FakeForge {
    open: u32,
    head: String,
    pull: Option<PullRequestState>,
    own: Option<PullRequestRef>,
    reverting: Option<PullRequestRef>,
    proposed: Mutex<Vec<Draft>>,
    readied: Mutex<Vec<u64>>,
    reverted: Mutex<Vec<(u64, String, String)>>,
}

#[async_trait::async_trait]
impl Forge for FakeForge {
    async fn head(&self) -> Result<String> {
        Ok(self.head.clone())
    }

    async fn snapshot(&self, _sha: &str) -> Result<Files> {
        Ok(Files::new())
    }

    async fn open_pull_requests(&self) -> Result<u32> {
        Ok(self.open)
    }

    async fn propose(&self, draft: &Draft) -> Result<PullRequestRef> {
        self.proposed.lock().unwrap().push(draft.clone());
        Ok(PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), head_sha: "c0ffee".into(), ..PullRequestRef::default() })
    }

    async fn pull_request(&self, _number: u64) -> Result<PullRequestState> {
        self.pull.clone().context("no pull request")
    }

    async fn ready(&self, number: u64) -> Result<()> {
        self.readied.lock().unwrap().push(number);
        Ok(())
    }

    async fn revert(&self, number: u64, title: &str, body: &str) -> Result<PullRequestRef> {
        self.reverted.lock().unwrap().push((number, title.into(), body.into()));
        Ok(PullRequestRef { number: 9, url: "https://github.com/o/r/pull/9".into(), head_sha: "beef".into(), ..PullRequestRef::default() })
    }

    async fn open_pull_request(&self, _branch: &str) -> Result<Option<PullRequestRef>> {
        Ok(self.own.clone())
    }

    async fn open_revert(&self, _number: u64) -> Result<Option<PullRequestRef>> {
        Ok(self.reverting.clone())
    }

    async fn contains(&self, _sha: &str, _ancestor: &str) -> Result<bool> {
        anyhow::bail!("not used")
    }

    async fn close(&self, _number: u64, _comment: &str) -> Result<Withdrawal> {
        anyhow::bail!("not used")
    }
}

#[derive(Default)]
struct FakeRender {
    breaks_on: Option<&'static str>,
    error: String,
    unavailable: bool,
    seen: Mutex<Vec<String>>,
}

impl FakeRender {
    fn breaking(text: &'static str, error: &str) -> FakeRender {
        FakeRender { breaks_on: Some(text), error: error.into(), ..FakeRender::default() }
    }
}

#[async_trait::async_trait]
impl Render for FakeRender {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
        self.seen.lock().unwrap().extend(directories.iter().cloned());
        if self.unavailable {
            anyhow::bail!("create /tmp/remediator/proposals: No space left on device");
        }
        let breaks = |directory: &String| {
            self.breaks_on.is_some_and(|text| files.iter().any(|(path, content)| path.starts_with(&format!("{directory}/")) && content.contains(text)))
        };
        Ok(directories.iter().filter(|directory| breaks(directory)).map(|directory| Broken { directory: directory.clone(), error: self.error.clone() }).collect())
    }
}

async fn gate(spec: &ProposalSpec, base: &Files, repository: &RepositorySpec, renderer: &dyn Render) -> Result<Gate> {
    super::gate::gate(spec, base, repository, renderer, &Hosts::default()).await
}

async fn revert(spec: &ProposalSpec, number: u64, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    super::opening::revert(spec, number, forge, &Hosts::default(), status).await
}

fn shared_note(paths: &[String]) -> Option<String> {
    super::gate::shared_note(paths, &Hosts::default())
}

fn repository(prefix: &str) -> RepositorySpec {
    RepositorySpec {
        owner: "gucio1200".into(),
        name: "home-infra".into(),
        base_branch: "main".into(),
        path_prefix: prefix.into(),
        branch_prefix: "remediation/".into(),
        credentials_secret: "github".into(),
        ..RepositorySpec::default()
    }
}

fn files(entries: &[(&str, &str)]) -> Files {
    entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
}

fn base() -> Files {
    files(&[
        (&format!("{APP}/helmrelease.yaml"), HELMRELEASE),
        (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
        (".github/workflows/ci.yaml", "on: push\n"),
        ("k8s/apps/store/broken.yaml", "a: [unclosed\n"),
    ])
}

fn replacement(file: &str, find: &str, replace: &str, count: u32) -> Replacement {
    Replacement { file: file.into(), find: find.into(), replace: replace.into(), count }
}

fn bump() -> ProposalSpec {
    ProposalSpec {
        remediation: "shop-0a1b2c3d4e".into(),
        action: ActionKind::ImageBump,
        title: "Bump shop to 4.0.12".into(),
        body: "Issue:\n- The image is out of date\n\nSolution:\n- Use the newer release\n".into(),
        branch: "remediation/shop-0a1b2c3d4e".into(),
        replacements: vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1)],
        labels: vec!["remediation".into()],
        ..ProposalSpec::default()
    }
}

async fn run_gate(spec: &ProposalSpec) -> Gate {
    gate(spec, &base(), &repository("k8s/"), &FakeRender::default()).await.unwrap()
}

async fn gate_with(hosts: &[&str], spec: &ProposalSpec) -> Gate {
    super::gate::gate(spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts.iter().collect()).await.unwrap()
}

fn check<'a>(gate: &'a Gate, name: &str) -> &'a GateCheck {
    gate.checks.iter().find(|check| check.name == name).unwrap_or_else(|| panic!("no {name} check in {:?}", gate.checks))
}

fn open_pull(draft: bool, checks: Checks) -> PullRequestState {
    PullRequestState { number: 7, url: "https://github.com/o/r/pull/7".into(), state: PullState::Open, draft, head_sha: "c0ffee".into(), merged_sha: None, checks }
}

fn with_phase(phase: ProposalPhase) -> ProposalStatus {
    ProposalStatus { phase, ..ProposalStatus::default() }
}

fn pull_ref() -> PullRequestRef {
    PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), ..PullRequestRef::default() }
}

struct FakeTemplates {
    renderings: Vec<Rendering>,
    calls: Mutex<usize>,
}

#[async_trait::async_trait]
impl Templates for FakeTemplates {
    async fn renderings(&self, _: &Files, files: &Files, changed: &Files) -> Result<Vec<Rendering>> {
        assert!(changed.iter().all(|(path, content)| files.get(path) == Some(content)));
        *self.calls.lock().unwrap() += 1;
        Ok(self.renderings.clone())
    }
}

const RENDERED: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: shop\nspec:\n  selector:\n    matchLabels:\n      app: shop\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers:\n        - name: app\n          image: ghcr.io/example/shop:4.0.12\n";

fn rendering(control: &str, candidate: &str) -> Rendering {
    Rendering { source: "HelmRelease store/shop".into(), namespace: Some("store".into()), control: control.into(), candidate: candidate.into() }
}

#[test]
fn a_change_that_could_not_be_tested_is_held_and_one_that_failed_is_rejected() {
    let ended = |outcomes: &[(&str, Outcome)]| exhausted(&outcomes.iter().map(|(name, outcome)| (name.to_string(), outcome.clone())).collect::<Vec<_>>());
    let failed = Outcome::Failed("it crashed".into());
    let untested = Outcome::Untested("no trial copied its data".into());
    assert_eq!(ended(&[("strict", failed.clone())]), (ProposalPhase::TrialFailed, "No candidate passed its trial in the cluster (strict: it crashed)".into()));
    let held = (ProposalPhase::Inconclusive, "No candidate passed its trial in the cluster (strict: no trial copied its data; minimal: it crashed)".to_string());
    assert_eq!(ended(&[("strict", untested.clone()), ("minimal", failed.clone())]), held);
    assert_eq!(ended(&[("strict", failed), ("minimal", untested)]).0, ProposalPhase::Inconclusive);
}

#[tokio::test]
async fn the_pull_request_body_says_what_was_not_tested() {
    let mut gate = run_gate(&bump()).await;
    assert_eq!(gate.draft(&bump(), "base").body, bump().body);
    gate.notes = vec!["not tested: whether `app` can still use its volume `store` with the new `capabilities`".into(), "a second note".into()];
    assert_eq!(gate.draft(&bump(), "base").body, format!("{}- Not tested: whether `app` can still use its volume `store` with the new `capabilities`\n- A second note\n", bump().body));
}

#[test]
fn a_change_counts_as_applied_only_when_every_part_is_in_the_files() {
    let release = format!("{APP}/helmrelease.yaml");
    let bumped: Files = [(release.clone(), HELMRELEASE.replace("tag: 4.0.11", "tag: 4.0.12"))].into();
    assert!(!applied(&bump(), &base()));
    assert!(applied(&bump(), &bumped));
    assert!(!applied(&bump(), &[(release.clone(), HELMRELEASE.replace("tag: 4.0.11", "tag: 4.0.13"))].into()));
    let value = |value: &str| ValueChange { file: release.clone(), document: Some("HelmRelease/shop".into()), key: "spec.values.image.tag".into(), value: value.into(), reason: String::new() };
    let set = |value: ValueChange| ProposalSpec { changes: vec![value], ..bump() };
    assert!(applied(&set(value("4.0.12")), &bumped));
    assert!(!applied(&set(value("4.0.13")), &bumped));
    assert!(!applied(&set(ValueChange { file: "k8s/missing.yaml".into(), ..value("4.0.12") }), &bumped));
    let file = FileChange { path: "k8s/policy.yaml".into(), content: Some("a: 1\n".into()) };
    let created = ProposalSpec { files: vec![file], ..bump() };
    assert!(!applied(&created, &bumped));
    let mut written = bumped.clone();
    written.insert("k8s/policy.yaml".into(), "a: 1\n".into());
    assert!(applied(&created, &written));
    assert!(!applied(&ProposalSpec { replacements: Vec::new(), ..bump() }, &bumped));
}

#[test]
fn the_delivered_change_is_the_one_the_pull_request_carries() {
    let change = |key: &str, value: &str| ValueChange {
        file: format!("{APP}/helmrelease.yaml"),
        document: Some("HelmRelease/shop".into()),
        key: format!("spec.values.controllers.shop.containers.app.securityContext.{key}"),
        value: value.into(),
        reason: String::new(),
    };
    let strict = vec![change("readOnlyRootFilesystem", "true"), change("seccompProfile.type", "RuntimeDefault")];
    let minimal = Candidate { name: "minimal".into(), body: "Minimal".into(), changes: vec![change("allowPrivilegeEscalation", "false")], ..Candidate::default() };
    let spec = ProposalSpec { candidate: "strict".into(), replacements: Vec::new(), changes: strict.clone(), fallbacks: vec![minimal.clone()], ..bump() };
    let mut policy = RemediationPolicySpec::default();
    let sources = policy.sources.fingerprint();
    let carried = |spec: &ProposalSpec, policy: &RemediationPolicySpec, status: ProposalStatus| {
        let mut proposal = Proposal::new("shop", spec.clone());
        proposal.metadata.generation = Some(2);
        proposal.status = Some(ProposalStatus { observed_generation: status.observed_generation.or(Some(2)), ..status });
        delivered(&proposal, policy).map(|spec| spec.changes)
    };
    let opened = |candidate: &str| ProposalStatus { candidate: Some(candidate.into()), sources: Some(sources.clone()), ..ProposalStatus::default() };
    assert_eq!(carried(&spec, &policy, opened("strict")), Some(strict.clone()));
    assert_eq!(carried(&spec, &policy, opened("minimal")), Some(minimal.changes.clone()));
    assert_eq!(carried(&spec, &policy, ProposalStatus { candidate: None, ..opened("") }), Some(strict));
    assert_eq!(carried(&spec, &policy, opened("gone")), None);
    assert_eq!(carried(&spec, &policy, ProposalStatus { earlier_change: true, ..opened("strict") }), None);
    assert_eq!(carried(&spec, &policy, ProposalStatus { observed_generation: Some(1), ..opened("strict") }), None);

    policy.sources.seccomp_default = true;
    assert_eq!(carried(&spec, &policy, opened("strict")), None);
    let current = ProposalStatus { sources: Some(policy.sources.fingerprint()), ..opened("strict") };
    assert_eq!(carried(&spec, &policy, current), Some(vec![change("readOnlyRootFilesystem", "true")]));
    let plain = ProposalSpec { changes: minimal.changes.clone(), fallbacks: Vec::new(), ..spec };
    assert_eq!(carried(&plain, &policy, opened("strict")), Some(minimal.changes));
}

#[tokio::test]
async fn changes_that_render_fields_kubernetes_rejects_are_blocked() {
    let misplaced = RENDERED.replace("        runAsNonRoot: true\n", "        runAsNonRoot: true\n        allowPrivilegeEscalation: false\n");
    let templates = FakeTemplates { renderings: vec![rendering(RENDERED, &misplaced)], calls: Mutex::new(0) };
    let (blocked, pairs) = schema_gate(run_gate(&bump()).await, &templates, &base()).await.unwrap();
    assert!(!blocked.passed());
    assert_eq!(pairs.len(), 1);
    assert_eq!(blocked.problems(), "schema: HelmRelease store/shop: Deployment/shop: /spec/template/spec/securityContext has unknown fields allowPrivilegeEscalation");
    let mut status = ProposalStatus::default();
    let forge = FakeForge::default();
    submit(&bump(), &blocked, "c0ffee", 5, &forge, &mut status).await.unwrap();
    assert_eq!(status.phase, ProposalPhase::Blocked);
    assert!(status.pull_request.is_none());

    let inherited = FakeTemplates { renderings: vec![rendering(&misplaced, &misplaced.replace("4.0.12", "4.0.13"))], calls: Mutex::new(0) };
    let (passed, _) = schema_gate(run_gate(&bump()).await, &inherited, &base()).await.unwrap();
    assert!(passed.passed(), "{}", passed.problems());
    assert_eq!(check(&passed, "schema").message, "1 render with no new schema problems");

    let mut spec = bump();
    spec.replacements[0].find = "tag: 9.9.9".into();
    let (failed, pairs) = schema_gate(run_gate(&spec).await, &templates, &base()).await.unwrap();
    assert!(pairs.is_empty());
    assert!(failed.checks.iter().all(|check| check.name != "schema"));
    assert_eq!(*templates.calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn clean_bump_passes_every_check() {
    let renderer = FakeRender::default();
    let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
    assert!(gate.passed(), "{}", gate.problems());
    let names: Vec<&str> = gate.checks.iter().map(|check| check.name.as_str()).collect();
    assert_eq!(names, ["paths", "replacements", "values", "new-files", "yaml", "not-empty", "public-text", "public-files", "secrets", "render"]);
    assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string()]);
    assert_eq!(check(&gate, "render").message, format!("kustomize build passed for {APP}"));
    assert_eq!(gate.changed.len(), 1);
    let diff = gate.diff.expect("diff");
    assert_eq!(
        diff,
        format!(
            "--- a/{APP}/helmrelease.yaml\n+++ b/{APP}/helmrelease.yaml\n@@ -6,4 +6,4 @@\n   values:\n     image:\n       repository: ghcr.io/example/shop\n-      tag: 4.0.11\n+      tag: 4.0.12\n"
        )
    );
}

#[tokio::test]
async fn paths_stay_under_the_prefix_and_outside_github() {
    let mut spec = bump();
    spec.replacements.push(replacement(".github/workflows/ci.yaml", "push", "pull_request", 1));
    spec.files.push(FileChange { path: "nodes/patch.yaml".into(), content: Some("a: 1\n".into()) });
    spec.files.push(FileChange { path: "k8s/../secret.yaml".into(), content: Some("a: 1\n".into()) });
    let renderer = FakeRender::default();
    let blocked = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
    let paths = check(&blocked, "paths");
    assert!(!paths.passed);
    assert!(paths.message.contains(".github/workflows/ci.yaml is protected: the code host reads .github"), "{}", paths.message);
    assert!(paths.message.contains("nodes/patch.yaml is outside k8s/"), "{}", paths.message);
    assert!(paths.message.contains("\"k8s/../secret.yaml\" is not a clean relative path"), "{}", paths.message);
    assert!(blocked.checks.iter().all(|check| check.name != "render"));
    assert!(renderer.seen.lock().unwrap().is_empty());

    let mut spec = bump();
    spec.replacements = vec![replacement(".github/workflows/ci.yaml", "push", "pull_request", 1)];
    let unprefixed = gate(&spec, &base(), &repository(""), &FakeRender::default()).await.unwrap();
    assert!(!check(&unprefixed, "paths").passed);
}

#[test]
fn names_the_code_host_reads_are_protected_at_any_depth() {
    let github = forges::protected(RepositoryProvider::GitHub);
    let several = [".ci", "pipelines"];
    let cases = [
        ("shop/app.yaml", "", github, None),
        (".github/workflows/ci.yaml", "", github, Some(".github/workflows/ci.yaml is protected: the code host reads .github")),
        ("k8s/web/.github/ci.yaml", "k8s/", github, Some("k8s/web/.github/ci.yaml is protected: the code host reads .github")),
        ("k8s/.github", "k8s/", github, Some("k8s/.github is protected: the code host reads .github")),
        ("k8s/.github-web/app.yaml", "k8s/", github, None),
        ("web/app.yaml", "k8s/", github, Some("web/app.yaml is outside k8s/")),
        ("k8s/pipelines/web.yaml", "k8s/", &several, Some("k8s/pipelines/web.yaml is protected: the code host reads pipelines")),
        (".github/workflows/ci.yaml", "", &several, None),
    ];
    for (path, prefix, protected, problem) in cases {
        assert_eq!(path_problem(path, prefix, protected).as_deref(), problem, "{path} below {prefix:?} without {protected:?}");
    }
    assert_eq!(within("", github), "every path is outside .github");
    assert_eq!(within("", &several), "every path is outside .ci and pipelines");
    assert_eq!(within("k8s/", github), "every path is under k8s/");
}

#[test]
fn bad_branch_settings_fail_instead_of_blocking() {
    let mut status = ProposalStatus::default();
    assert!(misconfigured("main", &repository("k8s/"), &mut status));
    assert_eq!(status.phase, ProposalPhase::Failed);
    assert_eq!(status.message.as_deref(), Some("Configuration error: main is not a branch under remediation/; main is the base branch"));
    for branch in ["remediation/a..b", "remediation/", "remediation/x y", ""] {
        assert!(misconfigured(branch, &repository("k8s/"), &mut ProposalStatus::default()), "{branch}");
    }
    let unprefixed = RepositorySpec { branch_prefix: String::new(), ..repository("k8s/") };
    let mut status = ProposalStatus::default();
    assert!(misconfigured("remediation/shop-0a1b2c3d4e", &unprefixed, &mut status));
    assert_eq!(status.message.as_deref(), Some("Configuration error: the policy has no branch prefix"));
    let mut status = ProposalStatus::default();
    assert!(!misconfigured("remediation/shop-0a1b2c3d4e", &repository("k8s/"), &mut status));
    assert_eq!(status, ProposalStatus::default());
}

#[tokio::test]
async fn replacements_match_exactly_their_count() {
    let mut spec = bump();
    spec.replacements = vec![
        replacement(&format!("{APP}/helmrelease.yaml"), "shop", "orders", 1),
        replacement(&format!("{APP}/missing.yaml"), "a", "b", 1),
        replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1),
    ];
    let gate = run_gate(&spec).await;
    let replacements = check(&gate, "replacements");
    assert!(!replacements.passed);
    assert_eq!(
        replacements.message,
        format!("replacement 1 in {APP}/helmrelease.yaml: found 2 times, expected 1; replacement 2 in {APP}/missing.yaml: the file does not exist")
    );
    assert!(!gate.passed());

    let mut spec = bump();
    spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "shop", "orders", 2)];
    let gate = run_gate(&spec).await;
    assert!(gate.passed(), "{}", gate.problems());
    assert_eq!(gate.changed[&format!("{APP}/helmrelease.yaml")].matches("orders").count(), 2);
}

#[tokio::test]
async fn new_files_may_only_be_created() {
    let mut spec = bump();
    spec.replacements.clear();
    spec.files = vec![
        FileChange { path: format!("{APP}/kustomization.yaml"), content: Some("resources: []\n".into()) },
        FileChange { path: format!("{APP}/README.md"), content: Some("hello\n".into()) },
        FileChange { path: format!("{APP}/empty.yaml"), content: None },
    ];
    let gate = run_gate(&spec).await;
    let created = check(&gate, "new-files");
    assert!(!created.passed);
    assert_eq!(
        created.message,
        format!("{APP}/kustomization.yaml already exists; {APP}/README.md must be a .yaml or .yml file; {APP}/empty.yaml has no content")
    );

    let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: shop\n";
    spec.files = vec![FileChange { path: format!("{APP}/networkpolicy.yaml"), content: Some(policy.into()) }];
    let gate = run_gate(&spec).await;
    assert!(gate.passed(), "{}", gate.problems());
    assert_eq!(gate.diff.expect("diff"), format!("--- /dev/null\n+++ b/{APP}/networkpolicy.yaml\n@@ -0,0 +1,4 @@\n+apiVersion: networking.k8s.io/v1\n+kind: NetworkPolicy\n+metadata:\n+  name: shop\n"));
}

#[tokio::test]
async fn value_changes_need_an_existing_file() {
    let mut spec = bump();
    spec.changes = vec![ValueChange { file: format!("{APP}/values.yaml"), key: "image.tag".into(), value: "4.0.12".into(), ..ValueChange::default() }];
    let gate = run_gate(&spec).await;
    let values = check(&gate, "values");
    assert!(!values.passed);
    assert_eq!(values.message, format!("image.tag in {APP}/values.yaml: the file does not exist"));
}

#[tokio::test]
async fn shared_values_are_overridden_locally_and_named_in_the_body() {
    let release = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app: &container\n            image:\n              repository: ghcr.io/example/shop\n            securityContext:\n              readOnlyRootFilesystem: true\n      cleanup:\n        containers:\n          app:\n            <<: *container\n            args: [clean]\n";
    let mut snapshot = base();
    snapshot.insert(format!("{APP}/helmrelease.yaml"), release.into());
    let mut spec = bump();
    spec.replacements.clear();
    spec.changes = vec![ValueChange {
        file: format!("{APP}/helmrelease.yaml"),
        key: "spec.values.controllers.cleanup.containers.app.securityContext.seccompProfile.type".into(),
        value: "RuntimeDefault".into(),
        ..ValueChange::default()
    }];
    let gate = gate(&spec, &snapshot, &repository("k8s/"), &FakeRender::default()).await.unwrap();
    assert!(gate.passed(), "{}", gate.problems());
    let note = "`spec.values.controllers.cleanup.containers.app.securityContext` was shared through a YAML anchor and is now overridden locally";
    assert_eq!(check(&gate, "values").message, format!("1 value set; {note}"));
    let content = &gate.changed[&format!("{APP}/helmrelease.yaml")];
    let local = "            <<: *container\n            args: [clean]\n            securityContext:\n              readOnlyRootFilesystem: true\n              seccompProfile:\n                type: RuntimeDefault\n";
    assert!(content.ends_with(local), "{content}");
    let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap();
    let body = forge.proposed.lock().unwrap()[0].body.clone();
    assert_eq!(body, format!("Issue:\n- The image is out of date\n\nSolution:\n- Use the newer release\n- {note}\n"));
    assert!(sanitize::public_text(&body, &Hosts::default()).is_empty());

    let plain = run_gate(&bump()).await;
    assert_eq!(check(&plain, "values").message, "0 values set");
    assert_eq!(plain.draft(&bump(), "base").body, bump().body);
}

#[test]
fn notes_name_the_overridden_values_only_when_they_are_safe_to_publish() {
    let paths = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
    assert_eq!(shared_note(&[]), None);
    assert_eq!(shared_note(&paths(&["a.b"])).as_deref(), Some("`a.b` was shared through a YAML anchor and is now overridden locally"));
    assert_eq!(shared_note(&paths(&["a.b", "c[0]"])).as_deref(), Some("`a.b` and `c[0]` were shared through a YAML anchor and are now overridden locally"));
    assert_eq!(
        shared_note(&paths(&["a", "b", "c", "d", "e"])).as_deref(),
        Some("`a`, `b`, `c` and 2 other values were shared through a YAML anchor and are now overridden locally")
    );
    assert_eq!(shared_note(&paths(&["spec.values.app.internal"])).as_deref(), Some("a value shared through a YAML anchor is now overridden locally"));
    assert_eq!(shared_note(&paths(&["a", "\"b.c/d\""])).as_deref(), Some("values shared through a YAML anchor are now overridden locally"));
    let hosts: Hosts = ["web.shop"].into_iter().collect();
    assert_eq!(super::gate::shared_note(&paths(&["web.shop"]), &hosts).as_deref(), Some("a value shared through a YAML anchor is now overridden locally"));
    assert_eq!(noted("Solution:\n- Set it", "a value shared through a YAML anchor is now overridden locally"), "Solution:\n- Set it\n- A value shared through a YAML anchor is now overridden locally");
    assert_eq!(noted("Solution:\n- Set it\n", "a second line"), "Solution:\n- Set it\n- A second line\n");
}

#[tokio::test]
async fn changed_yaml_must_still_parse() {
    let mut spec = bump();
    spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: [4.0.12", 1)];
    let gate = run_gate(&spec).await;
    let yaml = check(&gate, "yaml");
    assert!(!yaml.passed);
    assert!(yaml.message.starts_with(&format!("{APP}/helmrelease.yaml no longer parses")), "{}", yaml.message);

    spec.replacements = vec![replacement("k8s/apps/store/broken.yaml", "a:", "b:", 1)];
    let gate = run_gate(&spec).await;
    assert!(check(&gate, "yaml").passed, "{}", gate.problems());
}

#[tokio::test]
async fn empty_changes_are_blocked() {
    let mut spec = bump();
    spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.11", 1)];
    let gate = run_gate(&spec).await;
    let empty = check(&gate, "not-empty");
    assert!(!empty.passed);
    assert_eq!(empty.message, "the change does not modify any file");
}

#[tokio::test]
async fn hostnames_of_the_cluster_are_checked_in_the_texts_and_the_added_lines() {
    let hosts: Hosts = ["web.shop", "shop.example.org"].into_iter().collect();
    let mut spec = bump();
    let passed = super::gate::gate(&spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
    assert!(passed.passed(), "{}", passed.problems());
    spec.title = "Move web.shop to 4.0.12".into();
    spec.body = "Solution:\n- See https://shop.example.org/status".into();
    spec.replacements[0].replace = "tag: 4.0.12 # http://web.shop:80".into();
    let refused = super::gate::gate(&spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
    assert_eq!(check(&refused, "public-text").message, "the title has the internal hostname web.shop; the body has the internal hostname shop.example.org");
    assert_eq!(check(&refused, "public-files").message, format!("{APP}/helmrelease.yaml adds the internal hostname web.shop"));
    assert!(!check(&refused, "public-text").passed && !check(&refused, "public-files").passed);
}

#[tokio::test]
async fn a_hostname_that_the_changed_files_already_contain_is_no_news() {
    let hosts: Hosts = ["images.example.org", "web.shop"].into_iter().collect();
    let mut files = base();
    let release = format!("{APP}/helmrelease.yaml");
    let used = files[&release].replace("ghcr.io/example/", "images.example.org/");
    assert_ne!(used, files[&release]);
    let mut spec = bump();
    spec.body = "Solution:\n- Update images.example.org/shop to 4.0.12".into();
    spec.replacements[0].replace = "tag: 4.0.12 # images.example.org/shop".into();
    let run = async |spec: &ProposalSpec, files: &Files| super::gate::gate(spec, files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
    let refused = run(&spec, &files).await;
    assert_eq!(check(&refused, "public-text").message, "the body has the internal hostname images.example.org");
    assert!(!check(&refused, "public-files").passed);

    files.insert("k8s/apps/other.yaml".into(), "image: images.example.org/other:1".into());
    assert!(!check(&run(&spec, &files).await, "public-text").passed);

    files.insert(release.clone(), used.clone());
    let named = run(&spec, &files).await;
    assert!(named.passed(), "{}", named.problems());

    spec.body = "Solution:\n- Update images.example.org/shop for data.images.example.org and http://web.shop".into();
    let problems = check(&run(&spec, &files).await, "public-text").message.clone();
    assert_eq!(problems, "the body has the internal hostname data.images.example.org, the internal hostname web.shop");

    files.insert(release, format!("{used}# nas.local\n"));
    spec.body = "Solution:\n- See nas.local".into();
    assert_eq!(check(&run(&spec, &files).await, "public-text").message, "the body has the internal hostname nas.local");
}

#[tokio::test]
async fn only_a_host_that_a_changed_file_names_itself_may_be_named() {
    let cases = [
        ("web.shop", "url: http://web.shop.svc.cluster.local", "web.shop", false),
        ("web.shop", "url: http://data.web.shop", "web.shop", false),
        ("web.shop", "url: http://web.shop-old", "web.shop", false),
        ("web.shop", "key: my_web.shop", "web.shop", false),
        ("web.shop", "host: nas.lan", "nas.lan", false),
        ("*.example.org", "host: \"*.example.org\"", "api.example.org", false),
        ("*.example.org", "host: web.example.org", "api.example.org", false),
        ("auth.example.org", "host: other.example.com", "auth.example.org", false),
        ("web.shop", "glob: web.shop-*", "web.shop", true),
        ("*.example.org", "host: \"*.example.org\"", "example.org", true),
        ("example.org", "mail: me@example.org", "example.org", true),
        ("auth.example.org", "host: Auth.Example.ORG", "auth.example.org", true),
        ("auth.example.org", "# see https://auth.example.org/admin", "auth.example.org", true),
    ];
    for (host, line, text, named) in cases {
        let mut files = base();
        files.insert(format!("{APP}/helmrelease.yaml"), format!("{HELMRELEASE}    {line}\n"));
        let spec = ProposalSpec { body: format!("Solution:\n- See {text}"), ..bump() };
        let gate = super::gate::gate(&spec, &files, &repository("k8s/"), &FakeRender::default(), &[host].iter().collect()).await.unwrap();
        let problems = if named { String::new() } else { format!("public-text: the body has the internal hostname {text}") };
        assert_eq!(gate.problems(), problems, "{line}");
    }
}

#[tokio::test]
async fn the_registries_of_the_images_a_change_is_about_are_no_news() {
    let release = format!("{APP}/helmrelease.yaml");
    let (running, patched, worker) = ("ghcr.io/example/shop", "registry.example/patched/ghcr.io/example/shop", "registry.example/team/worker");
    let moved = |find: &str, replace: &str| replacement(&release, find, replace, 1);
    let patch = ProposalSpec {
        body: format!("Solution:\n- Move {running} to {patched}:4.0.11-patched"),
        replacements: vec![moved(&format!("repository: {running}"), &format!("repository: {patched}")), moved("tag: 4.0.11", "tag: 4.0.11-patched")],
        ..bump()
    };
    let default = ProposalSpec { body: format!("Solution:\n- Override {worker} from 4.0.11 to 4.0.12 in the HelmRelease values"), ..bump() };
    for host in ["ghcr.io", "*.io"] {
        let named = gate_with(&[host], &ProposalSpec { body: format!("Solution:\n- Update {running} from 4.0.11 to 4.0.12"), ..bump() }).await;
        assert!(named.passed(), "{host}: {}", named.problems());
    }
    let image = |name: &str| Some(ImageTarget { name: name.into(), ..ImageTarget::default() });
    for (spec, base, target) in [(patch, running, patched), (default, worker, worker)] {
        for hosts in [["registry.example", "web.shop"], ["*.registry.example", "web.shop"]] {
            let refused = gate_with(&hosts, &spec).await;
            assert_eq!(check(&refused, "public-text").message, "the body has the internal hostname registry.example");
            let option = RemediationOption { base: image(base), target: image(target), ..RemediationOption::default() };
            let about = ProposalSpec { names: actions::names(&option), ..spec.clone() };
            let passed = gate_with(&hosts, &about).await;
            assert!(passed.passed(), "{}", passed.problems());
            let strayed = ProposalSpec { body: format!("{} next to cdn.registry.example and web.shop", spec.body), ..about };
            let problems = gate_with(&hosts, &strayed).await.problems();
            assert_eq!(problems, "public-text: the body has the internal hostname cdn.registry.example, the internal hostname web.shop");
        }
    }
    let short = engine::image_target(&ImageRef::parse("redis:7.2").unwrap());
    let mut elsewhere = base();
    elsewhere.insert(release.clone(), HELMRELEASE.replace(&format!("      repository: {running}\n"), ""));
    elsewhere.insert(format!("{APP}/values.yaml"), format!("image:\n  repository: {worker}\n"));
    let other = ImageTarget { name: worker.into(), ..short.clone() };
    for (files, host, image) in [(base(), "docker.io", short), (elsewhere, "registry.example", other)] {
        let hosts: Hosts = [host].into_iter().collect();
        let spec = ProposalSpec { body: format!("Solution:\n- Update {} to the newer build", image.name), ..bump() };
        let refused = super::gate::gate(&spec, &files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
        assert_eq!(check(&refused, "public-text").message, format!("the body has the internal hostname {host}"));
        let option = RemediationOption { base: Some(image.clone()), target: Some(image), ..RemediationOption::default() };
        let about = ProposalSpec { names: actions::names(&option), ..spec };
        let passed = super::gate::gate(&about, &files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
        assert!(passed.passed(), "{host}: {}", passed.problems());
    }
}

#[tokio::test]
async fn a_hostname_is_not_allowed_because_an_analyst_put_it_into_a_change() {
    let hosts = ["registry.example", "web.shop"];
    let image = |name: &str| Some(ImageTarget { name: name.into(), ..ImageTarget::default() });
    let option = RemediationOption { base: image("ghcr.io/example/shop"), target: image("ghcr.io/example/shop"), ..RemediationOption::default() };
    let about = ProposalSpec { names: actions::names(&option), ..bump() };
    assert!(gate_with(&hosts, &about).await.passed());
    let summary = ProposalSpec { body: "Solution:\n- Update shop as registry.example asks".into(), ..about.clone() };
    assert_eq!(gate_with(&hosts, &summary).await.problems(), "public-text: the body has the internal hostname registry.example");
    let release = format!("{APP}/helmrelease.yaml");
    let value = |value: &str| ValueChange { file: release.clone(), document: Some("HelmRelease/shop".into()), key: "spec.values.url".into(), value: value.into(), reason: String::new() };
    for (value, host) in [(value("registry.example/team/web"), "registry.example"), (value("{apiVersion: web.shop/v1}"), "web.shop"), (value("{web.shop/team: store}"), "web.shop")] {
        let changed = ProposalSpec { replacements: Vec::new(), changes: vec![value], ..about.clone() };
        assert_eq!(gate_with(&hosts, &changed).await.problems(), format!("public-files: {release} adds the internal hostname {host}"));
    }
}

const POLICY: &str = concat!(
    "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: web\n  labels:\n    example.org/team: store\n",
    "spec:\n  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: web\n    matchExpressions:\n      - key: example.net/tier\n        operator: Exists\n  policyTypes:\n    - Egress\n"
);

fn network_policy(content: &str) -> ProposalSpec {
    ProposalSpec {
        title: "Add a network policy for web".into(),
        body: "Solution:\n- Add a network policy for web from its observed traffic".into(),
        replacements: vec![replacement(&format!("{APP}/kustomization.yaml"), "  - ./helmrelease.yaml", "  - ./helmrelease.yaml\n  - ./networkpolicy.yaml", 1)],
        files: vec![FileChange { path: format!("{APP}/networkpolicy.yaml"), content: Some(content.into()) }],
        ..bump()
    }
}

#[tokio::test]
async fn api_groups_and_key_prefixes_of_a_new_file_are_no_news() {
    for host in ["shop.example.org", "*.io", "k8s.io", "*.k8s.io", "networking.k8s.io", "kubernetes.io", "example.org", "*.example.org", "example.net"] {
        let gate = gate_with(&[host], &network_policy(POLICY)).await;
        assert!(gate.passed(), "{host}: {}", gate.problems());
    }
}

#[tokio::test]
async fn names_that_a_new_file_took_from_the_cluster_stay_refused() {
    let hosts = ["web.shop", "example.org"];
    let cases = [
        ("example.org/team: store", "example.org/team: web.shop", "web.shop"),
        ("  labels:\n", "  annotations:\n    example.org/docs: https://wiki.example.org/web\n  labels:\n", "wiki.example.org"),
        ("example.org/team: store", "example.org/web.shop: store", "web.shop"),
        ("key: example.net/tier", "key: web.shop", "web.shop"),
        ("operator: Exists", "operator: In\n        values: [web.shop/a]", "web.shop"),
        ("spec:\n", "spec:\n  # talks to web.shop\n", "web.shop"),
    ];
    for (from, to, host) in cases {
        assert_eq!(POLICY.matches(from).count(), 1, "{from}");
        let gate = gate_with(&hosts, &network_policy(&POLICY.replace(from, to))).await;
        assert_eq!(gate.problems(), format!("public-files: {APP}/networkpolicy.yaml adds the internal hostname {host}"), "{to}");
        assert!(gate.hostnames, "{to}");
    }
}

#[tokio::test]
async fn only_a_change_refused_for_nothing_but_hostnames_of_the_cluster_may_be_tried_again() {
    let titled = |title: &str| ProposalSpec { title: title.into(), ..bump() };
    let release = format!("{APP}/helmrelease.yaml");
    let added = |text: &str| ProposalSpec { replacements: vec![replacement(&release, "tag: 4.0.11", &format!("tag: 4.0.12 {text}"), 1)], ..bump() };
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let key = "AKIAABCDEFGHIJKLMNOP\u{2460}";
    let cases = [
        (bump(), true, false),
        (titled("Bump web.shop to 4.0.12"), false, true),
        (added("# web.shop"), false, true),
        (ProposalSpec { title: "Bump web.shop to 4.0.12".into(), ..added("# web.shop") }, false, true),
        (titled("Bump web.shop to 4.0.12 for CVE-2099-0001"), false, false),
        (titled("Bump web.shop on nas.local"), false, false),
        (titled("Bump web.shop on 192.0.2.10"), false, false),
        (ProposalSpec { title: "Bump web.shop to 4.0.12".into(), ..added("# 192.0.2.10") }, false, false),
        (added(&format!("# web.shop {token}")), false, false),
        (added(&format!("# web.shop {key}")), false, false),
        (ProposalSpec { replacements: vec![replacement(&release, "tag: 9.9.9", "tag: 4.0.12", 1)], ..titled("Bump web.shop to 4.0.12") }, false, false),
        (titled("Bump nas.local to 4.0.12"), false, false),
    ];
    for (spec, passed, hostnames) in cases {
        let gate = gate_with(&["web.shop"], &spec).await;
        assert_eq!((gate.passed(), gate.hostnames), (passed, hostnames), "{}: {}", spec.title, gate.problems());
        let mut status = ProposalStatus::default();
        submit(&spec, &gate, "", 5, &FakeForge::default(), &mut status).await.unwrap();
        assert_eq!((status.phase == ProposalPhase::Blocked, status.blocked_by_hostnames), (!passed, hostnames), "{}", spec.title);
    }
    let broken = FakeRender::breaking("tag: 4.0.12", "missing.yaml not found");
    let gate = gate(&bump(), &base(), &repository("k8s/"), &broken).await.unwrap();
    assert!(!gate.passed() && !gate.hostnames);
}

#[tokio::test]
async fn public_text_is_checked_on_title_body_and_branch() {
    let mut spec = bump();
    spec.title = "Fix CVE-2099-0001 in shop".into();
    spec.body = "Removes 3 critical findings".into();
    let gate = run_gate(&spec).await;
    let public = check(&gate, "public-text");
    assert!(!public.passed);
    assert_eq!(public.message, "the title has CVE id CVE-2099-0001; the body has the severity count \"3 critical\"");
}

#[tokio::test]
async fn added_secrets_block_and_hide_the_diff() {
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let mut spec = bump();
    spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", &format!("tag: 4.0.12\n      auth: {token}"), 1)];
    let gate = run_gate(&spec).await;
    let secrets = check(&gate, "secrets");
    assert!(!secrets.passed);
    assert_eq!(secrets.message, format!("{APP}/helmrelease.yaml adds a GitHub token"));
    assert!(gate.diff.is_none());
    assert!(!gate.problems().contains(&token));
}

#[tokio::test]
async fn added_lines_must_be_safe_to_publish() {
    let mut spec = bump();
    spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12 # drops CVE-2099-0001", 1)];
    let blocked = run_gate(&spec).await;
    let public = check(&blocked, "public-files");
    assert!(!public.passed);
    assert_eq!(public.message, format!("{APP}/helmrelease.yaml adds CVE id CVE-2099-0001"));
    assert!(blocked.checks.iter().all(|check| check.name != "render"));

    let hosted = HELMRELEASE.replace("    image:\n", "    url: http://shop.store.svc.cluster.local\n    image:\n");
    let tree = files(&[(&format!("{APP}/helmrelease.yaml"), &hosted), (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)]);
    let untouched = gate(&bump(), &tree, &repository("k8s/"), &FakeRender::default()).await.unwrap();
    assert!(untouched.passed(), "{}", untouched.problems());
}

#[tokio::test]
async fn render_errors_block_with_their_tail() {
    let renderer = FakeRender::breaking("tag: 4.0.12", &format!("{} accumulating resources: missing.yaml not found", "noise ".repeat(100)));
    let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
    let render = check(&gate, "render");
    assert!(!render.passed);
    assert!(render.message.ends_with("accumulating resources: missing.yaml not found"), "{}", render.message);
    assert!(render.message.chars().count() <= RENDER_TAIL + 3);
    assert!(gate.problems().starts_with("render: ..."));
    assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string(), APP.to_string()]);
}

#[tokio::test]
async fn a_base_that_does_not_render_is_retried() {
    let renderer = FakeRender::breaking("shop", "accumulating resources: missing.yaml not found");
    let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
    assert_eq!(format!("{error:#}"), format!("The base does not render: kustomize build {APP}: accumulating resources: missing.yaml not found"));
    let mut status = ProposalStatus::default();
    assert_eq!(setback(&mut status, &error), Some(RETRY));
    assert_eq!(status.phase, ProposalPhase::Pending);
    assert!(status.message.as_deref().unwrap_or_default().starts_with("Retrying in 5 minutes: The base does not render"));
}

#[tokio::test]
async fn a_base_failure_status_is_stable_between_attempts() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = tempfile::tempdir().unwrap();
    let fake = scratch.path().join("kustomize");
    std::fs::write(&fake, "#!/bin/sh\necho \"Error: accumulating resources: open $3/missing.yaml: no such file or directory\" >&2\nexit 1\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let renderer = Kustomize { binary: fake, workdir: scratch.path().join("proposals") };
    let mut statuses = Vec::new();
    for _ in 0..2 {
        let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &error), Some(RETRY));
        statuses.push(status);
    }
    assert_eq!(statuses[0], statuses[1]);
    let message = statuses[0].message.clone().unwrap_or_default();
    assert!(message.contains(&format!("open {APP}/missing.yaml")) && !message.contains(&*scratch.path().to_string_lossy()), "{message}");
}

#[test]
fn render_errors_name_paths_inside_the_repository() {
    let root = Path::new("/tmp/remediator/proposals/proposal-AbC123");
    let other = Path::new("/tmp/remediator/proposals/proposal-XyZ789");
    let full = "kustomize build failed: open /tmp/remediator/proposals/proposal-AbC123/k8s/apps/a.yaml: no such file or directory";
    assert_eq!(relative(full, root), "kustomize build failed: open k8s/apps/a.yaml: no such file or directory");
    assert_eq!(relative("kustomize build failed: lstat /tmp/remediator/proposals/proposal-AbC123: not found", root), "kustomize build failed: lstat .: not found");
    let cut = |rest: &str| format!("kustomize build failed: ...{rest}/k8s/apps/a.yaml: no such file or directory");
    assert_eq!(relative(&cut("bC123"), root), "kustomize build failed: ...no such file or directory");
    assert_eq!(relative(&cut("yZ789"), other), relative(&cut("bC123"), root));
    assert_eq!(relative("kustomize build failed: missing.yaml not found", root), "kustomize build failed: missing.yaml not found");
}

#[test]
fn a_scheduled_retry_waits_until_it_is_due() {
    let start = DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc);
    let later = |seconds| start + chrono::TimeDelta::seconds(seconds);
    let mut proposal = Proposal::new("shop-0a1b2c3d4e", bump());
    proposal.metadata.generation = Some(3);
    let pending = ProposalStatus { observed_generation: Some(3), retry_at: crate::base::retry::after(start, RETRY), ..with_phase(ProposalPhase::Pending) };
    proposal.status = Some(pending.clone());
    assert_eq!(idle(&proposal, later(60)), Some(Action::requeue(Duration::from_secs(240))));
    assert_eq!(idle(&proposal, later(300)), None);
    proposal.metadata.generation = Some(4);
    assert_eq!(idle(&proposal, later(60)), None);
    proposal.metadata.generation = Some(3);
    let kept = ProposalStatus { phase: ProposalPhase::Blocked, pull_request: Some(pull_ref()), ..pending.clone() };
    proposal.status = Some(kept.clone());
    assert_eq!(idle(&proposal, later(60)), Some(Action::requeue(Duration::from_secs(240))));
    proposal.status = Some(ProposalStatus { pull_request: None, ..kept });
    assert_eq!(idle(&proposal, later(60)), Some(Action::await_change()));
    proposal.status = Some(ProposalStatus { phase: ProposalPhase::Merged, pull_request: Some(pull_ref()), ..pending });
    assert_eq!(idle(&proposal, later(0)), Some(Action::await_change()));
    proposal.status = None;
    assert_eq!(idle(&proposal, later(0)), None);
}

#[test]
fn only_a_changed_status_is_written_with_its_retry_time() {
    let now = DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc);
    let before = ProposalStatus {
        observed_generation: Some(3),
        message: Some("Retrying in 5 minutes: GitHub answered 502 Bad Gateway".into()),
        updated_at: Some("2026-12-11T09:55:00Z".into()),
        retry_at: Some("2026-12-11T10:00:00Z".into()),
        ..with_phase(ProposalPhase::Pending)
    };
    let again = ProposalStatus { updated_at: None, retry_at: None, ..before.clone() };
    assert_eq!(changed(&before, again, Some(RETRY), now), None);
    let moved = ProposalStatus { message: Some("The base branch moved, checking the change again".into()), ..before.clone() };
    let written = changed(&before, moved, Some(RECHECK), now).unwrap();
    assert_eq!(written.updated_at.as_deref(), Some("2026-12-11T10:00:00Z"));
    assert_eq!(written.retry_at.as_deref(), Some("2026-12-11T10:00:15Z"));
    let blocked = ProposalStatus { phase: ProposalPhase::Blocked, ..before.clone() };
    assert_eq!(changed(&before, blocked, None, now).unwrap().retry_at, None);
}

#[tokio::test]
async fn render_infrastructure_problems_are_retried() {
    let renderer = FakeRender { unavailable: true, ..FakeRender::default() };
    let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
    assert!(format!("{error:#}").contains("No space left on device"));
}

#[tokio::test]
async fn new_directories_that_do_not_render_are_blocked() {
    let directory = "k8s/apps/store/extra";
    let mut spec = bump();
    spec.replacements.clear();
    spec.files = vec![
        FileChange { path: format!("{directory}/kustomization.yaml"), content: Some("resources:\n  - ./policy.yaml\n".into()) },
        FileChange { path: format!("{directory}/policy.yaml"), content: Some("kind: Broken\n".into()) },
    ];
    let renderer = FakeRender::breaking("kind: Broken", "no matches for kind Broken");
    let gate = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
    let render = check(&gate, "render");
    assert!(!render.passed);
    assert_eq!(render.message, format!("kustomize build {directory}: no matches for kind Broken"));
    assert_eq!(*renderer.seen.lock().unwrap(), vec![directory.to_string()]);
}

#[tokio::test]
async fn missing_tools_and_timeouts_are_environmental() {
    let missing = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound)).context("run kustomize");
    assert!(environmental(&missing));
    let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>()).await.unwrap_err();
    assert!(environmental(&anyhow::Error::new(elapsed).context("kustomize build timed out after 120s")));
    let killed = std::io::Error::new(std::io::ErrorKind::Interrupted, "kustomize build was stopped by signal 9");
    assert!(environmental(&anyhow::Error::new(killed)));
    assert!(!environmental(&anyhow::anyhow!("kustomize build failed: accumulating resources: missing.yaml not found")));
    assert!(!environmental(&anyhow::anyhow!("kustomize build failed: fetching https://example.com: request timed out after 30s")));
}

#[test]
fn refusals_fail_and_other_errors_retry() {
    let refused = anyhow::Error::new(Refused("GitHub refused to open the pull request: 422 Validation Failed".into())).context("propose the change");
    let mut status = ProposalStatus::default();
    assert_eq!(setback(&mut status, &refused), None);
    assert_eq!(status.phase, ProposalPhase::Failed);
    assert_eq!(status.message.as_deref(), Some("propose the change: GitHub refused to open the pull request: 422 Validation Failed"));
    let mut status = ProposalStatus::default();
    assert_eq!(setback(&mut status, &anyhow::anyhow!("read branch main: GitHub answered 502 Bad Gateway")), Some(RETRY));
    assert_eq!(status.phase, ProposalPhase::Pending);
    assert_eq!(status.message.as_deref(), Some("Retrying in 5 minutes: read branch main: GitHub answered 502 Bad Gateway"));
}

#[test]
fn the_nearest_kustomization_is_rendered() {
    let tree = files(&[
        ("k8s/apps/store/kustomization.yaml", "resources: []\n"),
        ("k8s/apps/store/shop/ks.yaml", "a: 1\n"),
        (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
        (&format!("{APP}/resources/config.yaml"), "a: 1\n"),
        ("k8s/bootstrap/nodes/config.yaml", "a: 1\n"),
    ]);
    let changed = files(&[
        ("k8s/apps/store/shop/ks.yaml", "a: 2\n"),
        (&format!("{APP}/resources/config.yaml"), "a: 2\n"),
        ("k8s/bootstrap/nodes/config.yaml", "a: 2\n"),
    ]);
    assert_eq!(app_directories(&tree, &changed), vec!["k8s/apps/store".to_string(), APP.to_string()]);
}

#[test]
fn generator_inputs_get_placeholders() {
    let kustomization = "configMapGenerator:\n  - name: scripts\n    files:\n      - watchdog.sh\n      - config.json=./resources/config.json\n      - present.yaml\n    envs:\n      - ../shared/app.env\nsecretGenerator:\n  - name: extra\n    env: ./secret.env\n";
    let tree = files(&[(&format!("{APP}/kustomization.yaml"), kustomization), (&format!("{APP}/present.yaml"), "a: 1\n")]);
    assert_eq!(
        placeholders(&tree),
        vec![
            format!("{APP}/watchdog.sh"),
            format!("{APP}/resources/config.json"),
            "k8s/apps/store/shop/shared/app.env".to_string(),
            format!("{APP}/secret.env"),
        ]
    );
    assert_eq!(resolve("k8s", "../../escape"), None);
}

#[test]
fn the_tree_is_written_inside_its_root() {
    let root = tempfile::tempdir().unwrap();
    write_tree(root.path(), &files(&[(&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)])).unwrap();
    assert_eq!(std::fs::read_to_string(root.path().join(APP).join("kustomization.yaml")).unwrap(), KUSTOMIZATION);
    assert!(write_tree(root.path(), &files(&[("../outside.yaml", "a: 1\n")])).is_err());
}

#[test]
fn distant_changes_get_separate_hunks() {
    let before: String = (1..=20).map(|line| format!("line {line}\n")).collect();
    let after = before.replace("line 2\n", "line two\n").replace("line 19\n", "line nineteen\n");
    let text = unified("k8s/a.yaml", Some(&before), &after);
    let headers: Vec<&str> = text.lines().filter(|line| line.starts_with("@@")).collect();
    assert_eq!(headers, ["@@ -1,5 +1,5 @@", "@@ -16,5 +16,5 @@"]);
    let close = before.replace("line 5\n", "line five\n");
    let close = close.replace("line 11\n", "line eleven\n");
    let text = unified("k8s/a.yaml", Some(&before), &close);
    assert_eq!(text.lines().filter(|line| line.starts_with("@@")).collect::<Vec<_>>(), ["@@ -2,13 +2,13 @@"]);
    let removed = unified("k8s/a.yaml", Some("a: 1\nb: 2\n"), "a: 1\n");
    assert_eq!(removed, "--- a/k8s/a.yaml\n+++ b/k8s/a.yaml\n@@ -1,2 +1 @@\n a: 1\n-b: 2\n");
}

#[test]
fn long_diffs_are_cut_at_a_line() {
    let text: String = (0..2000).map(|line| format!("line {line}\n")).collect();
    let capped = cap(text, DIFF_LIMIT);
    assert!(capped.len() <= DIFF_LIMIT);
    assert!(capped.ends_with(DIFF_NOTE));
    assert!(capped.trim_end_matches(DIFF_NOTE).ends_with('\n'));
    assert_eq!(cap("short\n".into(), DIFF_LIMIT), "short\n");
}

#[tokio::test]
async fn blocked_gates_do_not_reach_the_forge() {
    let mut spec = bump();
    spec.replacements[0].count = 2;
    let gate = run_gate(&spec).await;
    let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
    assert_eq!(status.phase, ProposalPhase::Blocked);
    assert!(status.message.as_deref().unwrap_or_default().starts_with("replacements: replacement 1"));
    assert!(!status.gate.is_empty());
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dry_runs_stop_after_the_gate() {
    let spec = ProposalSpec { dry_run: true, ..bump() };
    let gate = run_gate(&spec).await;
    let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
    assert_eq!(status.phase, ProposalPhase::DryRun);
    assert!(status.diff.as_deref().unwrap_or_default().contains("+      tag: 4.0.12"));
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pull_requests_the_policy_does_not_allow_are_dry_runs() {
    let spec = bump();
    assert!(held_back(&spec, &RemediationPolicySpec::default()).is_none());
    let dry_run = RemediationPolicySpec { dry_run: true, ..RemediationPolicySpec::default() };
    let disabled = RemediationPolicySpec { actions: ActionsSpec { image_bump: Mode::Disabled, ..ActionsSpec::default() }, ..RemediationPolicySpec::default() };
    for policy in [&dry_run, &disabled] {
        let held = held_back(&spec, policy).unwrap();
        assert!(held.dry_run);
        assert_eq!(serde_json::to_value(ProposalSpec { dry_run: false, ..held.clone() }).unwrap(), serde_json::to_value(&spec).unwrap());
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&held, &run_gate(&held).await, "base", 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::DryRun);
        assert!(forge.proposed.lock().unwrap().is_empty());
    }
    assert!(held_back(&ProposalSpec { dry_run: true, ..bump() }, &dry_run).is_none());
    assert!(held_back(&ProposalSpec { revert_of: Some(7), ..bump() }, &disabled).is_none());
}

#[tokio::test]
async fn full_slots_wait_for_a_free_one() {
    let gate = run_gate(&bump()).await;
    let forge = FakeForge { open: 5, head: "base".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(SLOT_WAIT));
    assert_eq!(status.phase, ProposalPhase::Gated);
    assert_eq!(status.message.as_deref(), Some("Waiting for a free pull request slot"));
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_own_open_pull_request_is_updated_even_when_slots_are_full() {
    let gate = run_gate(&bump()).await;
    let own = PullRequestRef { number: 3, url: "https://github.com/o/r/pull/3".into(), ..PullRequestRef::default() };
    let forge = FakeForge { open: 5, head: "base".into(), own: Some(own), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
    assert_eq!(status.phase, ProposalPhase::Draft);
    assert!(status.pull_request.is_some());
    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_moved_base_is_checked_again() {
    let gate = run_gate(&bump()).await;
    let forge = FakeForge { head: "newer".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(RECHECK));
    assert_eq!(status.phase, ProposalPhase::Pending);
    assert!(forge.proposed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_passing_gate_opens_a_draft() {
    let gate = run_gate(&bump()).await;
    let forge = FakeForge { open: 4, head: "base".into(), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
    assert_eq!(status.phase, ProposalPhase::Draft);
    assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
    let pull = status.pull_request.expect("pull request");
    assert_eq!((pull.number, pull.checks.as_str(), pull.head_sha.as_str()), (7, "pending", "c0ffee"));
    let proposed = forge.proposed.lock().unwrap();
    assert_eq!(proposed.len(), 1);
    assert_eq!(proposed[0].branch, "remediation/shop-0a1b2c3d4e");
    assert_eq!(proposed[0].base_sha, "base");
    assert_eq!(proposed[0].labels, vec!["remediation".to_string()]);
    let content = proposed[0].files[&format!("{APP}/helmrelease.yaml")].as_deref().unwrap_or_default();
    assert!(content.contains("tag: 4.0.12") && !content.contains("tag: 4.0.11"));
}

#[tokio::test]
async fn passing_checks_make_a_draft_ready() {
    let forge = FakeForge { pull: Some(open_pull(true, Checks::Success)), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Draft);
    assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), Some(POLL));
    assert_eq!(status.phase, ProposalPhase::Open);
    assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("success"));
    assert_eq!(*forge.readied.lock().unwrap(), vec![7]);
}

#[tokio::test]
async fn failing_or_pending_checks_keep_the_draft() {
    let forge = FakeForge { pull: Some(open_pull(true, Checks::Failure)), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Draft);
    poll(&pull_ref(), &forge, &mut status).await.unwrap();
    assert_eq!(status.phase, ProposalPhase::Draft);
    assert_eq!(status.message.as_deref(), Some("Checks failed on PR #7"));
    assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("failure"));

    let forge = FakeForge { pull: Some(open_pull(true, Checks::Pending)), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Draft);
    poll(&pull_ref(), &forge, &mut status).await.unwrap();
    assert_eq!(status.phase, ProposalPhase::Draft);
    assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
    assert!(forge.readied.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_draft_marked_ready_by_hand_is_open() {
    let forge = FakeForge { pull: Some(open_pull(false, Checks::None)), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Draft);
    poll(&pull_ref(), &forge, &mut status).await.unwrap();
    assert_eq!(status.phase, ProposalPhase::Open);
    assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("none"));
    assert!(forge.readied.lock().unwrap().is_empty());
}

#[tokio::test]
async fn merged_and_closed_pull_requests_end_polling() {
    let merged = PullRequestState { state: PullState::Merged, merged_sha: Some("feed".into()), checks: Checks::None, ..open_pull(false, Checks::None) };
    let forge = FakeForge { pull: Some(merged), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Open);
    assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
    assert_eq!(status.phase, ProposalPhase::Merged);
    assert_eq!(status.pull_request.as_ref().and_then(|pull| pull.merged_sha.as_deref()), Some("feed"));

    let closed = PullRequestState { state: PullState::Closed, ..open_pull(true, Checks::Failure) };
    let forge = FakeForge { pull: Some(closed), ..FakeForge::default() };
    let mut status = with_phase(ProposalPhase::Draft);
    assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
    assert_eq!(status.phase, ProposalPhase::Closed);
    assert_eq!(status.message.as_deref(), Some("PR #7 was closed without merging"));
}

#[tokio::test]
async fn reverts_skip_the_file_gate() {
    let spec = ProposalSpec {
        title: "Revert \"Bump shop to 4.0.12\"".into(),
        body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
        branch: "remediation/shop-0a1b2c3d4e-revert".into(),
        revert_of: Some(5),
        ..ProposalSpec::default()
    };
    let forge = FakeForge::default();
    let mut status = ProposalStatus::default();
    assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
    assert_eq!(status.phase, ProposalPhase::Open);
    assert_eq!(status.message.as_deref(), Some("PR #9 reverts PR #5"));
    assert_eq!(status.gate.len(), 1);
    assert!(status.gate[0].passed);
    assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((9, "pending")));
    assert_eq!(*forge.reverted.lock().unwrap(), vec![(5, spec.title.clone(), spec.body.clone())]);
}

#[tokio::test]
async fn an_open_revert_is_reused() {
    let spec = ProposalSpec {
        title: "Revert \"Bump shop to 4.0.12\"".into(),
        body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
        branch: "remediation/shop-0a1b2c3d4e-revert".into(),
        revert_of: Some(5),
        ..ProposalSpec::default()
    };
    let open = PullRequestRef { number: 11, url: "https://github.com/o/r/pull/11".into(), head_sha: "d00d".into(), ..PullRequestRef::default() };
    let forge = FakeForge { reverting: Some(open), ..FakeForge::default() };
    let mut status = ProposalStatus::default();
    assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
    assert_eq!(status.phase, ProposalPhase::Open);
    assert_eq!(status.message.as_deref(), Some("PR #11 reverts PR #5"));
    assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((11, "pending")));
    assert!(forge.reverted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_revert_whose_title_names_a_host_of_the_cluster_gets_a_plain_title() {
    let hosts: Hosts = ["web.shop"].into_iter().collect();
    let named = "Revert \"Harden the Helm values of web\"";
    for (title, sent) in [(named, named), ("Revert \"Harden the Helm values of web.shop\"", "Revert PR #5")] {
        let spec = ProposalSpec { title: title.into(), revert_of: Some(5), ..bump() };
        let (forge, mut status) = (FakeForge::default(), ProposalStatus::default());
        super::opening::revert(&spec, 5, &forge, &hosts, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Open, "{:?}", status.message);
        assert_eq!(*forge.reverted.lock().unwrap(), vec![(5, sent.to_string(), spec.body)]);
    }
}

#[tokio::test]
async fn reverts_with_unsafe_text_are_blocked() {
    let spec = ProposalSpec { title: "Revert the change on 192.0.2.10".into(), branch: "remediation/x-revert".into(), revert_of: Some(5), ..ProposalSpec::default() };
    let forge = FakeForge::default();
    let mut status = ProposalStatus::default();
    assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), None);
    assert_eq!(status.phase, ProposalPhase::Blocked);
    assert_eq!(status.message.as_deref(), Some("public-text: the title has the IP address 192.0.2.10"));
    assert!(forge.reverted.lock().unwrap().is_empty());
}

#[test]
fn only_a_pull_request_whose_own_candidate_failed_is_closed_for_a_new_change() {
    let mut proposal = Proposal::new("app", bump());
    let ended = |phase| ProposalStatus { phase, ..ProposalStatus::default() };
    assert!(!failed_before(&proposal, &ended(ProposalPhase::TrialFailed)));
    proposal.spec.failed_candidates = vec!["strict".into()];
    for phase in [ProposalPhase::Blocked, ProposalPhase::TrialFailed, ProposalPhase::Inconclusive, ProposalPhase::Repeated] {
        assert!(failed_before(&proposal, &ended(phase)), "{phase:?}");
    }
    for phase in [ProposalPhase::DryRun, ProposalPhase::Failed, ProposalPhase::Draft, ProposalPhase::Trialing] {
        assert!(!failed_before(&proposal, &ended(phase)), "{phase:?}");
    }
}

struct Unrendered(Vec<String>);

#[async_trait::async_trait]
impl Templates for Unrendered {
    async fn renderings(&self, _: &Files, _: &Files, _: &Files) -> Result<Vec<Rendering>> {
        Ok(Vec::new())
    }

    async fn unrendered(&self, _: &Files, _: &Files) -> Result<Vec<String>> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn a_change_to_a_release_that_cannot_be_rendered_is_not_counted_as_tried() {
    let root = tempfile::tempdir().unwrap();
    let ctx = crate::context::tests::context(root.path(), "exit 0");
    let proposal = Proposal::new("shop-0a1b2c3d4e", bump());
    let settings = TrialSettings::default();
    let attempt = Attempt { ctx: &ctx, proposal: &proposal, settings: &settings, candidate: "strict" };
    let reason = "Application web keeps its values as text, so no key of them can be changed";
    let mut records = Vec::new();
    let outcome = attempt.run(&Unrendered(vec![reason.into()]), &Files::new(), &Files::new(), Vec::new(), &mut records).await.unwrap();
    assert_eq!(outcome, Outcome::Inconclusive(reason.into()));
    assert_eq!(records.iter().map(|record| (record.phase, record.reason.as_deref())).collect::<Vec<_>>(), [(TrialPhase::Inconclusive, Some(reason))]);
    let outcome = attempt.run(&Unrendered(Vec::new()), &Files::new(), &Files::new(), Vec::new(), &mut records).await.unwrap();
    assert_eq!(outcome, Outcome::Passed);
    assert_eq!(records.iter().map(|record| (record.phase, record.reason.as_deref())).collect::<Vec<_>>(), [(TrialPhase::Passed, Some("the change does not touch a pod template"))]);
}
