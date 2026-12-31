use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use kube::ResourceExt;
use kube::api::PostParams;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::kustomize::{app_directories, write_copy};
use crate::api::{
    ActionKind, ChartRef, ObjectRef, Proposal, Remediation, RepositorySpec, Research, Trial, TrialPhase, TrialResult, TrialSettings, TrialSpec, UntestedChange, ValueChange, WorkloadRef, WritableDirectory,
};
use crate::base::child_meta;
use crate::context::Context;
use crate::r#try::trial::FINALIZER;
use crate::decide::actions::hardening::audit::{self, Chart, HelmChart};
use crate::modules::platforms::{self, release::{Release, charted, unreadable}};
use crate::tools::posture::{self, Workload};
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::trial::{self, HASH_LENGTH, root, volumes};
use crate::tools::workload::View;
use crate::tools::{render, schema, work};

pub const MAX_WORKLOADS: usize = 10;
pub const LABELS: &str = "labels";
pub const ANNOTATIONS: &str = "annotations";
const NAME_LIMIT: usize = 63;
const CHECKS: &str = "pages";
const STARTS: &str = "starts";
const NOTED_CHANGES: usize = 3;
pub const UNTRIED_IMAGE: &str = "no pod template in the repository names the image, so no trial could run it";
const UNTRIED_ROOT: &str = "only a trial shows what a read-only root breaks, and trials are off";

#[derive(Clone, Debug, PartialEq)]
pub struct Pair {
    pub workload: WorkloadRef,
    pub release: Option<ObjectRef>,
    pub control: Value,
    pub candidate: Value,
}

impl Pair {
    fn only_adds_room(&self) -> bool {
        let templates = trial::pod_spec(&self.control).and_then(|control| Ok((control, trial::pod_spec(&self.candidate)?)));
        templates.is_ok_and(|(control, candidate)| root::only_adds_room(&control, &candidate))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rendering {
    pub source: String,
    pub release: Option<ObjectRef>,
    pub namespace: Option<String>,
    pub control: String,
    pub candidate: String,
}

#[async_trait]
pub trait Templates: Send + Sync {
    async fn renderings(&self, base: &Files, files: &Files, changed: &Files) -> Result<Vec<Rendering>>;
    async fn unrendered(&self, _base: &Files, _changed: &Files) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn volumes(&self, _base: &Files, release: &ObjectRef, _workload: &str, _directories: &BTreeSet<WritableDirectory>, _reserved: &mut BTreeSet<String>) -> Result<Result<Vec<ValueChange>, String>> {
        Ok(Err(format!("{} {} takes no volumes", release.kind, release.name)))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MetadataChange {
    pub workload: WorkloadRef,
    pub field: &'static str,
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Comparison {
    pub renders: usize,
    pub workloads: Vec<WorkloadRef>,
    pub pairs: Vec<Pair>,
    pub metadata: Vec<MetadataChange>,
    pub invalid: Vec<String>,
}

pub fn compare(renderings: &[Rendering]) -> Comparison {
    let mut found = Comparison { renders: renderings.len(), ..Comparison::default() };
    for rendering in renderings {
        let (control, candidate) = (posture::documents(&rendering.control), posture::documents(&rendering.candidate));
        let known = schema::problems_in(&control);
        for problem in schema::problems_in(&candidate).into_iter().filter(|problem| !known.contains(problem)) {
            let problem = format!("{}: {problem}", rendering.source);
            if !found.invalid.contains(&problem) {
                found.invalid.push(problem);
            }
        }
        let mut before = templates(&control, rendering.namespace.as_deref());
        for (key, after) in templates(&candidate, rendering.namespace.as_deref()) {
            let Some(old) = before.remove(&key) else {
                continue;
            };
            for (field, control, candidate) in [(LABELS, &old.labels, &after.labels), (ANNOTATIONS, &old.annotations, &after.annotations)] {
                for key in differing(control, candidate) {
                    let change = MetadataChange { workload: after.workload.clone(), field, key };
                    if !found.metadata.contains(&change) {
                        found.metadata.push(change);
                    }
                }
            }
            if !found.workloads.contains(&after.workload) {
                found.workloads.push(after.workload.clone());
            }
            if old.pod != after.pod && !found.pairs.iter().any(|known| known.workload == after.workload) {
                found.pairs.push(Pair { workload: after.workload, release: rendering.release.clone(), control: old.pod, candidate: after.pod });
            }
        }
    }
    found
}

pub async fn compared(renderings: Vec<Rendering>) -> Result<Comparison> {
    work::heavy(move || compare(&renderings)).await.context("compare the rendered manifests")
}

fn differing(before: &Map<String, Value>, after: &Map<String, Value>) -> Vec<String> {
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    keys.into_iter().filter(|key| before.get(*key) != after.get(*key)).cloned().collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    NotNeeded,
    Running,
    Passed,
    Failed(String),
    Repeated(String),
    Untested(String),
    Inconclusive(String),
}

pub fn combine(results: &[TrialResult]) -> Outcome {
    let reason = |result: &TrialResult| {
        let said = result.reason.as_deref().unwrap_or("no reason given");
        if result.workload.is_empty() { said.to_string() } else { format!("{}: {said}", result.workload) }
    };
    if results.is_empty() {
        return Outcome::NotNeeded;
    }
    if let Some(failed) = results.iter().find(|result| result.phase == TrialPhase::Failed) {
        return Outcome::Failed(reason(failed));
    }
    if results.iter().any(|result| !result.phase.settled()) {
        return Outcome::Running;
    }
    let ended = |phase: TrialPhase| results.iter().find(|result| result.phase == phase);
    match (ended(TrialPhase::Inconclusive), ended(TrialPhase::Untested)) {
        (Some(inconclusive), _) => Outcome::Inconclusive(reason(inconclusive)),
        (None, Some(untested)) => Outcome::Untested(reason(untested)),
        (None, None) => Outcome::Passed,
    }
}

pub fn unmeasured(result: &TrialResult) -> bool {
    result.phase == TrialPhase::Passed && (result.untested.is_none() || result.start_only.is_none() || result.directories.is_none())
}

pub fn unproven(pairs: &[Pair], prove_root: bool) -> Option<String> {
    pairs.iter().find_map(|pair| {
        let (control, candidate) = (trial::pod_spec(&pair.control).ok()?, trial::pod_spec(&pair.candidate).ok()?);
        let rooted = (prove_root && !root::turned(&control, &candidate).is_empty()).then(|| UNTRIED_ROOT.to_string());
        let problem = rooted.or_else(|| volumes::exposure(&control, &candidate, &pair.workload, &[], &BTreeMap::new()).problem)?;
        Some(format!("{}: {problem}", describe(&pair.workload)))
    })
}

pub fn notes(results: &[TrialResult], candidate: &str, hosts: &Hosts) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    for change in results.iter().filter(|result| result.candidate == candidate).flat_map(|result| result.untested.iter().flatten()) {
        let note = note(change, hosts);
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    let more = notes.len().saturating_sub(NOTED_CHANGES);
    if more > 0 {
        notes.truncate(NOTED_CHANGES);
        notes.push(format!("not tested: {more} more {} with data that the trial could not copy", if more == 1 { "container" } else { "containers" }));
    }
    notes.extend(start_note(results, candidate, hosts));
    let untried = results.iter().any(|result| result.candidate == candidate && result.reason.as_deref() == Some(UNTRIED_IMAGE));
    notes.extend(untried.then(|| format!("not tested: {UNTRIED_IMAGE}")));
    notes
}

fn start_note(results: &[TrialResult], candidate: &str, hosts: &Hosts) -> Option<String> {
    let names: BTreeSet<&String> = results.iter().filter(|result| result.candidate == candidate).flat_map(|result| result.start_only.iter().flatten()).collect();
    let note = |who: &str| format!("the trial covers {who} only up to the start, because the current version gets no further in a trial pod");
    let named = note(&volumes::listed(&names.iter().map(|name| sanitize::code(name)).collect::<Vec<_>>()));
    let safe = names.len() <= NOTED_CHANGES && names.iter().all(|name| sanitize::name(name)) && sanitize::public_text(&named, hosts).is_empty();
    match names.len() {
        0 => None,
        _ if safe => Some(named),
        1 => Some(note("a container")),
        count => Some(note(&format!("{count} containers"))),
    }
}

fn note(change: &UntestedChange, hosts: &Hosts) -> String {
    let code = |names: &[String]| volumes::listed(&names.iter().map(|name| sanitize::code(name)).collect::<Vec<_>>());
    let plural = if change.volumes.len() == 1 { "volume" } else { "volumes" };
    let named = format!("not tested: whether {} can still use its {plural} {} with the new {}", sanitize::code(&change.container), code(&change.volumes), code(&change.settings));
    let safe = std::iter::once(&change.container).chain(&change.volumes).all(|name| sanitize::name(name)) && sanitize::public_text(&named, hosts).is_empty();
    if safe { named } else { format!("not tested: whether a container can still use its {plural} with the new {}", code(&change.settings)) }
}

pub fn describe(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

pub fn trial_name(proposal: &Proposal, spec: &TrialSpec) -> String {
    let checks = if spec.compare_starts { json!([CHECKS, STARTS]) } else { json!(CHECKS) };
    let content = json!([
        proposal.uid(),
        spec.workload,
        spec.control_pod,
        spec.candidate_pod,
        spec.timeout_seconds,
        spec.ready_seconds,
        spec.copy_volumes,
        spec.copy_limit_gi,
        spec.storage_class_copy_limits_gi,
        checks
    ]);
    let digest = Sha256::digest(serde_json::to_vec(&content).unwrap_or_default());
    let hash = &hex::encode(digest)[..HASH_LENGTH];
    let prefix: String = proposal.name_any().chars().take(NAME_LIMIT - HASH_LENGTH - 1).collect();
    format!("{}-{hash}", prefix.trim_end_matches(['-', '.']))
}

pub fn trial_object(proposal: &Proposal, settings: &TrialSettings, copies: bool, candidate: &str, pair: Pair) -> Trial {
    let compare_starts = proposal.spec.action == ActionKind::ImagePatch || pair.only_adds_room();
    let spec = TrialSpec {
        remediation: proposal.spec.remediation.clone(),
        proposal: proposal.name_any(),
        candidate: candidate.to_string(),
        workload: pair.workload,
        control_pod: pair.control,
        candidate_pod: pair.candidate,
        timeout_seconds: settings.timeout_seconds,
        ready_seconds: settings.ready_seconds,
        copy_volumes: copies,
        copy_limit_gi: settings.copy_limit_gi,
        storage_class_copy_limits_gi: settings.storage_class_copy_limits_gi.clone(),
        prove_root: proposal.spec.action == ActionKind::Hardening,
        compare_starts,
    };
    let mut metadata = child_meta(proposal, &trial_name(proposal, &spec));
    metadata.finalizers = Some(vec![FINALIZER.to_string()]);
    Trial { metadata, spec, status: None }
}

pub fn result_of(trial: &Trial) -> TrialResult {
    let status = trial.status.clone().unwrap_or_default();
    TrialResult {
        candidate: trial.spec.candidate.clone(),
        workload: describe(&trial.spec.workload),
        trial: trial.name_any(),
        phase: status.phase,
        reason: status.reason,
        untested: status.untested,
        start_only: status.start_only,
        directories: status.phase.settled().then_some(status.directories),
    }
}

pub async fn ensure(ctx: &Context, trial: &Trial) -> Result<Trial> {
    let api = ctx.api::<Trial>();
    let name = trial.name_any();
    if let Some(found) = api.get_opt(&name).await.with_context(|| format!("read trial {name}"))? {
        return Ok(found);
    }
    match api.create(&PostParams::default(), trial).await {
        Ok(created) => Ok(created),
        Err(kube::Error::Api(response)) if response.is_already_exists() => api.get(&name).await.with_context(|| format!("read trial {name}")),
        Err(error) => Err(error).with_context(|| format!("create trial {name}")),
    }
}

struct Template {
    workload: WorkloadRef,
    pod: Value,
    labels: Map<String, Value>,
    annotations: Map<String, Value>,
}

fn templates(documents: &[Value], namespace: Option<&str>) -> BTreeMap<(String, String, String), Template> {
    documents
        .iter()
        .filter_map(|document| {
            let (workload, view) = (Workload::from_document(document)?, View::of(document)?);
            let namespace = document.pointer("/metadata/namespace").and_then(Value::as_str).or(namespace)?.to_string();
            let reference = WorkloadRef { api_version: workload.api_version, kind: workload.kind.clone(), namespace: namespace.clone(), name: workload.name.clone(), container: None };
            let entries = |field: &str| view.metadata(field).and_then(Value::as_object).cloned().unwrap_or_default();
            let template = Template { workload: reference, labels: entries(LABELS), annotations: entries(ANNOTATIONS), pod: workload.pod };
            Some(((workload.kind, namespace, workload.name), template))
        })
        .collect()
}

pub struct Cluster {
    pub client: kube::Client,
    pub kustomize: PathBuf,
    pub workdir: PathBuf,
    pub repository: RepositorySpec,
    pub releases: Vec<ObjectRef>,
    pub located: Vec<(ObjectRef, String)>,
    pub namespace: Option<String>,
}

impl Cluster {
    pub async fn new(ctx: &Context, remediation: &str) -> Result<Cluster> {
        let target = ctx.api::<Remediation>().get_opt(remediation).await.with_context(|| format!("read remediation {remediation}"))?.map(|found| found.spec.target);
        let locations = ctx
            .api::<Research>()
            .get_opt(remediation)
            .await
            .with_context(|| format!("read research {remediation}"))?
            .and_then(|research| research.status)
            .map(|status| status.locations)
            .unwrap_or_default();
        let workload = target.as_ref().and_then(|target| target.workload.clone());
        let release = target.as_ref().and_then(|target| target.release.clone());
        let namespace = workload.as_ref().map(|workload| workload.namespace.clone()).or_else(|| release.as_ref().and_then(|release| release.namespace.clone()));
        let placed = |owner: ObjectRef| ObjectRef { namespace: owner.namespace.or_else(|| namespace.clone()), ..owner };
        let located: Vec<(ObjectRef, String)> = locations.into_iter().filter(charted).filter_map(|location| Some((placed(location.owner?), location.path))).collect();
        let mut releases: Vec<ObjectRef> = Vec::new();
        for owner in release.map(placed).into_iter().chain(located.iter().map(|(owner, _)| owner.clone())) {
            if !releases.contains(&owner) {
                releases.push(owner);
            }
        }
        let repository = ctx.policy().await?.spec.repository;
        Ok(Cluster { client: ctx.client.clone(), kustomize: ctx.settings.kustomize.clone(), workdir: ctx.settings.workdir.join("trials"), repository, releases, located, namespace })
    }

    fn touched(&self, owner: &ObjectRef, changed: &Files) -> bool {
        let mut paths = self.located.iter().filter(|(located, _)| located == owner).map(|(_, path)| path).peekable();
        paths.peek().is_none() || paths.any(|path| changed.contains_key(path))
    }
}

async fn helm(chart: &ChartRef, release: &Release, namespace: &str, values: &Value, renderers: &[Value]) -> Result<String> {
    let pulled = HelmChart::pull(chart, &release.name, namespace).await?.skipping_schema(release.skip_schema);
    let manifests = pulled.render(values).await?;
    if renderers.is_empty() { Ok(manifests) } else { pulled.post_render(manifests, renderers).await }
}

async fn materialize(workdir: &Path, files: &Files) -> Result<tempfile::TempDir> {
    tokio::fs::create_dir_all(workdir).await.with_context(|| format!("create {}", workdir.display()))?;
    let tree = tempfile::Builder::new().prefix("trial-").tempdir_in(workdir).context("create a directory for rendering")?;
    let (root, copy) = (tree.path().to_path_buf(), files.clone());
    work::heavy(move || write_copy(&root, copy)).await.context("write the files for rendering")??;
    Ok(tree)
}

#[async_trait]
impl Templates for Cluster {
    async fn renderings(&self, base: &Files, files: &Files, changed: &Files) -> Result<Vec<Rendering>> {
        let mut renderings = Vec::new();
        for owner in &self.releases {
            let deployed = match platforms::release(Some(&self.client), &self.repository, base, owner).await {
                Err(error) if unreadable(&error).is_some() => continue,
                found => found?,
            };
            let Some((after, before)) = deployed.and_then(|deployed| Some((deployed.read(files)?, deployed.release))) else {
                continue;
            };
            let (control_values, candidate_values) = (before.merged(), after.merged());
            if control_values == candidate_values && before.chart == after.chart && before.renderers == after.renderers {
                continue;
            }
            let unknown = || format!("the chart of {} {} is not known", owner.kind, owner.name);
            let control_chart = before.chart.as_ref().with_context(unknown)?;
            let candidate_chart = after.chart.as_ref().with_context(unknown)?;
            let control = helm(control_chart, &before, &before.namespace, &control_values, &before.renderers).await?;
            let candidate = helm(candidate_chart, &after, &before.namespace, &candidate_values, &after.renderers).await?;
            let source = format!("{} {}/{}", owner.kind, before.namespace, owner.name);
            renderings.push(Rendering { source, release: Some(owner.clone()), namespace: Some(before.namespace.clone()), control, candidate });
        }
        let directories = app_directories(files, changed);
        if directories.is_empty() {
            return Ok(renderings);
        }
        let control_tree = materialize(&self.workdir, base).await?;
        let candidate_tree = materialize(&self.workdir, files).await?;
        for directory in directories {
            let control = render::kustomize_build(&self.kustomize, control_tree.path(), &directory).await?;
            let candidate = render::kustomize_build(&self.kustomize, candidate_tree.path(), &directory).await?;
            renderings.push(Rendering { source: format!("kustomize build {directory}"), release: None, namespace: self.namespace.clone(), control, candidate });
        }
        Ok(renderings)
    }

    async fn unrendered(&self, base: &Files, changed: &Files) -> Result<Vec<String>> {
        let mut files = base.clone();
        files.extend(changed.iter().map(|(path, content)| (path.clone(), content.clone())));
        let mut reasons = Vec::new();
        for owner in self.releases.iter().filter(|owner| self.touched(owner, changed)) {
            let reason = match platforms::release(Some(&self.client), &self.repository, base, owner).await {
                Err(error) => Some(unreadable(&error).map(|reason| reason.0.clone()).ok_or(error)?),
                Ok(Some(deployed)) => deployed.read(&files).is_none().then(|| format!("{} {} cannot be read after the change", owner.kind, owner.name)),
                Ok(None) => None,
            };
            reasons.extend(reason.filter(|reason| !reasons.contains(reason)));
        }
        Ok(reasons)
    }

    async fn volumes(&self, base: &Files, release: &ObjectRef, workload: &str, directories: &BTreeSet<WritableDirectory>, reserved: &mut BTreeSet<String>) -> Result<Result<Vec<ValueChange>, String>> {
        let Some(deployed) = platforms::release(Some(&self.client), &self.repository, base, release).await? else {
            return Ok(Err(format!("{} {} is not in the repository", release.kind, release.name)));
        };
        let Release { name, namespace, chart, skip_schema, .. } = &deployed.release;
        let chart = chart.as_ref().with_context(|| format!("the chart of {} {} is not known", release.kind, release.name))?;
        let pulled = HelmChart::pull(chart, name, namespace).await?.skipping_schema(*skip_schema);
        audit::empty_volumes(&pulled, base, &deployed, workload, directories, reserved, &format!("{workload} writes there")).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ProposalSpec;

    const CONTROL: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  ports:\n    - port: 80\n---\napiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\n  namespace: data\nspec:\n  template:\n    spec:\n      containers:\n        - name: db\n          image: postgres:17\n";

    fn notes(results: &[TrialResult], candidate: &str) -> Vec<String> {
        super::notes(results, candidate, &Hosts::default())
    }

    fn result(workload: &str, phase: TrialPhase, reason: &str) -> TrialResult {
        TrialResult { candidate: "strict".into(), workload: workload.into(), trial: "t".into(), phase, reason: Some(reason.into()), untested: Some(Vec::new()), start_only: Some(Vec::new()), directories: Some(Vec::new()) }
    }

    fn rendered(control: &str, candidate: &str, namespace: Option<&str>) -> Rendering {
        Rendering { source: "HelmRelease web/web".into(), release: None, namespace: namespace.map(Into::into), control: control.into(), candidate: candidate.into() }
    }

    fn paired(renderings: &[Rendering]) -> Vec<String> {
        compare(renderings).pairs.iter().map(|pair| describe(&pair.workload)).collect()
    }

    #[test]
    fn only_workloads_whose_pod_template_changed_are_paired() {
        let candidate = CONTROL.replace("nginx:1", "nginx:2");
        let found = compare(&[rendered(CONTROL, &candidate, Some("web"))]);
        assert_eq!(found.renders, 1);
        assert_eq!(found.workloads.iter().map(describe).collect::<Vec<_>>(), ["Deployment web/web", "StatefulSet data/db"]);
        let pairs = found.pairs;
        assert_eq!(pairs.len(), 1);
        assert_eq!(describe(&pairs[0].workload), "Deployment web/web");
        assert_eq!(pairs[0].control.pointer("/containers/0/image"), Some(&json!("nginx:1")));
        assert_eq!(pairs[0].candidate.pointer("/containers/0/image"), Some(&json!("nginx:2")));
        assert!(paired(&[rendered(CONTROL, CONTROL, Some("web"))]).is_empty());
        let moved = CONTROL.replace("postgres:17", "postgres:18");
        assert_eq!(paired(&[rendered(CONTROL, &moved, None)]), ["StatefulSet data/db"]);
    }

    #[tokio::test]
    async fn a_release_is_rendered_when_its_change_can_be_read() {
        let text = |replicas: u8| format!("kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  values:\n    replicas: {replicas}\n");
        let files = |replicas: u8| Files::from([("values.yaml".to_string(), format!("replicas: {replicas}\n")), ("release.yaml".to_string(), text(replicas))]);
        let release = json!({"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": "web", "namespace": "shop"}});
        let application = |values: &str| {
            let chart = json!({"repoURL": "s3://charts", "chart": "generic", "helm": {"valueFiles": ["$values/values.yaml"], "values": values}});
            json!({"apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": {"name": "web", "namespace": "shop"}, "spec": {"destination": {"server": "https://kubernetes.default.svc"}, "sources": [chart, {"repoURL": "https://example.com/example/gitops", "ref": "values"}]}})
        };
        let text_values = "Application web keeps its values as text, so no key of them can be changed";
        let cases = [
            ("HelmRelease", release.clone(), 1, None, None),
            ("HelmRelease", release, 2, Some("the chart of HelmRelease web is not known"), None),
            ("Application", application(""), 1, None, None),
            ("Application", application(""), 2, Some("chart generic has no oci:// or https:// repository"), None),
            ("Application", application("port: 1\n"), 2, None, Some(text_values)),
            ("Service", json!({}), 2, None, None),
        ];
        for (kind, object, replicas, problem, unrendered) in cases {
            let root = tempfile::tempdir().unwrap();
            let owner = ObjectRef { api_version: object["apiVersion"].as_str().unwrap_or("v1").into(), kind: kind.into(), namespace: Some("shop".into()), name: "web".into() };
            let served = ["/apis/helm.toolkit.fluxcd.io/v2/namespaces/shop/helmreleases/web", "/apis/argoproj.io/v1alpha1/namespaces/shop/applications/web"];
            let objects = served.into_iter().filter(|path| path.contains(&format!("/{}s/", kind.to_ascii_lowercase()))).map(|path| (path, axum::http::StatusCode::OK, object.clone())).collect();
            let cluster = Cluster {
                client: crate::modules::sources::kubescape::tests::storage(objects).await.0,
                kustomize: root.path().join("kustomize"),
                workdir: root.path().into(),
                repository: RepositorySpec { owner: "example".into(), name: "gitops".into(), ..RepositorySpec::default() },
                releases: vec![owner.clone()],
                located: Vec::new(),
                namespace: None,
            };
            let found = cluster.renderings(&files(1), &files(replicas), &Files::new()).await;
            let said = found.as_ref().err().map(|error| format!("{error:#}"));
            assert_eq!(said.as_deref(), problem, "{kind} {object} {replicas}");
            assert!(found.is_err() || found.is_ok_and(|renderings| renderings.is_empty()), "{kind} {object} {replicas}");
            let changed = Files::from([("release.yaml".to_string(), text(replicas))]);
            let reasons = cluster.unrendered(&files(1), &changed).await.expect("the releases are read");
            assert_eq!(reasons, unrendered.into_iter().map(String::from).collect::<Vec<_>>(), "{kind} {object} {replicas}");
            let elsewhere = Cluster { located: vec![(owner.clone(), "other.yaml".into())], ..cluster };
            assert!(elsewhere.unrendered(&files(1), &changed).await.expect("the releases are read").is_empty(), "{kind}");
            let here = Cluster { located: vec![(owner, "release.yaml".into())], ..elsewhere };
            assert_eq!(here.unrendered(&files(1), &changed).await.expect("the releases are read"), reasons, "{kind}");
        }
    }

    #[test]
    fn changed_labels_and_annotations_of_the_pod_template_are_named() {
        let annotated = |checksum: &str, version: &str| {
            let metadata = format!("    metadata:\n      labels:\n        app: web\n        version: \"{version}\"\n      annotations:\n        checksum/config: {checksum}\n    spec:\n      containers:\n        - name: app");
            CONTROL.replacen("    spec:\n      containers:\n        - name: app", &metadata, 1)
        };
        let found = compare(&[rendered(&annotated("aaa", "1"), &annotated("bbb", "2"), Some("web")), rendered(&annotated("aaa", "1"), &annotated("ccc", "1"), Some("web"))]);
        assert!(found.pairs.is_empty() && found.invalid.is_empty(), "{found:?}");
        let changed: Vec<(String, &str, &str)> = found.metadata.iter().map(|change| (describe(&change.workload), change.field, change.key.as_str())).collect();
        assert_eq!(changed, [("Deployment web/web".to_string(), LABELS, "version"), ("Deployment web/web".to_string(), ANNOTATIONS, "checksum/config")]);
    }

    #[test]
    fn renders_pair_each_workload_once_and_report_only_new_schema_problems() {
        let bumped = CONTROL.replace("nginx:1", "nginx:2");
        let helm = rendered(CONTROL, &bumped, Some("web"));
        let kustomize = Rendering { source: "kustomize build k8s/apps/web".into(), ..helm.clone() };
        assert_eq!(paired(&[helm.clone(), kustomize]), ["Deployment web/web"]);
        assert!(compare(std::slice::from_ref(&helm)).invalid.is_empty());
        let misplaced = bumped.replacen("    spec:\n      containers:", "    spec:\n      securityContext:\n        privileged: false\n      containers:", 1);
        let broken = Rendering { candidate: misplaced.clone(), ..helm.clone() };
        let problem = "HelmRelease web/web: Deployment/web: /spec/template/spec/securityContext has unknown fields privileged".to_string();
        assert_eq!(compare(&[broken.clone(), broken]).invalid, vec![problem]);
        let inherited = Rendering { control: misplaced.clone(), candidate: misplaced.replace("postgres:17", "postgres:18"), ..helm };
        assert!(compare(&[inherited]).invalid.is_empty());
    }

    #[test]
    fn a_failure_decides_at_once_and_inconclusive_waits_for_the_rest() {
        assert_eq!(combine(&[]), Outcome::NotNeeded);
        assert_eq!(combine(&[result("a", TrialPhase::Passed, "fine"), result("b", TrialPhase::Running, "")]), Outcome::Running);
        assert_eq!(combine(&[result("a", TrialPhase::Running, ""), result("b", TrialPhase::Failed, "crashed")]), Outcome::Failed("b: crashed".into()));
        assert_eq!(combine(&[result("a", TrialPhase::Inconclusive, "control crashed"), result("b", TrialPhase::Pending, "")]), Outcome::Running);
        assert_eq!(combine(&[result("a", TrialPhase::Inconclusive, "control crashed"), result("b", TrialPhase::Passed, "")]), Outcome::Inconclusive("a: control crashed".into()));
        assert_eq!(combine(&[result("a", TrialPhase::Passed, ""), result("b", TrialPhase::Passed, "")]), Outcome::Passed);
        assert_eq!(combine(&[result("a", TrialPhase::Untested, "no copy"), result("b", TrialPhase::Passed, "")]), Outcome::Untested("a: no copy".into()));
        assert_eq!(combine(&[result("a", TrialPhase::Untested, "no copy"), result("b", TrialPhase::Running, "")]), Outcome::Running);
        assert_eq!(combine(&[result("a", TrialPhase::Untested, "no copy"), result("b", TrialPhase::Inconclusive, "control crashed")]), Outcome::Inconclusive("b: control crashed".into()));
        assert_eq!(combine(&[result("a", TrialPhase::Untested, "no copy"), result("b", TrialPhase::Failed, "crashed")]), Outcome::Failed("b: crashed".into()));
        let older = TrialResult { untested: None, ..result("a", TrialPhase::Passed, "") };
        assert!(unmeasured(&older) && !unmeasured(&result("a", TrialPhase::Passed, "")) && !unmeasured(&TrialResult { phase: TrialPhase::Failed, ..older }));
        assert!(unmeasured(&TrialResult { start_only: None, ..result("a", TrialPhase::Passed, "") }));
        assert!(unmeasured(&TrialResult { directories: None, ..result("a", TrialPhase::Passed, "") }));
    }

    fn untested(container: &str, settings: &[&str], volumes: &[&str]) -> TrialResult {
        let owned = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        TrialResult { untested: Some(vec![UntestedChange { container: container.into(), settings: owned(settings), volumes: owned(volumes) }]), ..result("a", TrialPhase::Passed, "") }
    }

    #[test]
    fn notes_say_what_the_trial_could_not_cover() {
        let one = untested("app", &["capabilities"], &["store"]);
        assert_eq!(notes(std::slice::from_ref(&one), "strict"), ["not tested: whether `app` can still use its volume `store` with the new `capabilities`"]);
        assert!(notes(std::slice::from_ref(&one), "minimal").is_empty());
        assert!(notes(&[result("a", TrialPhase::Passed, ""), TrialResult { untested: None, ..one.clone() }], "strict").is_empty());
        let two = untested("app", &["runAsUser", "runAsGroup", "capabilities"], &["config", "store"]);
        assert_eq!(notes(&[two.clone(), two], "strict"), ["not tested: whether `app` can still use its volumes `config` and `store` with the new `runAsUser`, `runAsGroup` and `capabilities`"]);
        let hidden = untested("app", &["fsGroup"], &["nas.internal"]);
        assert_eq!(notes(&[hidden], "strict"), ["not tested: whether a container can still use its volume with the new `fsGroup`"]);
        let many: Vec<TrialResult> = ["a", "b", "c", "d", "e"].iter().map(|name| untested(name, &["capabilities"], &["store"])).collect();
        let shown = notes(&many, "strict");
        assert_eq!((shown.len(), shown[3].as_str()), (4, "not tested: 2 more containers with data that the trial could not copy"));
        for note in shown {
            assert!(sanitize::public_text(&note, &Hosts::default()).is_empty(), "{note}");
        }
    }

    #[test]
    fn notes_never_name_a_host_of_the_cluster() {
        let hosts: Hosts = ["data.shop"].into_iter().collect();
        let result = TrialResult { start_only: Some(vec!["data.shop".into()]), ..untested("app", &["fsGroup"], &["data.shop"]) };
        let expected = [
            "not tested: whether a container can still use its volume with the new `fsGroup`",
            "the trial covers a container only up to the start, because the current version gets no further in a trial pod",
        ];
        assert_eq!(super::notes(&[result], "strict", &hosts), expected);
    }

    #[test]
    fn notes_say_when_the_trial_only_covered_the_start() {
        let started = |names: &[&str]| TrialResult { start_only: Some(names.iter().map(|name| name.to_string()).collect()), ..result("a", TrialPhase::Passed, "") };
        let cases = [
            (vec![started(&["app"]), started(&["app"])], "`app`"),
            (vec![started(&["web", "app"])], "`app` and `web`"),
            (vec![started(&["nas.internal"])], "a container"),
            (vec![started(&["a", "b"]), started(&["c", "d"])], "4 containers"),
        ];
        for (results, who) in cases {
            let expected = format!("the trial covers {who} only up to the start, because the current version gets no further in a trial pod");
            assert_eq!(notes(&results, "strict"), [expected.as_str()]);
            assert!(notes(&results, "minimal").is_empty() && sanitize::public_text(&expected, &Hosts::default()).is_empty(), "{expected}");
        }
        let both = notes(&[started(&["app"]), untested("app", &["capabilities"], &["store"])], "strict");
        assert_eq!(both.iter().map(|note| note.split(' ').next().unwrap()).collect::<Vec<_>>(), ["not", "the"]);
    }

    #[test]
    fn without_trials_a_root_container_keeps_its_data_capabilities() {
        use crate::tools::trial::volumes::tests::{library_server, without_capabilities};
        let workload = WorkloadRef { kind: "Deployment".into(), namespace: "store".into(), name: "library".into(), ..WorkloadRef::default() };
        let pair = |candidate: Value| Pair { workload: workload.clone(), release: None, control: library_server(), candidate };
        let reason = unproven(&[pair(without_capabilities(library_server(), &["NET_BIND_SERVICE"]))], true).unwrap();
        assert!(reason.starts_with("Deployment store/library: app runs as root, writes to data and store and would lose CHOWN, DAC_OVERRIDE and FOWNER"), "{reason}");
        assert_eq!(unproven(&[pair(without_capabilities(library_server(), &trial::STARTUP_CAPABILITIES))], true), None);
        assert_eq!(unproven(&[], true), None);
        let mut locked = library_server();
        locked["containers"][0]["securityContext"] = json!({"readOnlyRootFilesystem": true});
        let locked = pair(locked);
        assert_eq!(unproven(std::slice::from_ref(&locked), true).unwrap(), "Deployment store/library: only a trial shows what a read-only root breaks, and trials are off");
        assert_eq!(unproven(&[locked], false), None);
    }

    #[test]
    fn a_change_that_only_adds_empty_volumes_is_tried_by_its_start() {
        let app = |image: &str, mounts: Value| json!([{"name": "app", "image": image, "securityContext": {"readOnlyRootFilesystem": true}, "volumeMounts": mounts}]);
        let furnished = |image: &str| json!({"volumes": [{"name": "tmp", "emptyDir": {}}], "containers": app(image, json!([{"name": "tmp", "mountPath": "/tmp"}]))});
        let proposal = Proposal::new("shop", ProposalSpec { action: ActionKind::Hardening, ..ProposalSpec::default() });
        let compared = |candidate: Value| {
            let pair = Pair { workload: WorkloadRef::default(), release: None, control: json!({"containers": app("app:1", json!([]))}), candidate };
            trial_object(&proposal, &TrialSettings::default(), true, "strict", pair).spec.compare_starts
        };
        assert!(compared(furnished("app:1")));
        assert!(!compared(furnished("app:2")) && !compared(json!({"containers": app("app:1", json!([]))})));
    }

    #[test]
    fn trial_names_are_short_and_follow_the_content_not_the_candidate_name() {
        let mut proposal = Proposal::new("a-very-long-remediation-name-for-some-workload-0a1b2c3d4e", ProposalSpec::default());
        proposal.metadata.uid = Some("uid-1".into());
        let pair = Pair { workload: WorkloadRef { kind: "Deployment".into(), namespace: "web".into(), name: "web".into(), ..WorkloadRef::default() }, release: None, control: json!({}), candidate: json!({"a": 1}) };
        let settings = TrialSettings::default();
        let trial = trial_object(&proposal, &settings, true, "keep-startup-caps", pair.clone());
        let name = trial.name_any();
        assert!(name.len() <= NAME_LIMIT, "{name}");
        assert!(name.starts_with("a-very-long-remediation-name-for-some-workload-0a1b2-"), "{name}");
        assert!([trial::Role::Control, trial::Role::Candidate].iter().all(|role| trial::is_trial_pod(&trial::pod_name(&name, *role))) && !trial::is_trial_pod(&name), "{name}");
        assert_eq!(trial_object(&proposal, &settings, true, "minimal", pair.clone()).name_any(), name);
        let slower = TrialSettings { timeout_seconds: 600, ..TrialSettings::default() };
        assert_ne!(trial_object(&proposal, &slower, true, "keep-startup-caps", pair.clone()).name_any(), name);
        let other = Pair { candidate: json!({"a": 2}), ..pair.clone() };
        assert_ne!(trial_object(&proposal, &settings, true, "keep-startup-caps", other).name_any(), name);
        assert_ne!(trial_object(&proposal, &settings, false, "keep-startup-caps", pair.clone()).name_any(), name);
        let smaller = TrialSettings { copy_limit_gi: 1, ..TrialSettings::default() };
        assert_ne!(trial_object(&proposal, &smaller, true, "keep-startup-caps", pair.clone()).name_any(), name);
        let larger = TrialSettings { storage_class_copy_limits_gi: BTreeMap::from([("block".to_string(), 50)]), ..TrialSettings::default() };
        let exception = trial_object(&proposal, &larger, true, "keep-startup-caps", pair.clone());
        assert_ne!(exception.name_any(), name);
        assert_eq!(exception.spec.storage_class_copy_limits_gi, larger.storage_class_copy_limits_gi);
        assert_eq!((trial.spec.copy_volumes, trial.spec.copy_limit_gi), (true, 10));
        assert!(name.ends_with("-61fd4488c5"), "{name}");
        let mut of = |action: ActionKind| {
            proposal.spec.action = action;
            let trial = trial_object(&proposal, &settings, true, "strict", pair.clone());
            (trial.name_any() == name, trial.spec.compare_starts, trial.spec.prove_root)
        };
        assert_eq!([ActionKind::ImageBump, ActionKind::Hardening, ActionKind::ImagePatch].map(&mut of), [(true, false, false), (true, false, true), (false, true, false)]);
        proposal.metadata.uid = Some("uid-2".into());
        assert_ne!(trial_object(&proposal, &settings, true, "keep-startup-caps", pair).name_any(), name);
        assert_eq!(trial.metadata.finalizers, Some(vec![FINALIZER.to_string()]));
    }
}
