use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use kube::ResourceExt;
use kube::api::PostParams;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::{has_kustomization, nearest_kustomization, write_copy};
use crate::api::{ChartRef, Proposal, Remediation, Research, Trial, TrialPhase, TrialResult, TrialSettings, TrialSpec, WorkloadRef};
use crate::context::{Context, child_meta};
use crate::controllers::trial::FINALIZER;
use crate::modules::actions::hardening::audit::{Chart, HelmChart};
use crate::modules::platforms::flux;
use crate::tools::posture::{self, Workload};
use crate::tools::repo::Files;
use crate::tools::{render, schema, work};

pub const MAX_WORKLOADS: usize = 10;
pub const LABELS: &str = "labels";
pub const ANNOTATIONS: &str = "annotations";
const NAME_LIMIT: usize = 63;
const HASH_LENGTH: usize = 10;

#[derive(Clone, Debug, PartialEq)]
pub struct Pair {
    pub workload: WorkloadRef,
    pub control: Value,
    pub candidate: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rendering {
    pub source: String,
    pub namespace: Option<String>,
    pub control: String,
    pub candidate: String,
}

#[async_trait]
pub trait Templates: Send + Sync {
    async fn renderings(&self, base: &Files, files: &Files, changed: &Files) -> Result<Vec<Rendering>>;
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
                found.pairs.push(Pair { workload: after.workload, control: old.pod, candidate: after.pod });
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
    Inconclusive(String),
}

pub fn combine(results: &[TrialResult]) -> Outcome {
    let reason = |result: &TrialResult| format!("{}: {}", result.workload, result.reason.as_deref().unwrap_or("no reason given"));
    if results.is_empty() {
        return Outcome::NotNeeded;
    }
    if let Some(failed) = results.iter().find(|result| result.phase == TrialPhase::Failed) {
        return Outcome::Failed(reason(failed));
    }
    if results.iter().any(|result| !result.phase.settled()) {
        return Outcome::Running;
    }
    match results.iter().find(|result| result.phase == TrialPhase::Inconclusive) {
        Some(inconclusive) => Outcome::Inconclusive(reason(inconclusive)),
        None => Outcome::Passed,
    }
}

pub fn describe(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

pub fn trial_name(proposal: &Proposal, spec: &TrialSpec) -> String {
    let content = json!([proposal.uid(), spec.workload, spec.control_pod, spec.candidate_pod, spec.timeout_seconds, spec.ready_seconds]);
    let digest = Sha256::digest(serde_json::to_vec(&content).unwrap_or_default());
    let hash = &hex::encode(digest)[..HASH_LENGTH];
    let prefix: String = proposal.name_any().chars().take(NAME_LIMIT - HASH_LENGTH - 1).collect();
    format!("{}-{hash}", prefix.trim_end_matches(['-', '.']))
}

pub fn trial_object(proposal: &Proposal, settings: &TrialSettings, candidate: &str, pair: Pair) -> Trial {
    let spec = TrialSpec {
        remediation: proposal.spec.remediation.clone(),
        proposal: proposal.name_any(),
        candidate: candidate.to_string(),
        workload: pair.workload,
        control_pod: pair.control,
        candidate_pod: pair.candidate,
        timeout_seconds: settings.timeout_seconds,
        ready_seconds: settings.ready_seconds,
    };
    let mut metadata = child_meta(proposal, &trial_name(proposal, &spec));
    metadata.finalizers = Some(vec![FINALIZER.to_string()]);
    Trial { metadata, spec, status: None }
}

pub fn result_of(trial: &Trial) -> TrialResult {
    let status = trial.status.clone().unwrap_or_default();
    TrialResult { candidate: trial.spec.candidate.clone(), workload: describe(&trial.spec.workload), trial: trial.name_any(), phase: status.phase, reason: status.reason }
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
            let workload = Workload::from_document(document)?;
            let namespace = document.pointer("/metadata/namespace").and_then(Value::as_str).or(namespace)?.to_string();
            let reference = WorkloadRef { api_version: workload.api_version, kind: workload.kind.clone(), namespace: namespace.clone(), name: workload.name.clone(), container: None };
            let entries = |field: &str| metadata(document, &workload.kind, field);
            let template = Template { workload: reference, labels: entries(LABELS), annotations: entries(ANNOTATIONS), pod: workload.pod };
            Some(((workload.kind, namespace, workload.name), template))
        })
        .collect()
}

fn metadata(document: &Value, kind: &str, field: &str) -> Map<String, Value> {
    let (_, owner) = posture::pod_path(kind).split_last().unwrap_or((&"", &[]));
    let template = owner.iter().try_fold(document, |node, step| node.get(step));
    template.and_then(|template| template.get("metadata")?.get(field)?.as_object().cloned()).unwrap_or_default()
}

pub struct Cluster {
    pub client: kube::Client,
    pub workdir: PathBuf,
    pub releases: Vec<flux::Key>,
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
        let release = target.as_ref().and_then(|target| target.release.clone()).filter(|release| release.kind == "HelmRelease");
        let namespace = workload.as_ref().map(|workload| workload.namespace.clone()).or_else(|| release.as_ref().and_then(|release| release.namespace.clone()));
        let owners = locations.into_iter().filter(|location| location.platform == "flux").filter_map(|location| location.owner).filter(|owner| owner.kind == "HelmRelease");
        let mut releases: Vec<flux::Key> = Vec::new();
        for owner in release.into_iter().chain(owners) {
            let key = flux::Key::new(owner.namespace.as_deref().or(namespace.as_deref()).unwrap_or_default(), &owner.name);
            if !releases.iter().any(|known| known.namespace == key.namespace && known.name == key.name) {
                releases.push(key);
            }
        }
        Ok(Cluster { client: ctx.client.clone(), workdir: ctx.settings.workdir.join("trials"), releases, namespace })
    }
}

async fn helm(chart: &ChartRef, release: &str, namespace: &str, values: &Value, renderers: &[Value]) -> Result<String> {
    let pulled = HelmChart::pull(chart, release, namespace).await?;
    let manifests = pulled.render(values).await?;
    if renderers.is_empty() { Ok(manifests) } else { pulled.post_render(manifests, renderers).await }
}

fn git_renderers(files: &Files, release: &flux::Release) -> Vec<Value> {
    flux::git_document(files, release).map(|document| flux::renderers(&document)).unwrap_or_default()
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
        for key in &self.releases {
            let Some(resolved) = flux::resolve(&self.client, base, key).await? else {
                continue;
            };
            let Some(after) = resolved.reload(files) else {
                continue;
            };
            let before = &resolved.found.release;
            let (control_values, candidate_values) = (before.merged(), after.release.merged());
            let (control_renderers, candidate_renderers) = (git_renderers(base, before), git_renderers(files, &after.release));
            if control_values == candidate_values && before.chart == after.release.chart && control_renderers == candidate_renderers {
                continue;
            }
            let unknown = || format!("the chart of HelmRelease {} is not known", key.name);
            let control_chart = before.chart.as_ref().with_context(unknown)?;
            let candidate_chart = after.release.chart.as_ref().with_context(unknown)?;
            let control = helm(control_chart, &before.name, &resolved.namespace, &control_values, &control_renderers).await?;
            let candidate = helm(candidate_chart, &after.release.name, &resolved.namespace, &candidate_values, &candidate_renderers).await?;
            let source = format!("HelmRelease {}/{}", resolved.namespace, key.name);
            renderings.push(Rendering { source, namespace: Some(resolved.namespace.clone()), control, candidate });
        }
        let directories: Vec<String> = changed.keys().filter_map(|path| nearest_kustomization(files, path)).filter(|directory| has_kustomization(base, directory)).collect();
        if directories.is_empty() {
            return Ok(renderings);
        }
        let control_tree = materialize(&self.workdir, base).await?;
        let candidate_tree = materialize(&self.workdir, files).await?;
        let mut seen = Vec::new();
        for directory in directories {
            if seen.contains(&directory) {
                continue;
            }
            let control = render::kustomize_build(control_tree.path(), &directory).await?;
            let candidate = render::kustomize_build(candidate_tree.path(), &directory).await?;
            renderings.push(Rendering { source: format!("kustomize build {directory}"), namespace: self.namespace.clone(), control, candidate });
            seen.push(directory);
        }
        Ok(renderings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ProposalSpec;

    const CONTROL: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  ports:\n    - port: 80\n---\napiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\n  namespace: data\nspec:\n  template:\n    spec:\n      containers:\n        - name: db\n          image: postgres:17\n";

    fn result(workload: &str, phase: TrialPhase, reason: &str) -> TrialResult {
        TrialResult { candidate: "strict".into(), workload: workload.into(), trial: "t".into(), phase, reason: Some(reason.into()) }
    }

    fn rendered(control: &str, candidate: &str, namespace: Option<&str>) -> Rendering {
        Rendering { source: "HelmRelease web/web".into(), namespace: namespace.map(Into::into), control: control.into(), candidate: candidate.into() }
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
    }

    #[test]
    fn trial_names_are_short_and_follow_the_content_not_the_candidate_name() {
        let mut proposal = Proposal::new("a-very-long-remediation-name-for-some-workload-0a1b2c3d4e", ProposalSpec::default());
        proposal.metadata.uid = Some("uid-1".into());
        let pair = Pair { workload: WorkloadRef { kind: "Deployment".into(), namespace: "web".into(), name: "web".into(), ..WorkloadRef::default() }, control: json!({}), candidate: json!({"a": 1}) };
        let settings = TrialSettings::default();
        let trial = trial_object(&proposal, &settings, "keep-startup-caps", pair.clone());
        let name = trial.name_any();
        assert!(name.len() <= NAME_LIMIT, "{name}");
        assert!(name.starts_with("a-very-long-remediation-name-for-some-workload-0a1b2-"), "{name}");
        assert_eq!(trial_object(&proposal, &settings, "minimal", pair.clone()).name_any(), name);
        let slower = TrialSettings { timeout_seconds: 600, ..TrialSettings::default() };
        assert_ne!(trial_object(&proposal, &slower, "keep-startup-caps", pair.clone()).name_any(), name);
        let other = Pair { candidate: json!({"a": 2}), ..pair.clone() };
        assert_ne!(trial_object(&proposal, &settings, "keep-startup-caps", other).name_any(), name);
        proposal.metadata.uid = Some("uid-2".into());
        assert_ne!(trial_object(&proposal, &settings, "keep-startup-caps", pair).name_any(), name);
        assert_eq!(trial.metadata.finalizers, Some(vec![FINALIZER.to_string()]));
    }
}
