use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use kube::ResourceExt;
use kube::api::PostParams;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{has_kustomization, nearest_kustomization, placeholders, write_tree};
use crate::api::{ChartRef, Proposal, Remediation, Research, Trial, TrialPhase, TrialResult, TrialSettings, TrialSpec, UntestedChange, WorkloadRef};
use crate::context::{Context, child_meta};
use crate::controllers::trial::FINALIZER;
use crate::modules::actions::hardening::audit::{Chart, HelmChart};
use crate::modules::platforms::flux;
use crate::tools::posture::{self, Workload};
use crate::tools::repo::Files;
use crate::tools::trial::{self, volumes};
use crate::tools::{render, sanitize, schema};

pub const MAX_WORKLOADS: usize = 10;
const NAME_LIMIT: usize = 63;
const HASH_LENGTH: usize = 10;
const NOTED_CHANGES: usize = 3;

#[derive(Clone, Debug, PartialEq)]
pub struct Pair {
    pub workload: WorkloadRef,
    pub labels: BTreeMap<String, String>,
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

pub fn pairs(renderings: &[Rendering]) -> Vec<Pair> {
    let mut unique: Vec<Pair> = Vec::new();
    for pair in renderings.iter().flat_map(|rendering| pair_workloads(&rendering.control, &rendering.candidate, rendering.namespace.as_deref())) {
        if !unique.iter().any(|known| known.workload == pair.workload) {
            unique.push(pair);
        }
    }
    unique
}

pub fn invalid(renderings: &[Rendering]) -> Vec<String> {
    let mut found = Vec::new();
    for rendering in renderings {
        let known = schema::problems(&rendering.control);
        for problem in schema::problems(&rendering.candidate).into_iter().filter(|problem| !known.contains(problem)) {
            let problem = format!("{}: {problem}", rendering.source);
            if !found.contains(&problem) {
                found.push(problem);
            }
        }
    }
    found
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    NotNeeded,
    Running,
    Passed,
    Failed(String),
    Untested(String),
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
    let ended = |phase: TrialPhase| results.iter().find(|result| result.phase == phase);
    match (ended(TrialPhase::Inconclusive), ended(TrialPhase::Untested)) {
        (Some(inconclusive), _) => Outcome::Inconclusive(reason(inconclusive)),
        (None, Some(untested)) => Outcome::Untested(reason(untested)),
        (None, None) => Outcome::Passed,
    }
}

pub fn unmeasured(result: &TrialResult) -> bool {
    result.phase == TrialPhase::Passed && (result.untested.is_none() || result.start_only.is_none())
}

pub fn unproven(pairs: &[Pair]) -> Option<String> {
    pairs.iter().find_map(|pair| {
        let (control, candidate) = (trial::pod_spec(&pair.control).ok()?, trial::pod_spec(&pair.candidate).ok()?);
        let problem = volumes::exposure(&control, &candidate, &pair.workload, &[], &BTreeMap::new()).problem?;
        Some(format!("{}: {problem}", describe(&pair.workload)))
    })
}

pub fn notes(results: &[TrialResult], candidate: &str) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    for change in results.iter().filter(|result| result.candidate == candidate).flat_map(|result| result.untested.iter().flatten()) {
        let note = note(change);
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    let more = notes.len().saturating_sub(NOTED_CHANGES);
    if more > 0 {
        notes.truncate(NOTED_CHANGES);
        notes.push(format!("not tested: {more} more {} with data that the trial could not copy", if more == 1 { "container" } else { "containers" }));
    }
    notes.extend(start_note(results, candidate));
    notes
}

fn start_note(results: &[TrialResult], candidate: &str) -> Option<String> {
    let names: BTreeSet<&String> = results.iter().filter(|result| result.candidate == candidate).flat_map(|result| result.start_only.iter().flatten()).collect();
    let ports = if names.len() == 1 { "its port" } else { "their ports" };
    let note = |who: &str| format!("the trial only covered the start of {who}, because the current version did not open {ports} there");
    let named = note(&volumes::listed(&names.iter().map(|name| sanitize::code(name)).collect::<Vec<_>>()));
    let safe = names.len() <= NOTED_CHANGES && names.iter().all(|name| sanitize::name(name)) && sanitize::public_text(&named).is_empty();
    match names.len() {
        0 => None,
        _ if safe => Some(named),
        1 => Some(note("a container")),
        count => Some(note(&format!("{count} containers"))),
    }
}

fn note(change: &UntestedChange) -> String {
    let code = |names: &[String]| volumes::listed(&names.iter().map(|name| sanitize::code(name)).collect::<Vec<_>>());
    let plural = if change.volumes.len() == 1 { "volume" } else { "volumes" };
    let named = format!("not tested: whether {} can still use its {plural} {} with the new {}", sanitize::code(&change.container), code(&change.volumes), code(&change.settings));
    let safe = std::iter::once(&change.container).chain(&change.volumes).all(|name| sanitize::name(name)) && sanitize::public_text(&named).is_empty();
    if safe { named } else { format!("not tested: whether a container can still use its {plural} with the new {}", code(&change.settings)) }
}

pub fn describe(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

pub fn trial_name(proposal: &Proposal, spec: &TrialSpec) -> String {
    let content = json!([
        proposal.uid(),
        spec.workload,
        spec.control_pod,
        spec.candidate_pod,
        spec.timeout_seconds,
        spec.ready_seconds,
        spec.copy_volumes,
        spec.cephfs_clone_limit_gi,
        spec.pod_labels
    ]);
    let digest = Sha256::digest(serde_json::to_vec(&content).unwrap_or_default());
    let hash = &hex::encode(digest)[..HASH_LENGTH];
    let prefix: String = proposal.name_any().chars().take(NAME_LIMIT - HASH_LENGTH - 1).collect();
    format!("{}-{hash}", prefix.trim_end_matches(['-', '.']))
}

pub fn trial_object(proposal: &Proposal, settings: &TrialSettings, copies: bool, candidate: &str, pair: Pair) -> Trial {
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
        cephfs_clone_limit_gi: settings.cephfs_clone_limit_gi,
        pod_labels: pair.labels,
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
    labels: BTreeMap<String, String>,
    pod: Value,
}

fn workloads(manifests: &str, namespace: Option<&str>) -> BTreeMap<(String, String, String), Template> {
    posture::documents(manifests)
        .iter()
        .filter_map(|document| {
            let workload = Workload::from_document(document)?;
            let namespace = document.pointer("/metadata/namespace").and_then(Value::as_str).or(namespace)?.to_string();
            let reference = WorkloadRef { api_version: workload.api_version, kind: workload.kind.clone(), namespace: namespace.clone(), name: workload.name.clone(), container: None };
            Some(((workload.kind, namespace, workload.name), Template { workload: reference, labels: workload.labels, pod: workload.pod }))
        })
        .collect()
}

pub fn pair_workloads(control: &str, candidate: &str, namespace: Option<&str>) -> Vec<Pair> {
    let before = workloads(control, namespace);
    workloads(candidate, namespace)
        .into_iter()
        .filter_map(|(key, new)| {
            let old = before.get(&key)?;
            (old.pod != new.pod).then(|| Pair { workload: new.workload, labels: old.labels.clone(), control: old.pod.clone(), candidate: new.pod })
        })
        .collect()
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
    let mut copy = files.clone();
    for path in placeholders(files) {
        copy.entry(path).or_default();
    }
    let root = tree.path().to_path_buf();
    tokio::task::spawn_blocking(move || write_tree(&root, &copy)).await.context("write the files for rendering")??;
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
        TrialResult { candidate: "strict".into(), workload: workload.into(), trial: "t".into(), phase, reason: Some(reason.into()), untested: Some(Vec::new()), start_only: Some(Vec::new()) }
    }

    #[test]
    fn only_workloads_whose_pod_template_changed_are_paired() {
        let candidate = CONTROL.replace("nginx:1", "nginx:2");
        let pairs = pair_workloads(CONTROL, &candidate, Some("web"));
        assert_eq!(pairs.len(), 1);
        assert_eq!(describe(&pairs[0].workload), "Deployment web/web");
        assert_eq!(pairs[0].control.pointer("/containers/0/image"), Some(&json!("nginx:1")));
        assert_eq!(pairs[0].candidate.pointer("/containers/0/image"), Some(&json!("nginx:2")));
        assert!(pair_workloads(CONTROL, CONTROL, Some("web")).is_empty());
        assert!(pairs[0].labels.is_empty());
        let labelled = |manifests: &str, version: &str| manifests.replacen("  template:\n", &format!("  template:\n    metadata:\n      labels:\n        app: web\n        version: '{version}'\n"), 1);
        let paired = pair_workloads(&labelled(CONTROL, "1"), &labelled(&candidate, "2"), Some("web"));
        assert_eq!(paired[0].labels, BTreeMap::from([("app".to_string(), "web".to_string()), ("version".to_string(), "1".to_string())]));
        let moved = CONTROL.replace("postgres:17", "postgres:18");
        assert_eq!(pair_workloads(CONTROL, &moved, None).iter().map(|pair| describe(&pair.workload)).collect::<Vec<_>>(), vec!["StatefulSet data/db"]);
    }

    #[test]
    fn renders_pair_each_workload_once_and_report_only_new_schema_problems() {
        let bumped = CONTROL.replace("nginx:1", "nginx:2");
        let helm = Rendering { source: "HelmRelease web/web".into(), namespace: Some("web".into()), control: CONTROL.into(), candidate: bumped.clone() };
        let kustomize = Rendering { source: "kustomize build k8s/apps/web".into(), ..helm.clone() };
        let paired = pairs(&[helm.clone(), kustomize]);
        assert_eq!(paired.iter().map(|pair| describe(&pair.workload)).collect::<Vec<_>>(), vec!["Deployment web/web"]);
        assert!(invalid(std::slice::from_ref(&helm)).is_empty());
        let misplaced = bumped.replacen("    spec:\n      containers:", "    spec:\n      securityContext:\n        privileged: false\n      containers:", 1);
        let broken = Rendering { candidate: misplaced.clone(), ..helm.clone() };
        let problem = "HelmRelease web/web: Deployment/web: /spec/template/spec/securityContext has unknown fields privileged".to_string();
        assert_eq!(invalid(&[broken.clone(), broken]), vec![problem]);
        let inherited = Rendering { control: misplaced.clone(), candidate: misplaced.replace("postgres:17", "postgres:18"), ..helm };
        assert!(invalid(&[inherited]).is_empty());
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
    }

    fn untested(container: &str, settings: &[&str], volumes: &[&str]) -> TrialResult {
        let owned = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        TrialResult { untested: Some(vec![UntestedChange { container: container.into(), settings: owned(settings), volumes: owned(volumes) }]), ..result("a", TrialPhase::Passed, "") }
    }

    #[test]
    fn notes_say_what_the_trial_could_not_cover() {
        let one = untested("app", &["capabilities"], &["media"]);
        assert_eq!(notes(std::slice::from_ref(&one), "strict"), ["not tested: whether `app` can still use its volume `media` with the new `capabilities`"]);
        assert!(notes(std::slice::from_ref(&one), "minimal").is_empty());
        assert!(notes(&[result("a", TrialPhase::Passed, ""), TrialResult { untested: None, ..one.clone() }], "strict").is_empty());
        let two = untested("app", &["runAsUser", "runAsGroup", "capabilities"], &["config", "media"]);
        assert_eq!(notes(&[two.clone(), two], "strict"), ["not tested: whether `app` can still use its volumes `config` and `media` with the new `runAsUser`, `runAsGroup` and `capabilities`"]);
        let hidden = untested("app", &["fsGroup"], &["nas.internal"]);
        assert_eq!(notes(&[hidden], "strict"), ["not tested: whether a container can still use its volume with the new `fsGroup`"]);
        let many: Vec<TrialResult> = ["a", "b", "c", "d", "e"].iter().map(|name| untested(name, &["capabilities"], &["media"])).collect();
        let shown = notes(&many, "strict");
        assert_eq!((shown.len(), shown[3].as_str()), (4, "not tested: 2 more containers with data that the trial could not copy"));
        for note in shown {
            assert!(sanitize::public_text(&note).is_empty(), "{note}");
        }
    }

    #[test]
    fn notes_say_when_the_trial_only_covered_the_start() {
        let started = |names: &[&str]| TrialResult { start_only: Some(names.iter().map(|name| name.to_string()).collect()), ..result("a", TrialPhase::Passed, "") };
        let cases = [
            (vec![started(&["app"]), started(&["app"])], "the trial only covered the start of `app`, because the current version did not open its port there"),
            (vec![started(&["web", "app"])], "the trial only covered the start of `app` and `web`, because the current version did not open their ports there"),
            (vec![started(&["nas.internal"])], "the trial only covered the start of a container, because the current version did not open its port there"),
            (vec![started(&["a", "b"]), started(&["c", "d"])], "the trial only covered the start of 4 containers, because the current version did not open their ports there"),
        ];
        for (results, expected) in cases {
            assert_eq!(notes(&results, "strict"), [expected]);
            assert!(notes(&results, "minimal").is_empty() && sanitize::public_text(expected).is_empty(), "{expected}");
        }
        let both = notes(&[started(&["app"]), untested("app", &["capabilities"], &["media"])], "strict");
        assert_eq!(both.iter().map(|note| note.split(' ').next().unwrap()).collect::<Vec<_>>(), ["not", "the"]);
    }

    #[test]
    fn without_trials_a_root_container_keeps_its_data_capabilities() {
        use crate::tools::trial::volumes::tests::{music_server, without_capabilities};
        let workload = WorkloadRef { kind: "Deployment".into(), namespace: "media".into(), name: "music".into(), ..WorkloadRef::default() };
        let pair = |candidate: Value| Pair { workload: workload.clone(), labels: BTreeMap::new(), control: music_server(), candidate };
        let reason = unproven(&[pair(without_capabilities(music_server(), &["NET_BIND_SERVICE"]))]).unwrap();
        assert!(reason.starts_with("Deployment media/music: app runs as root, writes to data and media and would lose CHOWN, DAC_OVERRIDE and FOWNER"), "{reason}");
        assert_eq!(unproven(&[pair(without_capabilities(music_server(), &trial::STARTUP_CAPABILITIES))]), None);
        assert_eq!(unproven(&[]), None);
    }

    #[test]
    fn trial_names_are_short_and_follow_the_content_not_the_candidate_name() {
        let mut proposal = Proposal::new("a-very-long-remediation-name-for-some-workload-0a1b2c3d4e", ProposalSpec::default());
        proposal.metadata.uid = Some("uid-1".into());
        let pair = Pair { workload: WorkloadRef { kind: "Deployment".into(), namespace: "web".into(), name: "web".into(), ..WorkloadRef::default() }, labels: BTreeMap::new(), control: json!({}), candidate: json!({"a": 1}) };
        let settings = TrialSettings::default();
        let trial = trial_object(&proposal, &settings, true, "keep-startup-caps", pair.clone());
        let name = trial.name_any();
        assert!(name.len() <= NAME_LIMIT, "{name}");
        assert!(name.starts_with("a-very-long-remediation-name-for-some-workload-0a1b2-"), "{name}");
        assert_eq!(trial_object(&proposal, &settings, true, "minimal", pair.clone()).name_any(), name);
        let slower = TrialSettings { timeout_seconds: 600, ..TrialSettings::default() };
        assert_ne!(trial_object(&proposal, &slower, true, "keep-startup-caps", pair.clone()).name_any(), name);
        let other = Pair { candidate: json!({"a": 2}), ..pair.clone() };
        assert_ne!(trial_object(&proposal, &settings, true, "keep-startup-caps", other).name_any(), name);
        assert_ne!(trial_object(&proposal, &settings, false, "keep-startup-caps", pair.clone()).name_any(), name);
        let smaller = TrialSettings { cephfs_clone_limit_gi: 1, ..TrialSettings::default() };
        assert_ne!(trial_object(&proposal, &smaller, true, "keep-startup-caps", pair.clone()).name_any(), name);
        assert_eq!((trial.spec.copy_volumes, trial.spec.cephfs_clone_limit_gi), (true, 10));
        let labelled = Pair { labels: BTreeMap::from([("app".to_string(), "web".to_string())]), ..pair.clone() };
        let served = trial_object(&proposal, &settings, true, "keep-startup-caps", labelled.clone());
        assert_ne!(served.name_any(), name);
        assert_eq!(served.spec.pod_labels, labelled.labels);
        proposal.metadata.uid = Some("uid-2".into());
        assert_ne!(trial_object(&proposal, &settings, true, "keep-startup-caps", pair).name_any(), name);
        assert_eq!(trial.metadata.finalizers, Some(vec![FINALIZER.to_string()]));
    }
}
