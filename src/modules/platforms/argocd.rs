use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;
use tracing::warn;

use super::flux::{self, Key, Labels, Wanted, declared};
use super::release::{Defaults, Deployed, Patching, Place, Release, Source, Unreadable, clip, extend_unique, find_document, is_a, known_workload, normalize, text};
use super::{Platform, Rollout};
use crate::api::{ChartRef, Location, ObjectRef, RepositorySpec, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;
use crate::tools::repo::{Files, relevant};

const PLATFORM: &str = "argocd";
const APPLICATION_API: &str = "argoproj.io/v1alpha1";
const APPLICATION: &str = "Application";
const HELM: &str = "Helm";
const VALUES: &str = ".helm.valuesObject";
const NO_PATCHES: &str = "Argo CD runs no post-renderers";
const IN_CLUSTER: &str = "in-cluster";
const IN_CLUSTER_SERVER: &str = "https://kubernetes.default.svc";
const TRACKING_ANNOTATION: &str = "argocd.argoproj.io/tracking-id";
const INSTANCE_LABEL: &str = "app.kubernetes.io/instance";
const FLUX_LABELS: [&str; 2] = ["helm.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/name"];
const MESSAGE_LIMIT: usize = 300;

pub struct ArgoCd;

#[async_trait]
impl Platform for ArgoCd {
    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, ctx: &Context) -> bool {
        let served = match kube::discovery::group(&ctx.client, "argoproj.io").await {
            Ok(group) => group.recommended_kind(APPLICATION).is_some(),
            Err(_) => false,
        };
        if !served {
            return false;
        }
        let api: Api<DynamicObject> = Api::all_with(ctx.client.clone(), &applications_resource());
        match api.list_metadata(&ListParams::default().limit(1)).await {
            Ok(list) => !list.items.is_empty(),
            Err(error) => {
                warn!(error = %error, "Argo CD is installed but its applications cannot be listed");
                false
            }
        }
    }

    fn owner(&self, namespace: &str, name: &str) -> ObjectRef {
        Key::new(namespace, name).reference(APPLICATION_API, APPLICATION)
    }

    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        let (source, rest) = key.split_once(VALUES)?;
        rest.strip_prefix('.').filter(|_| source == "spec.source" || source.starts_with("spec.sources["))
    }

    async fn releases(&self, client: &kube::Client) -> Result<Vec<(ObjectRef, Vec<WorkloadRef>)>> {
        let applications = match list_applications(client).await {
            Err(error) if matches!(error.downcast_ref::<kube::Error>(), Some(kube::Error::Api(status)) if status.is_not_found()) => Vec::new(),
            listed => listed?,
        };
        let charts = applications.iter().filter(|application| in_cluster(application) && renders_charts(application));
        Ok(charts.map(|application| (reference(application), inventory(application))).collect())
    }

    async fn release(&self, client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> Result<Option<Deployed>> {
        if !is_a(owner, APPLICATION_API, APPLICATION) {
            return Ok(None);
        }
        let key = Key::new(owner.namespace.as_deref().unwrap_or_default(), &owner.name);
        let application = match client {
            Some(client) => flux::fetch_with(client, &applications_resource(), &key).await?,
            None => declared(files, APPLICATION, &key),
        };
        application.map(|application| deployed(application, files, repository)).transpose()
    }

    async fn locate(&self, ctx: &Context, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        let applications = match &target.release {
            Some(owner) if !is_a(owner, APPLICATION_API, APPLICATION) => Vec::new(),
            _ => list_applications(&ctx.client).await?,
        };
        if applications.is_empty() {
            return Ok(Vec::new());
        }
        let repository = ctx.policy().await?.spec.repository;
        if let Some(owner) = &target.release {
            let found = applications.iter().filter(|application| reference(application) == *owner).flat_map(|application| deployments(application, &snapshot.files, &repository));
            return Ok(found.filter_map(Deployment::located).flat_map(|release| release.source_locations()).collect());
        }
        let image = flux::target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        for workload in flux::unique(workloads) {
            let Some(meta) = flux::workload_meta(ctx, workload).await? else {
                continue;
            };
            let labels = meta.labels.unwrap_or_default();
            let annotations = meta.annotations.unwrap_or_default();
            for application in managing(&applications, &labels, &annotations) {
                for deployment in deployments(application, &snapshot.files, &repository) {
                    let found = match deployment {
                        Deployment::Manifests { owner, directory } => {
                            flux::manifest_locations(PLATFORM, &owner, &snapshot.files, Some(&directory), workload, image.as_ref())
                        }
                        helm => match helm.located() {
                            Some(release) => release.locations(image.as_ref(), &mut defaults).await,
                            None => Vec::new(),
                        },
                    };
                    extend_unique(&mut locations, found);
                }
            }
        }
        Ok(locations)
    }

    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let applications = list_applications(&ctx.client).await?;
        let mut managed: Vec<&Value> = Vec::new();
        if !applications.is_empty() {
            for workload in flux::unique(workloads) {
                let Some(meta) = flux::workload_meta(ctx, workload).await? else {
                    continue;
                };
                for application in managing(&applications, &meta.labels.unwrap_or_default(), &meta.annotations.unwrap_or_default()) {
                    if !managed.iter().any(|known| std::ptr::eq(*known, application)) {
                        managed.push(application);
                    }
                }
            }
        }
        if managed.is_empty() {
            return Ok(Rollout::Applied);
        }
        let mut wanted = Wanted::fetch(ctx, merged_sha).await;
        for application in &managed {
            let shas = revision_shas(application);
            if !shas.iter().any(|sha| wanted.includes(sha)) {
                for sha in &shas {
                    wanted.learn(sha).await;
                }
            }
        }
        Ok(flux::combine(managed.into_iter().map(|application| application_state(application, &wanted)).collect()))
    }
}

fn applications_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("argoproj.io", "v1alpha1", APPLICATION), "applications")
}

async fn list_applications(client: &kube::Client) -> Result<Vec<Value>> {
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &applications_resource());
    let list = api.list(&ListParams::default()).await.context("could not list Argo CD applications")?;
    list.items.into_iter().map(|item| serde_json::to_value(item).context("could not read an Argo CD application")).collect()
}

fn application_ref(labels: &Labels, annotations: &Labels) -> Option<(Option<String>, String)> {
    if let Some(tracking) = annotations.get(TRACKING_ANNOTATION) {
        let application = tracking.split(':').next().unwrap_or_default().trim();
        if application.is_empty() {
            return None;
        }
        return Some(match application.split_once('_') {
            Some((namespace, name)) => (Some(namespace.to_string()), name.to_string()),
            None => (None, application.to_string()),
        });
    }
    if FLUX_LABELS.iter().any(|label| labels.contains_key(*label)) {
        return None;
    }
    labels.get(INSTANCE_LABEL).filter(|name| !name.is_empty()).map(|name| (None, name.clone()))
}

fn managing<'a>(applications: &'a [Value], labels: &Labels, annotations: &Labels) -> Vec<&'a Value> {
    let Some((namespace, name)) = application_ref(labels, annotations) else {
        return Vec::new();
    };
    applications
        .iter()
        .filter(|application| {
            text(application, "/metadata/name") == Some(name.as_str())
                && namespace.as_deref().is_none_or(|wanted| text(application, "/metadata/namespace") == Some(wanted))
        })
        .collect()
}

fn repository_id(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let parts: Vec<&str> = trimmed.split(['/', ':']).filter(|part| !part.is_empty()).collect();
    let [.., owner, name] = parts.as_slice() else {
        return None;
    };
    Some(format!("{owner}/{name}").to_ascii_lowercase())
}

fn same_repository(url: &str, repository: &RepositorySpec) -> bool {
    url.contains('/') && repository_id(url) == Some(format!("{}/{}", repository.owner, repository.name).to_ascii_lowercase())
}

enum Deployment {
    Manifests { owner: ObjectRef, directory: String },
    Helm { release: Box<Release>, gaps: Vec<String> },
}

impl Deployment {
    fn located(self) -> Option<Box<Release>> {
        match self {
            Deployment::Helm { release, .. } if !release.overrides.file.is_empty() => Some(release),
            _ => None,
        }
    }
}

struct Application<'a> {
    files: &'a Files,
    repository: &'a RepositorySpec,
    owner: ObjectRef,
    namespace: String,
    definition: Option<String>,
    declared: bool,
    sources: Vec<(String, &'a Value)>,
}

impl Application<'_> {
    fn values_file(&self, directory: Option<&str>, entry: &str) -> Option<String> {
        match entry.strip_prefix('$') {
            Some(reference) => {
                let (name, rest) = reference.split_once('/')?;
                let (_, source) = self.sources.iter().find(|(_, source)| text(source, "/ref") == Some(name))?;
                text(source, "/repoURL").filter(|url| same_repository(url, self.repository))?;
                normalize(rest)
            }
            None => normalize(&format!("{}/{entry}", directory?)),
        }
    }

    fn values_files(&self, source: &Value, directory: Option<&str>, gaps: &mut Vec<String>) -> Vec<Source> {
        let optional = source.pointer("/helm/ignoreMissingValueFiles").and_then(Value::as_bool) == Some(true);
        let absent = |entry: &str, path: &str| optional && !entry.contains(['*', '?', '[']) && relevant(path, &self.repository.path_prefix);
        let own = directory.map(|directory| format!("{directory}/values.yaml")).filter(|path| self.files.contains_key(path));
        let entries = source.pointer("/helm/valueFiles").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
        let named = entries.map(|entry| (entry.to_string(), self.values_file(directory, entry)));
        let mut sources: Vec<Source> = Vec::new();
        for (entry, path) in own.map(|path| (path.clone(), Some(path))).into_iter().chain(named) {
            match path.as_ref().and_then(|path| Some((path, self.files.get(path)?))) {
                Some((path, content)) => match serde_saphyr::from_str::<Value>(content) {
                    Ok(values) if values.is_object() => {
                        sources.retain(|known| known.place.file != *path);
                        sources.push(Source { place: Place::whole(path), values });
                    }
                    Ok(Value::Null) => {}
                    _ => gaps.push(format!("takes values from {path}, which holds no mapping")),
                },
                None if path.as_deref().is_some_and(|path| absent(&entry, path)) => {}
                None => gaps.push(format!("takes values from {entry}, which is not in this repository")),
            }
        }
        sources
    }

    fn release(&self, key: &str, source: &Value, chart: Option<ChartRef>, directory: Option<&str>) -> Deployment {
        let mut gaps = Vec::new();
        let mut sources = self.values_files(source, directory, &mut gaps);
        let inline = self.definition.as_ref().map(|file| Place { file: file.clone(), object: Some(format!("{APPLICATION}/{}", self.owner.name)), root: format!("{key}{VALUES}") });
        match (source.pointer("/helm/valuesObject").filter(|values| values.is_object()), &inline) {
            (Some(values), Some(place)) if self.declared => sources.push(Source { place: place.clone(), values: values.clone() }),
            (Some(_), _) => gaps.push("has values that its manifest in this repository does not show".into()),
            _ if text(source, "/helm/values").is_some_and(|values| !values.trim().is_empty()) => gaps.push("keeps its values as text, so no key of them can be changed".into()),
            _ if sources.is_empty() && !self.declared => gaps.push("has no values in this repository".into()),
            _ => {}
        }
        for field in ["parameters", "fileParameters"] {
            if source.pointer(&format!("/helm/{field}")).and_then(Value::as_array).is_some_and(|set| !set.is_empty()) {
                gaps.push(format!("sets Helm {field}, which win over its values"));
            }
        }
        if chart.is_none() {
            gaps.push("keeps its chart in Git, so there is no package to render".into());
        }
        let own = directory.map(|directory| Place::whole(&format!("{directory}/values.yaml")));
        let overrides = sources.last().map(|source| source.place.clone()).or(own).or(inline).unwrap_or_default();
        let named = |pointer: &str| text(source, pointer).filter(|name| !name.is_empty()).map(String::from);
        let release = Release {
            platform: PLATFORM,
            owner: self.owner.clone(),
            name: named("/helm/releaseName").unwrap_or_else(|| self.owner.name.clone()),
            namespace: named("/helm/namespace").unwrap_or_else(|| self.namespace.clone()),
            chart,
            sources,
            overrides,
            renderers: Vec::new(),
        };
        Deployment::Helm { release: Box::new(release), gaps }
    }

    fn deployment(&self, key: &str, source: &Value) -> Option<Deployment> {
        if let Some(chart) = text(source, "/chart").filter(|chart| !chart.is_empty()) {
            let reference = ChartRef {
                name: chart.to_string(),
                version: text(source, "/targetRevision").unwrap_or_default().to_string(),
                repository: chart_repository(text(source, "/repoURL")?),
                source_path: self.definition.clone(),
            };
            return Some(self.release(key, source, Some(reference), None));
        }
        if !text(source, "/repoURL").is_some_and(|url| same_repository(url, self.repository)) {
            return None;
        }
        let directory = normalize(text(source, "/path")?)?;
        if !self.files.contains_key(&format!("{directory}/Chart.yaml")) {
            return Some(Deployment::Manifests { owner: self.owner.clone(), directory });
        }
        Some(self.release(key, source, None, Some(&directory)))
    }
}

fn chart_repository(url: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    if url.contains("://") { url.to_string() } else { format!("oci://{url}") }
}

fn sources(application: &Value) -> Vec<(String, &Value)> {
    match application.pointer("/spec/sources").and_then(Value::as_array) {
        Some(sources) if !sources.is_empty() => sources.iter().enumerate().map(|(index, source)| (format!("spec.sources[{index}]"), source)).collect(),
        _ => application.pointer("/spec/source").map(|source| ("spec.source".to_string(), source)).into_iter().collect(),
    }
}

fn reference(application: &Value) -> ObjectRef {
    Key::new(text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default()).reference(APPLICATION_API, APPLICATION)
}

fn manifest(application: &Value, files: &Files) -> Option<(String, Value)> {
    find_document(files, None, APPLICATION, text(application, "/metadata/name")?, text(application, "/metadata/namespace"))
}

fn deployments(object: &Value, files: &Files, repository: &RepositorySpec) -> Vec<Deployment> {
    let manifest = manifest(object, files);
    let sources = sources(object);
    let application = Application {
        files,
        repository,
        owner: reference(object),
        namespace: text(object, "/spec/destination/namespace").filter(|namespace| !namespace.is_empty()).unwrap_or("default").to_string(),
        declared: manifest.as_ref().is_some_and(|(_, document)| self::sources(document) == sources),
        definition: manifest.map(|(path, _)| path),
        sources,
    };
    application.sources.iter().filter_map(|(key, source)| application.deployment(key, source)).collect()
}

fn only_release(application: &Value, files: &Files, repository: &RepositorySpec) -> Result<Release> {
    let refused = |reason: &str| Unreadable(format!("{APPLICATION} {} {reason}", text(application, "/metadata/name").unwrap_or_default()));
    let mut charts = deployments(application, files, repository).into_iter().filter_map(|deployment| match deployment {
        Deployment::Helm { release, gaps } => Some((release, gaps)),
        Deployment::Manifests { .. } => None,
    });
    let (release, gaps) = charts.next().ok_or_else(|| refused("has no chart that this repository describes"))?;
    if charts.next().is_some() {
        return Err(refused("renders more than one chart").into());
    }
    match gaps.first() {
        Some(gap) => Err(refused(gap).into()),
        None => Ok(*release),
    }
}

fn deployed(application: Value, files: &Files, repository: &RepositorySpec) -> Result<Deployed> {
    let release = only_release(&application, files, repository)?;
    let workloads = inventory(&application);
    let follows_git = manifest(&application, files).is_some_and(|(_, document)| sources(&document) == sources(&application));
    let repository = repository.clone();
    let reread = move |files: &Files| {
        let mut current = application.clone();
        if follows_git {
            current["spec"] = manifest(&application, files)?.1.get("spec")?.clone();
        }
        only_release(&current, files, &repository).ok()
    };
    Ok(Deployed { release, workloads, live_renderers: Vec::new(), patching: Patching::Refused(NO_PATCHES.into()), reread: Box::new(reread) })
}

fn in_cluster(application: &Value) -> bool {
    text(application, "/spec/destination/server") == Some(IN_CLUSTER_SERVER) || text(application, "/spec/destination/name") == Some(IN_CLUSTER)
}

fn renders_charts(application: &Value) -> bool {
    let types = application.pointer("/status/sourceTypes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    types.chain(text(application, "/status/sourceType")).any(|kind| kind == HELM) || sources(application).iter().any(|(_, source)| text(source, "/chart").is_some_and(|chart| !chart.is_empty()))
}

fn inventory(application: &Value) -> Vec<WorkloadRef> {
    let resources = application.pointer("/status/resources").and_then(Value::as_array).into_iter().flatten();
    let kept = resources.filter(|resource| !["hook", "requiresPruning"].iter().any(|field| resource.get(field).and_then(Value::as_bool) == Some(true)));
    let field = |resource: &Value, name: &str| resource.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
    let found: BTreeSet<WorkloadRef> = kept
        .filter_map(|resource| known_workload(&field(resource, "group"), &field(resource, "version"), &field(resource, "kind"), &field(resource, "namespace"), &field(resource, "name")))
        .collect();
    found.into_iter().collect()
}

fn revisions<'a>(object: &'a Value, pointers: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    for pointer in pointers {
        if let Some(base) = object.pointer(pointer) {
            found.extend(text(base, "/revision"));
            found.extend(base.get("revisions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str));
        }
    }
    found
}

fn revision_shas(application: &Value) -> Vec<String> {
    let operation = application.pointer("/status/operationState").map(|operation| revisions(operation, &["/operation/sync", "/syncResult"])).unwrap_or_default();
    operation.into_iter().chain(revisions(application, &["/status/sync"])).filter_map(flux::revision_sha).collect()
}

fn application_state(application: &Value, wanted: &Wanted) -> Rollout {
    let name = format!("Application {}/{}", text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default());
    let includes = |found: Vec<&str>| found.into_iter().filter_map(flux::revision_sha).any(|sha| wanted.includes(&sha));
    if let Some(operation) = application.pointer("/status/operationState") {
        let phase = text(operation, "/phase").unwrap_or_default();
        if matches!(phase, "Failed" | "Error") && includes(revisions(operation, &["/operation/sync", "/syncResult"])) {
            let message = text(operation, "/message").unwrap_or(phase);
            return Rollout::Failed(format!("{name} sync failed: {}", clip(message, MESSAGE_LIMIT)));
        }
    }
    if !includes(revisions(application, &["/status/sync"])) {
        return Rollout::Pending(format!("{name} has not picked up {} yet", wanted.merged()));
    }
    let sync = text(application, "/status/sync/status").unwrap_or("Unknown");
    let health = text(application, "/status/health/status").unwrap_or("Unknown");
    match (sync, health) {
        ("Synced", "Healthy") => Rollout::Applied,
        ("Synced", "Degraded") => {
            let message = text(application, "/status/health/message").unwrap_or("the application is unhealthy");
            Rollout::Failed(format!("{name} is Degraded: {}", clip(message, MESSAGE_LIMIT)))
        }
        _ => Rollout::Pending(format!("{name} is {sync} and {health}")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::LocationForm;
    use crate::tools::image::ImageRef;

    const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OURS: &str = "https://github.com/gucio1200/home-infra.git";

    fn repository() -> RepositorySpec {
        RepositorySpec { owner: "gucio1200".into(), name: "home-infra".into(), ..RepositorySpec::default() }
    }

    fn labels(entries: &[(&str, &str)]) -> Labels {
        entries.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn application(name: &str, spec: Value, status: Value) -> Value {
        json!({"apiVersion": APPLICATION_API, "kind": "Application", "metadata": {"name": name, "namespace": "argocd"}, "spec": spec, "status": status})
    }

    #[test]
    fn workloads_name_their_application() {
        let tracking = labels(&[(TRACKING_ANNOTATION, "web:apps/Deployment:web/web")]);
        assert_eq!(application_ref(&Labels::new(), &tracking), Some((None, "web".into())));
        let namespaced = labels(&[(TRACKING_ANNOTATION, "team_web:apps/Deployment:web/web")]);
        assert_eq!(application_ref(&Labels::new(), &namespaced), Some((Some("team".into()), "web".into())));
        assert_eq!(application_ref(&labels(&[(INSTANCE_LABEL, "web")]), &Labels::new()), Some((None, "web".into())));
        let flux_managed = labels(&[(INSTANCE_LABEL, "web"), ("helm.toolkit.fluxcd.io/name", "web")]);
        assert_eq!(application_ref(&flux_managed, &Labels::new()), None);
        assert_eq!(application_ref(&Labels::new(), &Labels::new()), None);
        let applications = [application("web", json!({}), json!({})), application("api", json!({}), json!({}))];
        assert_eq!(managing(&applications, &labels(&[(INSTANCE_LABEL, "web")]), &Labels::new()).len(), 1);
        assert!(managing(&applications, &Labels::new(), &labels(&[(TRACKING_ANNOTATION, "other_web:apps/Deployment:web/web")])).is_empty());
    }

    #[test]
    fn repository_urls_match_the_policy() {
        let ours = repository();
        for url in [OURS, "https://github.com/gucio1200/home-infra", "git@github.com:gucio1200/home-infra.git", "ssh://git@github.com/Gucio1200/home-infra/"] {
            assert!(same_repository(url, &ours), "{url}");
        }
        assert!(!same_repository("https://github.com/someone/home-infra.git", &ours));
        assert!(!same_repository("home-infra", &ours));
        assert_eq!(chart_repository("ghcr.io/bjw-s-labs/helm"), "oci://ghcr.io/bjw-s-labs/helm");
        assert_eq!(chart_repository("https://charts.example.com/"), "https://charts.example.com");
    }

    const VALUES_FILE: &str = "web:\n  image:\n    repository: ghcr.io/example/web\n    tag: 1.0.0\n";

    fn chart(helm: Value) -> Value {
        json!({"repoURL": "registry.example.com/charts", "chart": "generic", "targetRevision": "1.0.0", "helm": helm})
    }

    fn values_source() -> Value {
        json!({"repoURL": OURS, "targetRevision": "main", "ref": "values"})
    }

    fn helm(deployment: &Deployment) -> (&Release, &[String]) {
        match deployment {
            Deployment::Helm { release, gaps } => (release, gaps),
            Deployment::Manifests { directory, .. } => panic!("expected a Helm deployment instead of the manifests in {directory}"),
        }
    }

    fn values_files(release: &Release) -> Vec<&str> {
        release.sources.iter().map(|source| source.place.file.as_str()).collect()
    }

    #[test]
    fn sources_become_manifest_and_helm_deployments() {
        let repo = files(&[
            ("k8s/argo/apps.yaml", "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: argocd\n"),
            ("k8s/apps/web/values.yaml", VALUES_FILE),
            ("k8s/apps/manifests/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: plain\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/example/plain:1\n"),
            ("k8s/charts/local/Chart.yaml", "apiVersion: v2\nname: local\nversion: 0.1.0\n"),
            ("k8s/charts/local/values.yaml", "image:\n  repository: ghcr.io/example/local\n"),
            ("k8s/charts/local/values-prod.yaml", "image:\n  tag: 2.0.0\n"),
        ]);
        let multi = application(
            "web",
            json!({"sources": [
                chart(json!({"valueFiles": ["$values/k8s/apps/web/values.yaml", "$values/missing.yaml"]})),
                values_source(),
                {"repoURL": OURS, "path": "./k8s/apps/manifests"},
                {"repoURL": "https://github.com/someone/else.git", "path": "deploy"}
            ]}),
            json!({}),
        );
        let found = deployments(&multi, &repo, &repository());
        assert_eq!(found.len(), 2);
        let (release, gaps) = helm(&found[0]);
        assert_eq!((release.name.as_str(), release.namespace.as_str()), ("web", "default"));
        assert_eq!((release.fallback(), &release.overrides), (&Place::whole("k8s/apps/web/values.yaml"), &Place::whole("k8s/apps/web/values.yaml")));
        assert_eq!(values_files(release), ["k8s/apps/web/values.yaml"]);
        assert_eq!(gaps, ["takes values from $values/missing.yaml, which is not in this repository"]);
        assert_eq!(
            release.chart,
            Some(ChartRef { name: "generic".into(), version: "1.0.0".into(), repository: "oci://registry.example.com/charts".into(), source_path: Some("k8s/argo/apps.yaml".into()) })
        );
        assert_eq!(release.owner, ArgoCd.owner("argocd", "web"));
        let Deployment::Manifests { directory, .. } = &found[1] else { panic!("expected manifests") };
        assert_eq!(directory, "k8s/apps/manifests");
        let local = application("local", json!({"source": {"repoURL": OURS, "path": "k8s/charts/local", "helm": {"releaseName": "edge", "namespace": "shop", "valueFiles": ["values-prod.yaml"]}}}), json!({}));
        let found = deployments(&local, &repo, &repository());
        let (release, _) = helm(&found[0]);
        assert_eq!((found.len(), release.name.as_str(), release.namespace.as_str()), (1, "edge", "shop"));
        assert_eq!(release.chart, None);
        assert_eq!(values_files(release), ["k8s/charts/local/values.yaml", "k8s/charts/local/values-prod.yaml"]);
        assert_eq!(release.fallback().file, "k8s/charts/local/values-prod.yaml");
        let remote = application("remote", json!({"source": {"repoURL": "https://charts.example.com", "chart": "remote", "targetRevision": "1.0.0"}}), json!({}));
        assert!(deployments(&remote, &repo, &repository()).into_iter().filter_map(Deployment::located).next().is_none());
        let described = files(&[("remote.yaml", &remote.to_string())]);
        let found: Vec<_> = deployments(&remote, &described, &repository()).into_iter().filter_map(Deployment::located).map(|release| release.overrides).collect();
        assert_eq!(found, [Place { file: "remote.yaml".into(), object: Some("Application/remote".into()), root: "spec.source.helm.valuesObject".into() }]);
    }

    #[test]
    fn values_of_an_application_win_in_the_order_of_argo_cd() {
        let values = json!({"replicas": 4, "web": {"image": {"tag": "2.0.0"}}});
        let sources = json!([chart(json!({"valueFiles": ["$values/a.yaml", "$values/b.yaml", "$values/a.yaml"], "valuesObject": values})), values_source()]);
        let object = application("web", json!({"sources": sources}), json!({}));
        let repo = files(&[("a.yaml", "replicas: 1\nport: 1\n"), ("b.yaml", "replicas: 2\nport: 2\n"), ("web.yaml", &object.to_string())]);
        let found = deployments(&object, &repo, &repository());
        let (release, gaps) = helm(&found[0]);
        let inline = Place { file: "web.yaml".into(), object: Some("Application/web".into()), root: "spec.sources[0].helm.valuesObject".into() };
        assert!(gaps.is_empty(), "{gaps:?}");
        assert_eq!(values_files(release), ["b.yaml", "a.yaml", "web.yaml"]);
        assert_eq!(release.merged(), json!({"port": 1, "replicas": 4, "web": {"image": {"tag": "2.0.0"}}}));
        assert_eq!((release.defining("/port"), release.defining("/replicas")), (Some(&Place::whole("a.yaml")), Some(&inline)));
        assert_eq!(release.overrides, inline);
        assert_eq!(inline.read(&repo["web.yaml"]), Some(values));
    }

    #[test]
    fn an_application_that_cannot_be_read_completely_says_why() {
        let ours = RepositorySpec { path_prefix: "apps/".into(), ..repository() };
        let repo = files(&[
            ("apps/values.yaml", VALUES_FILE),
            ("apps/list.yaml", "- a\n"),
            ("apps/empty.yaml", "---\n"),
            ("apps/manifests/service.yaml", "kind: Service\n"),
            ("apps/chart/Chart.yaml", "name: local\n"),
        ]);
        let from = |entry: &str| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml", entry]})), values_source(), {"repoURL": "https://github.com/someone/else.git", "ref": "other"}]});
        let optional = |entry: &str| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml", entry], "ignoreMissingValueFiles": true})), values_source()]});
        let with = |field: &str, value: Value| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml"], field: value})), values_source()]});
        let cases = [
            (from("$values/apps/values.yaml"), ""),
            (from("$values/apps/empty.yaml"), ""),
            (from("$values/apps/list.yaml"), "Application web takes values from apps/list.yaml, which holds no mapping"),
            (from("$values/apps/missing.yaml"), "Application web takes values from $values/apps/missing.yaml, which is not in this repository"),
            (from("$other/apps/values.yaml"), "Application web takes values from $other/apps/values.yaml, which is not in this repository"),
            (from("https://example.com/values.yaml"), "Application web takes values from https://example.com/values.yaml, which is not in this repository"),
            (optional("$values/apps/missing.yaml"), ""),
            (optional("$values/apps/*.yaml"), "Application web takes values from $values/apps/*.yaml, which is not in this repository"),
            (optional("$values/elsewhere/values.yaml"), "Application web takes values from $values/elsewhere/values.yaml, which is not in this repository"),
            (with("values", json!("replicas: 2\n")), "Application web keeps its values as text, so no key of them can be changed"),
            (with("values", json!(" \n")), ""),
            (with("valuesObject", json!({"replicas": 2})), "Application web has values that its manifest in this repository does not show"),
            (with("parameters", json!([{"name": "replicas", "value": "2"}])), "Application web sets Helm parameters, which win over its values"),
            (with("fileParameters", json!([{"name": "config", "path": "config.json"}])), "Application web sets Helm fileParameters, which win over its values"),
            (with("parameters", json!([])), ""),
            (json!({"source": chart(json!({}))}), "Application web has no values in this repository"),
            (json!({"source": {"repoURL": OURS, "path": "apps/chart"}}), "Application web has no values in this repository"),
            (json!({"source": {"repoURL": OURS, "path": "apps/chart", "helm": {"valueFiles": ["../values.yaml"]}}}), "Application web keeps its chart in Git, so there is no package to render"),
            (json!({"source": {"repoURL": OURS, "path": "apps/manifests"}}), "Application web has no chart that this repository describes"),
            (json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml"]})), values_source(), chart(json!({}))]}), "Application web renders more than one chart"),
            (json!({}), "Application web has no chart that this repository describes"),
        ];
        for (spec, reason) in cases {
            let found = only_release(&application("web", spec.clone(), json!({})), &repo, &ours);
            let said = found.err().map(|error| super::super::release::unreadable(&error).expect("a reason the status can show").0.clone());
            assert_eq!(said.unwrap_or_default(), reason, "{spec}");
        }
    }

    #[tokio::test]
    async fn helm_deployments_locate_their_images() {
        let sources = json!([chart(json!({"valueFiles": ["$values/k8s/web/values.yaml"], "valuesObject": {"worker": {"image": "ghcr.io/example/worker:1"}}})), values_source()]);
        let object = application("web", json!({"destination": {"namespace": "apps"}, "sources": sources}), json!({}));
        let repo = files(&[("k8s/web/values.yaml", VALUES_FILE), ("k8s/web/application.yaml", &object.to_string())]);
        let found = deployments(&object, &repo, &repository());
        let (release, _) = helm(&found[0]);
        assert_eq!((found.len(), release.namespace.as_str()), (1, "apps"));
        for (image, file, key) in [("ghcr.io/example/web", "k8s/web/values.yaml", "web.image"), ("ghcr.io/example/worker", "k8s/web/application.yaml", "worker.image")] {
            let found = release.locations(Some(&ImageRef::parse(image).unwrap()), &mut Defaults::new()).await;
            let places: Vec<_> = found.iter().map(|location| (location.platform.as_str(), location.form, location.path.as_str(), location.values_path.as_deref())).collect();
            assert_eq!(places, [(PLATFORM, LocationForm::HelmValues, file, Some(key))], "{image}");
        }
    }

    async fn serving(path: &str, body: Value) -> kube::Client {
        crate::modules::sources::kubescape::tests::storage(vec![(path, axum::http::StatusCode::OK, body)]).await.0
    }

    #[tokio::test]
    async fn an_edited_application_is_read_again() {
        let spec = json!({"destination": {"namespace": "shop"}, "sources": [chart(json!({"valueFiles": ["$values/values.yaml"], "valuesObject": {"port": 1}})), values_source()]});
        let mut live = application("web", spec, json!({"resources": [{"group": "apps", "version": "v1", "kind": "Deployment", "namespace": "shop", "name": "web"}]}));
        let client = serving("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web", live.clone()).await;
        let before = files(&[("values.yaml", VALUES_FILE), ("web.yaml", &live.to_string())]);
        let owner = ArgoCd.owner("argocd", "web");
        let found = ArgoCd.release(Some(&client), &repository(), &before, &owner).await.expect("the application is read").expect("the application is served");
        assert_eq!(found.workloads, inventory(&live));
        assert_eq!(found.workloads.len(), 1);
        assert_eq!(found.patching, Patching::Refused(NO_PATCHES.into()));
        assert!(found.release.renderers.is_empty() && found.live_renderers.is_empty());
        live["spec"]["sources"][0]["helm"]["valuesObject"]["port"] = json!(2);
        let after = files(&[("values.yaml", &VALUES_FILE.replace("1.0.0", "1.1.0")), ("web.yaml", &live.to_string())]);
        let merged = found.read(&after).expect("the edited application is read").merged();
        assert_eq!(merged, json!({"port": 2, "web": {"image": {"repository": "ghcr.io/example/web", "tag": "1.1.0"}}}));
        assert!(found.read(&files(&[("values.yaml", VALUES_FILE)])).is_none());
        let offline = ArgoCd.release(None, &repository(), &files(&[("values.yaml", VALUES_FILE), ("web.yaml", &live.to_string().replace("\"namespace\":\"argocd\"", "\"labels\":{}"))]), &owner).await;
        let offline = offline.expect("the manifest is read").expect("the manifest is in the repository");
        assert_eq!((offline.release.owner.clone(), offline.release.namespace.as_str()), (owner, "shop"));
    }

    #[tokio::test]
    async fn only_applications_of_the_cluster_are_read() {
        let object = application("web", json!({"source": chart(json!({"valuesObject": {"port": 1}}))}), json!({}));
        let repo = files(&[("web.yaml", &object.to_string())]);
        let client = serving("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web", object).await;
        let (known, missing) = (ArgoCd.owner("argocd", "web"), ArgoCd.owner("argocd", "api"));
        let foreign = ObjectRef { api_version: "example.com/v1".into(), ..known.clone() };
        for (owner, read) in [(known, true), (foreign, false), (missing, false)] {
            let found = ArgoCd.release(Some(&client), &repository(), &repo, &owner).await.unwrap_or_else(|error| panic!("{owner:?}: {error:#}"));
            assert_eq!(found.is_some(), read, "{owner:?}");
        }
        assert!(ArgoCd.releases(&client).await.expect("a cluster without Argo CD is no error").is_empty());
    }

    #[tokio::test]
    async fn applications_with_a_chart_are_listed_with_their_workloads() {
        let here = json!({"server": IN_CLUSTER_SERVER, "namespace": "shop"});
        let resource = |group: &str, kind: &str, name: &str| json!({"group": group, "version": "v1", "kind": kind, "namespace": "shop", "name": name});
        let mut hook = resource("batch", "Job", "migrate");
        hook["hook"] = json!(true);
        let mut pruned = resource("apps", "Deployment", "old");
        pruned["requiresPruning"] = json!(true);
        let resources = json!([resource("apps", "StatefulSet", "worker"), resource("apps", "Deployment", "web"), resource("", "Service", "web"), resource("batch", "CronJob", "backup"), hook, pruned]);
        let items = [
            application("web", json!({"destination": here, "source": chart(json!({}))}), json!({"resources": resources})),
            application("api", json!({"destination": {"name": IN_CLUSTER}, "source": {"repoURL": OURS, "path": "charts/api"}}), json!({"sourceType": HELM})),
            application("data", json!({"destination": here, "sources": [{"repoURL": OURS, "path": "charts/data"}]}), json!({"sourceTypes": ["Directory", HELM]})),
            application("plain", json!({"destination": here, "source": {"repoURL": OURS, "path": "plain"}}), json!({"sourceType": "Directory"})),
            application("remote", json!({"destination": {"server": "https://192.0.2.1:6443"}, "source": chart(json!({}))}), json!({})),
        ];
        let list = json!({"apiVersion": APPLICATION_API, "kind": "ApplicationList", "metadata": {}, "items": items});
        let found = ArgoCd.releases(&serving("/apis/argoproj.io/v1alpha1/applications", list).await).await.expect("the applications are listed");
        let workload = |api_version: &str, kind: &str, name: &str| WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "shop".into(), name: name.into(), container: None };
        let workloads = vec![workload("apps/v1", "Deployment", "web"), workload("apps/v1", "StatefulSet", "worker"), workload("batch/v1", "CronJob", "backup")];
        assert_eq!(found, [(ArgoCd.owner("argocd", "web"), workloads), (ArgoCd.owner("argocd", "api"), Vec::new()), (ArgoCd.owner("argocd", "data"), Vec::new())]);
    }

    fn status(revision: &str, sync: &str, health: &str) -> Value {
        json!({"sync": {"status": sync, "revision": revision}, "health": {"status": health, "message": "Deployment web exceeded its progress deadline"}})
    }

    #[test]
    fn applications_report_the_merged_revision() {
        let wanted = Wanted::new(MERGED, None);
        let state = |status: Value| application_state(&application("web", json!({}), status), &wanted);
        assert_eq!(state(status(MERGED, "Synced", "Healthy")), Rollout::Applied);
        assert_eq!(state(status(OLDER, "Synced", "Healthy")), Rollout::Pending("Application argocd/web has not picked up 4c4a620 yet".into()));
        assert_eq!(state(status(MERGED, "OutOfSync", "Healthy")), Rollout::Pending("Application argocd/web is OutOfSync and Healthy".into()));
        assert_eq!(state(status(MERGED, "Synced", "Progressing")), Rollout::Pending("Application argocd/web is Synced and Progressing".into()));
        assert_eq!(
            state(status(MERGED, "Synced", "Degraded")),
            Rollout::Failed("Application argocd/web is Degraded: Deployment web exceeded its progress deadline".into())
        );
        let multi = json!({"sync": {"status": "Synced", "revisions": ["5.3.0", MERGED]}, "health": {"status": "Healthy"}});
        assert_eq!(state(multi), Rollout::Applied);
        let mut failed = status(MERGED, "OutOfSync", "Healthy");
        failed["operationState"] = json!({"phase": "Failed", "message": "one or more objects failed to apply", "operation": {"sync": {"revision": MERGED}}});
        assert_eq!(state(failed), Rollout::Failed("Application argocd/web sync failed: one or more objects failed to apply".into()));
        let mut old_failure = status(MERGED, "Synced", "Healthy");
        old_failure["operationState"] = json!({"phase": "Error", "message": "old", "syncResult": {"revision": OLDER}});
        assert_eq!(state(old_failure), Rollout::Applied);
        let head = Wanted::new(OLDER, Some(MERGED));
        assert_eq!(application_state(&application("web", json!({}), status(MERGED, "Synced", "Healthy")), &head), Rollout::Applied);
    }
}
