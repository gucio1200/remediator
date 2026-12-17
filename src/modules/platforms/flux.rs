use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use chrono::{DateTime, FixedOffset};
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind};
use serde_json::Value;
use tracing::warn;

use super::release::{Defaults, Deployed, Patching, Place, Release, Source, Unreadable, clip, dotted, extend_unique, find_document, is_a, known_workload, normalize, pointer, same_repository, text, unreadable};
use super::{Platform, Rollout};
use crate::api::{ChartRef, Location, LocationForm, ObjectRef, RepositorySpec, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;
use crate::modules::forges::Forge;
use crate::tools::image::ImageRef;
use crate::tools::repo::Files;
use crate::tools::workload::{self, Live, View};

const PLATFORM: &str = "flux";
const KUSTOMIZE_LABELS: (&str, &str) = ("kustomize.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/namespace");
const HELM_LABELS: (&str, &str) = ("helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace");
const HELM_ANNOTATIONS: (&str, &str) = ("meta.helm.sh/release-name", "meta.helm.sh/release-namespace");
const HELM_RELEASE_API: &str = "helm.toolkit.fluxcd.io/v2";
const HELM_RELEASE: &str = "HelmRelease";
const VALUES: &str = "spec.values";
const POST_RENDERERS: &str = "spec.postRenderers[+]";
const REFUSED_PATCHES: &str = "the live HelmRelease has post-renderers that its Git file does not have, so a new post-renderer could replace them";
const KUSTOMIZATION_API: &str = "kustomize.toolkit.fluxcd.io/v1";
const ORIGIN_REVISION: &str = "/status/artifact/metadata/org.opencontainers.image.revision";
const KUSTOMIZATION_FILES: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];
const WAITING_REASONS: [&str; 3] = ["Progressing", "ProgressingWithRetry", "DependencyNotReady"];
const MESSAGE_LIMIT: usize = 300;
const DEFAULT_BRANCH: &str = "master";
const REFERENCES: [(&str, &str); 5] = [("commit", "the commit"), ("name", "the reference"), ("semver", "the tags in the range"), ("tag", "the tag"), ("branch", "the branch")];

pub type Labels = BTreeMap<String, String>;

pub struct Flux;

#[async_trait]
impl Platform for Flux {
    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, ctx: &Context) -> bool {
        kube::discovery::group(&ctx.client, "kustomize.toolkit.fluxcd.io").await.is_ok()
    }

    fn owner(&self, namespace: &str, name: &str) -> ObjectRef {
        Key::new(namespace, name).reference(HELM_RELEASE_API, HELM_RELEASE)
    }

    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        key.strip_prefix(VALUES)?.strip_prefix('.')
    }

    async fn releases(&self, client: &kube::Client) -> Result<Vec<(ObjectRef, Vec<WorkloadRef>)>> {
        let listed = list_helm_releases(client).await?;
        Ok(listed.iter().filter_map(|release| Some((self.owner(text(release, "/metadata/namespace")?, text(release, "/metadata/name")?), inventory(release)))).collect())
    }

    async fn release(&self, client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> Result<Option<Deployed>> {
        if !is_a(owner, HELM_RELEASE_API, HELM_RELEASE) {
            return Ok(None);
        }
        let key = Key::new(owner.namespace.as_deref().unwrap_or_default(), &owner.name);
        match client {
            Some(client) => resolve(client, repository, files, &key).await,
            None => Ok(declared(files, HELM_RELEASE, &key).and_then(|document| deployed(files, None, document))),
        }
    }

    async fn places(&self, client: &kube::Client, repository: &RepositorySpec, files: &Files) -> Result<Vec<(ObjectRef, Vec<Place>)>> {
        let mut directories: BTreeMap<(String, String), Option<Option<String>>> = BTreeMap::new();
        let mut found = Vec::new();
        for live in list_helm_releases(client).await?.iter().filter(|release| reads_config_maps(release)) {
            let (Some(namespace), Some(name)) = (text(live, "/metadata/namespace"), text(live, "/metadata/name")) else {
                continue;
            };
            let directory = match owner_key(&labels_of(live), KUSTOMIZE_LABELS) {
                Some(key) => {
                    let id = (key.namespace.clone(), key.name.clone());
                    if !directories.contains_key(&id) {
                        let kustomization = fetch_with(client, &kustomizations(), &key).await?;
                        let read = match &kustomization {
                            Some(found) if delivered(client, found, repository).await?.is_some() => None,
                            found => Some(found.as_ref().and_then(|found| normalize(text(found, "/spec/path").unwrap_or_default()))),
                        };
                        directories.insert(id.clone(), read);
                    }
                    match directories.get(&id).cloned().flatten() {
                        Some(directory) => directory,
                        None => continue,
                    }
                }
                None => None,
            };
            let Some(read) = flux_release(files, directory.as_deref(), live) else {
                continue;
            };
            let places: Vec<Place> = read.release.sources.into_iter().map(|source| source.place).filter(|place| place.object.is_none()).collect();
            if !places.is_empty() {
                found.push((self.owner(namespace, name), places));
            }
        }
        Ok(found)
    }

    async fn locate(&self, ctx: &Context, repository: &RepositorySpec, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        if let Some(owner) = &target.release {
            let found = self.release(Some(&ctx.client), &RepositorySpec::default(), &snapshot.files, owner).await?;
            return Ok(found.map(|found| found.release.source_locations()).unwrap_or_default());
        }
        let image = target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        let mut releases = Releases::default();
        for workload in unique(workloads) {
            let Some(live) = live_workload(ctx, workload).await? else {
                continue;
            };
            let (labels, annotations) = (labels_of(&live), annotations_of(&live));
            let release = releases.owner(&ctx.client, &labels, &annotations).await?;
            let kustomization = owner_key(&labels, KUSTOMIZE_LABELS).filter(|_| release.is_none());
            let found = match (release, kustomization) {
                (Some(release), _) => helm_locations(ctx, repository, snapshot, &release, image.as_ref(), &mut defaults).await?,
                (None, Some(kustomization)) => {
                    let found = fetch(ctx, &kustomizations(), &kustomization).await?;
                    if let Some(found) = &found
                        && let Some(reason) = delivered(&ctx.client, found, repository).await?
                    {
                        warn!(kustomization = %kustomization.name, namespace = %kustomization.namespace, reason = %reason, "a change on the base branch would not reach the workload");
                        continue;
                    }
                    let directory = found.and_then(|found| normalize(text(&found, "/spec/path").unwrap_or_default()));
                    let owner = kustomization.reference(KUSTOMIZATION_API, "Kustomization");
                    manifest_locations(PLATFORM, &owner, &snapshot.files, directory.as_deref(), workload, &live, image.as_ref())
                }
                (None, None) => continue,
            };
            extend_unique(&mut locations, found);
        }
        Ok(locations)
    }

    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let owners = owners(ctx, workloads).await?;
        if owners.kustomizations.is_empty() && owners.releases.is_empty() {
            return Ok(Rollout::Applied);
        }
        let mut wanted = Wanted::fetch(ctx, merged_sha).await;
        let mut applied = Vec::new();
        for key in &owners.kustomizations {
            applied.push(kustomization_rollout(ctx, key, &mut wanted).await?);
        }
        let applied = combine(applied);
        if applied != Rollout::Applied {
            return Ok(applied);
        }
        let mut upgraded = Vec::new();
        for key in &owners.releases {
            upgraded.push(helm_release_rollout(ctx, key).await?);
        }
        Ok(combine(upgraded))
    }

    async fn health(&self, ctx: &Context, workloads: &[WorkloadRef]) -> Result<Vec<String>> {
        let owners = owners(ctx, workloads).await?;
        let mut failing = Vec::new();
        for (kind, resource, keys) in [("Kustomization", kustomizations(), &owners.kustomizations), (HELM_RELEASE, helm_releases(), &owners.releases)] {
            for key in keys {
                if let Some(object) = fetch(ctx, &resource, key).await?
                    && let Some(failure) = failure(&object)
                {
                    failing.push(format!("{kind} {}/{}: {failure}", key.namespace, key.name));
                }
            }
        }
        Ok(failing)
    }

    async fn in_sync(&self, ctx: &Context, workloads: &[WorkloadRef]) -> Result<bool> {
        let owners = owners(ctx, workloads).await?;
        for key in &owners.kustomizations {
            let Some(kustomization) = fetch(ctx, &kustomizations(), key).await? else {
                return Ok(false);
            };
            if !up_to_date(&kustomization, &kustomization_source(ctx, &kustomization).await?) {
                return Ok(false);
            }
        }
        for key in &owners.releases {
            if helm_release_rollout(ctx, key).await? != Rollout::Applied {
                return Ok(false);
            }
        }
        Ok(!owners.kustomizations.is_empty() || !owners.releases.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub namespace: String,
    pub name: String,
}

impl Key {
    pub fn new(namespace: &str, name: &str) -> Key {
        Key { namespace: namespace.into(), name: name.into() }
    }

    pub fn reference(&self, api_version: &str, kind: &str) -> ObjectRef {
        ObjectRef { api_version: api_version.into(), kind: kind.into(), namespace: Some(self.namespace.clone()), name: self.name.clone() }
    }
}

fn owner_key(labels: &Labels, (name, namespace): (&str, &str)) -> Option<Key> {
    Some(Key::new(labels.get(namespace)?, labels.get(name)?))
}

pub fn helm_owner(labels: &Labels, annotations: &Labels, releases: &[Value]) -> Option<Key> {
    if let Some(key) = owner_key(labels, HELM_LABELS) {
        return Some(key);
    }
    let (name, namespace) = (annotations.get(HELM_ANNOTATIONS.0)?, annotations.get(HELM_ANNOTATIONS.1)?);
    let release = releases.iter().find(|release| released_as(release, name, namespace))?;
    Some(Key::new(text(release, "/metadata/namespace")?, text(release, "/metadata/name")?))
}

pub fn helm_annotated(annotations: &Labels) -> bool {
    annotations.contains_key(HELM_ANNOTATIONS.0) && annotations.contains_key(HELM_ANNOTATIONS.1)
}

fn released_as(release: &Value, name: &str, namespace: &str) -> bool {
    if let (Some(found), Some(found_namespace)) = (text(release, "/status/history/0/name"), text(release, "/status/history/0/namespace")) {
        return found == name && found_namespace == namespace;
    }
    let Some(own) = text(release, "/metadata/name") else {
        return false;
    };
    let target = text(release, "/spec/targetNamespace");
    let release_name = match (text(release, "/spec/releaseName"), target) {
        (Some(explicit), _) => explicit.to_string(),
        (None, Some(target)) => format!("{target}-{own}"),
        (None, None) => own.to_string(),
    };
    release_name == name && target.or_else(|| text(release, "/metadata/namespace")) == Some(namespace)
}

#[derive(Default)]
struct Releases {
    listed: Option<Vec<Value>>,
}

impl Releases {
    async fn owner(&mut self, client: &kube::Client, labels: &Labels, annotations: &Labels) -> Result<Option<Key>> {
        if let Some(key) = owner_key(labels, HELM_LABELS) {
            return Ok(Some(key));
        }
        if !helm_annotated(annotations) {
            return Ok(None);
        }
        if self.listed.is_none() {
            self.listed = Some(list_helm_releases(client).await?);
        }
        Ok(helm_owner(labels, annotations, self.listed.as_deref().unwrap_or_default()))
    }
}

async fn list_helm_releases(client: &kube::Client) -> Result<Vec<Value>> {
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &helm_releases());
    let listed = match api.list(&kube::api::ListParams::default()).await {
        Ok(list) => list.items,
        Err(kube::Error::Api(status)) if status.is_not_found() => Vec::new(),
        Err(error) => return Err(error).context("could not list HelmReleases"),
    };
    listed.into_iter().map(|object| serde_json::to_value(object).context("could not read a HelmRelease")).collect()
}

pub fn target_image(target: &Target) -> Option<ImageRef> {
    target.image.as_ref().and_then(|image| ImageRef::parse(&image.name))
}

pub fn unique(workloads: &[WorkloadRef]) -> Vec<&WorkloadRef> {
    let mut seen = BTreeSet::new();
    workloads.iter().filter(|workload| seen.insert((workload.kind.to_ascii_lowercase(), &workload.namespace, &workload.name, &workload.container))).collect()
}

fn scalar(value: &Value, pointer: &str) -> Option<String> {
    match value.pointer(pointer)? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

pub fn labels_of(object: &Value) -> Labels {
    workload::strings(object.pointer("/metadata/labels"))
}

pub fn annotations_of(object: &Value) -> Labels {
    workload::strings(object.pointer("/metadata/annotations"))
}

fn resource(group: &str, version: &str, kind: &str, plural: &str) -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), plural)
}

fn kustomizations() -> ApiResource {
    resource("kustomize.toolkit.fluxcd.io", "v1", "Kustomization", "kustomizations")
}

pub fn helm_releases() -> ApiResource {
    resource("helm.toolkit.fluxcd.io", "v2", HELM_RELEASE, "helmreleases")
}

fn source_resource(kind: &str) -> Option<ApiResource> {
    let plural = match kind {
        "GitRepository" => "gitrepositories",
        "OCIRepository" => "ocirepositories",
        "Bucket" => "buckets",
        "HelmRepository" => "helmrepositories",
        "HelmChart" => "helmcharts",
        "ExternalArtifact" => "externalartifacts",
        "ArtifactGenerator" => return Some(resource("source.extensions.fluxcd.io", "v1beta1", kind, "artifactgenerators")),
        _ => return None,
    };
    Some(resource("source.toolkit.fluxcd.io", "v1", kind, plural))
}

pub async fn live_workload(ctx: &Context, workload: &WorkloadRef) -> Result<Option<Value>> {
    Ok(match workload::live(&ctx.client, workload).await? {
        Live::Found(object) => Some(object),
        Live::Missing => None,
        Live::Unreadable(reason) => {
            warn!(workload = %workload.name, namespace = %workload.namespace, reason = %reason, "the owner of a workload is not known");
            None
        }
    })
}

pub async fn fetch(ctx: &Context, resource: &ApiResource, key: &Key) -> Result<Option<Value>> {
    fetch_with(&ctx.client, resource, key).await
}

pub async fn fetch_with(client: &kube::Client, resource: &ApiResource, key: &Key) -> Result<Option<Value>> {
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &key.namespace, resource);
    let found = api.get_opt(&key.name).await.with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))?;
    found.map(|object| serde_json::to_value(object).with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))).transpose()
}

fn git_reference(repository: &Value) -> (&'static str, String) {
    let field = |name: &str| text(repository, &format!("/spec/ref/{name}")).map(str::trim).filter(|value| !value.is_empty()).map(String::from);
    REFERENCES.iter().find_map(|(name, _)| Some((*name, field(name)?))).unwrap_or(("", DEFAULT_BRANCH.to_string()))
}

fn follows(repository: &Value, branch: &str) -> bool {
    match git_reference(repository) {
        ("branch" | "", followed) => followed == branch,
        ("name", followed) => followed.strip_prefix("refs/heads/") == Some(branch),
        _ => false,
    }
}

fn following(repository: &Value) -> String {
    match git_reference(repository) {
        ("", followed) => format!("the branch {followed}, as it names no reference,"),
        (field, followed) => format!("{} {followed}", REFERENCES.iter().find(|(name, _)| *name == field).map_or("", |(_, noun)| *noun)),
    }
}

async fn git_repository(client: &kube::Client, key: Key) -> Result<Option<(Key, Value)>> {
    let Some(resource) = source_resource("GitRepository") else {
        return Ok(None);
    };
    Ok(fetch_with(client, &resource, &key).await?.map(|found| (key, found)))
}

async fn generated_from(client: &kube::Client, artifact: &Key, repository: &RepositorySpec) -> Result<Vec<(Key, Value)>> {
    let (Some(artifacts), Some(generators)) = (source_resource("ExternalArtifact"), source_resource("ArtifactGenerator")) else {
        return Ok(Vec::new());
    };
    let Some(found) = fetch_with(client, &artifacts, artifact).await? else {
        return Ok(Vec::new());
    };
    let (Some("ArtifactGenerator"), Some(name)) = (text(&found, "/spec/sourceRef/kind"), text(&found, "/spec/sourceRef/name")) else {
        return Ok(Vec::new());
    };
    let key = Key::new(text(&found, "/spec/sourceRef/namespace").unwrap_or(&artifact.namespace), name);
    let Some(generator) = fetch_with(client, &generators, &key).await? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for source in generator.pointer("/spec/sources").and_then(Value::as_array).into_iter().flatten().filter(|source| text(source, "/kind") == Some("GitRepository")) {
        if let Some(name) = text(source, "/name") {
            found.extend(git_repository(client, Key::new(text(source, "/namespace").unwrap_or(&key.namespace), name)).await?);
        }
    }
    let ours = |git: &Value| text(git, "/spec/url").is_some_and(|url| same_repository(url, repository));
    if found.iter().any(|(_, git)| ours(git)) {
        found.retain(|(_, git)| ours(git));
    }
    Ok(found)
}

async fn delivered(client: &kube::Client, kustomization: &Value, repository: &RepositorySpec) -> Result<Option<String>> {
    let branch = repository.base_branch.trim();
    if branch.is_empty() {
        return Ok(None);
    }
    let namespace = text(kustomization, "/metadata/namespace").unwrap_or_default();
    let key = Key::new(text(kustomization, "/spec/sourceRef/namespace").unwrap_or(namespace), text(kustomization, "/spec/sourceRef/name").unwrap_or_default());
    let repositories = match text(kustomization, "/spec/sourceRef/kind").unwrap_or("GitRepository") {
        "GitRepository" => git_repository(client, key).await?.into_iter().collect(),
        "ExternalArtifact" => generated_from(client, &key, repository).await?,
        _ => Vec::new(),
    };
    if repositories.iter().any(|(_, git)| follows(git, branch)) {
        return Ok(None);
    }
    Ok(repositories.first().map(|(key, git)| format!("is applied from GitRepository {}/{}, which follows {} and not the branch {branch}", key.namespace, key.name, following(git))))
}

pub fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn join(directory: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') {
        return None;
    }
    normalize(&format!("{directory}/{relative}"))
}

pub fn manifest_locations(
    platform: &'static str,
    owner: &ObjectRef,
    files: &Files,
    directory: Option<&str>,
    workload: &WorkloadRef,
    live: &Value,
    image: Option<&ImageRef>,
) -> Vec<Location> {
    let Some(View { path: pod, .. }) = View::of(live) else {
        return Vec::new();
    };
    let Some((path, document)) = find_document(files, directory, &workload.kind, &workload.name, Some(&workload.namespace)) else {
        return Vec::new();
    };
    let location = |values_path: String| Location {
        platform: platform.into(),
        form: LocationForm::Manifest,
        path: path.clone(),
        owner: Some(owner.clone()),
        values_path: Some(values_path),
        chart: None,
    };
    if workload.container.is_none() && image.is_none() {
        return vec![location(dotted(pod))];
    }
    let containers = document.pointer(&pointer(pod)).and_then(|spec| spec.get("containers")).and_then(Value::as_array).cloned().unwrap_or_default();
    containers
        .iter()
        .filter(|container| match (&workload.container, image) {
            (Some(name), _) => text(container, "/name") == Some(name.as_str()),
            (None, Some(image)) => text(container, "/image").and_then(ImageRef::parse).is_some_and(|found| found.name() == image.name()),
            (None, None) => false,
        })
        .filter_map(|container| text(container, "/name"))
        .map(|name| location(format!("{}.containers[name={name}]", dotted(pod))))
        .collect()
}

struct FluxRelease {
    release: Release,
    chart_source: Option<ChartSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChartSource {
    kind: String,
    key: Key,
    chart: Option<String>,
    version: String,
    path: String,
}

fn chart_source(document: &Value, path: &str, namespace: &str) -> Option<ChartSource> {
    let (reference, chart, version) = match document.pointer("/spec/chartRef") {
        Some(reference) => (reference, None, String::new()),
        None => {
            let spec = document.pointer("/spec/chart/spec")?;
            (spec.get("sourceRef")?, text(spec, "/chart").map(String::from), scalar(spec, "/version").unwrap_or_default())
        }
    };
    let key = Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?);
    Some(ChartSource { kind: text(reference, "/kind")?.to_string(), key, chart, version, path: path.to_string() })
}

fn chart_from(source: &ChartSource, source_document: &Value, source_path: Option<String>) -> Option<ChartRef> {
    match source.kind.as_str() {
        "OCIRepository" => {
            let url = text(source_document, "/spec/url")?.trim_end_matches('/');
            let name = url.rsplit('/').next().filter(|name| !name.is_empty() && !name.contains(':'))?.to_string();
            let version = ["/spec/ref/tag", "/spec/ref/semver", "/spec/ref/digest"].iter().find_map(|pointer| scalar(source_document, pointer)).unwrap_or_default();
            Some(ChartRef { name, version, repository: url.to_string(), source_path })
        }
        "HelmRepository" => Some(ChartRef {
            name: source.chart.clone()?,
            version: source.version.clone(),
            repository: text(source_document, "/spec/url")?.to_string(),
            source_path: Some(source.path.clone()),
        }),
        _ => None,
    }
}

fn generator_file(content: &str, directory: &str, name: &str, key: &str) -> Option<String> {
    let kustomization: Value = serde_saphyr::from_str(content).ok()?;
    kustomization
        .get("configMapGenerator")?
        .as_array()?
        .iter()
        .filter(|generator| text(generator, "/name") == Some(name))
        .flat_map(|generator| generator.get("files").and_then(Value::as_array).into_iter().flatten())
        .filter_map(Value::as_str)
        .find_map(|entry| {
            let (file_key, file_path) = match entry.split_once('=') {
                Some((file_key, file_path)) => (file_key.trim(), file_path.trim()),
                None => (entry.trim().rsplit('/').next().unwrap_or_default(), entry.trim()),
            };
            (file_key == key).then(|| join(directory, file_path)).flatten()
        })
}

fn generated_values(files: &Files, directory: &str, name: &str, key: &str) -> Option<String> {
    let mut current = Some(directory.to_string());
    while let Some(directory) = current {
        for file in KUSTOMIZATION_FILES {
            let path = if directory.is_empty() { file.to_string() } else { format!("{directory}/{file}") };
            if let Some(found) = files.get(&path).and_then(|content| generator_file(content, &directory, name, key)) {
                return Some(found);
            }
        }
        current = (!directory.is_empty()).then(|| parent(&directory).to_string());
    }
    None
}

fn reads_config_maps(release: &Value) -> bool {
    release.pointer("/spec/valuesFrom").and_then(Value::as_array).is_some_and(|entries| entries.iter().any(|entry| text(entry, "/kind") == Some("ConfigMap") && entry.get("targetPath").is_none()))
}

fn values_from(files: &Files, path: &str, document: &Value) -> Vec<Source> {
    let Some(entries) = document.pointer("/spec/valuesFrom").and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| text(entry, "/kind") == Some("ConfigMap") && entry.get("targetPath").is_none())
        .filter_map(|entry| {
            let key = text(entry, "/valuesKey").unwrap_or("values.yaml");
            let values_path = generated_values(files, parent(path), text(entry, "/name")?, key)?;
            let values = serde_saphyr::from_str::<Value>(files.get(&values_path)?).ok().filter(Value::is_object)?;
            Some(Source { place: Place::whole(&values_path), values })
        })
        .collect()
}

fn flux_release(files: &Files, directory: Option<&str>, live: &Value) -> Option<FluxRelease> {
    let name = text(live, "/metadata/name")?;
    let namespace = text(live, "/metadata/namespace").unwrap_or_default();
    let (path, document) = find_document(files, directory, HELM_RELEASE, name, Some(namespace))?;
    let release_name = text(live, "/status/history/0/name").or_else(|| text(&document, "/spec/releaseName")).map(String::from).unwrap_or_else(|| {
        match text(&document, "/spec/targetNamespace") {
            Some(target) => format!("{target}-{name}"),
            None => name.to_string(),
        }
    });
    let chart_source = chart_source(&document, &path, namespace);
    let chart = chart_source.as_ref().and_then(|source| {
        let (source_path, source_document) = find_document(files, Some(parent(&path)), &source.kind, &source.key.name, Some(&source.key.namespace))?;
        chart_from(source, &source_document, Some(source_path))
    });
    let mut sources = values_from(files, &path, &document);
    let overrides = Place { file: path, object: Some(format!("{HELM_RELEASE}/{name}")), root: VALUES.into() };
    let own = Some(overrides.clone());
    if let Some(values) = document.pointer("/spec/values").filter(|values| values.is_object()) {
        sources.push(Source { place: overrides.clone(), values: values.clone() });
    }
    let owner = Key::new(namespace, name).reference(HELM_RELEASE_API, HELM_RELEASE);
    let release = Release { platform: PLATFORM, owner, name: release_name, namespace: release_namespace(live), chart, sources, overrides, own, skip_schema: false, renderers: renderers(&document) };
    Some(FluxRelease { release, chart_source })
}

impl FluxRelease {
    fn deployed(self, directory: Option<String>, live: Value) -> Deployed {
        let FluxRelease { release, chart_source } = self;
        let live_renderers = renderers(&live);
        let patching = if live_renderers == release.renderers {
            Patching::Allowed(Place { root: POST_RENDERERS.into(), ..release.overrides.clone() })
        } else {
            Patching::Refused(REFUSED_PATCHES.into())
        };
        let workloads = inventory(&live);
        let chart = release.chart.clone();
        let reread = move |files: &Files| {
            let mut found = flux_release(files, directory.as_deref(), &live)?;
            if found.release.chart.is_none() && found.chart_source == chart_source {
                found.release.chart = chart.clone();
            }
            Some(found.release)
        };
        Deployed { release, workloads, live_renderers, patching, readers: Vec::new(), reread: Box::new(reread) }
    }
}

pub fn deployed(files: &Files, directory: Option<String>, live: Value) -> Option<Deployed> {
    Some(flux_release(files, directory.as_deref(), &live)?.deployed(directory, live))
}

pub fn declared(files: &Files, kind: &str, key: &Key) -> Option<Value> {
    let (_, mut document) = find_document(files, None, kind, &key.name, Some(&key.namespace))?;
    document.get_mut("metadata")?.as_object_mut()?.insert("namespace".into(), Value::String(key.namespace.clone()));
    Some(document)
}

fn inventory(release: &Value) -> Vec<WorkloadRef> {
    let entries = release.pointer("/status/inventory/entries").and_then(Value::as_array).into_iter().flatten();
    let found: BTreeSet<WorkloadRef> = entries
        .filter_map(|entry| {
            let parts: Vec<&str> = text(entry, "/id")?.split('_').collect();
            let [namespace, name, group, kind] = parts.as_slice() else {
                return None;
            };
            known_workload(group, text(entry, "/v")?, kind, namespace, name)
        })
        .collect();
    found.into_iter().collect()
}

async fn live_chart_with(client: &kube::Client, source: &ChartSource) -> Option<ChartRef> {
    let resource = source_resource(&source.kind)?;
    match fetch_with(client, &resource, &source.key).await {
        Ok(found) => found.and_then(|document| chart_from(source, &document, None)),
        Err(error) => {
            warn!(source = %source.key.name, error = %format!("{error:#}"), "chart source could not be read");
            None
        }
    }
}

async fn helm_locations(ctx: &Context, repository: &RepositorySpec, snapshot: &Snapshot, key: &Key, image: Option<&ImageRef>, defaults: &mut Defaults) -> Result<Vec<Location>> {
    let found = match resolve(&ctx.client, repository, &snapshot.files, key).await {
        Err(error) if unreadable(&error).is_some() => {
            warn!(release = %key.name, namespace = %key.namespace, reason = %format!("{error:#}"), "a change on the base branch would not reach the release");
            return Ok(Vec::new());
        }
        found => found?,
    };
    let Some(found) = found else {
        return Ok(Vec::new());
    };
    Ok(found.release.locations(image, defaults).await)
}

fn renderers(release: &Value) -> Vec<Value> {
    release.pointer("/spec/postRenderers").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn release_namespace(live: &Value) -> String {
    ["/status/history/0/namespace", "/spec/targetNamespace", "/metadata/namespace"]
        .iter()
        .find_map(|pointer| text(live, pointer).filter(|namespace| !namespace.is_empty()))
        .unwrap_or("default")
        .to_string()
}

async fn resolve(client: &kube::Client, repository: &RepositorySpec, files: &Files, key: &Key) -> Result<Option<Deployed>> {
    let Some(live) = fetch_with(client, &helm_releases(), key).await? else {
        return Ok(None);
    };
    let kustomization = match owner_key(&labels_of(&live), KUSTOMIZE_LABELS) {
        Some(kustomization) => fetch_with(client, &kustomizations(), &kustomization).await?,
        None => None,
    };
    if let Some(kustomization) = &kustomization
        && let Some(reason) = delivered(client, kustomization, repository).await?
    {
        return Err(Unreadable(format!("{HELM_RELEASE} {} {reason}", key.name)).into());
    }
    let directory = kustomization.and_then(|found| normalize(text(&found, "/spec/path").unwrap_or_default()));
    let Some(mut found) = flux_release(files, directory.as_deref(), &live) else {
        return Ok(None);
    };
    if found.release.chart.is_none()
        && let Some(source) = &found.chart_source
    {
        found.release.chart = live_chart_with(client, source).await;
    }
    Ok(Some(found.deployed(directory, live)))
}

pub struct Wanted {
    merged: String,
    head: Option<String>,
    forge: Option<Arc<dyn Forge>>,
    checked: BTreeMap<String, bool>,
}

impl Wanted {
    pub fn new(merged: &str, head: Option<&str>) -> Wanted {
        Wanted { merged: merged.trim().to_ascii_lowercase(), head: head.map(|head| head.trim().to_ascii_lowercase()), forge: None, checked: BTreeMap::new() }
    }

    pub async fn fetch(ctx: &Context, merged: &str) -> Wanted {
        let forge = match base_forge(ctx).await {
            Ok(forge) => forge,
            Err(error) => {
                warn!(error = %format!("{error:#}"), "the base branch head is not available");
                return Wanted::new(merged, None);
            }
        };
        let head = forge.head().await.inspect_err(|error| warn!(error = %format!("{error:#}"), "the base branch head is not available")).ok();
        Wanted { forge: Some(forge), ..Wanted::new(merged, head.as_deref()) }
    }

    pub fn includes(&self, sha: &str) -> bool {
        same_sha(sha, &self.merged)
            || self.head.as_deref().is_some_and(|head| same_sha(sha, head))
            || self.checked.iter().any(|(checked, contains)| *contains && same_sha(sha, checked))
    }

    pub async fn learn(&mut self, sha: &str) {
        let sha = sha.trim().to_ascii_lowercase();
        if self.includes(&sha) || self.checked.contains_key(&sha) || revision_sha(&sha).is_none() || revision_sha(&self.merged).is_none() {
            return;
        }
        let Some(forge) = self.forge.clone() else {
            return;
        };
        let contains = match forge.contains(&sha, &self.merged).await {
            Ok(contains) => contains,
            Err(error) => {
                warn!(error = %format!("{error:#}"), "the deployed commit could not be compared with the merged one");
                false
            }
        };
        self.checked.insert(sha, contains);
    }

    pub async fn reached(&self, sha: &str) -> bool {
        let Some(forge) = self.forge.as_ref().filter(|_| !same_sha(sha, &self.merged)) else {
            return same_sha(sha, &self.merged);
        };
        forge.contains(sha, &self.merged).await.inspect_err(|error| warn!(error = %format!("{error:#}"), "the base branch could not be compared with the merged commit")).unwrap_or_default()
    }

    pub fn merged(&self) -> &str {
        short(&self.merged)
    }
}

async fn base_forge(ctx: &Context) -> Result<Arc<dyn Forge>> {
    let policy = ctx.policy().await?;
    ctx.forge(&policy).await
}

pub fn revision_sha(revision: &str) -> Option<String> {
    let revision = revision.trim();
    let candidate = match (revision.rsplit_once("sha1:"), revision.rsplit_once('/')) {
        (Some((_, sha)), _) => sha,
        (None, Some((_, last))) => last,
        (None, None) => revision,
    };
    (candidate.len() >= 7 && candidate.len() <= 64 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| candidate.to_ascii_lowercase())
}

pub fn same_sha(left: &str, right: &str) -> bool {
    let (left, right) = (left.trim().to_ascii_lowercase(), right.trim().to_ascii_lowercase());
    left.len() >= 7 && right.len() >= 7 && (left.starts_with(&right) || right.starts_with(&left))
}

pub fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

pub fn combine(states: Vec<Rollout>) -> Rollout {
    let failed = states.iter().find(|state| matches!(state, Rollout::Failed(_)));
    let pending = states.iter().find(|state| matches!(state, Rollout::Pending(_)));
    failed.or(pending).cloned().unwrap_or(Rollout::Applied)
}

fn label(kind: &str, object: &Value) -> String {
    format!("{kind} {}/{}", text(object, "/metadata/namespace").unwrap_or_default(), text(object, "/metadata/name").unwrap_or_default())
}

fn number(object: &Value, pointer: &str) -> Option<i64> {
    object.pointer(pointer).and_then(Value::as_i64)
}

fn condition<'a>(object: &'a Value, kind: &str) -> Option<&'a Value> {
    object.pointer("/status/conditions")?.as_array()?.iter().find(|condition| text(condition, "/type") == Some(kind))
}

fn condition_status<'a>(object: &'a Value, kind: &str) -> Option<&'a str> {
    condition(object, kind).and_then(|condition| text(condition, "/status"))
}

fn describe_condition(condition: &Value) -> String {
    let reason = text(condition, "/reason").unwrap_or("Failed");
    let message = text(condition, "/message").unwrap_or_default();
    clip(&format!("{reason}: {message}"), MESSAGE_LIMIT)
}

fn failure(object: &Value) -> Option<String> {
    if let Some(stalled) = condition(object, "Stalled")
        && text(stalled, "/status") == Some("True")
    {
        return Some(describe_condition(stalled));
    }
    let ready = condition(object, "Ready")?;
    let waiting = text(ready, "/reason").is_some_and(|reason| WAITING_REASONS.contains(&reason));
    (text(ready, "/status") == Some("False") && !waiting).then(|| describe_condition(ready))
}

#[derive(Debug, Default)]
struct Owners {
    kustomizations: BTreeSet<Key>,
    releases: BTreeSet<Key>,
}

async fn owners(ctx: &Context, workloads: &[WorkloadRef]) -> Result<Owners> {
    let mut owners = Owners::default();
    let mut releases = Releases::default();
    for workload in unique(workloads) {
        let Some(live) = live_workload(ctx, workload).await? else {
            continue;
        };
        let (labels, annotations) = (labels_of(&live), annotations_of(&live));
        if let Some(release) = releases.owner(&ctx.client, &labels, &annotations).await? {
            if !owners.releases.contains(&release)
                && let Some(live) = fetch(ctx, &helm_releases(), &release).await?
                && let Some(kustomization) = owner_key(&labels_of(&live), KUSTOMIZE_LABELS)
            {
                owners.kustomizations.insert(kustomization);
            }
            owners.releases.insert(release);
        }
        if let Some(kustomization) = owner_key(&labels, KUSTOMIZE_LABELS) {
            owners.kustomizations.insert(kustomization);
        }
    }
    Ok(owners)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceState {
    label: String,
    revision: Option<String>,
    sha: Option<String>,
}

fn source_state(label: String, source: &Value) -> SourceState {
    let revision = text(source, "/status/artifact/revision").map(String::from);
    let sha = revision.as_deref().and_then(revision_sha).or_else(|| text(source, ORIGIN_REVISION).and_then(revision_sha));
    SourceState { label, revision, sha }
}

fn timestamp(object: &Value, pointer: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(text(object, pointer)?).ok()
}

fn generated_after(artifact: &Value, repository: &Value) -> bool {
    let updated = "/status/artifact/lastUpdateTime";
    matches!((timestamp(artifact, updated), timestamp(repository, updated)), (Some(artifact), Some(repository)) if artifact >= repository)
}

async fn generator_sha(ctx: &Context, artifact: &Value) -> Result<Option<String>> {
    let namespace = text(artifact, "/metadata/namespace").unwrap_or_default();
    let (Some("ArtifactGenerator"), Some(name), Some(generators)) =
        (text(artifact, "/spec/sourceRef/kind"), text(artifact, "/spec/sourceRef/name"), source_resource("ArtifactGenerator"))
    else {
        return Ok(None);
    };
    let key = Key::new(text(artifact, "/spec/sourceRef/namespace").unwrap_or(namespace), name);
    let Some(generator) = fetch(ctx, &generators, &key).await? else {
        return Ok(None);
    };
    let git = generator.pointer("/spec/sources").and_then(Value::as_array).and_then(|sources| {
        sources.iter().find(|source| text(source, "/kind") == Some("GitRepository")).and_then(|source| {
            Some(Key::new(text(source, "/namespace").unwrap_or(text(&generator, "/metadata/namespace").unwrap_or(namespace)), text(source, "/name")?))
        })
    });
    let (Some(git), Some(repositories)) = (git, source_resource("GitRepository")) else {
        return Ok(None);
    };
    let Some(repository) = fetch(ctx, &repositories, &git).await? else {
        return Ok(None);
    };
    Ok(generated_after(artifact, &repository).then(|| text(&repository, "/status/artifact/revision").and_then(revision_sha)).flatten())
}

async fn kustomization_source(ctx: &Context, kustomization: &Value) -> Result<SourceState> {
    let namespace = text(kustomization, "/metadata/namespace").unwrap_or_default();
    let kind = text(kustomization, "/spec/sourceRef/kind").unwrap_or("GitRepository");
    let key = Key::new(text(kustomization, "/spec/sourceRef/namespace").unwrap_or(namespace), text(kustomization, "/spec/sourceRef/name").unwrap_or_default());
    let label = format!("{kind} {}/{}", key.namespace, key.name);
    let unknown = SourceState { label: label.clone(), revision: None, sha: None };
    let Some(resource) = source_resource(kind) else {
        return Ok(unknown);
    };
    let Some(source) = fetch(ctx, &resource, &key).await? else {
        return Ok(unknown);
    };
    let mut state = source_state(label, &source);
    if state.sha.is_none() && kind == "ExternalArtifact" {
        state.sha = generator_sha(ctx, &source).await?;
    }
    Ok(state)
}

fn kustomization_state(kustomization: &Value, source: &SourceState, wanted: &Wanted) -> Rollout {
    let name = label("Kustomization", kustomization);
    let Some(sha) = source.sha.as_deref() else {
        return Rollout::Pending(format!("{} reports no Git revision yet", source.label));
    };
    if !wanted.includes(sha) {
        return Rollout::Pending(format!("{} is at {}, waiting for {}", source.label, short(sha), wanted.merged()));
    }
    let revision = source.revision.as_deref().unwrap_or_default();
    if text(kustomization, "/status/lastAttemptedRevision") != Some(revision) {
        return Rollout::Pending(format!("{name} has not reconciled {} yet", short(sha)));
    }
    if let Some(failure) = failure(kustomization) {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    if up_to_date(kustomization, source) {
        return Rollout::Applied;
    }
    Rollout::Pending(format!("{name} is applying {}", short(sha)))
}

fn up_to_date(kustomization: &Value, source: &SourceState) -> bool {
    let applied = source.revision.is_some() && text(kustomization, "/status/lastAppliedRevision") == source.revision.as_deref();
    applied && condition_status(kustomization, "Ready") == Some("True")
}

async fn kustomization_rollout(ctx: &Context, key: &Key, wanted: &mut Wanted) -> Result<Rollout> {
    let Some(kustomization) = fetch(ctx, &kustomizations(), key).await? else {
        return Ok(Rollout::Pending(format!("Kustomization {}/{} was not found", key.namespace, key.name)));
    };
    let source = kustomization_source(ctx, &kustomization).await?;
    if let Some(sha) = &source.sha {
        wanted.learn(sha).await;
    }
    Ok(kustomization_state(&kustomization, &source, wanted))
}

fn release_chart_source(release: &Value) -> Option<(String, Key)> {
    let namespace = text(release, "/metadata/namespace").unwrap_or_default();
    if let Some(reference) = release.pointer("/spec/chartRef") {
        return Some((text(reference, "/kind")?.to_string(), Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?)));
    }
    let (chart_namespace, name) = text(release, "/status/helmChart")?.split_once('/')?;
    Some(("HelmChart".into(), Key::new(chart_namespace, name)))
}

fn installed(release: &Value, revision: &str) -> bool {
    let attempted = text(release, "/status/lastAttemptedRevision");
    match revision.split_once("@sha256:") {
        Some((version, digest)) => match text(release, "/status/lastAttemptedRevisionDigest") {
            Some(found) => found == format!("sha256:{digest}"),
            None => attempted == Some(format!("{version}+{}", digest.get(..12).unwrap_or(digest)).as_str()),
        },
        None => attempted == Some(revision),
    }
}

fn helm_release_state(release: &Value, chart: Option<&Value>) -> Rollout {
    let name = label("HelmRelease", release);
    let generation = number(release, "/metadata/generation").unwrap_or_default();
    if number(release, "/status/observedGeneration").unwrap_or(-1) < generation {
        return Rollout::Pending(format!("{name} has not reconciled its latest change yet"));
    }
    let ready_generation = condition(release, "Ready").and_then(|ready| ready.get("observedGeneration")).and_then(Value::as_i64).unwrap_or(generation);
    if let Some(failure) = failure(release)
        && ready_generation >= generation
    {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    if let Some(chart) = chart {
        let source = label(text(chart, "/kind").unwrap_or("chart source"), chart);
        let current = number(chart, "/status/observedGeneration").unwrap_or(-1) >= number(chart, "/metadata/generation").unwrap_or_default();
        if !current || condition_status(chart, "Ready") != Some("True") {
            return Rollout::Pending(format!("{source} is fetching the chart"));
        }
        if let Some(revision) = text(chart, "/status/artifact/revision")
            && !installed(release, revision)
        {
            let version = revision.split_once('@').map_or(revision, |(version, _)| version);
            return Rollout::Pending(format!("{name} has not installed chart {version} yet"));
        }
    }
    if condition_status(release, "Ready") == Some("True") {
        return Rollout::Applied;
    }
    let reason = condition(release, "Ready").and_then(|ready| text(ready, "/reason")).unwrap_or("Progressing");
    Rollout::Pending(format!("{name} is {reason}"))
}

async fn helm_release_rollout(ctx: &Context, key: &Key) -> Result<Rollout> {
    let Some(release) = fetch(ctx, &helm_releases(), key).await? else {
        return Ok(Rollout::Pending(format!("HelmRelease {}/{} was not found", key.namespace, key.name)));
    };
    let chart = match release_chart_source(&release) {
        Some((kind, source)) => match source_resource(&kind) {
            Some(resource) => fetch(ctx, &resource, &source).await?,
            None => None,
        },
        None => None,
    };
    Ok(helm_release_state(&release, chart.as_ref()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const APP: &str = "k8s/apps/ai/kodi-mcp/app";

    const KODI_RELEASE: &str = "---
# yaml-language-server: $schema=https://example.invalid/helmrelease.json
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: kodi-mcp
spec:
  chartRef:
    kind: OCIRepository
    name: kodi-mcp
  interval: 1h
  values:
    controllers:
      kodi-mcp:
        initContainers:
          download:
            image:
              repository: docker.io/library/alpine
              tag: 3.23
            securityContext: &securityContext
              allowPrivilegeEscalation: false
        containers:
          app:
            image:
              repository: mcr.microsoft.com/dotnet/runtime-deps
              tag: 10.0-noble-chiseled-extra
            securityContext: *securityContext
          metrics:
            nameOverride: exporter
            image:
              repository: ghcr.io/example/exporter
              tag: 1.0.0
          disabled:
            enabled: false
            image:
              repository: ghcr.io/example/unused
    service:
      app:
        ports:
          http:
            port: &port 5720
";

    const KODI_SOURCE: &str = "---
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: kodi-mcp
spec:
  interval: 15m
  layerSelector:
    mediaType: application/vnd.cncf.helm.chart.content.v1.tar+gzip
    operation: copy
  ref:
    tag: 5.3.0
  url: oci://ghcr.io/bjw-s-labs/helm/app-template
";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn kodi_files() -> Files {
        files(&[
            (&format!("{APP}/helmrelease.yaml"), KODI_RELEASE),
            (&format!("{APP}/ocirepository.yaml"), KODI_SOURCE),
            (&format!("{APP}/kustomization.yaml"), "resources:\n  - ./helmrelease.yaml\n  - ./ocirepository.yaml\n"),
            ("k8s/apps/other/app/helmrelease.yaml", "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: kodi-mcp\n"),
        ])
    }

    fn live_release(namespace: &str, name: &str) -> Value {
        json!({
            "apiVersion": "helm.toolkit.fluxcd.io/v2",
            "kind": "HelmRelease",
            "metadata": {"name": name, "namespace": namespace, "labels": {"kustomize.toolkit.fluxcd.io/name": name, "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}},
            "status": {"history": [{"name": name, "namespace": namespace}]}
        })
    }

    fn workload(kind: &str, namespace: &str, name: &str, container: Option<&str>) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: namespace.into(), name: name.into(), container: container.map(String::from) }
    }

    fn labels(entries: &[(&str, &str)]) -> Labels {
        entries.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn image(name: &str) -> ImageRef {
        ImageRef::parse(name).unwrap()
    }

    fn kodi() -> Release {
        flux_release(&kodi_files(), Some(APP), &live_release("ai", "kodi-mcp")).unwrap().release
    }

    fn values_paths(locations: &[Location]) -> Vec<(&str, &str)> {
        locations.iter().map(|location| (location.path.as_str(), location.values_path.as_deref().unwrap_or_default())).collect()
    }

    #[test]
    fn reads_the_helm_release_and_its_chart_from_the_snapshot() {
        let found = flux_release(&kodi_files(), Some(APP), &live_release("ai", "kodi-mcp")).unwrap();
        let release = found.release;
        assert_eq!(release.name, "kodi-mcp");
        assert_eq!(release.owner, Key::new("ai", "kodi-mcp").reference(HELM_RELEASE_API, "HelmRelease"));
        assert_eq!(
            release.chart,
            Some(ChartRef {
                name: "app-template".into(),
                version: "5.3.0".into(),
                repository: "oci://ghcr.io/bjw-s-labs/helm/app-template".into(),
                source_path: Some(format!("{APP}/ocirepository.yaml")),
            })
        );
        assert_eq!(release.sources.len(), 1);
        assert_eq!(release.fallback().file, format!("{APP}/helmrelease.yaml"));
        assert_eq!(found.chart_source.unwrap().kind, "OCIRepository");
        assert!(flux_release(&kodi_files(), Some("k8s/apps/media"), &live_release("ai", "missing")).is_none());
        let elsewhere = flux_release(&kodi_files(), Some("k8s/apps/other/app"), &live_release("other", "kodi-mcp")).unwrap();
        assert_eq!(elsewhere.release.fallback().file, "k8s/apps/other/app/helmrelease.yaml");
        assert!(elsewhere.release.chart.is_none() && elsewhere.chart_source.is_none());
    }

    fn charted(name: &str) -> Files {
        let release = "apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: web
spec:
  chartRef:
    kind: OCIRepository
    name: web
  values:
    sidecars:
      - name: proxy
        image: ghcr.io/example/proxy:1.0.0
    web:
      prepare:
        image:
          repository: ghcr.io/example/web
          tag: 1.0.0
      serve:
        image:
          repository: ghcr.io/example/web
          tag: 1.0.0
";
        let source = format!("apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata:\n  name: web\nspec:\n  ref:\n    tag: 1.0.0\n  url: oci://registry.example.com/charts/{name}\n");
        files(&[("k8s/web/release.yaml", release), ("k8s/web/source.yaml", &source)])
    }

    #[tokio::test]
    async fn every_chart_finds_an_image_at_all_its_places() {
        for chart in ["generic", "web"] {
            let release = flux_release(&charted(chart), Some("k8s/web"), &live_release("apps", "web")).unwrap().release;
            assert_eq!(release.chart.as_ref().map(|found| found.name.as_str()), Some(chart));
            let cases = [
                ("ghcr.io/example/web", vec!["web.prepare.image", "web.serve.image"]),
                ("ghcr.io/example/proxy", vec!["sidecars[name=proxy].image"]),
            ];
            for (name, expected) in cases {
                let found = release.locations(Some(&image(name)), &mut Defaults::new()).await;
                let expected: Vec<(&str, &str)> = expected.into_iter().map(|path| ("k8s/web/release.yaml", path)).collect();
                assert_eq!(values_paths(&found), expected, "{name} in {chart}");
                assert!(found.iter().all(|location| location.form == LocationForm::HelmValues && location.chart == release.chart), "{name} in {chart}");
            }
        }
    }

    #[tokio::test]
    async fn values_from_generated_config_maps_take_part() {
        let directory = "k8s/apps/kube-system/cilium/app";
        let repo = files(&[
            (
                &format!("{directory}/helmrelease.yaml"),
                "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: cilium\nspec:\n  url: https://helm.cilium.io\n---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: cilium\nspec:\n  chart:\n    spec:\n      chart: cilium\n      version: 1.20.5\n      sourceRef:\n        kind: HelmRepository\n        name: cilium\n  valuesFrom:\n    - kind: ConfigMap\n      name: cilium-values\n    - kind: Secret\n      name: cilium-secret\n  values:\n    hubble:\n      relay:\n        image:\n          repository: quay.io/cilium/hubble-relay\n",
            ),
            (&format!("{directory}/values.yaml"), "image:\n  repository: quay.io/cilium/cilium\n  tag: v1.20.5\noperator:\n  image:\n    repository: quay.io/cilium/operator\nhubble:\n  relay:\n    image:\n      repository: quay.io/cilium/hubble-relay\n"),
            ("k8s/apps/kube-system/cilium/kustomization.yaml", "configMapGenerator:\n  - name: cilium-values\n    files:\n      - values.yaml=./app/values.yaml\n"),
        ]);
        let found = flux_release(&repo, Some(directory), &live_release("kube-system", "cilium")).unwrap();
        let release = found.release;
        assert_eq!(release.sources.iter().map(|source| source.place.file.as_str()).collect::<Vec<_>>(), [format!("{directory}/values.yaml"), format!("{directory}/helmrelease.yaml")]);
        assert_eq!(
            release.chart,
            Some(ChartRef {
                name: "cilium".into(),
                version: "1.20.5".into(),
                repository: "https://helm.cilium.io".into(),
                source_path: Some(format!("{directory}/helmrelease.yaml")),
            })
        );
        let agent = release.locations(Some(&image("quay.io/cilium/cilium")), &mut Defaults::new()).await;
        assert_eq!(values_paths(&agent), [(format!("{directory}/values.yaml").as_str(), "image")]);
        let relay = release.locations(Some(&image("quay.io/cilium/hubble-relay")), &mut Defaults::new()).await;
        assert_eq!(values_paths(&relay), [(format!("{directory}/helmrelease.yaml").as_str(), "hubble.relay.image")]);
        let release_file = format!("{directory}/helmrelease.yaml");
        let mut values_only = repo.clone();
        let without_values = repo[&release_file].split("  values:\n").next().unwrap_or_default().to_string();
        values_only.insert(release_file.clone(), without_values);
        let release = flux_release(&values_only, Some(directory), &live_release("kube-system", "cilium")).unwrap().release;
        assert_eq!(release.fallback().file, format!("{directory}/values.yaml"));
        assert_eq!(release.overrides, Place { file: release_file, object: Some("HelmRelease/cilium".into()), root: "spec.values".into() });
        assert_eq!(generated_values(&repo, directory, "cilium-values", "other.yaml"), None);
        let plain = files(&[("k8s/a/kustomization.yaml", "configMapGenerator:\n  - name: v\n    files:\n      - values.yaml\n      - extra=../b/extra.yaml\n")]);
        assert_eq!(generated_values(&plain, "k8s/a", "v", "values.yaml").as_deref(), Some("k8s/a/values.yaml"));
        assert_eq!(generated_values(&plain, "k8s/a/deeper", "v", "extra").as_deref(), Some("k8s/b/extra.yaml"));
    }

    #[test]
    fn manifests_count_only_pod_template_containers() {
        let directory = "k8s/apps/default/web";
        let repo = files(&[
            (
                &format!("{directory}/deployment.yaml"),
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      initContainers:\n        - name: init\n          image: docker.io/library/nginx:1.29\n      containers:\n        - name: app\n          image: nginx:1.29\n        - name: sidecar\n          image: busybox:1.37\n",
            ),
            (&format!("{directory}/cronjob.yaml"), "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: report\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: job\n              image: ghcr.io/example/report:1\n"),
        ]);
        let owner = Key::new("flux-system", "web").reference(KUSTOMIZATION_API, "Kustomization");
        let deployment = format!("{directory}/deployment.yaml");
        let running = json!({"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"name": "app"}]}}}});
        let scheduled = json!({"apiVersion": "batch/v1", "kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "job"}]}}}}}});
        let locate_in = |live: &Value, workload: &WorkloadRef, target: Option<&ImageRef>| manifest_locations(PLATFORM, &owner, &repo, Some(directory), workload, live, target);
        let locate = |workload: &WorkloadRef, target: Option<&ImageRef>| locate_in(&running, workload, target);
        let nginx = image("nginx");
        let found = locate(&workload("Deployment", "default", "web", None), Some(&nginx));
        assert_eq!(values_paths(&found), [(deployment.as_str(), "spec.template.spec.containers[name=app]")]);
        assert_eq!(found[0].form, LocationForm::Manifest);
        assert_eq!(found[0].owner, Some(owner.clone()));
        let sidecar = locate(&workload("Deployment", "default", "web", Some("sidecar")), Some(&nginx));
        assert_eq!(values_paths(&sidecar), [(deployment.as_str(), "spec.template.spec.containers[name=sidecar]")]);
        assert!(locate(&workload("Deployment", "default", "web", Some("init")), None).is_empty());
        assert!(locate(&workload("Deployment", "default", "web", None), Some(&image("ghcr.io/example/other"))).is_empty());
        let posture = locate(&workload("Deployment", "default", "web", None), None);
        assert_eq!(values_paths(&posture), [(deployment.as_str(), "spec.template.spec")]);
        let cronjob = locate_in(&scheduled, &workload("CronJob", "default", "report", None), Some(&image("ghcr.io/example/report")));
        assert_eq!(values_paths(&cronjob), [(format!("{directory}/cronjob.yaml").as_str(), "spec.jobTemplate.spec.template.spec.containers[name=job]")]);
        assert!(locate(&workload("Deployment", "default", "missing", None), None).is_empty());
    }

    #[test]
    fn manifests_of_custom_kinds_are_found_by_their_pod_template() {
        let repo = files(&[
            ("k8s/shop/worker.yaml", "apiVersion: example.com/v1\nkind: Worker\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: example/app:1\n"),
            ("k8s/shop/database.yaml", "apiVersion: example.com/v1\nkind: Database\nmetadata:\n  name: data\nspec:\n  containers:\n    - name: app\n      image: example/app:1\n"),
        ]);
        let owner = Key::new("flux-system", "shop").reference(KUSTOMIZATION_API, "Kustomization");
        let pod = json!({"containers": [{"name": "app", "image": "example/app:1"}]});
        let worker = json!({"apiVersion": "example.com/v1", "kind": "Worker", "spec": {"template": {"spec": pod}}});
        let database = json!({"apiVersion": "example.com/v1", "kind": "Database", "spec": pod});
        let app = image("example/app");
        for (live, name, target, expected) in [
            (&worker, "web", None, vec![("k8s/shop/worker.yaml", "spec.template.spec")]),
            (&worker, "web", Some(&app), vec![("k8s/shop/worker.yaml", "spec.template.spec.containers[name=app]")]),
            (&database, "data", None, Vec::new()),
            (&database, "data", Some(&app), Vec::new()),
        ] {
            let kind = live["kind"].as_str().unwrap();
            let found = manifest_locations(PLATFORM, &owner, &repo, Some("k8s/shop"), &workload(kind, "shop", name, None), live, target);
            assert_eq!(values_paths(&found), expected, "{kind} {target:?}");
        }
    }

    #[test]
    fn revisions_name_git_commits() {
        let sha = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
        assert_eq!(revision_sha(&format!("main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("refs/heads/main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("main/{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(sha).as_deref(), Some(sha));
        assert_eq!(revision_sha("latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789"), None);
        assert_eq!(revision_sha("5.3.0"), None);
        let wanted = Wanted::new(sha, Some("ffffffffffffffffffffffffffffffffffffffff"));
        assert!(wanted.includes(&sha.to_uppercase()) && wanted.includes(&sha[..10]) && wanted.includes("fffffff"));
        assert!(!wanted.includes("4c4a62") && !wanted.includes("0123456789"));
        assert_eq!(wanted.merged(), "4c4a620");
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into()), Rollout::Failed("b".into())]), Rollout::Failed("b".into()));
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into())]), Rollout::Pending("a".into()));
        assert_eq!(combine(Vec::new()), Rollout::Applied);
    }

    const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const ARTIFACT: &str = "latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn artifact(origin: &str) -> Value {
        json!({
            "kind": "ExternalArtifact",
            "metadata": {"name": "ai-kodi-mcp", "namespace": "flux-system"},
            "status": {"artifact": {"revision": ARTIFACT, "metadata": {"org.opencontainers.image.revision": format!("refs/heads/main@sha1:{origin}")}}}
        })
    }

    fn kustomization(attempted: &str, applied: &str, origin: &str, ready: (&str, &str, &str)) -> Value {
        json!({
            "kind": "Kustomization",
            "metadata": {"name": "kodi-mcp", "namespace": "flux-system", "generation": 3},
            "spec": {"path": "./k8s/apps/ai/kodi-mcp/app", "sourceRef": {"kind": "ExternalArtifact", "name": "ai-kodi-mcp"}},
            "status": {
                "observedGeneration": 3,
                "lastAttemptedRevision": attempted,
                "lastAppliedRevision": applied,
                "lastAppliedOriginRevision": format!("refs/heads/main@sha1:{origin}"),
                "conditions": [{"type": "Ready", "status": ready.0, "reason": ready.1, "message": ready.2, "observedGeneration": 3}]
            }
        })
    }

    const BETWEEN: &str = "2222222f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const HEAD: &str = "3333333f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";

    #[derive(Default)]
    struct Commits {
        descendants: Vec<&'static str>,
        broken: bool,
        compared: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Forge for Commits {
        async fn head(&self) -> Result<String> {
            Ok(HEAD.into())
        }

        async fn snapshot(&self, _sha: &str) -> Result<Files> {
            anyhow::bail!("not used")
        }

        async fn open_pull_requests(&self) -> Result<u32> {
            anyhow::bail!("not used")
        }

        async fn propose(&self, _draft: &crate::modules::forges::Draft) -> Result<crate::api::PullRequestRef> {
            anyhow::bail!("not used")
        }

        async fn pull_request(&self, _number: u64) -> Result<crate::modules::forges::PullRequestState> {
            anyhow::bail!("not used")
        }

        async fn ready(&self, _number: u64) -> Result<()> {
            anyhow::bail!("not used")
        }

        async fn revert(&self, _number: u64, _title: &str, _body: &str) -> Result<crate::api::PullRequestRef> {
            anyhow::bail!("not used")
        }

        async fn contains(&self, sha: &str, ancestor: &str) -> Result<bool> {
            self.compared.lock().unwrap().push(format!("{}...{}", short(ancestor), short(sha)));
            if self.broken {
                anyhow::bail!("compare {ancestor} with {sha}: GitHub answered 502 Bad Gateway");
            }
            Ok(self.descendants.contains(&sha))
        }
    }

    #[tokio::test]
    async fn a_commit_that_contains_the_merge_counts_as_rolled_out() {
        let commits = Arc::new(Commits { descendants: vec![BETWEEN], ..Commits::default() });
        let mut wanted = Wanted { forge: Some(commits.clone()), ..Wanted::new(MERGED, Some(HEAD)) };
        for sha in [MERGED, HEAD, BETWEEN, BETWEEN, OLDER, "main", ""] {
            wanted.learn(sha).await;
        }
        assert!(wanted.includes(BETWEEN) && wanted.includes(&BETWEEN[..7]) && wanted.includes(HEAD));
        assert!(!wanted.includes(OLDER));
        assert_eq!(*commits.compared.lock().unwrap(), ["4c4a620...2222222", "4c4a620...1111111"]);
        let between = source_state("ExternalArtifact flux-system/ai-kodi-mcp".into(), &artifact(BETWEEN));
        let done = kustomization(ARTIFACT, ARTIFACT, BETWEEN, ("True", "ReconciliationSucceeded", "Applied revision"));
        assert_eq!(kustomization_state(&done, &between, &wanted), Rollout::Applied);
        assert!(matches!(kustomization_state(&done, &between, &Wanted::new(MERGED, Some(HEAD))), Rollout::Pending(_)));
    }

    #[tokio::test]
    async fn an_unknown_ancestry_keeps_waiting() {
        let commits = Arc::new(Commits { broken: true, ..Commits::default() });
        let mut wanted = Wanted { forge: Some(commits.clone()), ..Wanted::new(MERGED, None) };
        wanted.learn(BETWEEN).await;
        wanted.learn(BETWEEN).await;
        assert!(!wanted.includes(BETWEEN));
        assert_eq!(commits.compared.lock().unwrap().len(), 1);
        let mut offline = Wanted::new(MERGED, None);
        offline.learn(BETWEEN).await;
        assert!(!offline.includes(BETWEEN));
        let mut unmerged = Wanted { forge: Some(commits.clone()), ..Wanted::new("", None) };
        unmerged.learn(BETWEEN).await;
        assert_eq!(commits.compared.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn owners_are_in_sync_once_they_applied_the_newest_artifact() {
        let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "ai".into(), name: "kodi-mcp".into(), container: None };
        let deployment = |owned: bool| {
            let labels = if owned { json!({KUSTOMIZE_LABELS.0: "kodi-mcp", KUSTOMIZE_LABELS.1: "flux-system"}) } else { json!({}) };
            json!({"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadata", "metadata": {"name": "kodi-mcp", "namespace": "ai", "labels": labels}})
        };
        let ready = ("True", "ReconciliationSucceeded", "Applied revision");
        let older = ARTIFACT.replace("095ead", "77aa00");
        for (owned, applied, ready, expected) in [
            (true, ARTIFACT, ready, true),
            (true, older.as_str(), ready, false),
            (true, ARTIFACT, ("Unknown", "Progressing", "Running health checks"), false),
            (true, ARTIFACT, ("False", "HealthCheckFailed", "timeout waiting for: [Deployment/ai/kodi-mcp status: 'InProgress']"), false),
            (false, ARTIFACT, ready, false),
        ] {
            let mut reconciled = kustomization(ARTIFACT, applied, HEAD, ready);
            reconciled["apiVersion"] = json!(KUSTOMIZATION_API);
            let mut source = artifact(HEAD);
            source["apiVersion"] = json!("source.toolkit.fluxcd.io/v1");
            let objects = vec![
                ("/apis/apps/v1/namespaces/ai/deployments/kodi-mcp", axum::http::StatusCode::OK, deployment(owned)),
                ("/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/kodi-mcp", axum::http::StatusCode::OK, reconciled),
                ("/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/externalartifacts/ai-kodi-mcp", axum::http::StatusCode::OK, source),
            ];
            let root = tempfile::tempdir().unwrap();
            let mut ctx = crate::context::tests::context(root.path(), "exit 0");
            ctx.client = crate::modules::sources::kubescape::tests::storage(objects).await.0;
            assert_eq!(Flux.in_sync(&ctx, std::slice::from_ref(&workload)).await.unwrap(), expected, "{owned} {applied} {ready:?}");
        }
    }

    #[tokio::test]
    async fn unreadable_workloads_have_no_owner_but_a_failing_api_is_an_error() {
        let refused = |status: axum::http::StatusCode| json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": "no", "reason": "no", "code": status.as_u16()});
        let (forbidden, broken) = (axum::http::StatusCode::FORBIDDEN, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let owned = json!({"metadata": {"name": "web", "namespace": "shop", "labels": {KUSTOMIZE_LABELS.0: "web", KUSTOMIZE_LABELS.1: "flux-system"}}});
        let objects = vec![
            ("/apis/apps/v1/namespaces/shop/deployments/web", axum::http::StatusCode::OK, owned),
            ("/apis/apps/v1/namespaces/shop/statefulsets/web", forbidden, refused(forbidden)),
            ("/apis/apps/v1/namespaces/shop/daemonsets/web", broken, refused(broken)),
        ];
        let root = tempfile::tempdir().unwrap();
        let mut ctx = crate::context::tests::context(root.path(), "exit 0");
        ctx.client = crate::modules::sources::kubescape::tests::storage(objects).await.0;
        let custom = WorkloadRef { api_version: "example.com/v1".into(), ..workload("Worker", "shop", "web", None) };
        let found = owners(&ctx, &[workload("StatefulSet", "shop", "web", None), custom, workload("Deployment", "shop", "api", None), workload("Deployment", "shop", "web", None)]).await.unwrap();
        assert_eq!((found.kustomizations, found.releases), (BTreeSet::from([Key::new("flux-system", "web")]), BTreeSet::new()));
        let failed = owners(&ctx, &[workload("DaemonSet", "shop", "web", None)]).await.map_err(|error| format!("{error:#}"));
        assert!(failed.as_ref().is_err_and(|error| error.starts_with("reading DaemonSet shop/web: ")), "{failed:?}");
    }

    #[tokio::test]
    async fn a_burst_of_merges_counts_each_app_applied_once_its_own_digest_is() {
        let burst = [(MERGED, "searxng", "1a"), (BETWEEN, "ghostfolio", "2b"), (HEAD, "litellm-operator", "3c")];
        for (index, (merged, app, digest)) in burst.into_iter().enumerate() {
            let later: Vec<&'static str> = burst[index + 1..].iter().map(|(sha, _, _)| *sha).collect();
            let mut wanted = Wanted { forge: Some(Arc::new(Commits { descendants: later, ..Commits::default() })), ..Wanted::new(merged, None) };
            let revision = format!("latest@sha256:{digest}{}", &ARTIFACT[16..]);
            let mut moved = artifact(HEAD);
            moved["status"]["artifact"]["revision"] = json!(revision);
            let source = source_state(format!("ExternalArtifact flux-system/{app}"), &moved);
            wanted.learn(source.sha.as_deref().unwrap()).await;
            let named = |mut kustomization: Value| {
                kustomization["metadata"]["name"] = json!(app);
                kustomization
            };
            let applied = named(kustomization(&revision, &revision, merged, ("True", "ReconciliationSucceeded", "Applied revision")));
            assert_eq!(kustomization_state(&applied, &source, &wanted), Rollout::Applied, "{app}");
            let applying = named(kustomization(&revision, ARTIFACT, OLDER, ("Unknown", "Progressing", "Reconciliation in progress")));
            assert_eq!(kustomization_state(&applying, &source, &wanted), Rollout::Pending(format!("Kustomization flux-system/{app} is applying 3333333")));
        }
    }

    #[test]
    fn kustomizations_follow_the_merged_commit() {
        let wanted = Wanted::new(MERGED, None);
        let current = source_state("ExternalArtifact flux-system/ai-kodi-mcp".into(), &artifact(MERGED));
        assert_eq!(current.sha.as_deref(), Some(MERGED));
        let behind = source_state("ExternalArtifact flux-system/ai-kodi-mcp".into(), &artifact(OLDER));
        let ready = ("True", "ReconciliationSucceeded", "Applied revision");
        let done = kustomization(ARTIFACT, ARTIFACT, MERGED, ready);
        assert_eq!(kustomization_state(&done, &current, &wanted), Rollout::Applied);
        assert_eq!(
            kustomization_state(&done, &behind, &wanted),
            Rollout::Pending("ExternalArtifact flux-system/ai-kodi-mcp is at 1111111, waiting for 4c4a620".into())
        );
        assert_eq!(kustomization_state(&done, &behind, &Wanted::new(MERGED, Some(OLDER))), Rollout::Applied);
        let stale = kustomization("latest@sha256:old", "latest@sha256:old", OLDER, ready);
        assert_eq!(kustomization_state(&stale, &current, &wanted), Rollout::Pending("Kustomization flux-system/kodi-mcp has not reconciled 4c4a620 yet".into()));
        let origin_behind = kustomization(ARTIFACT, ARTIFACT, OLDER, ready);
        assert_eq!(kustomization_state(&origin_behind, &current, &wanted), Rollout::Applied);
        let applying = kustomization(ARTIFACT, "latest@sha256:old", OLDER, ("Unknown", "Progressing", "Reconciliation in progress"));
        assert_eq!(kustomization_state(&applying, &current, &wanted), Rollout::Pending("Kustomization flux-system/kodi-mcp is applying 4c4a620".into()));
        let failed = kustomization(ARTIFACT, "latest@sha256:old", OLDER, ("False", "HealthCheckFailed", "Deployment/ai/kodi-mcp\n  status: 'InProgress'"));
        assert_eq!(
            kustomization_state(&failed, &current, &wanted),
            Rollout::Failed("Kustomization flux-system/kodi-mcp: HealthCheckFailed: Deployment/ai/kodi-mcp status: 'InProgress'".into())
        );
        let waiting = kustomization(ARTIFACT, "latest@sha256:old", OLDER, ("False", "DependencyNotReady", "dependency not ready"));
        assert!(matches!(kustomization_state(&waiting, &current, &wanted), Rollout::Pending(_)));
        let git = json!({"status": {"artifact": {"revision": format!("main@sha1:{MERGED}")}}});
        let git_state = source_state("GitRepository flux-system/flux-system".into(), &git);
        let plain = json!({
            "metadata": {"name": "apps", "namespace": "flux-system"},
            "status": {"lastAttemptedRevision": format!("main@sha1:{MERGED}"), "lastAppliedRevision": format!("main@sha1:{MERGED}"), "conditions": [{"type": "Ready", "status": "True"}]}
        });
        assert_eq!(kustomization_state(&plain, &git_state, &wanted), Rollout::Applied);
        let unknown = SourceState { label: "Bucket flux-system/b".into(), revision: None, sha: None };
        assert_eq!(kustomization_state(&plain, &unknown, &wanted), Rollout::Pending("Bucket flux-system/b reports no Git revision yet".into()));
        let regenerated = json!({"status": {"artifact": {"lastUpdateTime": "2026-12-10T10:00:05Z"}}});
        let fetched = json!({"status": {"artifact": {"lastUpdateTime": "2026-12-10T10:00:00Z"}}});
        assert!(generated_after(&regenerated, &fetched) && !generated_after(&fetched, &regenerated) && !generated_after(&json!({}), &fetched));
    }

    fn helm_release(generation: i64, observed: i64, attempted: &str, ready: (&str, &str, i64)) -> Value {
        json!({
            "kind": "HelmRelease",
            "metadata": {"name": "kodi-mcp", "namespace": "ai", "generation": generation},
            "spec": {"chartRef": {"kind": "OCIRepository", "name": "kodi-mcp"}},
            "status": {
                "observedGeneration": observed,
                "lastAttemptedRevision": attempted,
                "conditions": [{"type": "Ready", "status": ready.0, "reason": ready.1, "message": "Helm upgrade failed: timed out waiting for the condition", "observedGeneration": ready.2}]
            }
        })
    }

    fn oci_source(revision: &str, generation: i64, observed: i64) -> Value {
        json!({
            "kind": "OCIRepository",
            "metadata": {"name": "kodi-mcp", "namespace": "ai", "generation": generation},
            "status": {"observedGeneration": observed, "artifact": {"revision": revision}, "conditions": [{"type": "Ready", "status": "True"}]}
        })
    }

    #[test]
    fn helm_releases_report_their_upgrade() {
        let revision = "5.3.0@sha256:0e13b145656490310ada364d8eb708e5f4f6384c7deb60d3f5f0fa56950ff63a";
        let chart = oci_source(revision, 2, 2);
        let done = helm_release(5, 5, "5.3.0+0e13b1456564", ("True", "UpgradeSucceeded", 5));
        assert_eq!(helm_release_state(&done, Some(&chart)), Rollout::Applied);
        assert_eq!(helm_release_state(&done, None), Rollout::Applied);
        let lagging = helm_release(6, 5, "5.3.0+0e13b1456564", ("True", "UpgradeSucceeded", 5));
        assert_eq!(helm_release_state(&lagging, Some(&chart)), Rollout::Pending("HelmRelease ai/kodi-mcp has not reconciled its latest change yet".into()));
        let failed = helm_release(6, 6, "5.3.0+0e13b1456564", ("False", "UpgradeFailed", 6));
        assert_eq!(
            helm_release_state(&failed, Some(&chart)),
            Rollout::Failed("HelmRelease ai/kodi-mcp: UpgradeFailed: Helm upgrade failed: timed out waiting for the condition".into())
        );
        let old_failure = helm_release(6, 6, "5.3.0+0e13b1456564", ("False", "UpgradeFailed", 5));
        assert!(matches!(helm_release_state(&old_failure, Some(&chart)), Rollout::Pending(_)));
        let new_chart = oci_source("5.4.0@sha256:1111111111111111111111111111111111111111111111111111111111111111", 3, 3);
        assert_eq!(helm_release_state(&done, Some(&new_chart)), Rollout::Pending("HelmRelease ai/kodi-mcp has not installed chart 5.4.0 yet".into()));
        assert_eq!(helm_release_state(&done, Some(&oci_source(revision, 3, 2))), Rollout::Pending("OCIRepository ai/kodi-mcp is fetching the chart".into()));
        let progressing = helm_release(5, 5, "5.3.0+0e13b1456564", ("Unknown", "Progressing", 5));
        assert_eq!(helm_release_state(&progressing, Some(&chart)), Rollout::Pending("HelmRelease ai/kodi-mcp is Progressing".into()));
        let mut digest = done.clone();
        digest["status"]["lastAttemptedRevisionDigest"] = json!("sha256:0e13b145656490310ada364d8eb708e5f4f6384c7deb60d3f5f0fa56950ff63a");
        assert!(installed(&digest, revision) && !installed(&digest, "5.3.0@sha256:2222"));
        assert!(installed(&json!({"status": {"lastAttemptedRevision": "1.2.3"}}), "1.2.3"));
        assert_eq!(release_chart_source(&done), Some(("OCIRepository".into(), Key::new("ai", "kodi-mcp"))));
        assert_eq!(release_chart_source(&json!({"status": {"helmChart": "flux-system/kube-system-cilium"}})), Some(("HelmChart".into(), Key::new("flux-system", "kube-system-cilium"))));
    }

    #[test]
    fn owners_come_from_flux_labels() {
        let workload_labels = labels(&[
            ("helm.toolkit.fluxcd.io/name", "kodi-mcp"),
            ("helm.toolkit.fluxcd.io/namespace", "ai"),
            ("kustomize.toolkit.fluxcd.io/name", "apps"),
        ]);
        assert_eq!(owner_key(&workload_labels, HELM_LABELS), Some(Key::new("ai", "kodi-mcp")));
        assert_eq!(owner_key(&workload_labels, KUSTOMIZE_LABELS), None);
        assert_eq!(labels_of(&live_release("ai", "kodi-mcp")).get(KUSTOMIZE_LABELS.0).map(String::as_str), Some("kodi-mcp"));
        let workloads = [workload("Deployment", "ai", "a", None), workload("deployment", "ai", "a", None), workload("Deployment", "ai", "a", Some("x"))];
        assert_eq!(unique(&workloads).len(), 2);
        assert_eq!(source_resource("ExternalArtifact").map(|resource| resource.plural), Some("externalartifacts".into()));
        assert_eq!(source_resource("ArtifactGenerator").map(|resource| resource.api_version), Some("source.extensions.fluxcd.io/v1beta1".into()));
        assert!(source_resource("Unknown").is_none());
    }

    #[test]
    fn helm_workloads_map_to_their_release_by_labels_or_annotations() {
        let flux_labels = labels(&[("helm.toolkit.fluxcd.io/name", "loki"), ("helm.toolkit.fluxcd.io/namespace", "monitoring")]);
        assert_eq!(helm_owner(&flux_labels, &Labels::new(), &[]), Some(Key::new("monitoring", "loki")));
        let annotated = labels(&[(HELM_ANNOTATIONS.0, "operator"), (HELM_ANNOTATIONS.1, "observability")]);
        assert!(helm_annotated(&annotated));
        assert!(!helm_annotated(&labels(&[(HELM_ANNOTATIONS.0, "operator")])));
        let tracked = json!({"metadata": {"name": "operator-release", "namespace": "flux-apps"}, "status": {"history": [{"name": "operator", "namespace": "observability"}]}});
        let renamed = json!({"metadata": {"name": "other", "namespace": "observability"}, "spec": {"releaseName": "operator"}});
        let targeted = json!({"metadata": {"name": "operator", "namespace": "flux-apps"}, "spec": {"targetNamespace": "observability"}});
        let plain = json!({"metadata": {"name": "operator", "namespace": "observability"}});
        assert_eq!(helm_owner(&Labels::new(), &annotated, &[tracked.clone(), plain.clone()]), Some(Key::new("flux-apps", "operator-release")));
        assert_eq!(helm_owner(&Labels::new(), &annotated, &[renamed]), Some(Key::new("observability", "other")));
        assert_eq!(helm_owner(&Labels::new(), &annotated, std::slice::from_ref(&targeted)), None);
        let prefixed = labels(&[(HELM_ANNOTATIONS.0, "observability-operator"), (HELM_ANNOTATIONS.1, "observability")]);
        assert_eq!(helm_owner(&Labels::new(), &prefixed, &[targeted]), Some(Key::new("flux-apps", "operator")));
        assert_eq!(helm_owner(&Labels::new(), &annotated, &[plain]), Some(Key::new("observability", "operator")));
        let stale = json!({"metadata": {"name": "operator", "namespace": "observability"}, "status": {"history": [{"name": "operator", "namespace": "elsewhere"}]}});
        assert_eq!(helm_owner(&Labels::new(), &annotated, &[stale]), None);
        assert_eq!(helm_owner(&Labels::new(), &annotated, &[]), None);
        assert_eq!(helm_owner(&Labels::new(), &Labels::new(), &[tracked]), None);
    }

    #[test]
    fn release_targets_name_their_values_files() {
        let release = kodi();
        let sources = release.source_locations();
        assert_eq!(values_paths(&sources), [(format!("{APP}/helmrelease.yaml").as_str(), "")]);
        assert_eq!(sources[0].owner.as_ref().map(|owner| owner.name.as_str()), Some("kodi-mcp"));
        assert_eq!(release_namespace(&live_release("ai", "kodi-mcp")), "ai");
        assert_eq!(release_namespace(&json!({"metadata": {"namespace": "flux-apps"}, "spec": {"targetNamespace": "media"}})), "media");
    }

    const SOURCE: &str = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata:\n  name: web\nspec:\n  ref:\n    tag: 1.0.0\n  url: oci://registry.example.com/charts/generic\n";

    fn web(spec: &str) -> String {
        format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: web\nspec:\n{spec}")
    }

    #[test]
    fn patches_are_added_only_where_git_shows_the_live_post_renderers() {
        let renderer = json!({"kustomize": {"patches": [{"patch": "a"}]}});
        let git = "  postRenderers:\n    - kustomize:\n        patches:\n          - patch: a\n";
        let cases = [("", json!([]), true), (git, json!([renderer]), true), ("", json!([renderer]), false), (git, json!([]), false)];
        for (spec, live, allowed) in cases {
            let mut object = live_release("apps", "web");
            object["spec"] = json!({"postRenderers": live});
            let found = deployed(&files(&[("release.yaml", &web(spec))]), None, object).expect("the release is in the repository");
            let place = Place { file: "release.yaml".into(), object: Some("HelmRelease/web".into()), root: "spec.postRenderers[+]".into() };
            let expected = if allowed { Patching::Allowed(place) } else { Patching::Refused(REFUSED_PATCHES.into()) };
            assert_eq!(found.patching, expected, "Git: {spec:?}, live: {live}");
            assert_eq!(Value::Array(found.live_renderers), live, "Git: {spec:?}");
        }
    }

    #[test]
    fn an_edited_release_is_read_again_with_its_chart() {
        let reference = "  chartRef:\n    kind: OCIRepository\n    name: web\n";
        let before = files(&[("release.yaml", &web(&format!("{reference}  values:\n    replicas: 1\n")))]);
        let mut unknown = flux_release(&before, None, &live_release("apps", "web")).expect("the release is in the repository");
        assert!(unknown.release.chart.is_none() && unknown.chart_source.is_some());
        let chart = ChartRef { name: "generic".into(), version: "1.0.0".into(), repository: "oci://registry.example.com/charts/generic".into(), source_path: None };
        unknown.release.chart = Some(chart.clone());
        let found = unknown.deployed(None, live_release("apps", "web"));
        let edited = files(&[("release.yaml", &web(&format!("{reference}  values:\n    replicas: 2\n")))]);
        let after = found.read(&edited).expect("the edited release is read");
        assert_eq!((after.merged(), after.chart), (json!({"replicas": 2}), Some(chart)));
        let moved = files(&[("release.yaml", &web("  chartRef:\n    kind: OCIRepository\n    name: other\n"))]);
        assert_eq!(found.read(&moved).expect("the moved release is read").chart, None);
        let bumped = files(&[("release.yaml", &web(reference)), ("source.yaml", &SOURCE.replace("1.0.0", "1.1.0"))]);
        assert_eq!(found.read(&bumped).and_then(|release| release.chart).map(|chart| chart.version).as_deref(), Some("1.1.0"));
        assert!(found.read(&Files::new()).is_none());
    }

    #[tokio::test]
    async fn releases_are_listed_with_the_workloads_of_their_inventory() {
        let mut release = live_release("apps", "web");
        release["status"]["inventory"] = json!({"entries": [
            {"id": "apps_web-worker_apps_StatefulSet", "v": "v1"},
            {"id": "apps_web_apps_Deployment", "v": "v1"},
            {"id": "apps_web_apps_Deployment", "v": "v1"},
            {"id": "apps_web__ServiceAccount", "v": "v1"},
            {"id": "apps_web-backup_batch_CronJob", "v": "v1"},
            {"id": "apps_web_policy_PodDisruptionBudget", "v": "v1"},
            {"id": "broken", "v": "v1"},
            {"id": "apps_web-other_example.com_Deployment", "v": "v1"}
        ]});
        let list = json!({"apiVersion": HELM_RELEASE_API, "kind": "HelmReleaseList", "metadata": {}, "items": [release, live_release("apps", "api")]});
        let path = "/apis/helm.toolkit.fluxcd.io/v2/helmreleases";
        let client = crate::modules::sources::kubescape::tests::storage(vec![(path, axum::http::StatusCode::OK, list)]).await.0;
        let found = Flux.releases(&client).await.expect("the releases are listed");
        let workload = |api_version: &str, kind: &str, name: &str| WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "apps".into(), name: name.into(), container: None };
        let workloads = vec![workload("apps/v1", "Deployment", "web"), workload("apps/v1", "StatefulSet", "web-worker"), workload("batch/v1", "CronJob", "web-backup")];
        assert_eq!(found, [(Flux.owner("apps", "web"), workloads), (Flux.owner("apps", "api"), Vec::new())]);
        let client = crate::modules::sources::kubescape::tests::storage(Vec::new()).await.0;
        assert!(Flux.releases(&client).await.expect("a cluster without Helm releases is no error").is_empty());
    }

    #[tokio::test]
    async fn the_source_of_a_kustomization_follows_the_base_branch() {
        let ours = "https://github.com/example/gitops";
        let git = |name: &str, url: &str, reference: Option<Value>| {
            let mut spec = json!({"url": url, "interval": "1h"});
            if let Some(reference) = reference {
                spec["ref"] = reference;
            }
            (format!("/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/gitrepositories/{name}"), json!({"apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "GitRepository", "metadata": {"name": name, "namespace": "flux-system"}, "spec": spec}))
        };
        let artifact = |name: &str, generator: &str| (format!("/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/externalartifacts/{name}"), json!({"spec": {"sourceRef": {"apiVersion": "source.extensions.fluxcd.io/v1beta1", "kind": "ArtifactGenerator", "name": generator, "namespace": "flux-system"}}}));
        let generator = |name: &str, sources: Value| (format!("/apis/source.extensions.fluxcd.io/v1beta1/namespaces/flux-system/artifactgenerators/{name}"), json!({"spec": {"sources": sources}}));
        let objects = vec![
            git("live", ours, Some(json!({"name": "refs/heads/main"}))),
            git("branch", &format!("{ours}.git"), Some(json!({"branch": "main"}))),
            git("mirror", "ssh://git@mirror.example/gitops.git", Some(json!({"branch": "main"}))),
            git("tag", ours, Some(json!({"tag": "v1", "branch": "main"}))),
            git("commit", ours, Some(json!({"commit": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "name": "refs/heads/main"}))),
            git("range", ours, Some(json!({"semver": ">=1.0.0", "branch": "main"}))),
            git("other", ours, Some(json!({"name": "refs/heads/production", "branch": "main"}))),
            git("tags", ours, Some(json!({"name": "refs/tags/v1"}))),
            git("unset", ours, None),
            git("empty", ours, Some(json!({"branch": ""}))),
            git("vendor", "https://git.example/vendor.git", Some(json!({"tag": "v2"}))),
            artifact("apps-web", "apps"),
            artifact("pinned-web", "pinned"),
            artifact("mixed-web", "mixed"),
            artifact("foreign-web", "foreign"),
            artifact("vendored-web", "vendored"),
            generator("apps", json!([{"alias": "repo", "kind": "GitRepository", "name": "live"}])),
            generator("pinned", json!([{"alias": "repo", "kind": "GitRepository", "name": "tag"}])),
            generator("mixed", json!([{"alias": "charts", "kind": "GitRepository", "name": "mirror"}, {"alias": "repo", "kind": "GitRepository", "name": "range"}])),
            generator("foreign", json!([{"alias": "repo", "kind": "GitRepository", "name": "mirror"}, {"alias": "vendor", "kind": "GitRepository", "name": "vendor"}])),
            generator("vendored", json!([{"alias": "vendor", "kind": "GitRepository", "name": "vendor"}])),
        ];
        let client = crate::modules::sources::kubescape::tests::storage(objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).collect()).await.0;
        let kustomization = |kind: &str, name: &str| json!({"apiVersion": KUSTOMIZATION_API, "kind": "Kustomization", "metadata": {"name": "web", "namespace": "flux-system"}, "spec": {"path": "./apps/web", "sourceRef": {"kind": kind, "name": name}}});
        let repository = |branch: &str| RepositorySpec { owner: "example".into(), name: "gitops".into(), base_branch: branch.into(), ..RepositorySpec::default() };
        let refused = |name: &str, followed: &str| Some(format!("is applied from GitRepository flux-system/{name}, which follows {followed} and not the branch main"));
        let cases = [
            ("main", "GitRepository", "live", None),
            ("main", "GitRepository", "branch", None),
            ("main", "GitRepository", "mirror", None),
            ("main", "GitRepository", "tag", refused("tag", "the tag v1")),
            ("main", "GitRepository", "commit", refused("commit", "the commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904")),
            ("main", "GitRepository", "range", refused("range", "the tags in the range >=1.0.0")),
            ("main", "GitRepository", "other", refused("other", "the reference refs/heads/production")),
            ("main", "GitRepository", "tags", refused("tags", "the reference refs/tags/v1")),
            ("main", "GitRepository", "unset", refused("unset", "the branch master, as it names no reference,")),
            ("main", "GitRepository", "empty", refused("empty", "the branch master, as it names no reference,")),
            ("master", "GitRepository", "unset", None),
            ("", "GitRepository", "tag", None),
            ("main", "GitRepository", "missing", None),
            ("main", "ExternalArtifact", "apps-web", None),
            ("main", "ExternalArtifact", "pinned-web", refused("tag", "the tag v1")),
            ("main", "ExternalArtifact", "mixed-web", refused("range", "the tags in the range >=1.0.0")),
            ("main", "ExternalArtifact", "foreign-web", None),
            ("main", "ExternalArtifact", "vendored-web", refused("vendor", "the tag v2")),
            ("main", "ExternalArtifact", "missing", None),
            ("main", "OCIRepository", "web", None),
            ("main", "Bucket", "web", None),
        ];
        for (branch, kind, name, expected) in cases {
            let found = delivered(&client, &kustomization(kind, name), &repository(branch)).await.expect("the sources are read");
            assert_eq!(found, expected, "{branch} {kind} {name}");
        }
        let release = live_release("apps", "web");
        let served = vec![
            ("/apis/helm.toolkit.fluxcd.io/v2/namespaces/apps/helmreleases/web", axum::http::StatusCode::OK, release),
            ("/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/web", axum::http::StatusCode::OK, kustomization("ExternalArtifact", "pinned-web")),
        ];
        let client = crate::modules::sources::kubescape::tests::storage(objects.iter().map(|(path, body)| (path.as_str(), axum::http::StatusCode::OK, body.clone())).chain(served).collect()).await.0;
        let files = Files::from([("apps/web/helmrelease.yaml".to_string(), "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: web\nspec:\n  values:\n    replicas: 1\n".to_string())]);
        let error = Flux.release(Some(&client), &repository("main"), &files, &Flux.owner("apps", "web")).await.err().expect("a release that a pinned source delivers is refused");
        assert_eq!(unreadable(&error).map(|reason| reason.0.as_str()), Some("HelmRelease web is applied from GitRepository flux-system/tag, which follows the tag v1 and not the branch main"));
        let found = Flux.release(Some(&client), &repository(""), &files, &Flux.owner("apps", "web")).await.expect("without a base branch nothing is compared");
        assert!(found.is_some());
    }
}
