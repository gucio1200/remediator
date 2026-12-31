use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::Value;
use tracing::warn;

use super::api::{HELM_RELEASE, HELM_RELEASE_API, PLATFORM, helm_releases};
use super::chart::{ChartSource, chart_from, chart_source, live_chart_with};
use super::delivery::directory;
use super::owner::{KUSTOMIZE_LABELS, owner_key, release_name};
use super::values::{parent, values_from};
use crate::api::{Location, ObjectRef, RepositorySpec, WorkloadRef};
use crate::base::Cluster;
use crate::modules::platforms::release::{Defaults, Deployed, Patching, Place, Release, Source, Unreadable, find_document, known_workload, text, unreadable};
use crate::modules::platforms::shared::{Key, fetch_with, labels_of};
use crate::tools::image::ImageRef;
use crate::tools::repo::{Files, Snapshot};
use crate::tools::yaml;

pub const VALUES: &str = "spec.values";
const POST_RENDERERS: &str = "spec.postRenderers[+]";
pub const REFUSED_PATCHES: &str = "the live HelmRelease has post-renderers that its Git file does not have, so a new post-renderer could replace them";

pub struct FluxRelease {
    pub release: Release,
    pub chart_source: Option<ChartSource>,
}

pub async fn resolve(client: &kube::Client, repository: &RepositorySpec, files: &Files, key: &Key) -> Result<Option<Deployed>> {
    let Some(live) = fetch_with(client, &helm_releases(), key).await? else {
        return Ok(None);
    };
    let directory = match owner_key(&labels_of(&live), KUSTOMIZE_LABELS) {
        Some(kustomization) => directory(client, repository, &kustomization).await?.map_err(|reason| Unreadable(format!("{HELM_RELEASE} {} {reason}", key.name)))?,
        None => None,
    };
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

pub async fn helm_locations(cluster: &Cluster, repository: &RepositorySpec, snapshot: &Snapshot, key: &Key, image: Option<&ImageRef>, defaults: &mut Defaults) -> Result<Vec<Location>> {
    let found = match resolve(&cluster.client, repository, &snapshot.files, key).await {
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

pub fn flux_release(files: &Files, directory: Option<&str>, live: &Value) -> Option<FluxRelease> {
    let name = text(live, "/metadata/name")?;
    let namespace = text(live, "/metadata/namespace").unwrap_or_default();
    let (path, document) = find_document(files, directory, HELM_RELEASE, name, Some(namespace))?;
    let explicit = text(live, "/status/history/0/name").or_else(|| text(&document, "/spec/releaseName"));
    let release_name = release_name(explicit, text(&document, "/spec/targetNamespace"), name);
    let chart_source = chart_source(&document, &path, namespace);
    let chart = chart_source.as_ref().and_then(|source| {
        let (source_path, source_document) = find_document(files, Some(parent(&path)), &source.kind, &source.key.name, Some(&source.key.namespace))?;
        chart_from(source, &source_document, Some(source_path))
    });
    let mut sources = values_from(files, &path, &document);
    let overrides = values_place(&path, name);
    let own = Some(overrides.clone());
    if let Some(values) = document.pointer("/spec/values").filter(|values| values.is_object()) {
        sources.push(Source { place: overrides.clone(), values: values.clone() });
    }
    let owner = Key::new(namespace, name).reference(HELM_RELEASE_API, HELM_RELEASE);
    let release = Release { platform: PLATFORM, owner, name: release_name, namespace: release_namespace(live), chart, sources, overrides, own, skip_schema: false, renderers: renderers(&document) };
    Some(FluxRelease { release, chart_source })
}

impl FluxRelease {
    pub fn deployed(self, directory: Option<String>, live: Value) -> Deployed {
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

pub fn inventory(release: &Value) -> Vec<WorkloadRef> {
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

fn renderers(release: &Value) -> Vec<Value> {
    release.pointer("/spec/postRenderers").and_then(Value::as_array).cloned().unwrap_or_default()
}

pub fn release_namespace(live: &Value) -> String {
    ["/status/history/0/namespace", "/spec/targetNamespace", "/metadata/namespace"]
        .iter()
        .find_map(|pointer| text(live, pointer).filter(|namespace| !namespace.is_empty()))
        .unwrap_or("default")
        .to_string()
}

pub fn values_place(file: &str, name: &str) -> Place {
    Place { file: file.into(), object: Some(format!("{HELM_RELEASE}/{name}")), root: VALUES.into() }
}

pub fn helm_release_of(location: &Location) -> Option<&ObjectRef> {
    location.owner.as_ref().filter(|owner| owner.kind == HELM_RELEASE)
}

pub fn intact_documents(files: &Files, path: &str) -> Vec<Value> {
    files.get(path).and_then(|text| yaml::intact(text)).unwrap_or_default()
}
