use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::Value;

use super::api::{helm_releases, list_helm_releases};
use crate::api::WorkloadRef;
use crate::base::Cluster;
use crate::modules::platforms::release::text;
use crate::modules::platforms::shared::{Key, Labels, annotations_of, fetch, labels_of, live_workload, unique};

pub const KUSTOMIZE_LABELS: (&str, &str) = ("kustomize.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/namespace");
pub const HELM_LABELS: (&str, &str) = ("helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace");
pub const HELM_ANNOTATIONS: (&str, &str) = ("meta.helm.sh/release-name", "meta.helm.sh/release-namespace");

#[derive(Debug, Default)]
pub struct Owners {
    pub kustomizations: BTreeSet<Key>,
    pub releases: BTreeSet<Key>,
}

pub async fn owners(cluster: &Cluster, workloads: &[WorkloadRef]) -> Result<Owners> {
    let mut owners = Owners::default();
    let mut releases = Releases::default();
    for workload in unique(workloads) {
        let Some(live) = live_workload(cluster, workload).await? else {
            continue;
        };
        let (labels, annotations) = (labels_of(&live), annotations_of(&live));
        if let Some(release) = releases.owner(&cluster.client, &labels, &annotations).await? {
            if !owners.releases.contains(&release)
                && let Some(live) = fetch(cluster, &helm_releases(), &release).await?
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

#[derive(Default)]
pub struct Releases {
    pub listed: Option<Vec<Value>>,
}

impl Releases {
    pub async fn owner(&mut self, client: &kube::Client, labels: &Labels, annotations: &Labels) -> Result<Option<Key>> {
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

pub fn helm_owner(labels: &Labels, annotations: &Labels, releases: &[Value]) -> Option<Key> {
    if let Some(key) = owner_key(labels, HELM_LABELS) {
        return Some(key);
    }
    let (name, namespace) = (annotations.get(HELM_ANNOTATIONS.0)?, annotations.get(HELM_ANNOTATIONS.1)?);
    let release = releases.iter().find(|release| released_as(release, name, namespace))?;
    Some(Key::new(text(release, "/metadata/namespace")?, text(release, "/metadata/name")?))
}

pub fn owner_key(labels: &Labels, (name, namespace): (&str, &str)) -> Option<Key> {
    Some(Key::new(labels.get(namespace)?, labels.get(name)?))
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
    release_name(text(release, "/spec/releaseName"), target, own) == name && target.or_else(|| text(release, "/metadata/namespace")) == Some(namespace)
}

pub fn release_name(explicit: Option<&str>, target: Option<&str>, own: &str) -> String {
    match (explicit, target) {
        (Some(explicit), _) => explicit.to_string(),
        (None, Some(target)) => format!("{target}-{own}"),
        (None, None) => own.to_string(),
    }
}
