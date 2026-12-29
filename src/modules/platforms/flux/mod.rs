mod api;
mod chart;
mod conditions;
mod delivery;
mod helm_release;
mod owner;
mod rollout;
mod source;
mod values;

use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use tracing::warn;

use super::release::{Defaults, Deployed, Place, RenderInputs, extend_unique, is_a, text};
use super::shared::{Key, Wanted, annotations_of, combine, fetch, labels_of, live_workload, manifest_locations, target_image, unique};
use super::{Platform, PlatformKind, Rollout};
use crate::api::{Location, ObjectRef, RepositorySpec, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::checkout::Checkout;
use crate::tools::repo::{Files, Snapshot};

use api::{HELM_RELEASE, HELM_RELEASE_API, KUSTOMIZATION_API, PLATFORM, helm_releases, kustomizations, list_helm_releases, scalar};
use chart::pinned_version;
use conditions::failure;
use delivery::{Directories, directory};
use helm_release::{VALUES, declared, flux_release, helm_locations, helm_release_of, intact_documents, inventory, resolve, values_place};
use owner::{HELM_LABELS, KUSTOMIZE_LABELS, Releases, owner_key, owners, release_name};
use rollout::{helm_release_rollout, kustomization_rollout, up_to_date};
use source::kustomization_source;
use values::reads_config_maps;

pub use helm_release::deployed;

const APPLYING: [&str; 2] = [": Kustomization ", " is applying "];

pub struct Flux;

#[async_trait]
impl Platform for Flux {
    fn kind(&self) -> PlatformKind {
        PlatformKind::Flux
    }

    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, cluster: &Cluster) -> bool {
        kube::discovery::group(&cluster.client, "kustomize.toolkit.fluxcd.io").await.is_ok()
    }

    fn owner(&self, namespace: &str, name: &str) -> ObjectRef {
        Key::new(namespace, name).reference(HELM_RELEASE_API, HELM_RELEASE)
    }

    fn owns(&self, object: &Value) -> bool {
        let labels = labels_of(object);
        [HELM_LABELS, KUSTOMIZE_LABELS].iter().any(|(name, _)| labels.contains_key(*name))
    }

    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        key.strip_prefix(VALUES)?.strip_prefix('.')
    }

    fn version_place(&self, files: &Files, location: &Location) -> Option<Place> {
        let chart = location.chart.as_ref()?;
        let file = chart.source_path.as_ref()?;
        let (object, key) = intact_documents(files, file).iter().find_map(|document| pinned_version(document, chart))?;
        Some(Place { file: file.clone(), object: Some(object), root: key.into() })
    }

    fn render_inputs(&self, files: &Files, location: &Location) -> Option<RenderInputs> {
        let owner = helm_release_of(location)?;
        let documents = intact_documents(files, &location.path);
        let document = documents.iter().find(|document| text(document, "/kind") == Some(HELM_RELEASE) && scalar(document, "/metadata/name").as_ref() == Some(&owner.name))?;
        let target = scalar(document, "/spec/targetNamespace");
        let name = release_name(scalar(document, "/spec/releaseName").as_deref(), target.as_deref(), &owner.name);
        let namespace = target.or_else(|| scalar(document, "/metadata/namespace")).or_else(|| owner.namespace.clone()).unwrap_or_else(|| "default".into());
        let values = match document.pointer("/spec/values") {
            None | Some(Value::Null) => "{}\n".to_string(),
            Some(values) => serde_saphyr::to_string(values).ok()?,
        };
        Some(RenderInputs { name, namespace, values })
    }

    fn override_place(&self, _files: &Files, location: &Location) -> Option<Place> {
        helm_release_of(location).map(|owner| values_place(&location.path, &owner.name))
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
        let mut directories = Directories::default();
        let mut found = Vec::new();
        for live in list_helm_releases(client).await?.iter().filter(|release| reads_config_maps(release)) {
            let (Some(namespace), Some(name)) = (text(live, "/metadata/namespace"), text(live, "/metadata/name")) else {
                continue;
            };
            let Some(directory) = directories.of(client, repository, live).await? else {
                continue;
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

    async fn locate(&self, cluster: &Cluster, repository: &RepositorySpec, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        if let Some(owner) = &target.release {
            let found = self.release(Some(&cluster.client), &RepositorySpec::default(), &snapshot.files, owner).await?;
            return Ok(found.map(|found| found.release.source_locations()).unwrap_or_default());
        }
        let image = target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        let mut releases = Releases::default();
        for workload in unique(workloads) {
            let Some(live) = live_workload(cluster, workload).await? else {
                continue;
            };
            let (labels, annotations) = (labels_of(&live), annotations_of(&live));
            let release = releases.owner(&cluster.client, &labels, &annotations).await?;
            let kustomization = owner_key(&labels, KUSTOMIZE_LABELS).filter(|_| release.is_none());
            let found = match (release, kustomization) {
                (Some(release), _) => helm_locations(cluster, repository, snapshot, &release, image.as_ref(), &mut defaults).await?,
                (None, Some(kustomization)) => match directory(&cluster.client, repository, &kustomization).await? {
                    Ok(directory) => {
                        let owner = kustomization.reference(KUSTOMIZATION_API, "Kustomization");
                        manifest_locations(PLATFORM, &owner, &snapshot.files, directory.as_deref(), workload, &live, image.as_ref())
                    }
                    Err(reason) => {
                        warn!(kustomization = %kustomization.name, namespace = %kustomization.namespace, reason = %reason, "a change on the base branch would not reach the workload");
                        continue;
                    }
                },
                (None, None) => continue,
            };
            extend_unique(&mut locations, found);
        }
        Ok(locations)
    }

    async fn rollout(&self, cluster: &Cluster, checkout: &Checkout, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let owners = owners(cluster, workloads).await?;
        if owners.kustomizations.is_empty() && owners.releases.is_empty() {
            return Ok(Rollout::Applied);
        }
        let mut wanted = Wanted::fetch(cluster, checkout, merged_sha).await;
        let mut applied = Vec::new();
        for key in &owners.kustomizations {
            applied.push(kustomization_rollout(cluster, key, &mut wanted).await?);
        }
        let applied = combine(applied);
        if applied != Rollout::Applied {
            return Ok(applied);
        }
        let mut upgraded = Vec::new();
        for key in &owners.releases {
            upgraded.push(helm_release_rollout(cluster, key).await?);
        }
        Ok(combine(upgraded))
    }

    fn still_applying(&self, message: &str) -> bool {
        APPLYING.iter().all(|part| message.contains(part))
    }

    async fn health(&self, cluster: &Cluster, workloads: &[WorkloadRef]) -> Result<Vec<String>> {
        let owners = owners(cluster, workloads).await?;
        let mut failing = Vec::new();
        for (kind, resource, keys) in [("Kustomization", kustomizations(), &owners.kustomizations), (HELM_RELEASE, helm_releases(), &owners.releases)] {
            for key in keys {
                if let Some(object) = fetch(cluster, &resource, key).await?
                    && let Some(failure) = failure(&object)
                {
                    failing.push(format!("{kind} {}/{}: {failure}", key.namespace, key.name));
                }
            }
        }
        Ok(failing)
    }

    async fn in_sync(&self, cluster: &Cluster, workloads: &[WorkloadRef]) -> Result<bool> {
        let owners = owners(cluster, workloads).await?;
        for key in &owners.kustomizations {
            let Some(kustomization) = fetch(cluster, &kustomizations(), key).await? else {
                return Ok(false);
            };
            if !up_to_date(&kustomization, &kustomization_source(cluster, &kustomization).await?) {
                return Ok(false);
            }
        }
        for key in &owners.releases {
            if helm_release_rollout(cluster, key).await? != Rollout::Applied {
                return Ok(false);
            }
        }
        Ok(!owners.kustomizations.is_empty() || !owners.releases.is_empty())
    }
}

#[cfg(test)]
mod tests;
