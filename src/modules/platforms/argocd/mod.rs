mod api;
mod application;
mod cluster;
mod deployed;
mod deployment;
mod manifest;
mod owner;
mod resources;
mod sources;
mod state;
mod values;

use anyhow::Result;
use async_trait::async_trait;
use kube::api::{Api, DynamicObject, ListParams};
use serde_json::Value;
use tracing::warn;

use super::release::{Defaults, Deployed, Place, extend_unique, is_a};
use super::shared::{Key, Wanted, combine, fetch_with, live_workload, manifest_locations, target_image, unique};
use super::{Platform, PlatformKind, Rollout};
use crate::api::{Location, ObjectRef, RepositorySpec, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::checkout::Checkout;
use crate::tools::repo::{Files, Snapshot};

use api::{APPLICATION, APPLICATION_API, PLATFORM, applications_resource, installed_applications, list_applications, name_of, reference};
use cluster::{Clusters, destination};
use deployed::{deployed, refused};
use deployment::{Deployment, deployments, release_locations};
use manifest::{Manifest, Parent};
use owner::{annotated, application_of, applies, managing, parent_key, parent_of};
use resources::inventory;
use sources::{VALUES, renders_charts};
use values::read_places;

pub struct ArgoCd;

#[async_trait]
impl Platform for ArgoCd {
    fn kind(&self) -> PlatformKind {
        PlatformKind::ArgoCD
    }

    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, cluster: &Cluster) -> bool {
        let served = match kube::discovery::group(&cluster.client, "argoproj.io").await {
            Ok(group) => group.recommended_kind(APPLICATION).is_some(),
            Err(_) => false,
        };
        if !served {
            return false;
        }
        let api: Api<DynamicObject> = Api::all_with(cluster.client.clone(), &applications_resource());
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

    fn owns(&self, object: &Value) -> bool {
        annotated(object).is_some()
    }

    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str> {
        let (source, rest) = key.split_once(VALUES)?;
        rest.strip_prefix('.').filter(|_| source == "spec.source" || source.starts_with("spec.sources["))
    }

    async fn releases(&self, client: &kube::Client) -> Result<Vec<(ObjectRef, Vec<WorkloadRef>)>> {
        let applications = installed_applications(client).await?;
        let mut clusters = Clusters::default();
        let mut found = Vec::new();
        for application in applications.iter().filter(|application| renders_charts(application)) {
            if clusters.here(client, application).await? {
                found.push((reference(application), inventory(application)));
            }
        }
        Ok(found)
    }

    async fn release(&self, client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> Result<Option<Deployed>> {
        if !is_a(owner, APPLICATION_API, APPLICATION) {
            return Ok(None);
        }
        let key = Key::new(owner.namespace.as_deref().unwrap_or_default(), &owner.name);
        let Some(client) = client else {
            return manifest::offline(files, &key).map(|application| deployed(application, None, files, repository)).transpose();
        };
        let Some(application) = fetch_with(client, &applications_resource(), &key).await? else {
            return Ok(None);
        };
        if !Clusters::default().here(client, &application).await? {
            let reason = match destination(&application) {
                "" => "names no destination cluster".to_string(),
                other => format!("deploys to {other}, and nothing shows that this is the same cluster"),
            };
            return Err(refused(&application, &reason).into());
        }
        let parent = match parent_key(&application) {
            Some(key) => fetch_with(client, &applications_resource(), &key).await?.filter(|parent| applies(parent, &application)),
            None => None,
        };
        deployed(application, parent.map(|parent| Parent::of(&parent, repository)), files, repository).map(Some)
    }

    async fn places(&self, client: &kube::Client, repository: &RepositorySpec, files: &Files) -> Result<Vec<(ObjectRef, Vec<Place>)>> {
        let applications = installed_applications(client).await?;
        Ok(applications.iter().map(|application| (reference(application), read_places(application, files, repository))).filter(|(_, places)| !places.is_empty()).collect())
    }

    async fn locate(&self, cluster: &Cluster, repository: &RepositorySpec, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        let applications = match &target.release {
            Some(owner) if !is_a(owner, APPLICATION_API, APPLICATION) => Vec::new(),
            _ => list_applications(&cluster.client).await?,
        };
        if applications.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(owner) = &target.release {
            let found = applications.iter().find(|application| reference(application) == *owner);
            return Ok(found.map(|application| release_locations(application, parent_of(application, &applications, repository).as_ref(), &snapshot.files, repository)).unwrap_or_default());
        }
        let image = target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        for workload in unique(workloads) {
            let Some(live) = live_workload(cluster, workload).await? else {
                continue;
            };
            let Some(application) = application_of(&applications, workload, &live) else {
                continue;
            };
            for deployment in deployments(application, parent_of(application, &applications, repository).as_ref(), &snapshot.files, repository) {
                if let Some(reason) = deployment.elsewhere() {
                    warn!(application = %name_of(application), reason = %reason, "a change on the base branch would not reach the workload");
                    continue;
                }
                let found = match deployment {
                    Deployment::Manifests { owner, directory, .. } => {
                        manifest_locations(PLATFORM, &owner, &snapshot.files, Some(&directory), workload, &live, image.as_ref())
                    }
                    helm => match helm.located() {
                        Some(release) => release.locations(image.as_ref(), &mut defaults).await,
                        None => Vec::new(),
                    },
                };
                extend_unique(&mut locations, found);
            }
        }
        Ok(locations)
    }

    async fn rollout(&self, cluster: &Cluster, checkout: &Checkout, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let applications = list_applications(&cluster.client).await?;
        let (managed, mut states) = managing(cluster, &applications, workloads).await?;
        if managed.is_empty() {
            return Ok(combine(states));
        }
        let mut wanted = Wanted::fetch(cluster, checkout, merged_sha).await;
        for application in managed.iter().copied().filter(|application| state::follows_git(application)) {
            let shas = state::revision_shas(application);
            if !shas.iter().any(|sha| wanted.includes(sha)) {
                for sha in &shas {
                    wanted.learn(sha).await;
                }
            }
            states.push(state::state(application, &wanted));
        }
        let packaged: Vec<&Value> = managed.into_iter().filter(|application| !state::follows_git(application)).collect();
        if !packaged.is_empty() {
            let policy = cluster.policy().await?;
            let base = checkout.snapshot(cluster, &policy).await.inspect_err(|error| warn!(error = %format!("{error:#}"), "the base branch could not be read")).ok();
            let merged = match &base {
                Some(base) if wanted.reached(&base.sha).await => Some(&base.files),
                _ => None,
            };
            states.extend(packaged.into_iter().map(|application| match merged {
                Some(files) => {
                    let parent = parent_of(application, &applications, &policy.spec.repository);
                    state::packaged_state(application, &Manifest::of(application, parent.as_ref(), files))
                }
                None => Rollout::Pending(format!("{APPLICATION} {} follows no Git revision, and the base branch is not known to contain {}", name_of(application), wanted.merged())),
            }));
        }
        Ok(combine(states))
    }

    async fn health(&self, cluster: &Cluster, workloads: &[WorkloadRef]) -> Result<Vec<String>> {
        let applications = list_applications(&cluster.client).await?;
        let (managed, _) = managing(cluster, &applications, workloads).await?;
        Ok(managed.into_iter().filter_map(state::failure).collect())
    }
}

#[cfg(test)]
mod tests;
