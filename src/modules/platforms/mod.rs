mod argocd;
pub mod flux;
pub mod release;

use async_trait::async_trait;

pub use release::{Deployed, Patching, Place, Release};

use super::Snapshot;
use crate::api::{Location, ObjectRef, Platform as PlatformKind, RemediationPolicy, RepositorySpec, Target, WorkloadRef};
use crate::context::Context;
use crate::tools::repo::Files;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rollout {
    Pending(String),
    Applied,
    Failed(String),
}

#[async_trait]
pub trait Platform: Send + Sync {
    fn name(&self) -> &'static str;
    async fn detect(&self, ctx: &Context) -> bool;
    fn owner(&self, namespace: &str, name: &str) -> ObjectRef;
    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str>;
    async fn releases(&self, client: &kube::Client) -> anyhow::Result<Vec<(ObjectRef, Vec<WorkloadRef>)>>;
    async fn release(&self, client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> anyhow::Result<Option<Deployed>>;
    async fn locate(&self, ctx: &Context, repository: &RepositorySpec, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> anyhow::Result<Vec<Location>>;
    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> anyhow::Result<Rollout>;
    async fn health(&self, _ctx: &Context, _workloads: &[WorkloadRef]) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn in_sync(&self, _ctx: &Context, _workloads: &[WorkloadRef]) -> anyhow::Result<bool> {
        Ok(false)
    }
    async fn places(&self, _client: &kube::Client, _repository: &RepositorySpec, _files: &Files) -> anyhow::Result<Vec<(ObjectRef, Vec<Place>)>> {
        Ok(Vec::new())
    }
}

pub async fn share(client: &kube::Client, repository: &RepositorySpec, files: &Files, deployed: &mut Deployed) -> anyhow::Result<()> {
    let mine: Vec<Place> = deployed.release.places().into_iter().cloned().collect();
    for platform in all() {
        for (reader, places) in platform.places(client, repository, files).await? {
            if reader == deployed.release.owner {
                continue;
            }
            for place in places.into_iter().filter(|place| mine.contains(place)) {
                let pair = (place, reader.clone());
                if !deployed.readers.contains(&pair) {
                    deployed.readers.push(pair);
                }
            }
        }
    }
    Ok(())
}

pub fn all() -> Vec<Box<dyn Platform>> {
    vec![Box::new(flux::Flux), Box::new(argocd::ArgoCd)]
}

pub fn configured(policy: &RemediationPolicy) -> Vec<Box<dyn Platform>> {
    let wanted = match policy.spec.platform {
        PlatformKind::Flux => Some("flux"),
        PlatformKind::ArgoCD => Some("argocd"),
        PlatformKind::Auto => None,
    };
    all().into_iter().filter(|platform| wanted.is_none_or(|name| platform.name() == name)).collect()
}

pub async fn select(ctx: &Context, policy: &RemediationPolicy) -> Vec<Box<dyn Platform>> {
    let mut selected = Vec::new();
    for platform in configured(policy) {
        if policy.spec.platform != PlatformKind::Auto || platform.detect(ctx).await {
            selected.push(platform);
        }
    }
    selected
}

pub async fn release(client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> anyhow::Result<Option<Deployed>> {
    for platform in all() {
        if let Some(found) = platform.release(client, repository, files, owner).await? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

pub async fn named(client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, namespace: &str, name: &str) -> anyhow::Result<Option<Deployed>> {
    for platform in all() {
        if let Some(found) = platform.release(client, repository, files, &platform.owner(namespace, name)).await? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

pub fn values_key(key: &str) -> &str {
    all().iter().find_map(|platform| platform.values_key(key)).unwrap_or(key)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_policy_names_its_platforms() {
        for (platform, expected) in [(PlatformKind::Auto, vec!["flux", "argocd"]), (PlatformKind::Flux, vec!["flux"]), (PlatformKind::ArgoCD, vec!["argocd"])] {
            let mut policy = RemediationPolicy::new("default", Default::default());
            policy.spec.platform = platform;
            assert_eq!(configured(&policy).iter().map(|platform| platform.name()).collect::<Vec<_>>(), expected, "{platform:?}");
        }
    }

    #[test]
    fn values_keys_are_named_without_the_object_around_them() {
        let cases = [
            ("spec.values.web.image.tag", "web.image.tag"),
            ("spec.source.helm.valuesObject.web.image.tag", "web.image.tag"),
            ("spec.sources[1].helm.valuesObject.web.image.tag", "web.image.tag"),
            ("web.image.tag", "web.image.tag"),
            ("spec.valuesFrom[0].name", "spec.valuesFrom[0].name"),
            ("spec.template.spec.containers[name=app].image", "spec.template.spec.containers[name=app].image"),
            ("web.helm.valuesObject.tag", "web.helm.valuesObject.tag"),
        ];
        for (key, expected) in cases {
            assert_eq!(values_key(key), expected, "{key}");
        }
    }

    #[tokio::test]
    async fn a_release_is_found_by_name_on_every_platform() {
        let repository = RepositorySpec { owner: "example".into(), name: "gitops".into(), ..RepositorySpec::default() };
        let application = json!({"kind": "Application", "metadata": {"name": "api"}, "spec": {"source": {"repoURL": "registry.example.com/charts", "chart": "generic", "helm": {"valuesObject": {"replicas": 1}}}}});
        let files = Files::from([
            ("web.yaml".to_string(), "kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  values:\n    replicas: 1\n".to_string()),
            ("api.yaml".to_string(), application.to_string()),
        ]);
        for (name, expected) in [("web", Some("HelmRelease")), ("api", Some("Application")), ("worker", None)] {
            let found = named(None, &repository, &files, "shop", name).await.unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(found.as_ref().map(|found| found.release.owner.kind.as_str()), expected, "{name}");
            let Some(found) = found else { continue };
            assert_eq!(found.release.merged(), json!({"replicas": 1}), "{name}");
            let again = release(None, &repository, &files, &found.release.owner).await.unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(again.map(|again| again.release.owner), Some(found.release.owner), "{name}");
        }
    }
}
