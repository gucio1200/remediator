mod argocd;
pub mod flux;
pub mod release;
mod shared;

use async_trait::async_trait;
use serde_json::Value;

pub use release::{Deployed, Patching, Place, Release, RenderInputs};

use crate::api::{Location, ObjectRef, Platform as PlatformKind, RemediationPolicy, RepositorySpec, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::checkout::Checkout;
use crate::tools::repo::{Files, Snapshot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rollout {
    Pending(String),
    Applied,
    Failed(String),
}

#[async_trait]
pub trait Platform: Send + Sync {
    fn kind(&self) -> PlatformKind;
    fn name(&self) -> &'static str;
    async fn detect(&self, cluster: &Cluster) -> bool;
    fn owner(&self, namespace: &str, name: &str) -> ObjectRef;
    fn owns(&self, object: &Value) -> bool;
    fn values_key<'k>(&self, key: &'k str) -> Option<&'k str>;
    async fn releases(&self, client: &kube::Client) -> anyhow::Result<Vec<(ObjectRef, Vec<WorkloadRef>)>>;
    async fn release(&self, client: Option<&kube::Client>, repository: &RepositorySpec, files: &Files, owner: &ObjectRef) -> anyhow::Result<Option<Deployed>>;
    async fn locate(&self, cluster: &Cluster, repository: &RepositorySpec, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> anyhow::Result<Vec<Location>>;
    async fn rollout(&self, cluster: &Cluster, checkout: &Checkout, merged_sha: &str, workloads: &[WorkloadRef]) -> anyhow::Result<Rollout>;
    fn version_place(&self, _files: &Files, _location: &Location) -> Option<Place> {
        None
    }
    fn render_inputs(&self, _files: &Files, _location: &Location) -> Option<RenderInputs> {
        None
    }
    fn override_place(&self, _files: &Files, _location: &Location) -> Option<Place> {
        None
    }
    fn still_applying(&self, _message: &str) -> bool {
        false
    }
    async fn health(&self, _ctx: &Cluster, _workloads: &[WorkloadRef]) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn in_sync(&self, _ctx: &Cluster, _workloads: &[WorkloadRef]) -> anyhow::Result<bool> {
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
    let wanted = policy.spec.platform;
    all().into_iter().filter(|platform| wanted == PlatformKind::Auto || platform.kind() == wanted).collect()
}

pub fn of(location: &Location) -> Option<Box<dyn Platform>> {
    all().into_iter().find(|platform| platform.name() == location.platform)
}

fn owned_elsewhere(platform: &str, object: &Value) -> bool {
    all().iter().any(|other| other.name() != platform && other.owns(object))
}

pub async fn select(cluster: &Cluster, policy: &RemediationPolicy) -> Vec<Box<dyn Platform>> {
    let mut selected = Vec::new();
    for platform in configured(policy) {
        if policy.spec.platform != PlatformKind::Auto || platform.detect(cluster).await {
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

pub fn still_applying(message: &str) -> bool {
    all().iter().any(|platform| platform.still_applying(message))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{ChartRef, LocationForm};

    #[test]
    fn a_policy_names_its_platforms() {
        for (platform, expected) in [(PlatformKind::Auto, vec!["flux", "argocd"]), (PlatformKind::Flux, vec!["flux"]), (PlatformKind::ArgoCD, vec!["argocd"])] {
            let mut policy = RemediationPolicy::new("default", Default::default());
            policy.spec.platform = platform;
            assert_eq!(configured(&policy).iter().map(|platform| platform.name()).collect::<Vec<_>>(), expected, "{platform:?}");
        }
    }

    #[test]
    fn a_location_is_read_by_the_platform_that_found_it() {
        let files = Files::from([("web.yaml".to_string(), "kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  chart:\n    spec:\n      chart: generic\n      version: 1.0.0\n".to_string())]);
        let found_by = |platform: &str| Location {
            platform: platform.into(),
            form: LocationForm::ChartDefault,
            path: "web.yaml".into(),
            owner: Some(ObjectRef { kind: "HelmRelease".into(), name: "web".into(), ..ObjectRef::default() }),
            values_path: Some("image".into()),
            chart: Some(ChartRef { name: "generic".into(), version: "1.0.0".into(), source_path: Some("web.yaml".into()), ..ChartRef::default() }),
        };
        for (platform, expected) in [("flux", Some([true; 3])), ("argocd", Some([false; 3])), ("repository", None)] {
            let location = found_by(platform);
            let answers = of(&location).map(|platform| [platform.version_place(&files, &location).is_some(), platform.render_inputs(&files, &location).is_some(), platform.override_place(&files, &location).is_some()]);
            assert_eq!(answers, expected, "{platform}");
        }
    }

    #[test]
    fn objects_belong_to_the_platforms_that_marked_them() {
        let tracked = json!({"argocd.argoproj.io/tracking-id": "web:apps/Deployment:shop/web"});
        let cases = [
            (json!({"labels": {"helm.toolkit.fluxcd.io/name": "web"}}), vec!["flux"]),
            (json!({"labels": {"kustomize.toolkit.fluxcd.io/name": "web"}}), vec!["flux"]),
            (json!({"annotations": tracked}), vec!["argocd"]),
            (json!({"labels": {"helm.toolkit.fluxcd.io/name": "web"}, "annotations": tracked}), vec!["flux", "argocd"]),
            (json!({"labels": {"app.kubernetes.io/instance": "web"}}), Vec::new()),
        ];
        for (metadata, expected) in cases {
            let object = json!({"metadata": metadata});
            let owners: Vec<&str> = all().iter().filter(|platform| platform.owns(&object)).map(|platform| platform.name()).collect();
            assert_eq!(owners, expected, "{object}");
            for platform in ["flux", "argocd"] {
                assert_eq!(owned_elsewhere(platform, &object), expected.iter().any(|owner| *owner != platform), "{platform} {object}");
            }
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
