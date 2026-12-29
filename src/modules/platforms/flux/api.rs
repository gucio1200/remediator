use anyhow::{Context as _, Result};
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind};
use serde_json::Value;

pub const PLATFORM: &str = "flux";
pub const HELM_RELEASE_API: &str = "helm.toolkit.fluxcd.io/v2";
pub const HELM_RELEASE: &str = "HelmRelease";
pub const KUSTOMIZATION_API: &str = "kustomize.toolkit.fluxcd.io/v1";

pub async fn list_helm_releases(client: &kube::Client) -> Result<Vec<Value>> {
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &helm_releases());
    let listed = match api.list(&kube::api::ListParams::default()).await {
        Ok(list) => list.items,
        Err(kube::Error::Api(status)) if status.is_not_found() => Vec::new(),
        Err(error) => return Err(error).context("could not list HelmReleases"),
    };
    listed.into_iter().map(|object| serde_json::to_value(object).context("could not read a HelmRelease")).collect()
}

pub fn helm_releases() -> ApiResource {
    resource("helm.toolkit.fluxcd.io", "v2", HELM_RELEASE, "helmreleases")
}

pub fn kustomizations() -> ApiResource {
    resource("kustomize.toolkit.fluxcd.io", "v1", "Kustomization", "kustomizations")
}

pub fn source_resource(kind: &str) -> Option<ApiResource> {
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

pub fn resource(group: &str, version: &str, kind: &str, plural: &str) -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), plural)
}

pub fn scalar(value: &Value, pointer: &str) -> Option<String> {
    match value.pointer(pointer)? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}
