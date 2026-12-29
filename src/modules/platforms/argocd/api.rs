use anyhow::{Context as _, Result};
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;

use crate::api::ObjectRef;
use crate::modules::platforms::release::text;
use crate::modules::platforms::shared::Key;

pub(super) const PLATFORM: &str = "argocd";
pub(super) const APPLICATION_API: &str = "argoproj.io/v1alpha1";
pub(super) const APPLICATION: &str = "Application";

pub(super) async fn installed_applications(client: &kube::Client) -> Result<Vec<Value>> {
    match list_applications(client).await {
        Err(error) if matches!(error.downcast_ref::<kube::Error>(), Some(kube::Error::Api(status)) if status.is_not_found()) => Ok(Vec::new()),
        listed => listed,
    }
}

pub(super) async fn list_applications(client: &kube::Client) -> Result<Vec<Value>> {
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &applications_resource());
    let list = api.list(&ListParams::default()).await.context("could not list Argo CD applications")?;
    list.items.into_iter().map(|item| serde_json::to_value(item).context("could not read an Argo CD application")).collect()
}

pub(super) fn applications_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("argoproj.io", "v1alpha1", APPLICATION), "applications")
}

pub(super) fn reference(application: &Value) -> ObjectRef {
    Key::new(text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default()).reference(APPLICATION_API, APPLICATION)
}

pub(super) fn name_of(application: &Value) -> String {
    let ObjectRef { namespace, name, .. } = reference(application);
    format!("{}/{name}", namespace.unwrap_or_default())
}
