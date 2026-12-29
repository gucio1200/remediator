use std::collections::BTreeSet;

use anyhow::{anyhow, bail};
use kube::Resource;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use kube::core::ObjectList;
use serde::de::DeserializeOwned;
use tracing::warn;

use crate::api::ObjectRef;
use crate::base::Cluster;

pub const GROUP: &str = "spdx.softwarecomposition.kubescape.io";
pub const VERSION: &str = "v1beta1";
const FULL_SPEC: &str = "fullSpec";
const PAGE_SIZE: u32 = 100;
const MAX_PAGES: usize = 500;

pub async fn list(cluster: &Cluster, kind: &str, plural: &str, selector: Option<&str>) -> anyhow::Result<Vec<DynamicObject>> {
    let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, kind), plural);
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let mut request = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(selector, token.as_deref()))?;
        *request.uri_mut() = full_spec(&request.uri().to_string()).parse()?;
        let page: ObjectList<DynamicObject> = cluster.client.request(request).await.map_err(|error| storage_error(error, plural))?;
        items.extend(page.items);
        match page.metadata.continue_.filter(|next| !next.is_empty()) {
            None => return Ok(items),
            Some(next) if !seen.insert(next.clone()) => bail!("listing Kubescape {plural}: the storage returned the same page twice"),
            Some(next) => token = Some(next),
        }
    }
    bail!("listing Kubescape {plural}: there are more than {} objects", MAX_PAGES * PAGE_SIZE as usize)
}

pub fn page_params(selector: Option<&str>, token: Option<&str>) -> ListParams {
    let mut params = ListParams::default().limit(PAGE_SIZE);
    if let Some(selector) = selector {
        params = params.labels(selector);
    }
    if let Some(token) = token {
        params = params.continue_token(token);
    }
    params
}

pub fn full_spec(uri: &str) -> String {
    let separator = if uri.contains('?') { '&' } else { '?' };
    format!("{uri}{separator}resourceVersion={FULL_SPEC}")
}

pub fn storage_error(error: kube::Error, plural: &str) -> anyhow::Error {
    match error {
        kube::Error::Api(status) if status.is_not_found() => anyhow!("Kubescape storage is not installed: the {GROUP}/{VERSION} API does not serve {plural}"),
        error => anyhow::Error::new(error).context(format!("listing Kubescape {plural}")),
    }
}

pub fn api(cluster: &Cluster, kind: &str, plural: &str, namespace: &str) -> Api<DynamicObject> {
    Api::namespaced_with(cluster.client.clone(), namespace, &ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, kind), plural))
}

pub fn spec<T: DeserializeOwned>(object: &DynamicObject) -> Option<T> {
    match T::deserialize(object.data.get("spec")?) {
        Ok(spec) => Some(spec),
        Err(error) => {
            warn!(name = object.metadata.name.as_deref().unwrap_or_default(), error = %error, "unreadable Kubescape object skipped");
            None
        }
    }
}

pub fn reference(object: &DynamicObject, kind: &str) -> ObjectRef {
    ObjectRef {
        api_version: format!("{GROUP}/{VERSION}"),
        kind: kind.into(),
        namespace: object.metadata.namespace.clone(),
        name: object.metadata.name.clone().unwrap_or_default(),
    }
}
