use anyhow::Context as _;
use futures::{AsyncRead, AsyncReadExt};
use k8s_openapi::api::networking::v1::NetworkPolicySpec;
use kube::api::{Api, ApiResource, DynamicObject, GetParams, GroupVersionKind, ListParams};

use super::generator;
use crate::api::WorkloadRef;
use crate::context::Context;

pub const ORIGIN: &str = "the Kubescape container profiles";
const MAX_PROFILE_BYTES: usize = 5 << 20;

pub async fn observed(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Option<NetworkPolicySpec>> {
    if workload.name.is_empty() || workload.name.len() > 63 {
        return Ok(None);
    }
    let gvk = GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "ContainerProfile");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "containerprofiles");
    let api: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
    let params = ListParams::default().labels(&format!("{}={}", generator::NAME_LABEL, workload.name));
    let listed = match api.list(&params).await {
        Ok(list) => list.items,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("listing the container profiles of {}", workload.name)),
    };
    let mut observed = generator::Observed::default();
    for name in listed.iter().filter(|profile| generator::belongs(workload, profile)).filter_map(|profile| profile.metadata.name.as_deref()) {
        if let Some(profile) = read(ctx, &api, name).await? {
            observed.add(workload, &profile)?;
        }
    }
    Ok(observed.policy())
}

async fn read(ctx: &Context, api: &Api<DynamicObject>, name: &str) -> anyhow::Result<Option<DynamicObject>> {
    let request = kube::core::Request::new(api.resource_url()).get(name, &GetParams::default()).with_context(|| format!("requesting the container profile {name}"))?;
    let body = match ctx.client.request_stream(request).await {
        Ok(body) => body,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading the container profile {name}")),
    };
    let body = capped(body, MAX_PROFILE_BYTES).await.with_context(|| format!("reading the container profile {name}"))?;
    let body = body.ok_or_else(|| generator::TooLarge(format!("the container profile {name} is larger than {} MiB", MAX_PROFILE_BYTES >> 20)))?;
    serde_json::from_slice(&body).map(Some).with_context(|| format!("the container profile {name} is not a Kubernetes object"))
}

async fn capped(body: impl AsyncRead + Unpin, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut read = Vec::new();
    body.take(limit as u64 + 1).read_to_end(&mut read).await?;
    Ok((read.len() <= limit).then_some(read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn profile_bodies_over_the_cap_are_too_large() {
        let profile = br#"{"metadata":{"name":"replicaset-web-7d9c5-app-1a2b"}}"#;
        assert_eq!(capped(&profile[..], profile.len()).await.unwrap().as_deref(), Some(&profile[..]));
        assert_eq!(capped(&profile[..], profile.len() - 1).await.unwrap(), None);
        let oversized = vec![b' '; MAX_PROFILE_BYTES + 1];
        assert_eq!(capped(&oversized[..], MAX_PROFILE_BYTES).await.unwrap(), None);
    }
}
