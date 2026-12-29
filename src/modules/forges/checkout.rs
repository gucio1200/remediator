use std::sync::Arc;

use anyhow::Context as _;
use k8s_openapi::api::core::v1::Secret;
use tokio::sync::Mutex;

use super::{Forge, build};
use crate::api::RemediationPolicy;
use crate::base::Cluster;
use crate::tools::repo::Snapshot;

#[derive(Default)]
pub struct Checkout {
    forge: Mutex<Option<(String, Arc<dyn Forge>)>>,
    snapshot: Mutex<Option<(String, Arc<Snapshot>)>>,
}

impl Checkout {
    pub async fn forge(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
        Ok(self.keyed(cluster, policy).await?.1)
    }

    async fn keyed(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<(String, Arc<dyn Forge>)> {
        let secret = &policy.spec.repository.credentials_secret;
        let version = if secret.is_empty() {
            String::new()
        } else {
            let meta = cluster.api::<Secret>().get_metadata(secret).await.with_context(|| format!("secret {secret} is not readable"))?;
            meta.metadata.resource_version.unwrap_or_default()
        };
        let key = format!("{}/{}/{version}", policy.metadata.uid.clone().unwrap_or_default(), policy.metadata.generation.unwrap_or_default());
        let mut cache = self.forge.lock().await;
        if let Some((cached, forge)) = cache.as_ref()
            && *cached == key
        {
            return Ok((key, forge.clone()));
        }
        let forge = build(cluster, policy).await?;
        *cache = Some((key.clone(), forge.clone()));
        Ok((key, forge))
    }

    pub async fn snapshot(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Arc<Snapshot>> {
        let (key, forge) = self.keyed(cluster, policy).await?;
        let sha = forge.head().await?;
        let key = format!("{key}@{sha}");
        let mut cache = self.snapshot.lock().await;
        if let Some((cached, snapshot)) = cache.as_ref()
            && *cached == key
        {
            return Ok(snapshot.clone());
        }
        let files = forge.snapshot(&sha).await?;
        let snapshot = Arc::new(Snapshot { sha, files });
        *cache = Some((key, snapshot.clone()));
        Ok(snapshot)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub async fn with_forge(checkout: &Checkout, policy: &RemediationPolicy, forge: Arc<dyn Forge>) {
        assert!(policy.spec.repository.credentials_secret.is_empty(), "a test forge stands in only for a policy without credentials");
        let key = format!("{}/{}/", policy.metadata.uid.clone().unwrap_or_default(), policy.metadata.generation.unwrap_or_default());
        *checkout.forge.lock().await = Some((key, forge));
    }
}
