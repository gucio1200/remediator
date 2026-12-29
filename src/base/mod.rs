pub mod hosts;
pub mod log;
pub mod metrics;
pub mod retry;
pub mod settings;

use std::sync::Arc;

use anyhow::{Context as _, anyhow};
use chrono::{DateTime, SecondsFormat, Utc};
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::{Client, Resource};
use secrecy::SecretString;
use secrecy::zeroize::Zeroize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tracing::warn;

use crate::api::{LABEL_REMEDIATION, MANAGER, Remediation, RemediationPolicy};
use crate::tools::sanitize::Hosts;

use hosts::KnownHosts;
use metrics::Metrics;
use settings::Settings;

#[derive(Debug)]
pub struct Error(pub anyhow::Error);

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:#}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Error {
        Error(error)
    }
}

pub struct Cluster {
    pub client: Client,
    pub settings: Settings,
    pub recorder: Recorder,
    pub metrics: Arc<Metrics>,
    pub started: DateTime<Utc>,
    pub hosts: KnownHosts,
}

impl Cluster {
    pub fn new(client: Client, settings: Settings, metrics: Arc<Metrics>) -> Cluster {
        let reporter = Reporter { controller: MANAGER.into(), instance: settings.instance.clone() };
        let recorder = Recorder::new(client.clone(), reporter);
        Cluster { client, settings, recorder, metrics, started: Utc::now(), hosts: KnownHosts::default() }
    }

    pub async fn hosts(&self) -> anyhow::Result<Arc<Hosts>> {
        self.hosts.read(&self.client).await
    }

    pub async fn ready_to_publish(&self) -> anyhow::Result<()> {
        self.hosts().await.map(drop)
    }

    pub fn api<K>(&self) -> Api<K>
    where
        K: Resource<Scope = NamespaceResourceScope>,
        <K as Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), &self.settings.namespace)
    }

    pub async fn policy(&self) -> anyhow::Result<RemediationPolicy> {
        self.find_policy().await?.ok_or_else(|| anyhow!("RemediationPolicy {} is missing", self.settings.policy))
    }

    pub async fn find_policy(&self) -> anyhow::Result<Option<RemediationPolicy>> {
        self.api::<RemediationPolicy>()
            .get_opt(&self.settings.policy)
            .await
            .with_context(|| format!("reading RemediationPolicy {}", self.settings.policy))
    }

    pub async fn secret_value(&self, name: &str, key: &str) -> anyhow::Result<SecretString> {
        let secret = self.api::<Secret>().get(name).await.with_context(|| format!("secret {name} is not readable"))?;
        secret_key(secret, name, key)
    }

    pub async fn secret_exists(&self, name: &str) -> anyhow::Result<bool> {
        let found = self.api::<Secret>().get_metadata_opt(name).await.with_context(|| format!("secret {name} is not readable"))?;
        Ok(found.is_some())
    }

    pub async fn apply<K>(&self, object: &K) -> anyhow::Result<K>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + Serialize + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
    {
        let name = object.meta().name.clone().ok_or_else(|| anyhow!("object has no name"))?;
        Ok(self.api::<K>().patch(&name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(object)).await?)
    }

    pub async fn apply_status<K, S>(&self, name: &str, status: &S) -> anyhow::Result<()>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
        S: Serialize,
    {
        let types = Default::default();
        let body = json!({
            "apiVersion": K::api_version(&types),
            "kind": K::kind(&types),
            "metadata": {"name": name},
            "status": status,
        });
        self.api::<K>().patch_status(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
        Ok(())
    }

    pub async fn event<K>(&self, object: &K, warning: bool, reason: &str, note: &str)
    where
        K: Resource<DynamicType = ()>,
    {
        let event = Event {
            action: reason.into(),
            reason: reason.into(),
            note: Some(note.chars().take(1000).collect()),
            type_: if warning { EventType::Warning } else { EventType::Normal },
            secondary: None,
        };
        if let Err(error) = self.recorder.publish(&event, &object.object_ref(&())).await {
            warn!(error = %error, "event was not recorded");
        }
    }

    pub async fn target_of(&self, remediation: &str) -> String {
        match self.api::<Remediation>().get_opt(remediation).await {
            Ok(Some(found)) => found.spec.target.to_string(),
            _ => String::new(),
        }
    }
}

fn secret_key(mut secret: Secret, name: &str, key: &str) -> anyhow::Result<SecretString> {
    let mut data = secret.data.take().unwrap_or_default();
    let value = data.remove(key);
    for other in data.values_mut() {
        other.0.zeroize();
    }
    let mut bytes = value.ok_or_else(|| anyhow!("secret {name} has no key {key}"))?.0;
    match String::from_utf8(std::mem::take(&mut bytes)) {
        Ok(text) => Ok(SecretString::from(text)),
        Err(error) => {
            error.into_bytes().zeroize();
            Err(anyhow!("secret {name} key {key} is not text"))
        }
    }
}

pub fn child_meta<K>(owner: &K, name: &str) -> ObjectMeta
where
    K: Resource<DynamicType = ()>,
{
    ObjectMeta {
        name: Some(name.into()),
        namespace: owner.meta().namespace.clone(),
        labels: Some([(LABEL_REMEDIATION.to_string(), owner.meta().name.clone().unwrap_or_default())].into()),
        owner_references: owner.controller_owner_ref(&()).map(|reference| vec![reference]),
        ..ObjectMeta::default()
    }
}

pub fn current<K: Resource>(object: &K, observed: Option<i64>) -> bool {
    object.meta().generation.is_some() && object.meta().generation == observed
}

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use k8s_openapi::ByteString;
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn secret_values_come_from_one_key() {
        let data = BTreeMap::from([("token".to_string(), ByteString(b"value".to_vec())), ("other".to_string(), ByteString(b"x".to_vec()))]);
        let secret = Secret { data: Some(data), ..Secret::default() };
        assert_eq!(secret_key(secret.clone(), "github", "token").unwrap().expose_secret(), "value");
        assert_eq!(secret_key(secret, "github", "missing").unwrap_err().to_string(), "secret github has no key missing");
        let binary = Secret { data: Some(BTreeMap::from([("token".to_string(), ByteString(vec![0xff, 0xfe]))])), ..Secret::default() };
        assert_eq!(secret_key(binary, "github", "token").unwrap_err().to_string(), "secret github key token is not text");
    }
}
