mod discord;

use async_trait::async_trait;
use secrecy::SecretString;
use tracing::warn;

use crate::api::{NotificationSpec, NotificationType, RemediationPolicy};
use crate::base::Cluster;

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub title: String,
    pub lines: Vec<String>,
    pub url: Option<String>,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn send(&self, message: &Message) -> anyhow::Result<()>;
}

fn build(spec: &NotificationSpec, secret: SecretString) -> Box<dyn Notifier> {
    match spec.kind {
        NotificationType::Discord => Box::new(discord::Discord::new(secret)),
    }
}

pub async fn notify(cluster: &Cluster, policy: &RemediationPolicy, message: &Message) {
    for spec in &policy.spec.notifications {
        let result = async {
            let secret = cluster.secret_value(&spec.secret.name, &spec.secret.key).await?;
            build(spec, secret).send(message).await
        }
        .await;
        if let Err(error) = result {
            warn!(error = %format!("{error:#}"), "notification was not delivered");
        }
    }
}
