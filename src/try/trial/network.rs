use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::Utc;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, PostParams, Preconditions};
use tracing::debug;

use crate::api::{LABEL_TRIAL, Trial};
use crate::context::Context;
use crate::tools::process;
use crate::tools::trial::network::{self, Isolation};

const SWEEP_WAIT: Duration = Duration::from_secs(5);
pub const SWEEP_TRIES: usize = 12;

fn policies(ctx: &Context, namespace: &str) -> Api<NetworkPolicy> {
    Api::namespaced(ctx.client.clone(), namespace)
}

fn labelled(trial: &str) -> ListParams {
    ListParams::default().labels(&format!("{LABEL_TRIAL}={trial}"))
}

pub async fn isolation(ctx: &Context, trial: &Trial) -> Result<Isolation> {
    let namespace = &trial.spec.workload.namespace;
    let found = policies(ctx, namespace).list(&ListParams::default()).await.with_context(|| format!("list the network policies of {namespace}"))?;
    Ok(network::isolation(&trial.name_any(), &found.items, Utc::now().timestamp()))
}

pub async fn create(ctx: &Context, trial: &Trial) -> Result<Result<(), String>> {
    let namespace = &trial.spec.workload.namespace;
    match policies(ctx, namespace).create(&PostParams::default(), &network::deny_all(&trial.name_any(), namespace)).await {
        Ok(_) => Ok(Ok(())),
        Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => Ok(Err(process::redact(&response.message))),
        Err(error) => Err(error).context("create the network policy of the trial"),
    }
}

pub async fn remove(ctx: &Context, namespace: &str, trial: &str) -> Result<()> {
    let policies = policies(ctx, namespace);
    for policy in policies.list(&labelled(trial)).await.context("list the network policy of the trial")? {
        match policies.delete(&policy.name_any(), &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_not_found() => {}
            Err(error) => return Err(error).with_context(|| format!("delete the network policy {}", policy.name_any())),
        }
    }
    Ok(())
}

pub async fn sweep(ctx: &Context, tries: usize) -> Result<()> {
    let every = ListParams::default().labels(LABEL_TRIAL);
    for policy in Api::<NetworkPolicy>::all(ctx.client.clone()).list(&every).await.context("list the network policies of the trials")? {
        let name = policy.labels().get(LABEL_TRIAL).cloned().unwrap_or_default();
        let namespace = policy.namespace().unwrap_or_default();
        if ctx.api::<Trial>().get_opt(&name).await.with_context(|| format!("read trial {name}"))?.is_some() {
            continue;
        }
        if !vacated(ctx, &namespace, &name, tries).await? {
            debug!(policy = %policy.name_any(), "the network policy of a trial that is gone stays, because its pods are still there");
            continue;
        }
        let exact = DeleteParams { preconditions: Some(Preconditions { uid: policy.uid(), resource_version: None }), ..DeleteParams::default() };
        match policies(ctx, &namespace).delete(&policy.name_any(), &exact).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_not_found() || response.code == 409 => {}
            Err(error) => return Err(error).with_context(|| format!("delete the network policy {}", policy.name_any())),
        }
    }
    Ok(())
}

async fn vacated(ctx: &Context, namespace: &str, trial: &str, tries: usize) -> Result<bool> {
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), namespace);
    for attempt in 0..tries {
        if attempt > 0 {
            tokio::time::sleep(SWEEP_WAIT).await;
        }
        if pods.list(&labelled(trial)).await.context("list the trial pods")?.items.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}
