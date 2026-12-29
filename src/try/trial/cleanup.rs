use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use chrono::Utc;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams};
use serde_json::json;
use tracing::warn;

use super::{FINALIZER, network};
use crate::api::{LABEL_TRIAL, Trial};
use crate::context::Context;

const CLEANUP_SECONDS: i64 = 600;

pub fn stuck(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.as_ref().is_some_and(|since| Utc::now().timestamp() - since.0.as_second() >= CLEANUP_SECONDS)
}

pub async fn remove_pods(ctx: &Context, trial: &Trial) -> Result<Vec<Pod>> {
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &trial.spec.workload.namespace);
    let selector = format!("{LABEL_TRIAL}={}", trial.name_any());
    let found = pods.list(&ListParams::default().labels(&selector)).await.context("list the trial pods")?;
    for pod in found.items.iter().filter(|pod| pod.metadata.deletion_timestamp.is_none()) {
        match pods.delete(&pod.name_any(), &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_not_found() => {}
            Err(error) => return Err(error).with_context(|| format!("delete pod {}", pod.name_any())),
        }
    }
    Ok(found.items)
}

pub async fn cleaned(ctx: &Context, trial: &Trial) -> Result<bool> {
    let left = remove_pods(ctx, trial).await?;
    if !ctx.settings.trial_policies {
        return Ok(true);
    }
    if !left.is_empty() {
        return Ok(left.iter().all(stuck));
    }
    network::remove(ctx, &trial.spec.workload.namespace, &trial.name_any()).await?;
    Ok(true)
}

pub async fn release(ctx: &Context, trial: &Trial) -> Result<()> {
    if !trial.finalizers().iter().any(|finalizer| finalizer == FINALIZER) {
        return Ok(());
    }
    let kept: Vec<&String> = trial.finalizers().iter().filter(|finalizer| *finalizer != FINALIZER).collect();
    let patch = json!({"metadata": {"finalizers": kept, "resourceVersion": trial.resource_version()}});
    ctx.api::<Trial>().patch(&trial.name_any(), &PatchParams::default(), &Patch::Merge(&patch)).await.context("remove the trial finalizer")?;
    Ok(())
}

pub async fn sweep(ctx: &Context) {
    let pods = Api::<Pod>::all(ctx.client.clone());
    let found = match pods.list(&ListParams::default().labels(LABEL_TRIAL)).await {
        Ok(found) => found.items,
        Err(error) => {
            warn!(error = %error, "trial pods could not be listed");
            return;
        }
    };
    let names: BTreeSet<String> = found.iter().filter_map(|pod| pod.labels().get(LABEL_TRIAL).cloned()).collect();
    for name in names {
        let active = match ctx.api::<Trial>().get_opt(&name).await {
            Ok(trial) => trial.is_some_and(|trial| trial.metadata.deletion_timestamp.is_none() && !trial.status.is_some_and(|status| status.phase.settled())),
            Err(error) => {
                warn!(trial = %name, error = %error, "trial could not be read");
                continue;
            }
        };
        if active {
            continue;
        }
        for pod in found.iter().filter(|pod| pod.labels().get(LABEL_TRIAL) == Some(&name)) {
            let api: Api<Pod> = Api::namespaced(ctx.client.clone(), &pod.namespace().unwrap_or_default());
            if let Err(error) = api.delete(&pod.name_any(), &DeleteParams::default()).await {
                warn!(pod = %pod.name_any(), error = %error, "leftover trial pod could not be deleted");
            }
        }
    }
    if ctx.settings.trial_policies
        && let Err(error) = network::sweep(ctx, network::SWEEP_TRIES).await
    {
        warn!(error = %format!("{error:#}"), "leftover network policies of trials could not be removed");
    }
}
