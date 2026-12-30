mod cleanup;
mod data;
mod look;
mod network;
mod start;
mod watch;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use futures::StreamExt;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::Api;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use tracing::warn;

use crate::api::{LABEL_TRIAL, Trial, TrialPhase, TrialStatus};
use crate::base::metrics::TrialLabels;
use crate::base::{Error, now, retry};
use crate::context::Context;
use crate::r#try::log;
use crate::tools::text::clip;
use crate::tools::trial::copies::Subject;

use cleanup::{cleaned, release, sweep};
use start::start;
use watch::watch;

pub const FINALIZER: &str = "remediation.gucio1200.github.io/trial-pods";
const POLL: Duration = Duration::from_secs(15);
const CLEANUP_WAIT: Duration = Duration::from_secs(5);
const TIDY_WAIT: Duration = Duration::from_secs(60);
const REASON_LIMIT: usize = 400;

pub async fn run(ctx: Arc<Context>) {
    sweep(&ctx).await;
    let namespace = ctx.settings.namespace.clone();
    let pods = Api::<Pod>::all(ctx.client.clone());
    let controller = Controller::new(ctx.api::<Trial>(), watcher::Config::default())
        .watches(pods, watcher::Config::default().labels(LABEL_TRIAL), move |pod: Pod| pod.labels().get(LABEL_TRIAL).map(|name| ObjectRef::new(name).within(&namespace)))
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, retry::error_policy::<Trial, _>, ctx.clone())
        .for_each(|_| async {});
    tokio::select! {
        () = controller => {}
        () = tidy(&ctx, TIDY_WAIT) => {}
    }
}

async fn tidy(ctx: &Context, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        if ctx.settings.trial_policies
            && let Err(error) = network::sweep(ctx, 1).await
        {
            warn!(error = %format!("{error:#}"), "network policies of trials that are gone could not be removed");
        }
    }
}

async fn reconcile(trial: Arc<Trial>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = step(&ctx, &trial).await;
    ctx.metrics.reconciled("trial", result.is_ok());
    if result.is_ok() {
        retry::recovered(trial.as_ref());
    }
    Ok(result?)
}

async fn step(ctx: &Context, cached: &Trial) -> Result<Action> {
    let name = cached.name_any();
    let Some(trial) = ctx.api::<Trial>().get_opt(&name).await.with_context(|| format!("read trial {name}"))? else {
        return Ok(Action::await_change());
    };
    if trial.metadata.deletion_timestamp.is_some() {
        if !cleaned(ctx, &trial).await? {
            return Ok(Action::requeue(CLEANUP_WAIT));
        }
        release(ctx, &trial).await?;
        return Ok(Action::await_change());
    }
    let status = trial.status.clone().unwrap_or_default();
    match status.phase {
        phase if phase.settled() => Ok(if cleaned(ctx, &trial).await? { Action::await_change() } else { Action::requeue(CLEANUP_WAIT) }),
        TrialPhase::Pending => start(ctx, &trial, status).await,
        _ => watch(ctx, &trial, status).await,
    }
}

fn unsealed(trial: &Trial) -> Subject {
    Subject::Trial(trial.uid().unwrap_or_else(|| trial.name_any()))
}

async fn conclude(ctx: &Context, trial: &Trial, status: TrialStatus, phase: TrialPhase, reason: String, seconds: u64) -> Result<Action> {
    let name = trial.name_any();
    let status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase,
        reason: Some(clip(&reason, REASON_LIMIT)),
        finished_at: Some(now()),
        ..status
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = ctx.target_of(&trial.spec.remediation).await;
    log::trial_finished(&target, trial, &status, seconds);
    ctx.metrics.trials.get_or_create(&TrialLabels { result: format!("{phase:?}"), candidate: trial.spec.candidate.clone() }).inc();
    ctx.event(trial, phase == TrialPhase::Failed, &format!("{phase:?}"), status.reason.as_deref().unwrap_or_default()).await;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests;
