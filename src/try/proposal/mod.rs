mod attempt;
mod candidates;
mod describe;
mod diff;
mod follow;
mod furnish;
pub mod gate;
mod kustomize;
pub mod opening;
mod pull;
pub mod trials;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;

use crate::api::{Proposal, ProposalPhase, ProposalSpec, ProposalStatus, RemediationPolicySpec};
use crate::base::metrics::ProposalLabels;
use crate::base::{Error, current, retry};
use crate::context::Context;
use crate::decide::actions::hardening::node_defaults;
use crate::r#try::log;

use attempt::evaluate;
use follow::{follow, running};
use gate::MESSAGE_LIMIT;
use pull::{hold, watch};

const POLL: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(300);
const TRIAL_POLL: Duration = Duration::from_secs(30);
const REVERT_POLL: Duration = Duration::from_secs(60);
pub const OUTDATED: &str = "The findings, files, policy or operator changed since this change was planned, so it is planned again first";
pub const CONFLICT: &str = "conflicts with the base branch";

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Proposal>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, retry::error_policy::<Proposal, _>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(proposal: Arc<Proposal>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = refresh(&ctx, &proposal).await;
    ctx.metrics.reconciled("proposal", result.is_ok());
    if result.is_ok() {
        retry::recovered(proposal.as_ref());
    }
    Ok(result?)
}

async fn refresh(ctx: &Context, cached: &Proposal) -> Result<Action> {
    if let Some(action) = idle(cached, Utc::now()) {
        return Ok(action);
    }
    let name = cached.name_any();
    let latest = ctx.api::<Proposal>().get_opt(&name).await.with_context(|| format!("read proposal {name}"))?;
    let Some(proposal) = latest else {
        return Ok(Action::await_change());
    };
    if let Some(action) = idle(&proposal, Utc::now()) {
        return Ok(action);
    }
    step(ctx, &proposal).await
}

fn idle(proposal: &Proposal, now: DateTime<Utc>) -> Option<Action> {
    if proposal.metadata.deletion_timestamp.is_some() {
        return Some(Action::await_change());
    }
    let status = proposal.status.as_ref().filter(|status| current(proposal, status.observed_generation))?;
    if settled(status) {
        return Some(Action::await_change());
    }
    retry::remaining(status.retry_at.as_deref(), now).map(Action::requeue)
}

pub fn settled(status: &ProposalStatus) -> bool {
    match status.phase {
        ProposalPhase::Merged | ProposalPhase::Closed => true,
        ProposalPhase::Blocked
        | ProposalPhase::DryRun
        | ProposalPhase::Failed
        | ProposalPhase::TrialFailed
        | ProposalPhase::Inconclusive
        | ProposalPhase::Unneeded
        | ProposalPhase::Repeated => status.pull_request.is_none(),
        _ => false,
    }
}

pub async fn step(ctx: &Context, proposal: &Proposal) -> Result<Action> {
    let before = proposal.status.clone().unwrap_or_default();
    let fresh = current(proposal, before.observed_generation);
    let mut status = before.clone();
    let ended = match (before.phase, &before.pull_request) {
        (ProposalPhase::Outdated, Some(pull)) if fresh => watch(ctx, pull, &mut status).await?.is_none(),
        _ => false,
    };
    let wait = match (before.phase, &before.pull_request) {
        _ if ended => None,
        (ProposalPhase::Draft | ProposalPhase::Open, Some(pull)) if (fresh || proposal.spec.dry_run) && !repoliced(ctx, proposal, &before).await => {
            status.observed_generation = proposal.metadata.generation;
            follow(ctx, proposal, pull, &mut status).await
        }
        (ProposalPhase::Trialing, _) if fresh && !repoliced(ctx, proposal, &before).await && running(ctx, &mut status.trials).await => Some(TRIAL_POLL),
        (
            ProposalPhase::Blocked
            | ProposalPhase::DryRun
            | ProposalPhase::Failed
            | ProposalPhase::TrialFailed
            | ProposalPhase::Inconclusive
            | ProposalPhase::Unneeded
            | ProposalPhase::Repeated,
            Some(pull),
        ) if fresh => hold(ctx, proposal, pull, &mut status).await?,
        _ if fresh && settled(&before) => None,
        _ => evaluate(ctx, proposal, &mut status).await,
    };
    let wait = if proposal.spec.revert_of.is_some() { wait.map(|wait| wait.min(REVERT_POLL)) } else { wait };
    if let Some(status) = changed(&before, status, wait, Utc::now()) {
        save(ctx, proposal, &before, &status).await?;
    }
    Ok(wait.map_or_else(Action::await_change, Action::requeue))
}

async fn repoliced(ctx: &Context, proposal: &Proposal, status: &ProposalStatus) -> bool {
    if !node_defaults::profiled(&proposal.spec) {
        return false;
    }
    let Ok(policy) = ctx.policy().await else {
        return false;
    };
    status.sources.as_deref() != Some(policy.spec.fingerprint().as_str())
}

pub fn delivered(proposal: &Proposal, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    let status = proposal.status.as_ref().filter(|status| current(proposal, status.observed_generation) && !status.earlier_change)?;
    if node_defaults::profiled(&proposal.spec) && status.sources.as_deref() != Some(policy.fingerprint().as_str()) {
        return None;
    }
    let spec = policed(&proposal.spec, policy)?;
    let name = status.candidate.as_deref().unwrap_or_else(|| spec.candidate_name());
    let candidate = spec.candidates().into_iter().find(|candidate| candidate.name == name)?;
    Some(spec.with_candidate(&candidate).with_added(&status.added_changes))
}

fn policed(spec: &ProposalSpec, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    if policy.sources.seccomp_default { node_defaults::without_seccomp(spec) } else { Some(spec.clone()) }
}

fn changed(before: &ProposalStatus, status: ProposalStatus, wait: Option<Duration>, now: DateTime<Utc>) -> Option<ProposalStatus> {
    let status = ProposalStatus { updated_at: before.updated_at.clone(), retry_at: before.retry_at.clone(), ..status };
    if status == *before {
        return None;
    }
    Some(ProposalStatus { updated_at: Some(retry::stamp(now)), retry_at: wait.and_then(|wait| retry::after(now, wait)), ..status })
}

async fn save(ctx: &Context, proposal: &Proposal, before: &ProposalStatus, status: &ProposalStatus) -> Result<()> {
    ctx.apply_status::<Proposal, _>(&proposal.name_any(), status).await?;
    if status.phase != before.phase {
        let target = ctx.target_of(&proposal.spec.remediation).await;
        log::proposal_phase(&target, proposal, before.phase, status);
        let labels = ProposalLabels { phase: format!("{:?}", status.phase), action: format!("{:?}", proposal.spec.action) };
        ctx.metrics.proposal_transitions.get_or_create(&labels).inc();
        let warning = matches!(status.phase, ProposalPhase::Blocked | ProposalPhase::TrialFailed | ProposalPhase::Closed | ProposalPhase::Failed);
        ctx.event(proposal, warning, &format!("{:?}", status.phase), status.message.as_deref().unwrap_or_default()).await;
    }
    Ok(())
}

fn settle(status: &mut ProposalStatus, phase: ProposalPhase, message: String) {
    status.phase = phase;
    status.message = Some(short(&message));
}

fn short(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MESSAGE_LIMIT { flat } else { format!("{}...", flat.chars().take(MESSAGE_LIMIT).collect::<String>()) }
}

#[cfg(test)]
pub mod tests;
