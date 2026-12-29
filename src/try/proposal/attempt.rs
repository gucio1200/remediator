use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;
use tracing::warn;

use super::candidates::Candidates;
use super::gate::{applied, branch_problems};
use super::kustomize::Kustomize;
use super::opening::{Opening, revert};
use super::pull::{Followed, failed_before, finished, followed, keep, retire};
use super::{RETRY, policed, settle, trials};
use crate::api::{Mode, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, RemediationPolicySpec, RepositorySpec, Trial, TrialResult};
use crate::base::current;
use crate::context::Context;
use crate::modules::forges::Refused;
use crate::r#try::rejections::{APPLIED, DROPPED, UNNEEDED, WITHDRAWN};

pub async fn evaluate(ctx: &Context, proposal: &Proposal, status: &mut ProposalStatus) -> Option<Duration> {
    let previous = std::mem::take(&mut status.trials);
    let followed = followed(proposal, status);
    *status = ProposalStatus { observed_generation: proposal.metadata.generation, ..ProposalStatus::default() };
    let wait = match attempt(ctx, proposal, followed.as_ref(), status).await {
        Ok(wait) => {
            abandon(ctx, &previous, &status.trials).await;
            wait
        }
        Err(error) => setback(status, &error),
    };
    match followed {
        Some(followed) if status.pull_request.is_none() && failed_before(proposal, status) => {
            retire(ctx, proposal, followed, status, wait, WITHDRAWN, "with a candidate that failed its trial was closed").await
        }
        Some(followed) if status.phase == ProposalPhase::Unneeded => {
            let comment = format!("{}.", status.message.as_deref().unwrap_or(DROPPED));
            retire(ctx, proposal, followed, status, wait, &comment, "was closed").await
        }
        Some(followed) if status.pull_request.is_none() => keep(status, followed.pull, wait),
        _ => wait,
    }
}

async fn abandon(ctx: &Context, previous: &[TrialResult], current: &[TrialResult]) {
    let api = ctx.api::<Trial>();
    let unused = previous.iter().filter(|record| !record.trial.is_empty() && !record.phase.settled() && current.iter().all(|kept| kept.trial != record.trial));
    for record in unused {
        match api.delete(&record.trial, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.code == 404 => {}
            Err(error) => warn!(trial = %record.trial, error = %error, "a trial the proposal no longer waits for could not be deleted"),
        }
    }
}

pub fn setback(status: &mut ProposalStatus, error: &anyhow::Error) -> Option<Duration> {
    if error.downcast_ref::<Refused>().is_some() {
        settle(status, ProposalPhase::Failed, format!("{error:#}"));
        return None;
    }
    settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: {error:#}"));
    Some(RETRY)
}

pub async fn attempt(ctx: &Context, proposal: &Proposal, followed: Option<&Followed>, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let spec = &proposal.spec;
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    let hosts = ctx.hosts().await?;
    if let Some(number) = spec.revert_of {
        return revert(spec, number, forge.as_ref(), &hosts, status).await;
    }
    if misconfigured(&spec.branch, &policy.spec.repository, status) {
        return Ok(None);
    }
    let held = held_back(spec, &policy.spec);
    status.sources = Some(policy.spec.fingerprint());
    let Some(spec) = policed(held.as_ref().unwrap_or(spec), &policy.spec) else {
        settle(status, ProposalPhase::Unneeded, UNNEEDED.into());
        return Ok(None);
    };
    let opening = Opening { ctx, proposal, followed, policy: &policy, forge: forge.as_ref() };
    let waits = proposal.status.as_ref().is_some_and(|before| before.phase == ProposalPhase::Outdated && current(proposal, before.observed_generation));
    if waits && let ControlFlow::Break(wait) = opening.planned(status).await? {
        return Ok(wait);
    }
    let base = ctx.snapshot(&policy).await?;
    if applied(&spec, &base.files) {
        settle(status, ProposalPhase::Unneeded, APPLIED.into());
        return Ok(None);
    }
    if finished(ctx, followed, status).await? {
        return Ok(None);
    }
    let renderer = Kustomize::new(ctx);
    let templates = trials::Cluster::new(ctx, &spec.remediation).await?;
    let candidates = Candidates { opening: &opening, base: &base, renderer: &renderer, templates: &templates };
    if spec.dry_run {
        return candidates.rehearse(&spec, held.is_some(), status).await;
    }
    candidates.first_passing(&spec, &hosts, status).await
}

pub fn held_back(spec: &ProposalSpec, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    let allowed = spec.dry_run || spec.revert_of.is_some() || policy.mode(spec.action) == Mode::Propose;
    (!allowed).then(|| ProposalSpec { dry_run: true, ..spec.clone() })
}

pub fn misconfigured(branch: &str, repository: &RepositorySpec, status: &mut ProposalStatus) -> bool {
    let problems = branch_problems(branch, repository);
    if problems.is_empty() {
        return false;
    }
    settle(status, ProposalPhase::Failed, format!("Configuration error: {}", problems.join("; ")));
    true
}
