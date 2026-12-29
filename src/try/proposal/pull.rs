use std::time::Duration;

use anyhow::{Result, bail};
use tracing::{info, warn};

use super::{POLL, RETRY, settle, short};
use crate::api::{Proposal, ProposalPhase, ProposalStatus, PullRequestRef};
use crate::base::current;
use crate::context::Context;
use crate::modules::forges::{Checks, Forge, PullState, Refused, Withdrawal};
use crate::r#try::rejections::{self, APPLIED, Closing};

pub struct Followed {
    pub pull: PullRequestRef,
    pub status: ProposalStatus,
}

pub fn followed(proposal: &Proposal, status: &ProposalStatus) -> Option<Followed> {
    if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
        return None;
    }
    let pull = status.pull_request.clone()?;
    let delivered = current(proposal, status.observed_generation) && !status.earlier_change;
    let status = if delivered {
        status.clone()
    } else {
        ProposalStatus { observed_generation: proposal.metadata.generation, pull_request: Some(pull.clone()), earlier_change: true, ..ProposalStatus::default() }
    };
    Some(Followed { pull, status })
}

pub fn failed_before(proposal: &Proposal, status: &ProposalStatus) -> bool {
    let unfit = matches!(status.phase, ProposalPhase::Blocked | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated);
    !proposal.spec.failed_candidates.is_empty() && unfit
}

pub async fn retire(ctx: &Context, proposal: &Proposal, followed: Followed, status: &mut ProposalStatus, wait: Option<Duration>, comment: &str, ended: &str) -> Option<Duration> {
    let Followed { pull, status: mut latest } = followed;
    let reason = status.message.take().unwrap_or_default();
    match withdrawn(ctx, proposal, &pull, &mut latest, comment).await {
        Ok(true) => {
            status.message = Some(short(&format!("{reason}; PR #{} {ended}", pull.number)));
            wait
        }
        Ok(false) => {
            *status = latest;
            None
        }
        Err(error) => {
            *status = latest;
            settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: PR #{} could not be closed: {error:#}; {reason}", pull.number));
            Some(RETRY)
        }
    }
}

pub async fn withdrawn(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus, comment: &str) -> Result<bool> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    let ended = match forge.close(pull.number, comment).await? {
        Withdrawal::Done => false,
        Withdrawal::WasMerged => true,
        Withdrawal::WasClosed => rejections::read(forge.as_ref(), &proposal.spec.branch, pull.number).await? != Closing::Withdrawn,
    };
    if ended && watch(ctx, pull, status).await?.is_some() {
        bail!("PR #{} is open again", pull.number);
    }
    Ok(!ended)
}

pub fn keep(status: &mut ProposalStatus, pull: PullRequestRef, wait: Option<Duration>) -> Option<Duration> {
    let reason = status.message.take().unwrap_or_default();
    status.message = Some(short(&format!("{}{reason}", kept(pull.number))));
    status.pull_request = Some(pull);
    status.earlier_change = true;
    wait.or(Some(POLL))
}

pub async fn hold(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let wait = watch(ctx, pull, status).await?;
    if wait.is_none() || !status.earlier_change || !overtaken(ctx, pull.number).await {
        return Ok(wait);
    }
    if withdrawn(ctx, proposal, pull, status, &format!("{APPLIED}.")).await? {
        let message = status.message.take().unwrap_or_default();
        let reason = message.strip_prefix(&kept(pull.number)).unwrap_or(&message);
        status.message = Some(short(&format!("{reason}; PR #{} was closed, the repository already has its change", pull.number)));
        status.pull_request = None;
        status.earlier_change = false;
        info!(number = pull.number, "closed a pull request whose change the repository already has");
    }
    Ok(None)
}

async fn overtaken(ctx: &Context, number: u64) -> bool {
    let compared = async {
        let policy = ctx.policy().await?;
        let files = ctx.forge(&policy).await?.changes(number).await?;
        anyhow::Ok(rejections::applied(&files, &ctx.snapshot(&policy).await?.files))
    };
    compared.await.unwrap_or_else(|error| {
        if error.downcast_ref::<Refused>().is_none() {
            warn!(number, error = %format!("{error:#}"), "the change of the pull request could not be compared with the base branch");
        }
        false
    })
}

pub fn kept(number: u64) -> String {
    format!("PR #{number} keeps the previous change: ")
}

pub async fn finished(ctx: &Context, followed: Option<&Followed>, status: &mut ProposalStatus) -> Result<bool> {
    let Some(followed) = followed else {
        return Ok(false);
    };
    let mut latest = followed.status.clone();
    if watch(ctx, &followed.pull, &mut latest).await?.is_some() {
        return Ok(false);
    }
    *status = latest;
    Ok(true)
}

pub async fn watch(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let mut latest = ProposalStatus { phase: ProposalPhase::Open, ..status.clone() };
    let wait = track(ctx, pull, &mut latest).await?;
    match wait {
        Some(_) => status.pull_request = latest.pull_request,
        None => *status = latest,
    }
    Ok(wait)
}

pub async fn track(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    poll(pull, forge.as_ref(), status).await
}

pub async fn poll(pull: &PullRequestRef, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let state = forge.pull_request(pull.number).await?;
    let number = state.number;
    status.pull_request = Some(PullRequestRef {
        number,
        url: if state.url.is_empty() { pull.url.clone() } else { state.url.clone() },
        head_sha: state.head_sha.clone(),
        checks: label(state.checks).into(),
        merged_sha: state.merged_sha.clone(),
    });
    let (phase, message) = match state.state {
        PullState::Merged => (ProposalPhase::Merged, format!("PR #{number} was merged")),
        PullState::Closed => (ProposalPhase::Closed, format!("PR #{number} was closed without merging")),
        PullState::Open => match (status.phase, state.draft, state.checks) {
            (ProposalPhase::Draft, true, Checks::Success) => {
                forge.ready(number).await?;
                (ProposalPhase::Open, format!("PR #{number} passed its checks and is ready for review"))
            }
            (ProposalPhase::Draft, true, Checks::Failure) => (ProposalPhase::Draft, format!("Checks failed on PR #{number}")),
            (ProposalPhase::Draft, true, _) => (ProposalPhase::Draft, format!("PR #{number} waits for checks")),
            (_, _, Checks::Failure) => (ProposalPhase::Open, format!("Checks failed on PR #{number}")),
            _ => (ProposalPhase::Open, format!("PR #{number} is ready for review")),
        },
    };
    let wait = matches!(phase, ProposalPhase::Draft | ProposalPhase::Open).then_some(POLL);
    settle(status, phase, message);
    Ok(wait)
}

pub fn label(checks: Checks) -> &'static str {
    match checks {
        Checks::None => "none",
        Checks::Pending => "pending",
        Checks::Success => "success",
        Checks::Failure => "failure",
    }
}
