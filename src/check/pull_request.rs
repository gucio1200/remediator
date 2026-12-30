use std::time::Duration;

use anyhow::Context as _;
use chrono::{DateTime, TimeDelta, Utc};
use kube::ResourceExt;
use kube::api::{DeleteParams, Patch, PatchParams, Preconditions};
use serde_json::json;
use tracing::{info, warn};

use super::signals::parse_time;
use super::{BASELINE_POLL, UNCHECKED, deadline, stamp};
use crate::api::{MANAGER, Proposal, ProposalPhase, Verification, VerificationPhase, VerificationSpec, VerificationStatus};
use crate::base::current;
use crate::context::Context;

const HANDOVER: TimeDelta = TimeDelta::minutes(5);

pub fn resume(verification: &Verification, now: DateTime<Utc>) -> Option<VerificationStatus> {
    let merged = !verification.spec.merged_sha.is_empty();
    match verification.status.clone().filter(|status| current(verification, status.observed_generation)) {
        Some(status) if status.phase.finished() => Some(status).filter(|status| status.phase == VerificationPhase::Passed && status.watch.is_some()),
        Some(status) if !merged => Some(status),
        Some(status) if status.phase == VerificationPhase::Running && status.started_at.as_deref().and_then(parse_time).is_some() => Some(status),
        _ => {
            let pull_request = verification.spec.pull_request;
            let baseline = verification.status.clone().and_then(|status| status.baseline).filter(|baseline| pull_request.is_some() && baseline.pull_request == pull_request);
            let (phase, started_at) = if merged { (VerificationPhase::Running, Some(stamp(now))) } else { (VerificationPhase::Pending, None) };
            Some(VerificationStatus { phase, started_at, baseline, ..VerificationStatus::default() })
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Fate {
    Open,
    Ended(&'static str),
    Merged(Option<String>, Option<DateTime<Utc>>),
}

#[derive(Debug, PartialEq)]
pub enum Step {
    Record,
    Forget(&'static str),
    Wait(Duration),
    Take(String),
    Settle(String),
}

pub async fn fate(ctx: &Context, spec: &VerificationSpec) -> Fate {
    let proposal = match ctx.api::<Proposal>().get_opt(&spec.proposal).await {
        Ok(found) => found,
        Err(error) => {
            warn!(proposal = %spec.proposal, error = %format!("{error:#}"), "the proposal could not be read");
            return Fate::Open;
        }
    };
    let Some(proposal) = proposal else {
        return Fate::Ended("the proposal is gone");
    };
    let status = proposal.status.unwrap_or_default();
    let pull = status.pull_request.as_ref();
    if spec.pull_request.is_some() && pull.map(|pull| pull.number) != spec.pull_request {
        return Fate::Ended("the proposal no longer follows this pull request");
    }
    match status.phase {
        ProposalPhase::Closed => Fate::Ended("the pull request was closed"),
        ProposalPhase::Merged => Fate::Merged(pull.and_then(|pull| pull.merged_sha.clone()).filter(|sha| !sha.is_empty()), status.updated_at.as_deref().and_then(parse_time)),
        _ => Fate::Open,
    }
}

pub fn step_for(fate: Fate, spec: &VerificationSpec, now: DateTime<Utc>) -> Step {
    let judged = TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)));
    match fate {
        Fate::Open => Step::Record,
        Fate::Ended(reason) => Step::Forget(reason),
        Fate::Merged(_, Some(seen)) if now - seen < HANDOVER => Step::Wait((HANDOVER - (now - seen).max(TimeDelta::zero())).to_std().unwrap_or(BASELINE_POLL)),
        Fate::Merged(None, _) => Step::Settle(format!("the pull request was merged, but its merge commit is not known, {UNCHECKED}")),
        Fate::Merged(Some(sha), Some(seen)) if now - seen < judged => Step::Take(sha),
        Fate::Merged(Some(_), seen) => {
            let noticed = seen.map_or_else(|| "at an unknown time".to_string(), |seen| format!("at {}", stamp(seen)));
            Step::Settle(format!("the merge of the pull request was noticed {noticed} and reached this check only at {}, too late to judge its rollout", stamp(now)))
        }
    }
}

pub async fn forget(ctx: &Context, verification: &Verification, reason: &str) -> anyhow::Result<()> {
    let name = verification.name_any();
    let preconditions = Preconditions { uid: verification.uid(), resource_version: verification.resource_version() };
    match ctx.api::<Verification>().delete(&name, &DeleteParams::default().preconditions(preconditions)).await {
        Ok(_) => info!(verification = %name, %reason, "the pending verification is removed"),
        Err(kube::Error::Api(status)) if matches!(status.code, 404 | 409) => {}
        Err(error) => return Err(error).context("remove the pending verification"),
    }
    Ok(())
}

pub async fn take(ctx: &Context, verification: &Verification, sha: &str) -> anyhow::Result<()> {
    let name = verification.name_any();
    let patch = json!({"metadata": {"resourceVersion": verification.resource_version()}, "spec": {"mergedSha": sha}});
    let params = PatchParams { field_manager: Some(MANAGER.into()), ..PatchParams::default() };
    match ctx.api::<Verification>().patch(&name, &params, &Patch::Merge(&patch)).await {
        Ok(_) => info!(verification = %name, %sha, "the merge is taken from the proposal"),
        Err(kube::Error::Api(status)) if matches!(status.code, 404 | 409) => {}
        Err(error) => return Err(error).context("take the merge from the proposal"),
    }
    Ok(())
}
