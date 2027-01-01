use std::time::Duration;

use anyhow::Result;
use tracing::info;

use super::attempt::evaluate;
use super::candidates::{Attempt, validated};
use super::furnish::missing;
use super::gate::gate;
use super::kustomize::Kustomize;
use super::pull::{track, withdrawn};
use super::trials::{self, Outcome};
use super::{POLL, TRIAL_POLL, policed, settle, short};
use crate::api::{Mode, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicy, Trial, TrialResult};
use crate::context::Context;
use crate::r#try::rejections::{INVALID, WITHDRAWN};

fn tried(spec: &ProposalSpec, policy: &RemediationPolicy) -> bool {
    policy.spec.trial.enabled && !spec.dry_run && spec.revert_of.is_none()
}

fn rewritten(spec: &ProposalSpec, policy: &RemediationPolicy) -> bool {
    !spec.dry_run && spec.revert_of.is_none() && policy.spec.mode(spec.action) == Mode::Propose
}

pub async fn running(ctx: &Context, records: &mut [TrialResult]) -> bool {
    for record in records.iter_mut().filter(|record| !record.phase.settled()) {
        match ctx.api::<Trial>().get_opt(&record.trial).await {
            Ok(Some(trial)) => {
                let found = trials::result_of(&trial);
                record.phase = found.phase;
                record.reason = found.reason;
                record.untested = found.untested;
                record.start_only = found.start_only;
                record.directories = found.directories;
            }
            Ok(None) => return false,
            Err(_) => return true,
        }
    }
    records.iter().any(|record| !record.phase.settled())
}

pub async fn follow(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Option<Duration> {
    let wait = match track(ctx, pull, status).await {
        Ok(wait) => wait,
        Err(error) => {
            status.message = Some(short(&format!("PR #{} could not be checked, retrying: {error:#}", pull.number)));
            return Some(POLL);
        }
    };
    if !matches!(status.phase, ProposalPhase::Draft | ProposalPhase::Open) {
        return wait;
    }
    let conflicting = status.pull_request.as_ref().is_some_and(|pull| pull.conflicting);
    if conflicting && ctx.policy().await.is_ok_and(|policy| rewritten(&proposal.spec, &policy)) {
        info!(number = pull.number, "the pull request conflicts with the base branch, making its change again");
        return evaluate(ctx, proposal, status).await;
    }
    match review(ctx, proposal, pull, status).await {
        Ok(None) => wait,
        Ok(Some(next)) => Some(wait.map_or(next, |wait| wait.min(next))),
        Err(error) => {
            status.message = Some(short(&format!("PR #{} could not be tried in the cluster, retrying: {error:#}", pull.number)));
            wait
        }
    }
}

async fn review(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let number = pull.number;
    let policy = ctx.policy().await?;
    if !tried(&proposal.spec, &policy) || status.earlier_change {
        return Ok(None);
    }
    let Some(spec) = policed(&proposal.spec, &policy.spec) else {
        return Ok(None);
    };
    let name = status.candidate.clone().unwrap_or_else(|| spec.candidate_name().to_string());
    let Some(candidate) = spec.candidates().into_iter().find(|candidate| candidate.name == name) else {
        return Ok(None);
    };
    let outcome = match recorded(status, &name) {
        Outcome::Passed | Outcome::Repeated(_) | Outcome::Inconclusive(_) => return Ok(None),
        Outcome::Failed(reason) => {
            let phase = if missing(&status.trials, &name).is_empty() { ProposalPhase::TrialFailed } else { ProposalPhase::Inconclusive };
            if withdrawn(ctx, proposal, pull, status, WITHDRAWN).await? {
                drop_pull(status, phase, format!("Candidate {name} failed its trial in the cluster ({reason}); PR #{number} was closed"));
            }
            return Ok(None);
        }
        Outcome::Untested(reason) => {
            if withdrawn(ctx, proposal, pull, status, WITHDRAWN).await? {
                drop_pull(status, ProposalPhase::Inconclusive, format!("Candidate {name} could not be tested ({reason}); PR #{number} was closed"));
            }
            return Ok(None);
        }
        Outcome::Running if running(ctx, &mut status.trials).await => return Ok(Some(TRIAL_POLL)),
        Outcome::Running => {
            let refreshed = recorded(status, &name);
            if refreshed == Outcome::Running {
                status.trials.retain(|record| record.candidate != name);
            }
            refreshed
        }
        Outcome::NotNeeded => match late_trial(ctx, proposal, pull, &policy, &spec.with_candidate(&candidate).with_added(&status.added_changes), &name, status).await? {
            Some(outcome) => outcome,
            None => return Ok(None),
        },
    };
    let hosts = ctx.hosts().await?;
    match outcome {
        Outcome::Running => Ok(Some(TRIAL_POLL)),
        Outcome::Failed(reason) => {
            status.message = Some(short(&format!("Candidate {name} in PR #{number} failed its trial in the cluster: {reason}")));
            Ok(Some(POLL))
        }
        Outcome::Untested(reason) => {
            status.message = Some(short(&format!("Candidate {name} in PR #{number} could not be tested: {reason}")));
            Ok(Some(POLL))
        }
        Outcome::Passed if !trials::notes(&status.trials, &name, &hosts).is_empty() => Ok(evaluate(ctx, proposal, status).await),
        _ => Ok(None),
    }
}

fn recorded(status: &ProposalStatus, candidate: &str) -> Outcome {
    let records: Vec<TrialResult> = status.trials.iter().filter(|record| record.candidate == candidate && !trials::unmeasured(record)).cloned().collect();
    trials::combine(&records)
}

fn drop_pull(status: &mut ProposalStatus, phase: ProposalPhase, message: String) {
    status.pull_request = None;
    settle(status, phase, message);
}

async fn late_trial(
    ctx: &Context,
    proposal: &Proposal,
    pull: &PullRequestRef,
    policy: &RemediationPolicy,
    content: &ProposalSpec,
    candidate: &str,
    status: &mut ProposalStatus,
) -> Result<Option<Outcome>> {
    let snapshot = ctx.snapshot(policy).await?;
    let renderer = Kustomize::new(ctx);
    let hosts = ctx.hosts().await?;
    let gate = gate(content, &snapshot.files, &policy.spec.repository, &renderer, &hosts).await?;
    if !gate.passed() {
        return Ok(None);
    }
    let templates = trials::Cluster::new(ctx, &content.remediation).await?;
    let (gate, pairs) = validated(ctx, gate, &templates, &snapshot.files).await?;
    if !gate.passed() {
        if withdrawn(ctx, proposal, pull, status, INVALID).await? {
            status.gate = gate.checks.clone();
            drop_pull(status, ProposalPhase::Blocked, format!("{}; PR #{} was closed", gate.problems(), pull.number));
        }
        return Ok(None);
    }
    status.candidate = Some(candidate.to_string());
    let trial = Attempt { ctx, proposal, settings: &policy.spec.trial, candidate };
    Ok(Some(trial.run(&templates, &snapshot.files, &gate.changed, pairs, &mut status.trials).await?))
}
