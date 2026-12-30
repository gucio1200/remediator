use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;

use super::gate::{Gate, screen};
use super::pull::{Followed, finished, label};
use super::{OUTDATED, POLL, settle};
use crate::api::{Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicy};
use crate::context::Context;
use crate::decide::plan::{self, Plan};
use crate::modules::forges::{Checks, Forge};
use crate::r#try::rejections::{self, DROPPED};
use crate::tools::repo::Files;
use crate::tools::sanitize::Hosts;

pub const SLOT_WAIT: Duration = Duration::from_secs(1800);
pub const RECHECK: Duration = Duration::from_secs(15);
pub const NO_SLOT: &str = "Waiting for a free pull request slot";
const REPLAN_POLL: Duration = Duration::from_secs(30);

pub struct Opening<'a> {
    pub ctx: &'a Context,
    pub proposal: &'a Proposal,
    pub followed: Option<&'a Followed>,
    pub policy: &'a RemediationPolicy,
    pub forge: &'a dyn Forge,
}

impl Opening<'_> {
    pub async fn planned(&self, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>>> {
        Ok(match plan::plan(self.ctx, self.policy, self.proposal).await? {
            Plan::Current => ControlFlow::Continue(()),
            Plan::Outdated => {
                settle(status, ProposalPhase::Outdated, OUTDATED.into());
                ControlFlow::Break(Some(REPLAN_POLL))
            }
            Plan::Dropped => {
                settle(status, ProposalPhase::Unneeded, DROPPED.into());
                ControlFlow::Break(None)
            }
        })
    }

    pub async fn repeated(&self, base: &Files, gate: &Gate, partly: bool) -> Result<Option<String>> {
        if !gate.passed() {
            return Ok(None);
        }
        let number = rejections::repeated(self.ctx, base, &gate.changed, partly).await?;
        let much = if partly { "a part" } else { "all" };
        Ok(number.map(|number| format!("The change repeats {much} of PR #{number}, which was closed without merging")))
    }

    pub async fn submit(&self, spec: &ProposalSpec, gate: &Gate, base: &str, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        let limit = self.policy.spec.limits.max_open_pull_requests;
        if let ControlFlow::Break(wait) = admit(spec, gate, base, limit, self.forge, status).await? {
            return Ok(wait);
        }
        match self.planned(status).await? {
            ControlFlow::Break(wait) => Ok(wait),
            ControlFlow::Continue(()) if finished(self.ctx, self.followed, status).await? => Ok(None),
            ControlFlow::Continue(()) => open(spec, gate, base, self.forge, status).await,
        }
    }
}

pub async fn admit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>>> {
    status.gate = gate.checks.clone();
    status.diff = gate.diff.clone();
    if !gate.passed() {
        status.blocked_by_hostnames = gate.hostnames;
        settle(status, ProposalPhase::Blocked, gate.problems());
        return Ok(ControlFlow::Break(None));
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, "Dry run: the change passed every check, no pull request was opened".into());
        return Ok(ControlFlow::Break(None));
    }
    let own = forge.open_pull_request(&spec.branch).await?;
    if own.is_none() && forge.open_pull_requests().await? >= limit {
        settle(status, ProposalPhase::Gated, NO_SLOT.into());
        return Ok(ControlFlow::Break(Some(SLOT_WAIT)));
    }
    if forge.head().await? != base {
        settle(status, ProposalPhase::Pending, "The base branch moved, checking the change again".into());
        return Ok(ControlFlow::Break(Some(RECHECK)));
    }
    Ok(ControlFlow::Continue(()))
}

pub async fn open(spec: &ProposalSpec, gate: &Gate, base: &str, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let pull = forge.propose(&gate.draft(spec, base)).await?;
    let message = format!("PR #{} waits for checks", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Draft, message);
    Ok(Some(POLL))
}

pub async fn revert(spec: &ProposalSpec, number: u64, forge: &dyn Forge, hosts: &Hosts, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let named = !screen(spec, hosts).passed && screen(spec, &Hosts::default()).passed;
    let plain = ProposalSpec { title: format!("Revert PR #{number}"), ..spec.clone() };
    let spec = if named { &plain } else { spec };
    let screened = screen(spec, hosts);
    status.gate = vec![screened.clone()];
    status.diff = None;
    if !screened.passed {
        settle(status, ProposalPhase::Blocked, format!("{}: {}", screened.name, screened.message));
        return Ok(None);
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, format!("Dry run: PR #{number} would be reverted"));
        return Ok(None);
    }
    let pull = match forge.open_revert(number).await? {
        Some(pull) => pull,
        None => forge.revert(number, &spec.title, &spec.body).await?,
    };
    let message = format!("PR #{} reverts PR #{number}", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Open, message);
    Ok(Some(POLL))
}
