use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::Orchestrator;
use super::repairs::waited_for_origin;
use crate::api::*;
use crate::base::{child_meta, current};
use crate::modules::notifiers::Message;

impl Orchestrator<'_> {
    pub async fn prepare_verification(&self, policy: &RemediationPolicy, findings: &[Finding], number: u64) -> Result<()> {
        let api = self.ctx.api::<Verification>();
        if api.get_opt(&self.name).await?.is_some_and(|existing| existing.spec.pull_request == Some(number) && existing.spec.merged_sha.is_empty()) {
            return Ok(());
        }
        let verification = Verification {
            metadata: child_meta(self.remediation, &self.name),
            spec: VerificationSpec {
                remediation: self.name.clone(),
                proposal: self.name.clone(),
                pull_request: Some(number),
                workloads: findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect(),
                deadline_minutes: policy.spec.limits.verification_minutes,
                soak_minutes: policy.spec.limits.verification_soak_minutes,
                ..VerificationSpec::default()
            },
            status: None,
        };
        self.ctx.apply(&verification).await?;
        Ok(())
    }

    pub async fn drop_pending_verification(&self) -> Result<()> {
        let api = self.ctx.api::<Verification>();
        if api.get_opt(&self.name).await?.is_some_and(|existing| existing.spec.merged_sha.is_empty()) {
            api.delete(&self.name, &DeleteParams::default()).await?;
        }
        Ok(())
    }

    pub async fn verifying(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return self.restart("The verification disappeared, starting again".into()).await;
        };
        let Some(status) = verification.status.clone().filter(|status| current(&verification, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(120)));
        };
        if status.phase == VerificationPhase::Failed && status.baseline.is_none() && status.message.as_deref().is_some_and(waited_for_origin) {
            let api = self.ctx.api::<Verification>();
            api.delete(&self.name, &DeleteParams::default()).await?;
            self.ctx.apply(&Verification { metadata: child_meta(self.remediation, &self.name), spec: verification.spec.clone(), status: None }).await?;
            self.transition(Phase::Verifying, "Checking the rollout again: the earlier check only waited for a later commit");
            return Ok(Some(Duration::from_secs(120)));
        }
        match status.phase {
            VerificationPhase::Passed => {
                let excepted = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::Exception);
                let phase = if excepted { Phase::Excepted } else { Phase::Verified };
                let reason = status.message.clone().unwrap_or_else(|| "the rollout is healthy".into());
                self.announce(format!("{} verified", self.name), vec![reason.clone()]);
                self.conclude(policy, phase, format!("Verified: {reason}"));
            }
            VerificationPhase::Inconclusive => {
                let reason = status.message.clone().unwrap_or_else(|| "the rollout could not be judged".into());
                let mut lines = vec![reason.clone(), "No revert: the problem is not attributable to the change".into()];
                lines.extend(status.evidence.iter().take(4).cloned());
                self.announce(format!("{} could not be verified", self.name), lines);
                self.conclude(policy, Phase::Unverified, format!("Not verified, no revert: {reason}"));
            }
            VerificationPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| "rollout check failed".into());
                let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
                let merged = proposal.filter(|proposal| !proposal.status.as_ref().is_some_and(|status| status.earlier_change));
                let change = match (merged, self.status.pull_request) {
                    (None, Some(number)) => format!("PR #{number}"),
                    (merged, _) => format!("\"{}\"", merged.map(|proposal| proposal.spec.title).unwrap_or_default()),
                };
                let revert = Proposal {
                    metadata: child_meta(self.remediation, &format!("{}-revert", self.name)),
                    spec: ProposalSpec {
                        remediation: self.name.clone(),
                        action: self.status.decision.as_ref().map(|decision| decision.action).unwrap_or_default(),
                        title: format!("Revert {change}"),
                        body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
                        branch: format!("{}{}-revert", policy.spec.repository.branch_prefix, self.name),
                        revert_of: self.status.pull_request,
                        ..ProposalSpec::default()
                    },
                    status: None,
                };
                self.clear_stale_proposal(&format!("{}-revert", self.name)).await?;
                self.ctx.apply(&revert).await?;
                self.reject(&self.chosen());
                self.status.revert_pull_request = None;
                let mut lines = vec![reason.clone(), "A revert pull request is being opened".into()];
                lines.extend(status.evidence.iter().take(4).cloned());
                self.announce(format!("{} rollout failed", self.name), lines);
                self.transition(Phase::Reverting, format!("Rollout failed ({reason}), opening a revert"));
            }
            _ => return Ok(Some(Duration::from_secs(120))),
        }
        Ok(None)
    }

    pub async fn reverting(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&format!("{}-revert", self.name)).await? else {
            self.settle(policy, Phase::Reverted, "The revert proposal disappeared, the change is still in place");
            return Ok(None);
        };
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(300)));
        };
        let pull = status.pull_request.as_ref().map(|pull| format!("Revert PR #{}", pull.number)).unwrap_or_else(|| "The revert".into());
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Draft | ProposalPhase::Open => {
                if let Some(opened) = status.pull_request.as_ref().filter(|opened| self.status.revert_pull_request != Some(opened.number)) {
                    self.status.revert_pull_request = Some(opened.number);
                    let lines = vec![format!("Remediation {}", self.name)];
                    self.notice = Some(Message { title: format!("{pull} opened: {}", proposal.spec.title), lines, url: Some(opened.url.clone()) });
                }
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                self.transition(Phase::Reverting, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => self.conclude(policy, Phase::Reverted, format!("{pull} merged")),
            ProposalPhase::Closed => {
                let chosen = self.chosen();
                self.forget(&chosen);
                self.conclude(policy, Phase::Unverified, format!("{pull} was closed, the change stays"));
            }
            ProposalPhase::DryRun => self.settle(policy, Phase::Reverted, format!("Would open: {}", proposal.spec.title)),
            ProposalPhase::Failed | ProposalPhase::Blocked => {
                let reason = if reason.is_empty() { "the pull request failed".to_string() } else { reason };
                let lines = vec![reason.clone(), "Revert the change by hand".into()];
                self.notice = Some(Message { title: format!("{} revert failed", self.name), lines, url: self.status.pull_request_url.clone() });
                self.settle(policy, Phase::Failed, format!("The revert failed: {reason}"));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }
}
