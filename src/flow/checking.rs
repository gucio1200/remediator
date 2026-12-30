use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::Orchestrator;
use super::pull_request::label;
use crate::api::*;
use crate::base::{child_meta, current};
use crate::check;
use crate::modules::notifiers::Message;

impl Orchestrator<'_> {
    pub async fn checking(&mut self) -> Result<Option<Duration>> {
        match self.status.state() {
            Reason::Reverting => self.reverting().await,
            _ => self.verifying().await,
        }
    }

    pub async fn prepare_verification(&self, number: u64) -> Result<()> {
        let existing = self.ctx.api::<Verification>().get_opt(&self.name).await?;
        if existing.is_some_and(|existing| existing.spec.pull_request == Some(number) && existing.spec.merged_sha.is_empty()) {
            return Ok(());
        }
        let workloads = self.findings.iter().flat_map(|finding| finding.workloads.clone()).collect();
        self.ctx.apply(&self.verification(self.checked(Some(number), workloads))).await?;
        Ok(())
    }

    fn checked(&self, pull_request: Option<u64>, workloads: Vec<WorkloadRef>) -> VerificationSpec {
        VerificationSpec {
            remediation: self.name.clone(),
            proposal: self.name.clone(),
            pull_request,
            decision: self.status.decision.clone(),
            workloads,
            deadline_minutes: self.policy.spec.limits.verification_minutes,
            soak_minutes: self.policy.spec.limits.verification_soak_minutes,
            ..VerificationSpec::default()
        }
    }

    fn verification(&self, spec: VerificationSpec) -> Verification {
        Verification { metadata: child_meta(self.remediation, &self.name), spec, status: None }
    }

    pub async fn drop_pending_verification(&self) -> Result<()> {
        let api = self.ctx.api::<Verification>();
        if api.get_opt(&self.name).await?.is_some_and(|existing| existing.spec.merged_sha.is_empty()) {
            api.delete(&self.name, &DeleteParams::default()).await?;
        }
        Ok(())
    }

    pub async fn merged(&mut self, proposal: &Proposal, status: &ProposalStatus) -> Result<()> {
        if status.earlier_change {
            self.status.decision = None;
        }
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        let expected_images = self.expected_images(&proposal.spec).await?;
        let prepared = self.ctx.api::<Verification>().get_opt(&self.name).await?.filter(|existing| existing.spec.pull_request == number);
        let mut workloads: Vec<WorkloadRef> = self.findings.iter().flat_map(|finding| finding.workloads.clone()).collect();
        workloads.extend(prepared.map(|existing| existing.spec.workloads).unwrap_or_default());
        let merged_sha = status.pull_request.as_ref().and_then(|pull| pull.merged_sha.clone()).unwrap_or_default();
        let spec = VerificationSpec { merged_sha, expected_images, ..self.checked(number, check::unique(&workloads)) };
        self.ctx.apply(&self.verification(spec)).await?;
        self.status.verification = Some(self.name.clone());
        let merged = if status.earlier_change { "merged with an earlier change" } else { "merged" };
        self.transition(Reason::Verifying, format!("{} {merged}, checking the rollout", label(status)));
        Ok(())
    }

    async fn expected_images(&self, spec: &ProposalSpec) -> Result<Vec<ImageTarget>> {
        let texts: Vec<&str> = match spec.action {
            ActionKind::ValuesImageOverride => spec.changes.iter().map(|change| change.value.as_str()).collect(),
            _ => spec.replacements.iter().map(|text| text.replace.as_str()).collect(),
        };
        let contained = |image: &ImageTarget| texts.is_empty() || image.digest.as_ref().is_none_or(|digest| texts.iter().any(|text| text.contains(digest)));
        let chosen = self.chosen();
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?.and_then(|research| research.status);
        let option = research.and_then(|status| status.options.into_iter().find(|option| whole(&option.id) == whole(&chosen)));
        let planned = option.and_then(|option| option.target).map(|target| if contained(&target) { target } else { ImageTarget { digest: None, ..target } });
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?.and_then(|patch| patch.status);
        let patched = patch.filter(|status| status.phase == PatchPhase::Succeeded).and_then(|status| status.patched).filter(contained);
        let patching = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::ImagePatch);
        Ok(patched.filter(|_| patching).or(planned).into_iter().collect())
    }

    async fn verifying(&mut self) -> Result<Option<Duration>> {
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return self.restart("The verification disappeared, starting again".into()).await;
        };
        let Some(status) = verification.status.clone().filter(|status| current(&verification, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(120)));
        };
        match status.phase {
            VerificationPhase::Passed => self.passed(status),
            VerificationPhase::Inconclusive => self.unproven(status),
            VerificationPhase::Failed => self.roll_back(status).await?,
            _ => return Ok(Some(Duration::from_secs(120))),
        }
        Ok(None)
    }

    fn passed(&mut self, status: VerificationStatus) {
        let excepted = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::Exception);
        let reason = if excepted { Reason::Excepted } else { Reason::Verified };
        let message = status.message.unwrap_or_else(|| "the rollout is healthy".into());
        self.announce(format!("{} verified", self.name), vec![message.clone()]);
        self.conclude(reason, format!("Verified: {message}"));
    }

    fn unproven(&mut self, status: VerificationStatus) {
        let reason = status.message.unwrap_or_else(|| "the rollout could not be judged".into());
        let mut lines = vec![reason.clone(), "No revert: the problem is not attributable to the change".into()];
        lines.extend(status.evidence.into_iter().take(4));
        self.announce(format!("{} could not be verified", self.name), lines);
        self.conclude(Reason::Unverified, format!("Not verified, no revert: {reason}"));
    }

    pub async fn watched(&self) -> Result<bool> {
        let status = self.ctx.api::<Verification>().get_opt(&self.name).await?.and_then(|verification| verification.status);
        Ok(status.is_some_and(|status| status.phase == VerificationPhase::Passed && status.watch.is_some()))
    }

    pub async fn failed_late(&mut self) -> Result<bool> {
        if self.status.verification.is_none() || self.status.refreshing || matches!(self.phase(), Phase::PullRequest | Phase::Checking) {
            return Ok(false);
        }
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return Ok(false);
        };
        let failed = |status: &VerificationStatus| current(&verification, status.observed_generation) && status.phase == VerificationPhase::Failed && status.watch.is_some();
        let (Some(status), Some(number)) = (verification.status.clone().filter(failed), verification.spec.pull_request) else {
            return Ok(false);
        };
        if self.phase() == Phase::Trying && !self.give_up_the_next_change(number).await? {
            return Ok(false);
        }
        if self.status.pull_request != Some(number) {
            self.status.pull_request = Some(number);
            self.status.pull_request_url = None;
            self.status.decision = verification.spec.decision;
        }
        self.status.unobserved_since = None;
        self.roll_back(status).await?;
        Ok(true)
    }

    async fn give_up_the_next_change(&self, merged: u64) -> Result<bool> {
        let next = self.ctx.api::<Proposal>().get_opt(&self.name).await?.filter(|proposal| pull_of(proposal) != Some(merged));
        if next.as_ref().is_some_and(|next| pull_of(next).is_some()) {
            return Ok(false);
        }
        if next.is_some() {
            self.forget_proposal().await?;
        }
        Ok(true)
    }

    async fn roll_back(&mut self, status: VerificationStatus) -> Result<()> {
        let reason = status.message.unwrap_or_else(|| "rollout check failed".into());
        let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
        let merged = proposal.filter(|proposal| pull_of(proposal) == self.status.pull_request && !proposal.status.as_ref().is_some_and(|status| status.earlier_change));
        let change = match (merged, self.status.pull_request) {
            (None, Some(number)) => format!("PR #{number}"),
            (merged, _) => format!("\"{}\"", merged.map(|proposal| proposal.spec.title).unwrap_or_default()),
        };
        let revert = self.revert(&change);
        self.clear_stale_proposal(&format!("{}-revert", self.name)).await?;
        self.ctx.apply(&revert).await?;
        self.reject(whole(&self.chosen()));
        self.status.verification = None;
        self.status.revert_pull_request = None;
        let mut lines = vec![reason.clone(), "A revert pull request is being opened".into()];
        lines.extend(status.evidence.into_iter().take(4));
        self.announce(format!("{} rollout failed", self.name), lines);
        self.transition(Reason::Reverting, format!("Rollout failed ({reason}), opening a revert"));
        Ok(())
    }

    fn revert(&self, change: &str) -> Proposal {
        Proposal {
            metadata: child_meta(self.remediation, &format!("{}-revert", self.name)),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: self.status.decision.as_ref().map(|decision| decision.action).unwrap_or_default(),
                title: format!("Revert {change}"),
                body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
                branch: format!("{}-revert", self.branch()),
                revert_of: self.status.pull_request,
                ..ProposalSpec::default()
            },
            status: None,
        }
    }

    async fn reverting(&mut self) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&format!("{}-revert", self.name)).await? else {
            self.settle(Reason::RevertFailed, "The revert proposal disappeared, the change is still in place");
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
                self.transition(Reason::Reverting, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => self.conclude(Reason::Reverted, format!("{pull} merged")),
            ProposalPhase::Closed => {
                let chosen = self.chosen();
                self.forget(whole(&chosen));
                self.conclude(Reason::Unverified, format!("{pull} was closed, the change stays"));
            }
            ProposalPhase::DryRun => self.settle(Reason::RevertFailed, format!("Would open: {}, the change is still in place", proposal.spec.title)),
            ProposalPhase::Failed | ProposalPhase::Blocked => {
                let reason = if reason.is_empty() { "the pull request failed".to_string() } else { reason };
                let lines = vec![reason.clone(), "Revert the change by hand".into()];
                self.notice = Some(Message { title: format!("{} revert failed", self.name), lines, url: self.status.pull_request_url.clone() });
                self.settle(Reason::RevertFailed, format!("The revert failed: {reason}"));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }
}

fn pull_of(proposal: &Proposal) -> Option<u64> {
    proposal.status.as_ref()?.pull_request.as_ref().map(|pull| pull.number)
}
