use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::Orchestrator;
use super::pull_request::label;
use super::repairs::waited_for_origin;
use crate::api::*;
use crate::base::{child_meta, current};
use crate::check;
use crate::modules::notifiers::Message;

impl Orchestrator<'_> {
    pub async fn prepare_verification(&self, policy: &RemediationPolicy, findings: &[Finding], number: u64) -> Result<()> {
        let existing = self.ctx.api::<Verification>().get_opt(&self.name).await?;
        if existing.is_some_and(|existing| existing.spec.pull_request == Some(number) && existing.spec.merged_sha.is_empty()) {
            return Ok(());
        }
        let workloads = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
        self.ctx.apply(&self.verification(self.checked(policy, Some(number), workloads))).await?;
        Ok(())
    }

    fn checked(&self, policy: &RemediationPolicy, pull_request: Option<u64>, workloads: Vec<WorkloadRef>) -> VerificationSpec {
        VerificationSpec {
            remediation: self.name.clone(),
            proposal: self.name.clone(),
            pull_request,
            workloads,
            deadline_minutes: policy.spec.limits.verification_minutes,
            soak_minutes: policy.spec.limits.verification_soak_minutes,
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

    pub async fn merged(&mut self, policy: &RemediationPolicy, findings: &[Finding], proposal: &Proposal, status: &ProposalStatus) -> Result<()> {
        if status.earlier_change {
            self.status.decision = None;
        }
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        let expected_images = self.expected_images(&proposal.spec).await?;
        let prepared = self.ctx.api::<Verification>().get_opt(&self.name).await?.filter(|existing| existing.spec.pull_request == number);
        let mut workloads: Vec<WorkloadRef> = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
        workloads.extend(prepared.map(|existing| existing.spec.workloads).unwrap_or_default());
        let merged_sha = status.pull_request.as_ref().and_then(|pull| pull.merged_sha.clone()).unwrap_or_default();
        let spec = VerificationSpec { merged_sha, expected_images, ..self.checked(policy, number, check::unique(&workloads)) };
        self.ctx.apply(&self.verification(spec)).await?;
        self.status.verification = Some(self.name.clone());
        let merged = if status.earlier_change { "merged with an earlier change" } else { "merged" };
        self.transition(Phase::Verifying, format!("{} {merged}, checking the rollout", label(status)));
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
        let option = research.and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
        let planned = option.and_then(|option| option.target).map(|target| if contained(&target) { target } else { ImageTarget { digest: None, ..target } });
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?.and_then(|patch| patch.status);
        let patched = patch.filter(|status| status.phase == PatchPhase::Succeeded).and_then(|status| status.patched).filter(contained);
        let patching = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::ImagePatch);
        Ok(patched.filter(|_| patching).or(planned).into_iter().collect())
    }

    pub async fn verifying(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return self.restart("The verification disappeared, starting again".into()).await;
        };
        let Some(status) = verification.status.clone().filter(|status| current(&verification, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(120)));
        };
        if status.phase == VerificationPhase::Failed && status.baseline.is_none() && status.message.as_deref().is_some_and(waited_for_origin) {
            self.ctx.api::<Verification>().delete(&self.name, &DeleteParams::default()).await?;
            self.ctx.apply(&self.verification(verification.spec)).await?;
            self.transition(Phase::Verifying, "Checking the rollout again: the earlier check only waited for a later commit");
            return Ok(Some(Duration::from_secs(120)));
        }
        match status.phase {
            VerificationPhase::Passed => self.passed(policy, status),
            VerificationPhase::Inconclusive => self.unproven(policy, status),
            VerificationPhase::Failed => self.roll_back(policy, status).await?,
            _ => return Ok(Some(Duration::from_secs(120))),
        }
        Ok(None)
    }

    fn passed(&mut self, policy: &RemediationPolicy, status: VerificationStatus) {
        let excepted = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::Exception);
        let phase = if excepted { Phase::Excepted } else { Phase::Verified };
        let reason = status.message.unwrap_or_else(|| "the rollout is healthy".into());
        self.announce(format!("{} verified", self.name), vec![reason.clone()]);
        self.conclude(policy, phase, format!("Verified: {reason}"));
    }

    fn unproven(&mut self, policy: &RemediationPolicy, status: VerificationStatus) {
        let reason = status.message.unwrap_or_else(|| "the rollout could not be judged".into());
        let mut lines = vec![reason.clone(), "No revert: the problem is not attributable to the change".into()];
        lines.extend(status.evidence.into_iter().take(4));
        self.announce(format!("{} could not be verified", self.name), lines);
        self.conclude(policy, Phase::Unverified, format!("Not verified, no revert: {reason}"));
    }

    async fn roll_back(&mut self, policy: &RemediationPolicy, status: VerificationStatus) -> Result<()> {
        let reason = status.message.unwrap_or_else(|| "rollout check failed".into());
        let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
        let merged = proposal.filter(|proposal| !proposal.status.as_ref().is_some_and(|status| status.earlier_change));
        let change = match (merged, self.status.pull_request) {
            (None, Some(number)) => format!("PR #{number}"),
            (merged, _) => format!("\"{}\"", merged.map(|proposal| proposal.spec.title).unwrap_or_default()),
        };
        let revert = self.revert(policy, &change);
        self.clear_stale_proposal(&format!("{}-revert", self.name)).await?;
        self.ctx.apply(&revert).await?;
        self.reject(&self.chosen());
        self.status.revert_pull_request = None;
        let mut lines = vec![reason.clone(), "A revert pull request is being opened".into()];
        lines.extend(status.evidence.into_iter().take(4));
        self.announce(format!("{} rollout failed", self.name), lines);
        self.transition(Phase::Reverting, format!("Rollout failed ({reason}), opening a revert"));
        Ok(())
    }

    fn revert(&self, policy: &RemediationPolicy, change: &str) -> Proposal {
        Proposal {
            metadata: child_meta(self.remediation, &format!("{}-revert", self.name)),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: self.status.decision.as_ref().map(|decision| decision.action).unwrap_or_default(),
                title: format!("Revert {change}"),
                body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
                branch: format!("{}-revert", self.branch(policy)),
                revert_of: self.status.pull_request,
                ..ProposalSpec::default()
            },
            status: None,
        }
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
