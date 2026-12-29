use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::deciding::{Choice, DISABLED};
use super::{Orchestrator, SOON};
use crate::api::*;
use crate::base::{child_meta, current};
use crate::check;
use crate::decide::actions::{self, Input};
use crate::decide::plan;
use crate::find::known::Round;
use crate::modules::forges::{PullState, Withdrawal};
use crate::r#try::proposal;
use crate::r#try::proposal::trials::{self, Outcome};
use crate::r#try::rejections::Closing;

pub const UNOBSERVED: &str = "No finding names this target any more, so no pull request opens";
pub const NO_PULL: &str = "No pull request: ";

impl Orchestrator<'_> {
    pub async fn propose(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        decision: Option<Decision>,
        dry_run: bool,
    ) -> Result<()> {
        let Some(module) = actions::find(option.action) else {
            self.settle(policy, Phase::Failed, format!("No module handles {:?}", option.action));
            return Ok(());
        };
        self.ctx.ready_to_publish().await?;
        let mut withdrawn = None;
        if let Some(number) = self.status.pull_request.filter(|_| self.status.refreshing) {
            let state = self.ctx.forge(policy).await?.pull_request(number).await?.state;
            if state != PullState::Open {
                self.ended(number, state);
                return Ok(());
            }
            let planned = self.planned().map(|decision| decision.option);
            if dry_run && planned.as_ref() != Some(&option.id) {
                let offered = |planned: &str| research.status.iter().flat_map(|status| &status.options).any(|other| other.id == planned);
                let dropped = planned.is_some_and(|planned| !offered(&planned) || self.status.rejected.contains(&planned));
                if !dropped {
                    self.keep(&format!("{} is only checked as a dry run", option.id));
                    return Ok(());
                }
                let ended = match self.withdraw(policy, number).await? {
                    Withdrawal::Done => None,
                    Withdrawal::WasMerged => Some(PullState::Merged),
                    Withdrawal::WasClosed => Some(PullState::Closed),
                };
                if let Some(state) = ended {
                    self.ended(number, state);
                    return Ok(());
                }
                self.forget_proposal().await?;
                self.unfollow().await?;
                self.status.pull_request = None;
                self.status.pull_request_url = None;
                withdrawn = Some(format!("PR #{number} was closed"));
            }
        }
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot: &snapshot,
            locations: &status.locations,
            evidence: &status.evidence,
            rejected: &self.status.rejected,
        };
        let rendered = match module.render(&input, &option, decision.as_ref()).await {
            Ok(rendered) => rendered,
            Err(error) => {
                self.setback(&option.id, format!("Option {} could not be rendered: {error:#}", option.id));
                return Ok(());
            }
        };
        let proposal = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: option.action,
                title: rendered.title,
                body: rendered.body,
                branch: format!("{}{}", policy.spec.repository.branch_prefix, self.name),
                replacements: rendered.replacements,
                changes: rendered.changes,
                files: rendered.files,
                names: actions::names(&option),
                labels: Vec::new(),
                revert_of: None,
                dry_run,
                candidate: rendered.candidate,
                fallbacks: rendered.fallbacks,
                failed_candidates: Vec::new(),
            },
            status: None,
        };
        if let Some(number) = self.status.pull_request.filter(|_| self.status.refreshing)
            && let Some(state) = self.recorded_end(number).await?
        {
            self.ended(number, state);
            return Ok(());
        }
        self.clear_stale_proposal(&self.name).await?;
        self.ctx.apply(&proposal).await?;
        self.status.proposal = Some(self.name.clone());
        self.status.proposed_decision = None;
        self.status.build = self.ctx.settings.build.clone();
        self.status.sources = Some(policy.spec.fingerprint());
        self.transition(Phase::Proposing, if dry_run { "Checking the change (dry run)" } else { "Checking the change before opening a pull request" });
        if let Some(note) = withdrawn {
            self.explain(&note);
        }
        Ok(())
    }

    pub async fn patching(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?;
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let (Some(patch), Some(research)) = (patch, research) else {
            return self.restart("Patch or research disappeared, starting again".into()).await;
        };
        let Some(status) = patch.status.clone().filter(|status| current(&patch, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            PatchPhase::Succeeded => {
                let chosen = self.chosen();
                let option = research.status.clone().and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
                let decision = self.ctx.api::<Analysis>().get_opt(&self.name).await?.and_then(|analysis| analysis.status).and_then(|status| status.decision);
                match (option, status.patched) {
                    (Some(mut option), Some(patched)) => {
                        option.target = Some(patched);
                        match policy.spec.mode(ActionKind::ImagePatch) {
                            Mode::Disabled => self.held(policy, Phase::Waiting, format!("{:?}{DISABLED}", ActionKind::ImagePatch)),
                            mode => self.propose(policy, &research, findings, option, decision, mode == Mode::DryRun).await?,
                        }
                    }
                    _ => {
                        self.setback(&chosen, "The patched image is missing, trying another option".into());
                        return Ok(Some(SOON));
                    }
                }
            }
            PatchPhase::NothingToPatch | PatchPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| format!("{:?}", status.phase));
                self.setback(&self.chosen(), format!("Patching did not help: {reason}"));
                return Ok(Some(SOON));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }

    pub async fn proposing(&mut self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&self.name).await? else {
            return self.restart("The proposal disappeared, starting again".into()).await;
        };
        if self.withheld(policy, &proposal).await? {
            return Ok(None);
        }
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(None);
        };
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        if let Some(pull) = &status.pull_request {
            self.status.pull_request = Some(pull.number);
            self.status.pull_request_url = Some(pull.url.clone());
        }
        let outdated = match status.phase {
            ProposalPhase::Outdated if findings.is_empty() && number.is_none() => {
                self.settle(policy, Phase::Clean, UNOBSERVED);
                return Ok(None);
            }
            ProposalPhase::Outdated => plan::outdated(self.ctx, policy, &self.name, &self.status, findings, round).await?,
            ProposalPhase::Pending | ProposalPhase::Gated | ProposalPhase::Trialing | ProposalPhase::Merged | ProposalPhase::Closed => None,
            _ if self.phase() == Phase::Proposed && number.is_some() => plan::stale(self.ctx, policy, &self.status, findings, round),
            _ => None,
        };
        if let Some(cause) = outdated {
            return self.refresh(policy, findings, round, cause).await;
        }
        let reason = status.message.clone().unwrap_or_default();
        if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
            self.status.refreshing = false;
        }
        if proposal::settled(&status) && status.phase != ProposalPhase::Merged {
            self.drop_pending_verification().await?;
        }
        match status.phase {
            ProposalPhase::Blocked | ProposalPhase::DryRun | ProposalPhase::Failed | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated
                if number.is_some() =>
            {
                self.transition(Phase::Proposed, reason)
            }
            ProposalPhase::Blocked if status.blocked_by_hostnames => self.held(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Blocked => {
                self.reject(&self.chosen());
                return self.restart(format!("The change did not pass the checks: {reason}")).await;
            }
            ProposalPhase::DryRun => match policy.spec.mode(proposal.spec.action) {
                Mode::Disabled => self.settle(policy, Phase::Waiting, format!("{:?}{DISABLED}", proposal.spec.action)),
                _ => self.settle(policy, Phase::DryRun, format!("Would open: {}", proposal.spec.title)),
            },
            ProposalPhase::TrialFailed => {
                self.reject(&self.chosen());
                self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}"));
            }
            ProposalPhase::Inconclusive | ProposalPhase::Repeated => self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Unneeded => {
                self.status.refreshing = false;
                self.settle(policy, Phase::Clean, reason);
            }
            ProposalPhase::Draft | ProposalPhase::Open => {
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                if let Some(note) = self.switch(policy, findings, &proposal, &status).await? {
                    self.transition(Phase::Proposed, format!("{pull}: {note}"));
                    return Ok(None);
                }
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                if self.phase() != Phase::Proposed && self.before.pull_request != number {
                    self.announce(format!("{pull} opened: {}", proposal.spec.title), vec![format!("Remediation {}", self.name)]);
                }
                if let Some(number) = number
                    && !proposal.spec.dry_run
                {
                    self.prepare_verification(policy, findings, number).await?;
                }
                self.transition(Phase::Proposed, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => {
                if status.earlier_change {
                    self.status.decision = None;
                }
                let chosen = self.chosen();
                let texts: Vec<&str> = match proposal.spec.action {
                    ActionKind::ValuesImageOverride => proposal.spec.changes.iter().map(|change| change.value.as_str()).collect(),
                    _ => proposal.spec.replacements.iter().map(|text| text.replace.as_str()).collect(),
                };
                let contained = |image: &ImageTarget| texts.is_empty() || image.digest.as_ref().is_none_or(|digest| texts.iter().any(|text| text.contains(digest)));
                let planned = self
                    .ctx
                    .api::<Research>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|research| research.status)
                    .and_then(|status| status.options.into_iter().find(|option| option.id == chosen))
                    .and_then(|option| option.target)
                    .map(|target| if contained(&target) { target } else { ImageTarget { digest: None, ..target } });
                let patched = self
                    .ctx
                    .api::<Patch>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|patch| patch.status)
                    .filter(|status| status.phase == PatchPhase::Succeeded)
                    .and_then(|status| status.patched)
                    .filter(contained);
                let expected = match self.status.decision.as_ref().map(|decision| decision.action) {
                    Some(ActionKind::ImagePatch) => patched.or(planned),
                    _ => planned,
                }
                .into_iter()
                .collect();
                let mut workloads: Vec<WorkloadRef> = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
                let prepared = self.ctx.api::<Verification>().get_opt(&self.name).await?.filter(|existing| existing.spec.pull_request == number);
                workloads.extend(prepared.map(|existing| existing.spec.workloads).unwrap_or_default());
                let verification = Verification {
                    metadata: child_meta(self.remediation, &self.name),
                    spec: VerificationSpec {
                        remediation: self.name.clone(),
                        proposal: self.name.clone(),
                        merged_sha: status.pull_request.as_ref().and_then(|pull| pull.merged_sha.clone()).unwrap_or_default(),
                        pull_request: number,
                        expected_images: expected,
                        workloads: check::unique(&workloads),
                        deadline_minutes: policy.spec.limits.verification_minutes,
                        soak_minutes: policy.spec.limits.verification_soak_minutes,
                    },
                    status: None,
                };
                self.ctx.apply(&verification).await?;
                self.status.verification = Some(self.name.clone());
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                let merged = if status.earlier_change { "merged with an earlier change" } else { "merged" };
                self.transition(Phase::Verifying, format!("{pull} {merged}, checking the rollout"));
            }
            ProposalPhase::Closed => {
                let closing = self.closing(policy, number).await?;
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                if status.earlier_change {
                    self.record(closing);
                    return self.restart(format!("{pull} with an earlier change was closed, checking the findings again")).await;
                }
                if closing == Closing::Withdrawn {
                    self.settle(policy, Phase::Waiting, format!("{NO_PULL}{pull} was closed, but not by a person"));
                } else {
                    let chosen = self.chosen();
                    let note = self.declined(&pull, closing, &chosen);
                    self.settle(policy, Phase::Rejected, note);
                }
            }
            ProposalPhase::Failed => self.settle(policy, Phase::Failed, if reason.is_empty() { "The pull request failed".into() } else { reason }),
            _ if !reason.is_empty() => self.transition(self.phase(), reason),
            _ => {}
        }
        Ok(None)
    }

    async fn switch(&mut self, policy: &RemediationPolicy, findings: &[Finding], proposal: &Proposal, status: &ProposalStatus) -> Result<Option<String>> {
        let spec = &proposal.spec;
        if !policy.spec.trial.enabled || spec.dry_run || spec.revert_of.is_some() {
            return Ok(None);
        }
        let current = status.candidate.clone().unwrap_or_else(|| spec.candidate_name().to_string());
        let records: Vec<TrialResult> = status.trials.iter().filter(|record| record.candidate == current).cloned().collect();
        let problem = match trials::combine(&records) {
            Outcome::Failed(_) => "failed its trial in the cluster",
            Outcome::Untested(_) => "could not be tested in the cluster",
            _ => return Ok(None),
        };
        let next = spec.candidates().into_iter().skip_while(|candidate| candidate.name != current).nth(1);
        let switched = match next {
            Some(next) => spec.promoted(&next.name),
            None if spec.candidate.is_empty() && spec.fallbacks.is_empty() => self.laddered(policy, findings, spec).await?,
            None => None,
        };
        let Some(mut switched) = switched else {
            return Ok(None);
        };
        if !switched.failed_candidates.contains(&current) {
            switched.failed_candidates.push(current.clone());
        }
        let note = format!("candidate {current} {problem}, trying {}", switched.candidate_name());
        self.ctx.apply(&Proposal { metadata: child_meta(self.remediation, &self.name), spec: switched, status: None }).await?;
        Ok(Some(note))
    }

    async fn laddered(&self, policy: &RemediationPolicy, findings: &[Finding], spec: &ProposalSpec) -> Result<Option<ProposalSpec>> {
        let Some(decided) = self.status.decision.clone() else {
            return Ok(None);
        };
        let Some((research, option, choice)) = self.stored(&decided).await? else {
            return Ok(None);
        };
        let Some(module) = actions::find(option.action) else {
            return Ok(None);
        };
        let decision = match choice {
            Choice::Analyst(decision, _) => Some(*decision),
            Choice::Fallback(_) => None,
        };
        self.ctx.ready_to_publish().await?;
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot: &snapshot,
            locations: &status.locations,
            evidence: &status.evidence,
            rejected: &self.status.rejected,
        };
        let Ok(rendered) = module.render(&input, &option, decision.as_ref()).await else {
            return Ok(None);
        };
        if rendered.fallbacks.is_empty() {
            return Ok(None);
        }
        Ok(Some(ProposalSpec {
            title: rendered.title,
            body: rendered.body,
            replacements: rendered.replacements,
            changes: rendered.changes,
            files: rendered.files,
            names: actions::names(&option),
            candidate: rendered.candidate,
            fallbacks: rendered.fallbacks,
            ..spec.clone()
        }))
    }

    async fn forget_proposal(&self) -> Result<()> {
        let api = self.ctx.api::<Proposal>();
        if api.get_opt(&self.name).await?.is_some() {
            api.delete(&self.name, &DeleteParams::default()).await?;
        }
        Ok(())
    }

    pub async fn clear_stale_proposal(&self, name: &str) -> Result<()> {
        let api = self.ctx.api::<Proposal>();
        if let Some(existing) = api.get_opt(name).await? {
            let status = existing.status.as_ref().filter(|status| current(&existing, status.observed_generation));
            let change = existing.spec.revert_of.is_none();
            let stale = status.is_some_and(|status| match status.phase {
                ProposalPhase::Closed => change,
                ProposalPhase::Merged => change || status.earlier_change,
                _ if status.pull_request.is_some() => false,
                ProposalPhase::Failed | ProposalPhase::Inconclusive | ProposalPhase::Unneeded | ProposalPhase::Repeated => true,
                ProposalPhase::DryRun => !existing.spec.dry_run,
                ProposalPhase::Blocked => status.blocked_by_hostnames,
                _ => false,
            });
            if stale {
                api.delete(name, &DeleteParams::default()).await?;
            }
        }
        Ok(())
    }

    async fn withheld(&mut self, policy: &RemediationPolicy, proposal: &Proposal) -> Result<bool> {
        let action = proposal.spec.action;
        let mode = policy.spec.mode(action);
        let waiting = match &proposal.status {
            Some(status) if current(proposal, status.observed_generation) => matches!(status.phase, ProposalPhase::Pending | ProposalPhase::Outdated | ProposalPhase::Gated),
            Some(status) => !matches!(status.phase, ProposalPhase::Draft | ProposalPhase::Open),
            None => true,
        };
        if self.phase() != Phase::Proposing || proposal.spec.dry_run || mode == Mode::Propose || !waiting {
            return Ok(false);
        }
        let dry_run = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec { dry_run: true, ..proposal.spec.clone() },
            status: None,
        };
        self.ctx.apply(&dry_run).await?;
        let message = match mode {
            Mode::Disabled => format!("{action:?}{DISABLED}, withdrawing the change"),
            _ => format!("Policy no longer allows {action:?} pull requests, checking the change as a dry run"),
        };
        self.transition(Phase::Proposing, message);
        Ok(true)
    }
}
