use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::deciding::{Choice, DISABLED};
use super::{Orchestrator, SOON};
use crate::api::*;
use crate::base::{child_meta, current};
use crate::decide::actions::{self, Input, Rendered};
use crate::decide::plan::{self, Cause};
use crate::find::known::Round;
use crate::r#try::proposal;
use crate::r#try::proposal::trials::{self, Outcome};
use crate::tools::repo::Snapshot;

pub const UNOBSERVED: &str = "No finding names this target any more, so no pull request opens";
pub const NO_PULL: &str = "No pull request: ";

fn ended_without_pull(phase: ProposalPhase) -> bool {
    matches!(
        phase,
        ProposalPhase::Blocked | ProposalPhase::DryRun | ProposalPhase::Failed | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated
    )
}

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
        let ControlFlow::Continue(withdrawn) = self.make_way(policy, research, &option, dry_run).await? else {
            return Ok(());
        };
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let rendered = module.render(&self.input(policy, findings, &snapshot, &status), &option, decision.as_ref()).await;
        let rendered = match rendered {
            Ok(rendered) => rendered,
            Err(error) => {
                self.setback(&option.id, format!("Option {} could not be rendered: {error:#}", option.id));
                return Ok(());
            }
        };
        if let Some(number) = self.refreshed_pull()
            && let Some(state) = self.recorded_end(number).await?
        {
            self.ended(number, state);
            return Ok(());
        }
        self.clear_stale_proposal(&self.name).await?;
        self.ctx.apply(&self.proposal(policy, &option, rendered, dry_run)).await?;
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

    pub fn input<'b>(&'b self, policy: &'b RemediationPolicy, findings: &'b [Finding], snapshot: &'b Snapshot, research: &'b ResearchStatus) -> Input<'b> {
        Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot,
            locations: &research.locations,
            evidence: &research.evidence,
            rejected: &self.status.rejected,
        }
    }

    fn proposal(&self, policy: &RemediationPolicy, option: &RemediationOption, rendered: Rendered, dry_run: bool) -> Proposal {
        Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: option.action,
                title: rendered.title,
                body: rendered.body,
                branch: self.branch(policy),
                replacements: rendered.replacements,
                changes: rendered.changes,
                files: rendered.files,
                names: actions::names(option),
                dry_run,
                candidate: rendered.candidate,
                fallbacks: rendered.fallbacks,
                ..ProposalSpec::default()
            },
            status: None,
        }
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
            PatchPhase::Succeeded => self.patched(policy, findings, &research, status.patched).await,
            PatchPhase::NothingToPatch | PatchPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| format!("{:?}", status.phase));
                self.setback(&self.chosen(), format!("Patching did not help: {reason}"));
                Ok(Some(SOON))
            }
            _ => Ok(Some(Duration::from_secs(300))),
        }
    }

    async fn patched(&mut self, policy: &RemediationPolicy, findings: &[Finding], research: &Research, image: Option<ImageTarget>) -> Result<Option<Duration>> {
        let chosen = self.chosen();
        let option = research.status.clone().and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
        let decision = self.ctx.api::<Analysis>().get_opt(&self.name).await?.and_then(|analysis| analysis.status).and_then(|status| status.decision);
        let (Some(option), Some(image)) = (option, image) else {
            self.setback(&chosen, "The patched image is missing, trying another option".into());
            return Ok(Some(SOON));
        };
        let option = RemediationOption { target: Some(image), ..option };
        match policy.spec.mode(ActionKind::ImagePatch) {
            Mode::Disabled => self.held(policy, Phase::Waiting, format!("{:?}{DISABLED}", ActionKind::ImagePatch)),
            mode => self.propose(policy, research, findings, option, decision, mode == Mode::DryRun).await?,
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
        if let Some(pull) = &status.pull_request {
            self.status.pull_request = Some(pull.number);
            self.status.pull_request_url = Some(pull.url.clone());
        }
        let opened = status.pull_request.is_some();
        if status.phase == ProposalPhase::Outdated && findings.is_empty() && !opened {
            self.settle(policy, Phase::Clean, UNOBSERVED);
            return Ok(None);
        }
        if let Some(cause) = self.news(policy, &status, findings, round).await? {
            return self.refresh(policy, findings, round, cause).await;
        }
        if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
            self.status.refreshing = false;
        }
        if proposal::settled(&status) && status.phase != ProposalPhase::Merged {
            self.drop_pending_verification().await?;
        }
        match status.phase {
            ProposalPhase::Draft | ProposalPhase::Open => self.opened(policy, findings, &proposal, &status).await?,
            ProposalPhase::Merged => self.merged(policy, findings, &proposal, &status).await?,
            ProposalPhase::Closed => return self.closed(policy, &status).await,
            phase if opened && ended_without_pull(phase) => self.transition(Phase::Proposed, status.message.unwrap_or_default()),
            _ => return self.unopened(policy, &proposal.spec, &status).await,
        }
        Ok(None)
    }

    async fn news(&self, policy: &RemediationPolicy, status: &ProposalStatus, findings: &[Finding], round: &Round) -> Result<Option<Cause>> {
        match status.phase {
            ProposalPhase::Outdated => plan::outdated(self.ctx, policy, &self.name, &self.status, findings, round).await,
            ProposalPhase::Pending | ProposalPhase::Gated | ProposalPhase::Trialing | ProposalPhase::Merged | ProposalPhase::Closed => Ok(None),
            _ if self.phase() == Phase::Proposed && status.pull_request.is_some() => Ok(plan::stale(self.ctx, policy, &self.status, findings, round)),
            _ => Ok(None),
        }
    }

    async fn unopened(&mut self, policy: &RemediationPolicy, spec: &ProposalSpec, status: &ProposalStatus) -> Result<Option<Duration>> {
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Blocked if status.blocked_by_hostnames => self.held(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Blocked => {
                self.reject(&self.chosen());
                return self.restart(format!("The change did not pass the checks: {reason}")).await;
            }
            ProposalPhase::DryRun if policy.spec.mode(spec.action) == Mode::Disabled => {
                self.settle(policy, Phase::Waiting, format!("{:?}{DISABLED}", spec.action))
            }
            ProposalPhase::DryRun => self.settle(policy, Phase::DryRun, format!("Would open: {}", spec.title)),
            ProposalPhase::TrialFailed => {
                self.reject(&self.chosen());
                self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}"));
            }
            ProposalPhase::Inconclusive | ProposalPhase::Repeated => self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Unneeded => {
                self.status.refreshing = false;
                self.settle(policy, Phase::Clean, reason);
            }
            ProposalPhase::Failed if reason.is_empty() => self.settle(policy, Phase::Failed, "The pull request failed"),
            ProposalPhase::Failed => self.settle(policy, Phase::Failed, reason),
            _ if !reason.is_empty() => self.transition(self.phase(), reason),
            _ => {}
        }
        Ok(None)
    }

    pub async fn switch(&mut self, policy: &RemediationPolicy, findings: &[Finding], proposal: &Proposal, status: &ProposalStatus) -> Result<Option<String>> {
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
        let Ok(rendered) = module.render(&self.input(policy, findings, &snapshot, &status), &option, decision.as_ref()).await else {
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

    pub async fn forget_proposal(&self) -> Result<()> {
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
