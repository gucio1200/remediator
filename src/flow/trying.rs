use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::deciding::{Choice, disabled};
use super::pull_request::{NO_PULL, kept};
use super::{GONE, Orchestrator, SOON};
use crate::api::*;
use crate::base::{child_meta, current};
use crate::decide::actions::{self, Input, Rendered};
use crate::decide::plan::{self, Cause};
use crate::find::known::Round;
use crate::r#try::proposal;
use crate::r#try::proposal::trials::{self, Outcome};
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::repo::Snapshot;

pub const UNOBSERVED: &str = "No finding names this target any more, so no pull request opens";

fn ended_without_pull(phase: ProposalPhase) -> bool {
    matches!(
        phase,
        ProposalPhase::Blocked | ProposalPhase::DryRun | ProposalPhase::Failed | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated
    )
}

fn elsewhere(policy: &RemediationPolicy, patch: &PatchSpec) -> bool {
    let prefix = policy.spec.patched_prefix().unwrap_or_default();
    let target = ImageRef::parse(&patch.base.to_string()).and_then(|base| engine::patched_target(prefix, &base));
    target.is_none_or(|target| target.to_string() != patch.target)
}

impl Orchestrator<'_> {
    pub async fn trying(&mut self, round: &Round) -> Result<Option<Duration>> {
        match self.status.state() {
            Reason::Patching => self.patching(round).await,
            _ => self.following(round).await,
        }
    }

    pub async fn propose(&mut self, research: &Research, option: RemediationOption, decision: Option<Decision>, patch: Option<&PatchStatus>, dry_run: bool) -> Result<()> {
        let Some(module) = actions::find(option.action) else {
            self.settle(Reason::ProposalFailed, format!("No module handles {:?}", option.action));
            return Ok(());
        };
        self.ctx.ready_to_publish().await?;
        let ControlFlow::Continue(withdrawn) = self.make_way(research, &option, dry_run).await? else {
            return Ok(());
        };
        let snapshot = self.ctx.snapshot(self.policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input { patch, ..self.input(&snapshot, &status) };
        let rendered = match module.render(&input, &option, decision.as_ref()).await {
            Ok(rendered) => rendered,
            Err(error) => {
                self.setback(&self.attempt(), format!("Option {} could not be rendered: {error:#}", option.id));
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
        self.ctx.apply(&self.proposal(&option, rendered, dry_run)).await?;
        self.status.proposal = Some(self.name.clone());
        self.status.proposed_decision = None;
        self.status.build = self.ctx.settings.build.clone();
        self.status.sources = Some(self.policy.spec.fingerprint());
        self.transition(Reason::Testing, if dry_run { "Checking the change (dry run)" } else { "Checking the change before opening a pull request" });
        if let Some(note) = withdrawn {
            self.explain(&note);
        }
        Ok(())
    }

    pub fn input<'b>(&'b self, snapshot: &'b Snapshot, research: &'b ResearchStatus) -> Input<'b> {
        Input {
            ctx: self.ctx,
            policy: self.policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings: self.findings,
            snapshot,
            locations: &research.locations,
            evidence: &research.evidence,
            rejected: &self.status.rejected,
            patch: None,
        }
    }

    fn proposal(&self, option: &RemediationOption, rendered: Rendered, dry_run: bool) -> Proposal {
        Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: option.action,
                title: rendered.title,
                body: rendered.body,
                branch: self.branch(),
                packages: rendered.packages,
                findings: rendered.findings,
                replacements: rendered.replacements,
                changes: rendered.changes,
                names: actions::names(option),
                dry_run,
                candidate: rendered.candidate,
                fallbacks: rendered.fallbacks,
                ..ProposalSpec::default()
            },
            status: None,
        }
    }

    async fn patching(&mut self, round: &Round) -> Result<Option<Duration>> {
        if let Some(number) = self.refreshed_pull()
            && let Some(state) = self.recorded_end(number).await?
        {
            self.ended(number, state);
            return Ok(Some(SOON));
        }
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?;
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let (Some(patch), Some(research)) = (patch, research) else {
            return self.restart("Patch or research disappeared, starting again".into()).await;
        };
        let Some(status) = patch.status.clone().filter(|status| current(&patch, status.observed_generation)) else {
            return Ok(None);
        };
        let outdated = matches!(status.waiting_for, None | Some(PatchWait::Build | PatchWait::PullRequest)) && self.due();
        match status.phase {
            PatchPhase::Pending | PatchPhase::Succeeded if self.findings.is_empty() => {
                self.held(Reason::Clean, GONE.into());
                self.status.seed = None;
                Ok(None)
            }
            PatchPhase::Succeeded => self.patched(&research, &status).await,
            PatchPhase::NothingToPatch | PatchPhase::Unsupported | PatchPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| format!("{:?}", status.phase));
                let option = if status.phase == PatchPhase::Unsupported { whole(&self.chosen()).to_string() } else { self.attempt() };
                self.setback(&option, format!("Patching did not help: {reason}"));
                Ok(Some(SOON))
            }
            PatchPhase::Pending if self.status.seed.as_ref() != Some(&round.seed) => self.research(round, Cause::Changed).await,
            PatchPhase::Pending if self.policy.spec.mode(ActionKind::ImagePatch) != Mode::Propose => {
                self.restart("The policy no longer builds patched images, checking the options again".into()).await
            }
            PatchPhase::Pending if elsewhere(self.policy, &patch.spec) => {
                self.restart("The policy names another registry for patched images, checking the options again".into()).await
            }
            PatchPhase::Pending if outdated => self.research(&Round::new(Known::of(self.findings), &self.status.rejected), Cause::Due).await,
            _ => {
                if status.waiting_for.is_some_and(PatchWait::needs_help) {
                    self.status.problem = status.message.clone();
                }
                self.transition(Reason::Patching, status.message.unwrap_or_else(|| format!("Building {}", patch.spec.target)));
                Ok(Some(Duration::from_secs(300)))
            }
        }
    }

    pub async fn cancel_build(&mut self) -> Result<()> {
        if self.before.reason != Some(Reason::Patching) || self.status.state() == Reason::Patching {
            return Ok(());
        }
        let patches = self.ctx.api::<Patch>();
        let waits = |patch: Patch| patch.status.is_none_or(|status| status.phase == PatchPhase::Pending);
        if patches.get_opt(&self.name).await?.is_some_and(waits) {
            patches.delete(&self.name, &DeleteParams::default()).await?;
            self.status.patch = None;
        }
        Ok(())
    }

    async fn patched(&mut self, research: &Research, patch: &PatchStatus) -> Result<Option<Duration>> {
        let chosen = self.chosen();
        let option = research.status.clone().and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
        let decision = self.ctx.api::<Analysis>().get_opt(&self.name).await?.and_then(|analysis| analysis.status).and_then(|status| status.decision);
        let (Some(option), Some(image)) = (option, patch.patched.clone()) else {
            self.setback(&self.attempt(), "The patched image is missing, trying another option".into());
            return Ok(Some(SOON));
        };
        let option = RemediationOption { target: Some(image), ..option };
        match self.policy.spec.mode(ActionKind::ImagePatch) {
            Mode::Disabled => self.held(Reason::Disabled, disabled(ActionKind::ImagePatch)),
            mode => self.propose(research, option, decision, Some(patch), mode == Mode::DryRun).await?,
        }
        Ok(None)
    }

    pub async fn following(&mut self, round: &Round) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&self.name).await? else {
            return self.restart("The proposal disappeared, starting again".into()).await;
        };
        if self.withheld(&proposal).await? {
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
        if status.phase == ProposalPhase::Outdated && self.findings.is_empty() && !opened {
            self.settle(Reason::Clean, UNOBSERVED);
            return Ok(None);
        }
        if let Some(cause) = self.news(&status, round).await? {
            return self.refresh(round, cause).await;
        }
        if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
            self.status.refreshing = false;
        }
        if proposal::settled(&status) && status.phase != ProposalPhase::Merged {
            self.drop_pending_verification().await?;
        }
        match status.phase {
            ProposalPhase::Draft | ProposalPhase::Open => self.opened(&proposal, &status).await?,
            ProposalPhase::Merged => self.merged(&proposal, &status).await?,
            ProposalPhase::Closed => return self.closed(&status).await,
            phase if opened && ended_without_pull(phase) => self.transition(Reason::Open, kept(&status)),
            _ => return self.unopened(&proposal.spec, &status).await,
        }
        Ok(None)
    }

    async fn news(&self, status: &ProposalStatus, round: &Round) -> Result<Option<Cause>> {
        match status.phase {
            ProposalPhase::Outdated => plan::outdated(self.ctx, self.policy, &self.name, &self.status, self.findings, round).await,
            ProposalPhase::Pending | ProposalPhase::Gated | ProposalPhase::Trialing | ProposalPhase::Merged | ProposalPhase::Closed => Ok(None),
            _ if self.status.state() == Reason::Open && status.pull_request.is_some() => Ok(plan::stale(self.ctx, self.policy, &self.status, self.findings, round)),
            _ => Ok(None),
        }
    }

    async fn unopened(&mut self, spec: &ProposalSpec, status: &ProposalStatus) -> Result<Option<Duration>> {
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Blocked if status.blocked_by_hostnames => self.held(Reason::Blocked, format!("{NO_PULL}{reason}")),
            ProposalPhase::Blocked => {
                self.reject(&self.attempt());
                return self.restart(format!("The change did not pass the checks: {reason}")).await;
            }
            ProposalPhase::DryRun if self.policy.spec.mode(spec.action) == Mode::Disabled => self.settle(Reason::Disabled, disabled(spec.action)),
            ProposalPhase::DryRun => self.settle(Reason::DryRun, format!("Would open: {}", spec.title)),
            ProposalPhase::TrialFailed => {
                self.reject(whole(&self.chosen()));
                self.settle(Reason::TrialFailed, format!("{NO_PULL}{reason}"));
            }
            ProposalPhase::Inconclusive => self.settle(Reason::Inconclusive, format!("{NO_PULL}{reason}")),
            ProposalPhase::Repeated => self.settle(Reason::Repeated, format!("{NO_PULL}{reason}")),
            ProposalPhase::Unneeded => {
                self.status.refreshing = false;
                self.settle(Reason::Clean, reason);
            }
            ProposalPhase::Failed if reason.is_empty() => self.settle(Reason::ProposalFailed, "The pull request failed"),
            ProposalPhase::Failed => self.settle(Reason::ProposalFailed, reason),
            _ if !reason.is_empty() => self.transition(self.status.state(), reason),
            _ => {}
        }
        Ok(None)
    }

    pub async fn switch(&mut self, proposal: &Proposal, status: &ProposalStatus) -> Result<Option<String>> {
        let spec = &proposal.spec;
        if !self.policy.spec.trial.enabled || spec.dry_run || spec.revert_of.is_some() {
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
            None if spec.candidate.is_empty() && spec.fallbacks.is_empty() => self.laddered(spec).await?,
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

    async fn laddered(&self, spec: &ProposalSpec) -> Result<Option<ProposalSpec>> {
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
        let snapshot = self.ctx.snapshot(self.policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let Ok(rendered) = module.render(&self.input(&snapshot, &status), &option, decision.as_ref()).await else {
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

    async fn withheld(&mut self, proposal: &Proposal) -> Result<bool> {
        let action = proposal.spec.action;
        let mode = self.policy.spec.mode(action);
        let waiting = match &proposal.status {
            Some(status) if current(proposal, status.observed_generation) => matches!(status.phase, ProposalPhase::Pending | ProposalPhase::Outdated | ProposalPhase::Gated),
            Some(status) => !matches!(status.phase, ProposalPhase::Draft | ProposalPhase::Open),
            None => true,
        };
        if self.status.state() != Reason::Testing || proposal.spec.dry_run || mode == Mode::Propose || !waiting {
            return Ok(false);
        }
        let dry_run = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec { dry_run: true, ..proposal.spec.clone() },
            status: None,
        };
        self.ctx.apply(&dry_run).await?;
        let message = match mode {
            Mode::Disabled => format!("{}, withdrawing the change", disabled(action)),
            _ => format!("Policy no longer allows {action:?} pull requests, checking the change as a dry run"),
        };
        self.transition(Reason::Testing, message);
        Ok(true)
    }
}
