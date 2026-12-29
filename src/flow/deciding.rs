use std::time::Duration;

use anyhow::Result;
use kube::ResourceExt;
use kube::api::DeleteParams;
use tracing::info;

use super::status::DEFERRED;
use super::{Orchestrator, log};
use crate::api::*;
use crate::base::metrics::{DecisionLabels, ReasonLabel};
use crate::base::{child_meta, current};
use crate::decide::actions::{self, ActionModule};
use crate::decide::plan::Cause;
use crate::find::known::Round;
use crate::flow::log::Trigger;

fn policy_note(action: ActionKind, mode: Mode) -> Option<String> {
    let in_cluster = actions::find(action).is_some_and(|module| module.in_cluster());
    match mode {
        Mode::Propose if in_cluster => Some(format!("Policy now allows {action:?} in the cluster")),
        Mode::Propose => Some(format!("Policy now allows {action:?} pull requests")),
        Mode::DryRun => Some(format!("Policy now runs {action:?} as a dry run")),
        Mode::Disabled => None,
    }
}

pub const DISABLED: &str = " is disabled in the policy";

fn deferred_note(action: ActionKind, mode: Mode) -> String {
    let now = match mode {
        Mode::Propose => "allowed",
        Mode::DryRun => "a dry run",
        Mode::Disabled => "disabled",
    };
    format!("{action:?} is now {now} in the policy")
}

#[derive(Clone)]
pub enum Choice {
    Analyst(Box<Decision>, Option<String>),
    Fallback(Option<String>),
}

pub fn trigger(cause: Cause, before: &RemediationStatus, previous: Option<&ResearchSpec>, findings: &[Finding], rejected: &[String]) -> Trigger {
    let names: Vec<String> = findings.iter().map(|finding| finding.name_any()).collect();
    let (added, removed): (Vec<String>, Vec<String>) = match previous {
        Some(previous) => (
            names.iter().filter(|name| !previous.findings.contains(name)).cloned().collect(),
            previous.findings.iter().filter(|name| !names.contains(name)).cloned().collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let newly_rejected: Vec<&str> =
        previous.map(|previous| rejected.iter().filter(|id| !previous.rejected.contains(id)).map(String::as_str).collect()).unwrap_or_default();
    let (reason, detail) = match cause {
        Cause::Start if before.phase.is_none() => ("new", format!("{} findings name this target", names.len())),
        Cause::Start => ("retry", before.message.clone().filter(|message| !message.is_empty()).unwrap_or_else(|| "the remediation started again".into())),
        Cause::Missing => ("research-missing", "the Research object disappeared".into()),
        Cause::Due => (
            "re-evaluation",
            match &before.next_evaluation {
                Some(at) => format!("the evaluation planned for {at} is due"),
                None => "no evaluation was planned".into(),
            },
        ),
        Cause::Rebuilt => ("operator-updated", "another operator build planned the change".into()),
        Cause::Sources => ("sources-changed", "the sources settings of the policy changed since the change was planned".into()),
        Cause::Files => ("files-changed", "the files of the target changed since the change was planned".into()),
        Cause::Changed if before.seed.is_none() => ("new", format!("{} findings name this target", names.len())),
        Cause::Changed if !newly_rejected.is_empty() => ("option-rejected", format!("rejected {}", newly_rejected.join(", "))),
        Cause::Changed => match &before.known {
            Some(known) => ("findings-changed", Known::of(findings).changes(known).join("; ")),
            None => ("operator-updated", "an older version of the operator checked this target last".into()),
        },
    };
    Trigger { reason, detail, added, removed }
}

pub fn analysis_reason(existing: Option<&Analysis>, evidence_hash: &str) -> &'static str {
    let Some(existing) = existing else {
        return "first";
    };
    let phase = existing.status.as_ref().filter(|status| current(existing, status.observed_generation)).map(|status| status.phase);
    match phase {
        Some(StepPhase::Failed) => "previous-failed",
        _ if existing.spec.evidence_hash != evidence_hash => "evidence-changed",
        Some(StepPhase::Completed) => "evidence-unchanged",
        _ => "in-progress",
    }
}

impl Orchestrator<'_> {
    pub async fn research(&mut self, findings: &[Finding], round: &Round, cause: Cause) -> Result<Option<Duration>> {
        let api = self.ctx.api::<Research>();
        let existing = api.get_opt(&self.name).await?;
        if let Some(existing) = &existing {
            let finished = existing.status.as_ref().is_some_and(|status| {
                matches!(status.phase, StepPhase::Completed | StepPhase::Failed) && current(existing, status.observed_generation)
            });
            if finished && existing.spec.seed == round.seed {
                api.delete(&self.name, &DeleteParams::default()).await?;
            }
        }
        let trigger = trigger(cause, &self.before, existing.as_ref().map(|research| &research.spec), findings, &self.status.rejected);
        let research = Research {
            metadata: child_meta(self.remediation, &self.name),
            spec: ResearchSpec {
                remediation: self.name.clone(),
                target: self.remediation.spec.target.clone(),
                findings: findings.iter().map(|finding| finding.name_any()).collect(),
                seed: round.seed.clone(),
                rejected: self.status.rejected.clone(),
            },
            status: None,
        };
        self.ctx.apply(&research).await?;
        log::research_requested(&self.name, &self.remediation.spec.target, &trigger, self.before.phase, findings, &self.status.rejected, &round.seed);
        self.ctx.metrics.research_requests.get_or_create(&ReasonLabel { reason: trigger.reason.into() }).inc();
        self.status.known = Some(round.known.clone());
        self.status.seed = Some(round.seed.clone());
        self.status.research = Some(self.name.clone());
        let message = match self.status.pull_request.filter(|_| self.status.refreshing) {
            Some(number) => format!("Checking PR #{number} again: collecting evidence and remediation options"),
            None => {
                self.status.decision = None;
                self.status.pull_request = None;
                self.status.pull_request_url = None;
                "Collecting evidence and remediation options".to_string()
            }
        };
        self.transition(Phase::Researching, message);
        Ok(None)
    }

    pub async fn researching(&mut self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Result<Option<Duration>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return self.research(findings, round, Cause::Missing).await;
        };
        if research.spec.seed != round.seed {
            return self.research(findings, round, Cause::Changed).await;
        }
        let Some(status) = research.status.clone().filter(|status| current(&research, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            StepPhase::Completed if status.clean => {
                self.status.decision = None;
                self.settle(policy, Phase::Clean, "No serious findings remain");
            }
            StepPhase::Completed if status.locations.is_empty() => {
                self.held(policy, Phase::Unmanaged, "The target was not found in the repository".into())
            }
            StepPhase::Completed => self.choose(policy, &research, findings).await?,
            StepPhase::Failed => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Research failed".into())),
            StepPhase::Running => {
                if let Some(message) = status.message.filter(|message| !message.is_empty()) {
                    self.transition(Phase::Researching, message);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn choose(&mut self, policy: &RemediationPolicy, research: &Research, findings: &[Finding]) -> Result<()> {
        let status = research.status.clone().unwrap_or_default();
        let options: Vec<RemediationOption> = status.options.into_iter().filter(|option| !self.status.rejected.contains(&option.id)).collect();
        if options.is_empty() {
            self.status.decision = None;
            self.settle(policy, Phase::Waiting, "No remediation option is available yet");
            return Ok(());
        }
        let actionable = options.iter().any(|option| !matches!(option.action, ActionKind::Wait | ActionKind::NoAction));
        if !actionable {
            let option = options.into_iter().next().unwrap_or_default();
            return self.decide(policy, research, findings, option, Choice::Fallback(None)).await;
        }
        if !policy.spec.analysts.is_empty() {
            let api = self.ctx.api::<Analysis>();
            let evidence_hash = status.evidence_hash.unwrap_or_default();
            let existing = api.get_opt(&self.name).await?;
            let reason = analysis_reason(existing.as_ref(), &evidence_hash);
            if let Some(existing) = existing {
                let failed = existing
                    .status
                    .as_ref()
                    .is_some_and(|status| status.phase == StepPhase::Failed && current(&existing, status.observed_generation));
                if failed {
                    api.delete(&self.name, &DeleteParams::default()).await?;
                }
            }
            let analysis = Analysis {
                metadata: child_meta(self.remediation, &self.name),
                spec: AnalysisSpec { remediation: self.name.clone(), research: self.name.clone(), evidence_hash: evidence_hash.clone() },
                status: None,
            };
            self.ctx.apply(&analysis).await?;
            log::analysis_requested(&self.name, &self.remediation.spec.target, reason, &options, &evidence_hash);
            self.ctx.metrics.analysis_requests.get_or_create(&ReasonLabel { reason: reason.into() }).inc();
            self.status.analysis = Some(self.name.clone());
            self.transition(Phase::Analyzing, format!("Weighing {} options", options.len()));
            return Ok(());
        }
        let why = match options.iter().filter(|option| option.requires_analyst).count() {
            0 => None,
            1 => Some("1 option needs an analyst and the policy defines none".to_string()),
            count => Some(format!("{count} options need an analyst and the policy defines none")),
        };
        match options.into_iter().find(|option| !option.requires_analyst) {
            Some(option) => self.decide(policy, research, findings, option, Choice::Fallback(why)).await,
            None => {
                self.held(policy, Phase::Waiting, "The options need an analyst and none is configured".into());
                Ok(())
            }
        }
    }

    pub async fn analyzing(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let analysis = self.ctx.api::<Analysis>().get_opt(&self.name).await?;
        let (Some(research), Some(analysis)) = (research, analysis) else {
            return self.restart("Research or analysis disappeared, starting again".into()).await;
        };
        let Some(status) = analysis.status.clone().filter(|status| current(&analysis, status.observed_generation)) else {
            return Ok(None);
        };
        let options = research.status.clone().map(|status| status.options).unwrap_or_default();
        match (status.phase, status.decision) {
            (StepPhase::Completed, Some(decision)) => match options.iter().find(|option| option.id == decision.option).cloned() {
                Some(option) => self.decide(policy, &research, findings, option, Choice::Analyst(Box::new(decision), status.analyst)).await?,
                None => self.settle(policy, Phase::Failed, format!("The analyst chose an unknown option {}", decision.option)),
            },
            (StepPhase::Completed, None) | (StepPhase::Failed, _) => {
                let fallback = options.into_iter().find(|option| !option.requires_analyst && !self.status.rejected.contains(&option.id));
                let why = format!("The analysis gave no decision: {}", status.message.as_deref().unwrap_or("no reason given"));
                match fallback {
                    Some(option) => self.decide(policy, &research, findings, option, Choice::Fallback(Some(why))).await?,
                    None => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Analysis failed".into())),
                }
            }
            (StepPhase::Pending, _) => {
                if let Some(reason) = status.message {
                    self.note(&reason);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn decide(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        choice: Choice,
    ) -> Result<()> {
        let (chosen, made) = (option.clone(), choice.clone());
        self.act(policy, research, findings, option, choice).await?;
        let (decision, analyst, why) = match &made {
            Choice::Analyst(decision, analyst) => (Some(decision.as_ref()), analyst.as_deref(), None),
            Choice::Fallback(why) => (None, None, why.as_deref()),
        };
        log::decided(&self.name, &self.remediation.spec.target, &chosen, decision, analyst, why);
        let labels = DecisionLabels {
            action: format!("{:?}", chosen.action),
            risk: decision.map(|decision| format!("{:?}", decision.risk)).unwrap_or_else(|| "None".into()),
            decided_by: if decision.is_some() { "analyst" } else { "ranking" }.into(),
        };
        self.ctx.metrics.decisions.get_or_create(&labels).inc();
        Ok(())
    }

    async fn act(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        choice: Choice,
    ) -> Result<()> {
        let (decision, analyst, why) = match choice {
            Choice::Analyst(decision, analyst) => (Some(*decision), analyst, None),
            Choice::Fallback(why) => (None, None, why),
        };
        let action = option.action;
        self.status.decision = Some(DecisionSummary {
            action,
            option: option.id.clone(),
            risk: decision.as_ref().map(|decision| decision.risk).unwrap_or_default(),
            target: option.target.as_ref().map(ToString::to_string),
            analyst,
        });
        if matches!(action, ActionKind::Wait | ActionKind::NoAction) {
            let reason = decision.map(|decision| decision.summary).filter(|summary| !summary.is_empty()).or(why);
            self.settle(policy, Phase::Waiting, reason.unwrap_or_else(|| "Waiting for an upstream fix".into()));
            return Ok(());
        }
        let mode = policy.spec.mode(action);
        if mode == Mode::Disabled {
            self.held(policy, Phase::Waiting, format!("{action:?}{DISABLED}"));
            return Ok(());
        }
        match actions::find(action).filter(|module| module.in_cluster()) {
            Some(_) if mode == Mode::DryRun => {
                let opt_in = if action == ActionKind::Exception && !policy.spec.actions.apply_exceptions { "; set actions.applyExceptions to apply it" } else { "" };
                self.settle(policy, Phase::DryRun, format!("Would apply {action:?} in the cluster{opt_in}"));
                Ok(())
            }
            Some(module) => self.apply_in_cluster(module.as_ref(), policy, research, findings, &option, decision.as_ref()).await,
            None if action == ActionKind::ImagePatch && mode == Mode::Propose => self.patch(option).await,
            None => self.propose(policy, research, findings, option, decision, mode == Mode::DryRun).await,
        }
    }

    async fn apply_in_cluster(
        &mut self,
        module: &dyn ActionModule,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: &RemediationOption,
        decision: Option<&Decision>,
    ) -> Result<()> {
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let applied = module.apply(&self.input(policy, findings, &snapshot, &status), option, decision).await;
        match applied {
            Ok(message) => {
                let phase = if option.action == ActionKind::Exception { Phase::Excepted } else { Phase::Verified };
                self.settle(policy, phase, message);
            }
            Err(error) => self.setback(&option.id, format!("Option {} could not be applied: {error:#}", option.id)),
        }
        Ok(())
    }

    async fn patch(&mut self, option: RemediationOption) -> Result<()> {
        let (Some(base), Some(target)) = (option.base, option.target) else {
            self.setback(&option.id, "The patch option has no base or target image".into());
            return Ok(());
        };
        let patch = Patch {
            metadata: child_meta(self.remediation, &self.name),
            spec: PatchSpec { remediation: self.name.clone(), base, target: target.to_string() },
            status: None,
        };
        self.ctx.apply(&patch).await?;
        self.status.patch = Some(self.name.clone());
        self.transition(Phase::Patching, format!("Building {target}"));
        Ok(())
    }

    pub async fn revisit(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let Some(decided) = self.status.decision.clone() else {
            return Ok(None);
        };
        let settled = match self.phase() {
            Phase::DryRun => Mode::DryRun,
            Phase::Waiting if self.status.message.as_deref().is_some_and(|message| message.ends_with(DISABLED)) => Mode::Disabled,
            _ => return Ok(None),
        };
        let mode = policy.spec.mode(decided.action);
        if mode == settled {
            self.defer(None);
            return Ok(None);
        }
        let Some((research, option, choice)) = self.stored(&decided).await? else {
            let note = deferred_note(decided.action, mode);
            if self.defer(Some(&note)) {
                let later = DEFERRED.trim_end_matches("; ");
                info!(remediation = %self.name, target = %self.remediation.spec.target, action = ?decided.action, mode = ?mode, "{note}{later}");
            }
            return Ok(None);
        };
        let (phase, next) = (self.phase(), self.status.next_evaluation.clone());
        self.act(policy, &research, findings, option, choice).await?;
        if self.phase().settled() {
            self.status.next_evaluation = next;
        }
        let note = policy_note(decided.action, mode);
        log::replayed(&self.name, &self.remediation.spec.target, &decided, mode, phase, &self.status, note.as_deref());
        if let Some(note) = note.filter(|_| self.phase() != phase) {
            self.explain(&note);
        }
        Ok(None)
    }

    pub async fn stored(&self, decided: &DecisionSummary) -> Result<Option<(Research, RemediationOption, Choice)>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return Ok(None);
        };
        let completed = research.status.as_ref().filter(|status| status.phase == StepPhase::Completed && current(&research, status.observed_generation));
        let option = completed.and_then(|status| status.options.iter().find(|option| option.id == decided.option)).cloned();
        let Some(option) = option.filter(|_| self.status.seed.as_deref() == Some(research.spec.seed.as_str())) else {
            return Ok(None);
        };
        if decided.analyst.is_none() {
            return Ok(Some((research, option, Choice::Fallback(None))));
        }
        let analysis = self.ctx.api::<Analysis>().get_opt(&self.name).await?;
        let status = analysis.and_then(|analysis| {
            analysis.status.clone().filter(|status| status.phase == StepPhase::Completed && current(&analysis, status.observed_generation))
        });
        Ok(status.and_then(|status| {
            let decision = status.decision.filter(|decision| decision.option == decided.option && decision.action == decided.action)?;
            Some((research, option, Choice::Analyst(Box::new(decision), status.analyst)))
        }))
    }
}
