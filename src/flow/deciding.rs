use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;

use super::log::Trigger;
use super::{Orchestrator, log};
use crate::api::*;
use crate::base::metrics::{DecisionLabels, ReasonLabel};
use crate::base::{child_meta, current};
use crate::decide::actions::{self, ActionModule};
use crate::decide::log::scan;
use crate::decide::plan::Cause;
use crate::find::known::Round;
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::repo;
use crate::tools::text::list;
use crate::tools::unavailable::unavailable;

const PATCHED: &str = "the patched build stays until the upstream image has the same fixes";

pub fn disabled(action: ActionKind) -> String {
    format!("{action:?} is disabled in the policy")
}

fn policy_note(action: ActionKind, mode: Mode) -> Option<String> {
    let in_cluster = actions::find(action).is_some_and(|module| module.in_cluster());
    match mode {
        Mode::Propose if in_cluster => Some(format!("Policy now allows {action:?} in the cluster")),
        Mode::Propose => Some(format!("Policy now allows {action:?} pull requests")),
        Mode::DryRun => Some(format!("Policy now runs {action:?} as a dry run")),
        Mode::Disabled => None,
    }
}

#[derive(Clone)]
pub enum Choice {
    Analyst(Box<Decision>, Option<String>),
    Fallback(Option<String>),
}

pub fn trigger(cause: Cause, before: &RemediationStatus, previous: Option<&ResearchSpec>, findings: &[Finding], rejected: &[String]) -> Trigger {
    let names: Vec<&String> = findings.iter().map(|finding| &finding.name).collect();
    let (added, removed): (Vec<String>, Vec<String>) = match previous {
        Some(previous) => (
            names.iter().filter(|name| !previous.findings.contains(name)).map(|name| name.to_string()).collect(),
            previous.findings.iter().filter(|name| !names.contains(name)).cloned().collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let newly_rejected: Vec<&str> =
        previous.map(|previous| rejected.iter().filter(|id| !previous.rejected.contains(id)).map(String::as_str).collect()).unwrap_or_default();
    let (reason, detail) = match cause {
        Cause::Start if before.reason.is_none() => ("new", format!("{} findings name this target", names.len())),
        Cause::Start => ("retry", before.message.clone().filter(|message| !message.is_empty()).unwrap_or_else(|| "the remediation started again".into())),
        Cause::Missing => ("research-missing", "the Research object disappeared".into()),
        Cause::Mode => ("policy-changed", "the policy treats the chosen change differently now, and the stored answer is gone".into()),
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
    pub async fn deciding(&mut self, round: &Round) -> Result<Option<Duration>> {
        match self.status.state() {
            Reason::Researching => self.researching(round).await,
            Reason::Analyzing => self.analyzing().await,
            _ => self.research(round, Cause::Start).await,
        }
    }

    pub async fn research(&mut self, round: &Round, cause: Cause) -> Result<Option<Duration>> {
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
        let trigger = trigger(cause, &self.before, existing.as_ref().map(|research| &research.spec), self.findings, &self.status.rejected);
        let research = Research {
            metadata: child_meta(self.remediation, &self.name),
            spec: ResearchSpec {
                remediation: self.name.clone(),
                target: self.remediation.spec.target.clone(),
                findings: self.findings.iter().map(|finding| finding.name.clone()).collect(),
                seed: round.seed.clone(),
                rejected: self.status.rejected.clone(),
            },
            status: None,
        };
        self.ctx.apply(&research).await?;
        log::research_requested(&self.name, &self.remediation.spec.target, &trigger, self.before.reason, self.findings, &self.status.rejected, &round.seed);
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
        self.transition(Reason::Researching, message);
        Ok(None)
    }

    async fn researching(&mut self, round: &Round) -> Result<Option<Duration>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return self.research(round, Cause::Missing).await;
        };
        if research.spec.seed != round.seed {
            return self.research(round, Cause::Changed).await;
        }
        let Some(status) = research.status.clone().filter(|status| current(&research, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            StepPhase::Completed if status.clean => {
                self.status.decision = None;
                let message = self.with_patched("No serious findings remain").await?;
                self.settle(Reason::Clean, message);
            }
            StepPhase::Completed if status.locations.is_empty() => {
                self.held(Reason::NotInRepository, "The target was not found in the repository".into())
            }
            StepPhase::Completed => self.choose(&research).await?,
            StepPhase::Failed => self.settle(Reason::ResearchFailed, status.message.unwrap_or_else(|| "Research failed".into())),
            StepPhase::Running => {
                if let Some(message) = status.message.filter(|message| !message.is_empty()) {
                    self.transition(Reason::Researching, message);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn choose(&mut self, research: &Research) -> Result<()> {
        let status = research.status.clone().unwrap_or_default();
        let options: Vec<RemediationOption> = status.options.into_iter().filter(|option| !rejected(&option.id, &self.status.rejected)).collect();
        if options.is_empty() {
            self.status.decision = None;
            self.settle(Reason::NoFix, "No remediation option is available yet");
            return Ok(());
        }
        let actionable = options.iter().any(|option| !matches!(option.action, ActionKind::Wait | ActionKind::NoAction));
        if !actionable {
            let option = options.into_iter().next().unwrap_or_default();
            return self.decide(research, option, Choice::Fallback(None)).await;
        }
        if let Some(option) = options.iter().find(|option| !option.corrects.is_empty()).filter(|_| !self.untested()).cloned() {
            let why = format!("It corrects {}", list(option.corrects.iter().map(|pull| format!("PR #{pull}"))));
            return self.decide(research, option, Choice::Fallback(Some(why))).await;
        }
        if !self.policy.spec.analysts.is_empty() {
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
            self.transition(Reason::Analyzing, format!("Weighing {} options", options.len()));
            return Ok(());
        }
        let why = match options.iter().filter(|option| option.requires_analyst).count() {
            0 => None,
            1 => Some("1 option needs an analyst and the policy defines none".to_string()),
            count => Some(format!("{count} options need an analyst and the policy defines none")),
        };
        match options.into_iter().find(|option| !option.requires_analyst) {
            Some(option) => self.decide(research, option, Choice::Fallback(why)).await,
            None => {
                self.held(Reason::NoAnalyst, "The options need an analyst and none is configured".into());
                Ok(())
            }
        }
    }

    fn untested(&self) -> bool {
        let last = self.status.history.last();
        self.status.build == self.ctx.settings.build && last.is_some_and(|last| last.reason == format!("{:?}", Reason::Inconclusive))
    }

    async fn analyzing(&mut self) -> Result<Option<Duration>> {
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
                Some(option) => self.decide(&research, option, Choice::Analyst(Box::new(decision), status.analyst)).await?,
                None => self.settle(Reason::AnalysisFailed, format!("The analyst chose an unknown option {}", decision.option)),
            },
            (StepPhase::Completed, None) | (StepPhase::Failed, _) => {
                let fallback = options.into_iter().find(|option| !option.requires_analyst && !rejected(&option.id, &self.status.rejected));
                let why = format!("The analysis gave no decision: {}", status.message.as_deref().unwrap_or("no reason given"));
                match fallback {
                    Some(option) => self.decide(&research, option, Choice::Fallback(Some(why))).await?,
                    None => self.settle(Reason::AnalysisFailed, status.message.unwrap_or_else(|| "Analysis failed".into())),
                }
            }
            (StepPhase::Pending, _) => self.status.problem = status.message,
            _ => {}
        }
        Ok(None)
    }

    async fn decide(&mut self, research: &Research, option: RemediationOption, choice: Choice) -> Result<()> {
        let (chosen, made) = (option.clone(), choice.clone());
        self.act(research, option, choice).await?;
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

    async fn act(&mut self, research: &Research, option: RemediationOption, choice: Choice) -> Result<()> {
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
            let reason = if decision.is_some() { Reason::Deferred } else { Reason::NoFix };
            let message = match decision.map(|decision| decision.summary).filter(|summary| !summary.is_empty()).or(why) {
                Some(message) => message,
                None => self.with_patched("Waiting for an upstream fix").await?,
            };
            self.settle(reason, message);
            return Ok(());
        }
        let mode = self.policy.spec.mode(action);
        if mode == Mode::Disabled {
            self.held(Reason::Disabled, disabled(action));
            return Ok(());
        }
        match actions::find(action).filter(|module| module.in_cluster()) {
            Some(_) if mode == Mode::DryRun => {
                let opt_in = if action == ActionKind::Exception && !self.policy.spec.actions.apply_exceptions { "; set actions.applyExceptions to apply it" } else { "" };
                self.settle(Reason::DryRun, format!("Would apply {action:?} in the cluster{opt_in}"));
                Ok(())
            }
            Some(module) => self.apply_in_cluster(module.as_ref(), research, &option, decision.as_ref()).await,
            None if action == ActionKind::ImagePatch && mode == Mode::Propose => self.patch(option).await,
            None => self.propose(research, option, decision, None, mode == Mode::DryRun).await,
        }
    }

    async fn with_patched(&self, message: &str) -> Result<String> {
        Ok(if self.keeps_patched().await? { format!("{message}; {PATCHED}") } else { message.into() })
    }

    async fn keeps_patched(&self) -> Result<bool> {
        let prefix = self.policy.spec.patched_prefix();
        let images = self.findings.iter().filter_map(|finding| ImageRef::parse(&finding.image.as_ref()?.to_string()));
        let patched: Vec<ImageRef> = images.filter(|image| engine::patched(prefix, image)).collect();
        if patched.is_empty() {
            return Ok(false);
        }
        let snapshot = self.ctx.snapshot(self.policy).await?;
        Ok(patched.iter().any(|image| !repo::locate(&snapshot.files, image).is_empty()))
    }

    async fn apply_in_cluster(&mut self, module: &dyn ActionModule, research: &Research, option: &RemediationOption, decision: Option<&Decision>) -> Result<()> {
        let snapshot = self.ctx.snapshot(self.policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let applied = module.apply(&self.input(&snapshot, &status), option, decision).await;
        match applied {
            Ok(message) => self.settle(Reason::Excepted, message),
            Err(error) => self.setback(&option.id, format!("Option {} could not be applied: {error:#}", option.id)),
        }
        Ok(())
    }

    async fn patch(&mut self, option: RemediationOption) -> Result<()> {
        let (Some(base), Some(target)) = (option.base, option.target) else {
            self.setback(&option.id, "The patch option has no base or target image".into());
            return Ok(());
        };
        let spec = PatchSpec { remediation: self.name.clone(), option: option.id, base, target: target.to_string(), replaces: option.replaces };
        if !self.still_patched(&spec).await? {
            self.ctx.apply(&Patch { metadata: child_meta(self.remediation, &self.name), spec, status: None }).await?;
        }
        self.status.patch = Some(self.name.clone());
        if self.due() {
            self.evaluate_in(self.policy.spec.limits.evaluation_interval_hours);
        }
        self.transition(Reason::Patching, format!("Building {target}"));
        Ok(())
    }

    async fn still_patched(&self, wanted: &PatchSpec) -> Result<bool> {
        let Some(patch) = self.ctx.api::<Patch>().get_opt(&self.name).await? else {
            return Ok(false);
        };
        let only_findings_changed = patch.spec != *wanted && PatchSpec { option: wanted.option.clone(), ..patch.spec.clone() } == *wanted;
        let built = patch.status.as_ref().filter(|status| only_findings_changed && current(&patch, status.observed_generation) && status.phase == PatchPhase::Succeeded);
        let Some(image) = built.and_then(|status| status.patched.as_ref()).and_then(|image| ImageRef::parse(&image.to_string())) else {
            return Ok(false);
        };
        let reference = engine::reference(&image);
        match scan(self.ctx, self.policy, &self.name, &self.remediation.spec.target, "patched", &reference, image.tag.as_deref()).await {
            Ok(report) => Ok(report.serious_os_fixable() == 0),
            Err(error) if unavailable(&error).is_some() => Err(error),
            Err(_) => Ok(false),
        }
    }

    pub async fn revisit(&mut self, round: &Round) -> Result<Option<Duration>> {
        let Some(decided) = self.status.decision.clone() else {
            return Ok(None);
        };
        let reason = self.status.state();
        let settled = match reason {
            Reason::DryRun => Mode::DryRun,
            Reason::Disabled => Mode::Disabled,
            _ => return Ok(None),
        };
        let mode = self.policy.spec.mode(decided.action);
        if mode == settled {
            return Ok(None);
        }
        let Some((research, option, choice)) = self.stored(&decided).await? else {
            return self.research(round, Cause::Mode).await;
        };
        let next = self.status.next_evaluation.clone();
        self.act(&research, option, choice).await?;
        if self.phase().settled() {
            self.status.next_evaluation = next;
        }
        let note = policy_note(decided.action, mode);
        log::replayed(&self.name, &self.remediation.spec.target, &decided, mode, reason, &self.status, note.as_deref());
        if let Some(note) = note.filter(|_| self.status.state() != reason) {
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
