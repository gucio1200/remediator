use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;

use super::furnish::{self, Furnished, Wanted, furnish};
use super::gate::{Gate, applied, count, gate, verdict};
use super::kustomize::Render;
use super::opening::Opening;
use super::trials::{self, MAX_WORKLOADS, Outcome, Pair, Templates, UNTRIED_IMAGE};
use super::{TRIAL_POLL, settle};
use crate::api::{ActionKind, GateCheck, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, TrialPhase, TrialResult, TrialSettings, ValueChange};
use crate::base::metrics::CheckLabels;
use crate::context::Context;
use crate::tools::repo::{Files, Snapshot};
use crate::tools::sanitize::Hosts;

const SCHEMA: &str = "schema";
const ROUNDS: usize = 3;

pub struct Candidates<'a> {
    pub opening: &'a Opening<'a>,
    pub base: &'a Snapshot,
    pub renderer: &'a dyn Render,
    pub templates: &'a dyn Templates,
}

#[derive(Clone)]
struct Draft {
    content: ProposalSpec,
    gate: Gate,
    pairs: Vec<Pair>,
    added: Vec<ValueChange>,
    refused: Option<String>,
}

impl Candidates<'_> {
    pub async fn rehearse(&self, spec: &ProposalSpec, held_back: bool, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        let plain = self.drafted(spec.clone()).await?;
        let Draft { content, gate, added, refused, .. } = self.furnished(&plain, &temporary(&plain)).await?;
        if let Some(reason) = self.opening.repeated(&self.base.files, &gate, false).await? {
            stop(status, &gate, ProposalPhase::Repeated, reason);
            return Ok(None);
        }
        if let Some(reason) = refused.filter(|_| gate.passed()) {
            stop(status, &gate, ProposalPhase::Inconclusive, reason);
            return Ok(None);
        }
        status.added_changes = added;
        let wait = self.opening.submit(&content, &gate, &self.base.sha, status).await?;
        if held_back && status.phase == ProposalPhase::DryRun {
            settle(status, ProposalPhase::DryRun, format!("Dry run: the policy does not allow {:?} pull requests, the change passed every check", spec.action));
        }
        Ok(wait)
    }

    pub async fn first_passing(&self, spec: &ProposalSpec, hosts: &Hosts, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        let mut ended = Vec::new();
        for candidate in spec.candidates() {
            let content = spec.with_candidate(&candidate);
            if applied(&content, &self.base.files) {
                continue;
            }
            let name = candidate.name;
            let plain = self.drafted(content).await?;
            let mut wanted = temporary(&plain);
            let mut round = 1;
            let (draft, outcome) = loop {
                let draft = self.furnished(&plain, &wanted).await?;
                let outcome = match self.tried(&name, &draft, repeats(&ended), status).await? {
                    ControlFlow::Continue(outcome) => outcome,
                    ControlFlow::Break(wait) => return Ok(wait),
                };
                let helps = matches!(outcome, Outcome::Failed(_)) && round < ROUNDS && furnish::extend(&mut wanted, furnish::missing(&status.trials, &name));
                if !helps {
                    break (draft, outcome);
                }
                round += 1;
            };
            let Draft { content, mut gate, .. } = draft;
            match outcome {
                Outcome::NotNeeded | Outcome::Passed => {
                    gate.notes.extend(furnish::note(&wanted, hosts));
                    gate.notes.extend(trials::notes(&status.trials, &name, hosts));
                    return self.opening.submit(&content, &gate, &self.base.sha, status).await;
                }
                Outcome::Running => {
                    stop(status, &gate, ProposalPhase::Trialing, format!("Trying candidate {name} in the cluster next to the current version"));
                    return Ok(Some(TRIAL_POLL));
                }
                Outcome::Inconclusive(reason) => {
                    stop(status, &gate, ProposalPhase::Inconclusive, format!("Candidate {name} could not be tried in the cluster: {reason}"));
                    return Ok(None);
                }
                outcome => {
                    if ended.is_empty() && matches!(outcome, Outcome::Repeated(_)) {
                        status.gate = gate.checks;
                        status.diff = gate.diff;
                    }
                    ended.push((name, outcome));
                }
            }
        }
        let (phase, message) = exhausted(&ended);
        settle(status, phase, message);
        Ok(None)
    }

    async fn drafted(&self, content: ProposalSpec) -> Result<Draft> {
        let (gate, pairs) = self.gate(&content).await?;
        let refused = furnish::unseen(&content.changes, &pairs).filter(|_| content.action == ActionKind::Hardening);
        Ok(Draft { content, gate, pairs, added: Vec::new(), refused })
    }

    async fn furnished(&self, plain: &Draft, wanted: &Wanted) -> Result<Draft> {
        if wanted.is_empty() {
            return Ok(plain.clone());
        }
        Ok(match furnish(self.templates, &self.base.files, &plain.content.changes, &plain.pairs, wanted).await? {
            Furnished::Added(added) => Draft { added: added.clone(), ..self.drafted(plain.content.clone().with_added(&added)).await? },
            Furnished::Refused(reason) => Draft { refused: Some(reason), ..plain.clone() },
        })
    }

    async fn tried(&self, name: &str, draft: &Draft, partly: bool, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>, Outcome>> {
        let Draft { content, gate, pairs, added, refused } = draft;
        if !gate.passed() && added.is_empty() {
            return self.opening.submit(content, gate, &self.base.sha, status).await.map(ControlFlow::Break);
        }
        status.candidate = Some(name.to_string());
        status.added_changes = added.clone();
        if !gate.passed() {
            return Ok(ControlFlow::Continue(Outcome::Failed(gate.problems())));
        }
        if let Some(reason) = refused {
            return Ok(ControlFlow::Continue(Outcome::Untested(reason.clone())));
        }
        if let Some(reason) = self.opening.repeated(&self.base.files, gate, partly).await? {
            return Ok(ControlFlow::Continue(Outcome::Repeated(reason)));
        }
        self.attempt(name).run(self.templates, &self.base.files, &gate.changed, pairs.clone(), &mut status.trials).await.map(ControlFlow::Continue)
    }

    async fn gate(&self, spec: &ProposalSpec) -> Result<(Gate, Vec<Pair>)> {
        let Opening { ctx, policy, .. } = self.opening;
        let hosts = ctx.hosts().await?;
        let gate = gate(spec, &self.base.files, &policy.spec.repository, self.renderer, &hosts).await?;
        for check in &gate.checks {
            counted(ctx, check);
        }
        validated(ctx, gate, self.templates, &self.base.files).await
    }

    fn attempt<'b>(&'b self, candidate: &'b str) -> Attempt<'b> {
        Attempt { ctx: self.opening.ctx, proposal: self.opening.proposal, settings: &self.opening.policy.spec.trial, candidate }
    }
}

fn temporary(plain: &Draft) -> Wanted {
    if plain.content.action == ActionKind::Hardening { furnish::temporary(&plain.pairs) } else { Wanted::new() }
}

fn stop(status: &mut ProposalStatus, gate: &Gate, phase: ProposalPhase, message: String) {
    status.gate = gate.checks.clone();
    status.diff = gate.diff.clone();
    settle(status, phase, message);
}

fn repeats(ended: &[(String, Outcome)]) -> bool {
    matches!(ended.first(), Some((_, Outcome::Repeated(_))))
}

pub fn exhausted(ended: &[(String, Outcome)]) -> (ProposalPhase, String) {
    if let Some((_, Outcome::Repeated(reason))) = ended.first().filter(|_| ended.iter().all(|(_, outcome)| matches!(outcome, Outcome::Repeated(_)))) {
        return (ProposalPhase::Repeated, reason.clone());
    }
    let (mut phase, mut reasons) = (ProposalPhase::TrialFailed, Vec::new());
    for (candidate, outcome) in ended {
        if let Outcome::Untested(_) = outcome {
            phase = ProposalPhase::Inconclusive;
        }
        if let Outcome::Failed(reason) | Outcome::Repeated(reason) | Outcome::Untested(reason) = outcome {
            reasons.push(format!("{candidate}: {reason}"));
        }
    }
    (phase, format!("No candidate passed its trial in the cluster ({})", reasons.join("; ")))
}

fn counted(ctx: &Context, check: &GateCheck) {
    let result = if check.passed { "passed" } else { "failed" };
    ctx.metrics.gate_checks.get_or_create(&CheckLabels { check: check.name.clone(), result: result.into() }).inc();
}

pub async fn validated(ctx: &Context, gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
    let (gate, pairs) = schema_gate(gate, templates, base).await?;
    if let Some(check) = gate.checks.last().filter(|check| check.name == SCHEMA) {
        counted(ctx, check);
    }
    Ok((gate, pairs))
}

pub async fn schema_gate(mut gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
    if !gate.passed() {
        return Ok((gate, Vec::new()));
    }
    let mut files = base.clone();
    files.extend(gate.changed.iter().map(|(path, content)| (path.clone(), content.clone())));
    let compared = trials::compared(templates.renderings(base, &files, &gate.changed).await?).await?;
    let success = match compared.renders {
        0 => "the change touches no rendered manifests".to_string(),
        rendered => format!("{} with no new schema problems", count(rendered, "render", "renders")),
    };
    gate.checks.push(verdict(SCHEMA, compared.invalid, success));
    Ok((gate, compared.pairs))
}

pub struct Attempt<'a> {
    pub ctx: &'a Context,
    pub proposal: &'a Proposal,
    pub settings: &'a TrialSettings,
    pub candidate: &'a str,
}

impl Attempt<'_> {
    pub async fn run(&self, templates: &dyn Templates, base: &Files, changed: &Files, pairs: Vec<Pair>, records: &mut Vec<TrialResult>) -> Result<Outcome> {
        if !self.settings.enabled {
            let hardening = self.proposal.spec.action == ActionKind::Hardening;
            return Ok(trials::unproven(&pairs, hardening).map_or(Outcome::NotNeeded, Outcome::Untested));
        }
        let unread = templates.unrendered(base, changed).await?;
        let results = match pairs.len() {
            _ if !unread.is_empty() => unread.into_iter().map(|reason| self.noted(TrialPhase::Inconclusive, reason)).collect(),
            0 if !self.proposal.spec.replacements.is_empty() => vec![self.noted(TrialPhase::Passed, UNTRIED_IMAGE.into())],
            0 => vec![self.noted(TrialPhase::Passed, "the change does not touch a pod template".into())],
            count if count > MAX_WORKLOADS => vec![self.noted(TrialPhase::Inconclusive, format!("the change touches {count} workloads and at most {MAX_WORKLOADS} are tried"))],
            _ => {
                let mut results = Vec::new();
                for pair in pairs {
                    let trial = trials::trial_object(self.proposal, self.settings, self.ctx.settings.volume_copies, self.candidate, pair);
                    let found = trials::ensure(self.ctx, &trial).await?;
                    results.push(TrialResult { candidate: self.candidate.to_string(), ..trials::result_of(&found) });
                }
                results
            }
        };
        records.retain(|known| known.candidate != self.candidate);
        records.extend(results.iter().cloned());
        Ok(trials::combine(&results))
    }

    fn noted(&self, phase: TrialPhase, reason: String) -> TrialResult {
        let measured = TrialResult { untested: Some(Vec::new()), start_only: Some(Vec::new()), directories: Some(Vec::new()), ..TrialResult::default() };
        TrialResult { candidate: self.candidate.to_string(), phase, reason: Some(reason), ..measured }
    }
}
