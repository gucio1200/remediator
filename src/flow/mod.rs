mod checking;
mod deciding;
pub mod log;
pub mod policy;
mod pull_request;
mod repairs;
mod status;
mod trying;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::{Stream, StreamExt};
use kube::ResourceExt;
use kube::api::DeleteParams;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::{PredicateConfig, WatchStreamExt, predicates, watcher};
use tracing::{info, warn};

use crate::api::*;
use crate::base::hosts::unpublishable;
use crate::base::metrics::TransitionLabels;
use crate::base::{Error, now, retry};
use crate::context::Context;
use crate::decide::actions;
use crate::decide::plan::{self, Cause};
use crate::find::known::Round;
use crate::modules::notifiers::{self, Message};

use status::plain;

const SOON: Duration = Duration::from_secs(5);
const FORGET_DAYS: i64 = 7;

pub async fn run(ctx: Arc<Context>) {
    let config = watcher::Config::default();
    Controller::new(ctx.api::<Remediation>(), config.clone())
        .owns(ctx.api::<Research>(), config.clone())
        .owns(ctx.api::<Analysis>(), config.clone())
        .owns(ctx.api::<Patch>(), config.clone())
        .owns(ctx.api::<Proposal>(), config.clone())
        .owns(ctx.api::<Verification>(), config.clone())
        .watches(ctx.api::<Finding>(), config, by_target)
        .reconcile_all_on(policy_changes(&ctx))
        .run(reconcile, retry::error_policy::<Remediation, _>, ctx)
        .for_each(|_| async {})
        .await;
}

fn policy_changes(ctx: &Context) -> impl Stream<Item = ()> + Send + 'static {
    let config = watcher::Config::default().fields(&format!("metadata.name={}", ctx.settings.policy));
    watcher(ctx.api::<RemediationPolicy>(), config)
        .default_backoff()
        .applied_objects()
        .predicate_filter(predicates::generation, PredicateConfig::default().ttl(Duration::MAX))
        .filter_map(|changed| async move {
            match changed {
                Ok(policy) => {
                    info!(policy = %policy.name_any(), generation = policy.metadata.generation.unwrap_or_default(), "policy changed, checking every remediation");
                    Some(())
                }
                Err(error) => {
                    warn!(error = %error, "policy changes are not watched");
                    None
                }
            }
        })
}

fn by_target(finding: Finding) -> Option<ObjectRef<Remediation>> {
    let namespace = finding.namespace()?;
    let target = finding.labels().get(LABEL_TARGET)?.clone();
    Some(ObjectRef::new(&target).within(&namespace))
}

async fn reconcile(remediation: Arc<Remediation>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = advance(&ctx, &remediation).await;
    ctx.metrics.reconciled("remediation", result.is_ok());
    Ok(result?)
}

async fn advance(ctx: &Context, remediation: &Remediation) -> Result<Action> {
    let result = Orchestrator::new(ctx, remediation).step().await;
    if let Some(reason) = result.as_ref().err().and_then(unpublishable) {
        let mut held = Orchestrator::new(ctx, remediation);
        held.note(&reason);
        held.save(None, None).await?;
    }
    result
}

struct Orchestrator<'a> {
    ctx: &'a Context,
    remediation: &'a Remediation,
    name: String,
    before: RemediationStatus,
    status: RemediationStatus,
    notice: Option<Message>,
}

impl<'a> Orchestrator<'a> {
    fn new(ctx: &'a Context, remediation: &'a Remediation) -> Orchestrator<'a> {
        let before = remediation.status.clone().unwrap_or_default();
        let status = RemediationStatus { message: before.message.clone().and_then(plain), ..before.clone() };
        Orchestrator { ctx, remediation, name: remediation.name_any(), before, status, notice: None }
    }

    fn phase(&self) -> Phase {
        self.status.phase.unwrap_or_default()
    }

    async fn step(mut self) -> Result<Action> {
        if self.remediation.spec.suspend {
            return Ok(Action::await_change());
        }
        let active = self.phase().active();
        let Some(policy) = self.ctx.find_policy().await? else {
            if active {
                return Ok(Action::requeue(Duration::from_secs(600)));
            }
            self.transition(Phase::Failed, format!("RemediationPolicy {} is missing", self.ctx.settings.policy));
            return self.save(None, Some(Duration::from_secs(600))).await;
        };
        let reread = self.look_up_closings(&policy).await;
        let findings = plan::findings(self.ctx, &self.name).await?;
        if findings.is_empty() && !active {
            if !self.status.refreshing {
                return self.unobserved(&policy).await;
            }
            self.keep("No finding names this target any more");
            self.status.seed = None;
        }
        self.status.unobserved_since = None;
        self.forget_origin_wait(&policy, &findings).await;
        let round = plan::round(&self.status, &findings);
        let wait = match self.phase() {
            Phase::Pending => self.research(&findings, &round, Cause::Start).await?,
            Phase::Researching => self.researching(&policy, &findings, &round).await?,
            Phase::Analyzing => self.analyzing(&policy, &findings).await?,
            Phase::Patching => self.patching(&policy, &findings).await?,
            Phase::Proposing | Phase::Proposed => self.proposing(&policy, &findings, &round).await?,
            Phase::Verifying => self.verifying(&policy).await?,
            Phase::Reverting => self.reverting(&policy).await?,
            _ if self.status.seed.as_ref() != Some(&round.seed) => self.research(&findings, &round, Cause::Changed).await?,
            _ if self.due() => self.research(&findings, &Round::new(Known::of(&findings), &self.status.rejected), Cause::Due).await?,
            _ => self.revisit(&policy, &findings).await?,
        };
        if self.status.refreshing {
            self.refreshed(&policy).await?;
        }
        self.save(Some(&policy), wait.into_iter().chain(reread).min()).await
    }

    async fn unobserved(mut self, policy: &RemediationPolicy) -> Result<Action> {
        let since = self.status.unobserved_since.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        let Some(since) = since else {
            self.status.unobserved_since = Some(now());
            let note = format!("The target is no longer observed, the remediation is removed after {FORGET_DAYS} days unless it returns");
            self.ctx.event(self.remediation, false, "Unobserved", &note).await;
            return self.save(Some(policy), Some(Duration::from_secs(6 * 3600))).await;
        };
        let left = since.with_timezone(&Utc) + chrono::Duration::days(FORGET_DAYS) - Utc::now();
        if let Ok(left) = left.to_std()
            && !left.is_zero()
        {
            return self.save(Some(policy), Some(left.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600)))).await;
        }
        info!(remediation = %self.name, "target is no longer observed");
        if policy.spec.mode(ActionKind::Exception) != Mode::Disabled
            && let Err(error) = actions::withdraw_exception(self.ctx, &self.name).await
        {
            warn!(remediation = %self.name, "{error:#}");
        }
        self.ctx.api::<Remediation>().delete(&self.name, &DeleteParams::default()).await?;
        Ok(Action::await_change())
    }

    async fn save(mut self, policy: Option<&RemediationPolicy>, wait: Option<Duration>) -> Result<Action> {
        let phase = self.phase();
        if !self.status.refreshing {
            self.status.proposed_decision = None;
        }
        if self.status != self.before {
            self.status.updated_at = Some(now());
            self.ctx.apply_status::<Remediation, _>(&self.name, &self.status).await?;
            if self.before.phase != Some(phase) {
                let warning = matches!(phase, Phase::Failed | Phase::Reverting | Phase::Reverted | Phase::Rejected | Phase::Unverified);
                let message = self.status.message.clone().unwrap_or_default();
                log::phase_changed(&self.name, &self.remediation.spec.target, self.before.phase, &self.status);
                self.ctx.event(self.remediation, warning, &format!("{phase:?}"), &message).await;
                let action = self.status.decision.as_ref().map(|decision| format!("{:?}", decision.action)).unwrap_or_default();
                self.ctx.metrics.transitions.get_or_create(&TransitionLabels { phase: format!("{phase:?}"), action }).inc();
            }
            if let (Some(policy), Some(notice)) = (policy, self.notice.as_ref()) {
                notifiers::notify(self.ctx, policy, notice).await;
            }
        }
        if let Some(wait) = wait {
            return Ok(Action::requeue(wait));
        }
        if phase.settled() {
            let until = self
                .status
                .next_evaluation
                .as_deref()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| (at.with_timezone(&Utc) - Utc::now()).to_std().unwrap_or(Duration::from_secs(60)))
                .unwrap_or(Duration::from_secs(3600));
            return Ok(Action::requeue(until.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600))));
        }
        Ok(Action::requeue(Duration::from_secs(900)))
    }
}

#[cfg(test)]
mod tests;
