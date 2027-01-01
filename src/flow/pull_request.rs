use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;

use super::Orchestrator;
use crate::api::*;
use crate::decide::plan::Cause;
use crate::find::known::Round;
use crate::modules::forges::{PullState, Withdrawal};
use crate::r#try::proposal;
use crate::r#try::rejections::{self, Closing};

pub const NO_PULL: &str = "No pull request: ";

pub fn label(status: &ProposalStatus) -> String {
    status.pull_request.as_ref().map(|pull| format!("PR #{}", pull.number)).unwrap_or_else(|| "PR".into())
}

pub fn stands(status: &ProposalStatus) -> &'static str {
    match (status.phase, &status.pull_request) {
        (_, Some(pull)) if pull.conflicting => proposal::CONFLICT,
        (ProposalPhase::Draft, _) => "waits for checks",
        _ => "is ready for review",
    }
}

pub fn kept(status: &ProposalStatus) -> String {
    let reason = status.message.as_deref().unwrap_or_default();
    if status.earlier_change { format!("{} keeps the previous change: {reason}", label(status)) } else { reason.to_string() }
}

impl Orchestrator<'_> {
    pub async fn opened(&mut self, proposal: &Proposal, status: &ProposalStatus) -> Result<()> {
        let pull = label(status);
        if let Some(note) = self.switch(proposal, status).await? {
            self.transition(Reason::Open, format!("{pull}: {note}"));
            return Ok(());
        }
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        if self.status.state() != Reason::Open && self.before.pull_request != number {
            self.announce(format!("{pull} opened: {}", proposal.spec.title), vec![format!("Remediation {}", self.name)]);
        }
        if let Some(number) = number
            && !proposal.spec.dry_run
        {
            self.prepare_verification(number).await?;
        }
        self.transition(Reason::Open, format!("{pull} {}", stands(status)));
        Ok(())
    }

    pub async fn closed(&mut self, status: &ProposalStatus) -> Result<Option<Duration>> {
        let closing = self.closing(status.pull_request.as_ref().map(|pull| pull.number)).await?;
        let pull = label(status);
        if status.earlier_change {
            self.record(closing);
            return self.restart(format!("{pull} with an earlier change was closed, checking the findings again")).await;
        }
        if closing == Closing::Withdrawn {
            self.settle(Reason::Withdrawn, format!("{NO_PULL}{pull} was closed, but not by a person"));
        } else {
            let chosen = self.chosen();
            let note = self.declined(&pull, closing, &chosen);
            self.settle(Reason::Rejected, note);
        }
        Ok(None)
    }

    pub fn refreshed_pull(&self) -> Option<u64> {
        self.status.pull_request.filter(|_| self.status.refreshing)
    }

    pub async fn make_way(&mut self, research: &Research, option: &RemediationOption, dry_run: bool) -> Result<ControlFlow<(), Option<String>>> {
        let Some(number) = self.refreshed_pull() else {
            return Ok(ControlFlow::Continue(None));
        };
        let state = self.ctx.forge(self.policy).await?.pull_request(number).await?.state;
        if state != PullState::Open {
            self.ended(number, state);
            return Ok(ControlFlow::Break(()));
        }
        let planned = self.planned().map(|decision| decision.option);
        if !dry_run || planned.as_ref() == Some(&option.id) {
            return Ok(ControlFlow::Continue(None));
        }
        let offered = |planned: &str| research.status.iter().flat_map(|status| &status.options).any(|other| whole(&other.id) == whole(planned));
        let dropped = planned.is_some_and(|planned| !offered(&planned) || rejected(&planned, &self.status.rejected));
        if !dropped {
            self.keep(&format!("{} is only checked as a dry run", whole(&option.id)));
            return Ok(ControlFlow::Break(()));
        }
        let ended = match self.withdraw(number).await? {
            Withdrawal::Done => None,
            Withdrawal::WasMerged => Some(PullState::Merged),
            Withdrawal::WasClosed => Some(PullState::Closed),
        };
        if let Some(state) = ended {
            self.ended(number, state);
            return Ok(ControlFlow::Break(()));
        }
        self.forget_proposal().await?;
        self.unfollow().await?;
        self.status.pull_request = None;
        self.status.pull_request_url = None;
        Ok(ControlFlow::Continue(Some(format!("PR #{number} was closed"))))
    }

    pub fn branch(&self) -> String {
        format!("{}{}", self.policy.spec.repository.branch_prefix, self.name)
    }

    pub async fn closing(&self, number: Option<u64>) -> Result<Closing> {
        match number {
            Some(number) => rejections::read(self.ctx.forge(self.policy).await?.as_ref(), &self.branch(), number).await,
            None => Ok(Closing::Unread),
        }
    }

    pub fn record(&mut self, closing: Closing) {
        if let Closing::Rejected(rejection) = closing {
            self.status.rejections.retain(|known| known.pull_request != rejection.pull_request);
            self.status.rejections.push(rejection);
        }
    }

    pub fn declined(&mut self, pull: &str, closing: Closing, option: &str) -> String {
        let covered = !option.is_empty() && closing.covers(option);
        self.record(closing);
        if !covered {
            return format!("{pull} was closed, its change will not be proposed again");
        }
        let option = whole(option);
        self.reject(option);
        format!("{pull} was closed, option {option} will not be proposed again")
    }

    async fn closed_meanwhile(&mut self, number: u64) -> Result<bool> {
        let closing = self.closing(Some(number)).await?;
        if !matches!(closing, Closing::Rejected(_)) {
            return Ok(false);
        }
        let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
        let earlier = proposal.and_then(|proposal| proposal.status).is_some_and(|status| status.earlier_change);
        let planned = self.planned().filter(|_| !earlier).map(|decision| decision.option).unwrap_or_default();
        let note = self.declined(&format!("PR #{number}"), closing, &planned);
        self.unfollow().await?;
        self.explain(&note);
        Ok(true)
    }

    pub async fn refresh(&mut self, round: &Round, cause: Cause) -> Result<Option<Duration>> {
        self.status.refreshing = true;
        self.status.proposed_decision = self.status.decision.clone();
        self.status.sources = Some(self.policy.spec.fingerprint());
        self.research(round, cause).await
    }

    fn resume(&mut self, message: String) {
        self.status.refreshing = false;
        self.status.decision = self.planned();
        self.status.build = self.ctx.settings.build.clone();
        self.transition(Reason::Open, message);
    }

    pub fn keep(&mut self, reason: &str) {
        let pull = self.status.pull_request.map(|number| format!("PR #{number}")).unwrap_or_else(|| "The pull request".into());
        self.resume(format!("{pull} keeps its change: {reason}"));
    }

    pub fn ended(&mut self, number: u64, state: PullState) {
        let ended = if state == PullState::Merged { "merged" } else { "closed" };
        self.resume(format!("PR #{number} was {ended} while it was checked again"));
    }

    pub async fn recorded_end(&self, number: u64) -> Result<Option<PullState>> {
        let status = self.ctx.api::<Proposal>().get_opt(&self.name).await?.and_then(|proposal| proposal.status);
        let followed = status.filter(|status| status.pull_request.as_ref().is_some_and(|pull| pull.number == number));
        Ok(followed.and_then(|status| match status.phase {
            ProposalPhase::Merged => Some(PullState::Merged),
            ProposalPhase::Closed => Some(PullState::Closed),
            _ => None,
        }))
    }

    pub async fn withdraw(&self, number: u64) -> Result<Withdrawal> {
        self.ctx.forge(self.policy).await?.close(number, rejections::REFRESHED).await
    }

    pub async fn unfollow(&mut self) -> Result<()> {
        self.drop_pending_verification().await?;
        self.status.refreshing = false;
        Ok(())
    }

    pub async fn refreshed(&mut self) -> Result<()> {
        let reason = self.status.state();
        match self.status.pull_request {
            None => self.status.refreshing = false,
            Some(_) if reason == Reason::Open => self.status.refreshing = false,
            Some(_) if reason.retried() => {
                let message = self.status.message.clone().unwrap_or_default();
                self.keep(&message);
            }
            Some(number) if reason.phase().settled() => match self.withdraw(number).await? {
                Withdrawal::WasMerged => self.ended(number, PullState::Merged),
                Withdrawal::WasClosed if self.closed_meanwhile(number).await? => {}
                _ => {
                    self.unfollow().await?;
                    self.explain(&format!("PR #{number} was closed"));
                }
            },
            _ => {}
        }
        Ok(())
    }
}
