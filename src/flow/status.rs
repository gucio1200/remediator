use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};

use super::{Orchestrator, SOON};
use crate::api::*;
use crate::base::now;
use crate::modules::notifiers::Message;

const HISTORY: usize = 20;
const RETRY_HOURS: u32 = 6;

pub fn since(before: &RemediationStatus, status: &RemediationStatus, now: String) -> Option<String> {
    let (earlier, phase) = (before.standing().phase(), status.standing().phase());
    let entered = earlier != phase || before.since.is_none() && !phase.settled();
    if entered { Some(now) } else { before.since.clone() }
}

impl Orchestrator<'_> {
    pub fn due(&self) -> bool {
        let next = self.status.next_evaluation.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        next.is_none_or(|at| at.with_timezone(&Utc) <= Utc::now())
    }

    pub fn transition(&mut self, reason: Reason, message: impl Into<String>) {
        self.status.phase = Some(reason.phase());
        self.status.reason = Some(reason);
        self.status.message = Some(message.into());
    }

    pub fn remember(&mut self) -> bool {
        let reason = self.status.state();
        if self.before.reason == Some(reason) || reason.routine() {
            return false;
        }
        let message = self.status.message.clone().unwrap_or_default();
        let entry = Transition { at: now(), phase: format!("{:?}", reason.phase()), reason: format!("{reason:?}"), message };
        if self.status.history.last().is_some_and(|last| self.repeats(last, &entry, reason)) {
            return false;
        }
        self.status.history.push(entry);
        let excess = self.status.history.len().saturating_sub(HISTORY);
        self.status.history.drain(..excess);
        true
    }

    fn repeats(&self, last: &Transition, entry: &Transition, reason: Reason) -> bool {
        let same_text = last.message == entry.message;
        if last.reason != entry.reason {
            return same_text && last.reason.is_empty() && last.phase == entry.phase;
        }
        let same_pull = reason == Reason::Open && self.before.pull_request == self.status.pull_request;
        same_text || same_pull || reason == Reason::Excepted
    }

    pub fn settle(&mut self, reason: Reason, message: impl Into<String>) {
        self.evaluate_in(if reason.retried() { RETRY_HOURS } else { self.policy.spec.limits.evaluation_interval_hours });
        self.transition(reason, message);
    }

    pub fn evaluate_in(&mut self, hours: u32) {
        let next = Utc::now() + chrono::Duration::hours(i64::from(hours.max(1)));
        self.status.next_evaluation = Some(next.to_rfc3339_opts(SecondsFormat::Secs, true));
    }

    pub fn conclude(&mut self, reason: Reason, message: String) {
        self.settle(reason, message);
        if self.status.decision.is_none() {
            self.status.next_evaluation = Some(now());
        }
    }

    pub fn held(&mut self, reason: Reason, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.settle(reason, message);
        }
    }

    pub fn setback(&mut self, option: &str, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.reject(option);
            self.transition(Reason::Starting, message);
        }
    }

    pub async fn restart(&mut self, message: String) -> Result<Option<Duration>> {
        if self.status.refreshing {
            self.status.decision = self.planned();
        }
        self.transition(Reason::Starting, message);
        Ok(Some(SOON))
    }

    pub fn explain(&mut self, note: &str) {
        self.status.message = Some(format!("{note}; {}", self.status.message.as_deref().unwrap_or_default()));
    }

    pub fn reject(&mut self, option: &str) {
        if !option.is_empty() && !rejected(option, &self.status.rejected) {
            self.status.rejected.retain(|id| whole(id) != whole(option));
            self.status.rejected.push(option.to_string());
        }
    }

    pub fn forget(&mut self, option: &str) {
        self.status.rejected.retain(|id| id != option);
    }

    pub fn chosen(&self) -> String {
        self.status.decision.as_ref().map(|decision| decision.option.clone()).unwrap_or_default()
    }

    pub fn attempt(&self) -> String {
        let chosen = self.chosen();
        let unmarked = chosen == whole(&chosen) && self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::ImagePatch);
        if unmarked { narrowed(&chosen, "unknown") } else { chosen }
    }

    pub fn planned(&self) -> Option<DecisionSummary> {
        let replaced = self.before.reason == Some(Reason::Patching);
        self.before.proposed_decision.clone().or_else(|| self.before.decision.clone().filter(|_| !replaced))
    }

    pub fn announce(&mut self, title: String, lines: Vec<String>) {
        self.notice = Some(Message { title, lines, url: self.status.pull_request_url.clone() });
    }
}
