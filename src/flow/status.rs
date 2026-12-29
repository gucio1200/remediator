use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};

use super::{Orchestrator, SOON};
use crate::api::*;
use crate::base::hosts::HOSTS_UNKNOWN;
use crate::base::now;
use crate::modules::notifiers::Message;

const HISTORY: usize = 20;

pub fn plain(message: String) -> Option<String> {
    if message.starts_with(HOSTS_UNKNOWN) { message.split_once("; ").map(|(_, rest)| rest.to_string()) } else { Some(message) }
}

pub const DEFERRED: &str = ", which applies at the next evaluation because the stored research or analysis is gone; ";

impl Orchestrator<'_> {
    pub fn due(&self) -> bool {
        self.status
            .next_evaluation
            .as_deref()
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .is_none_or(|at| at.with_timezone(&Utc) <= Utc::now())
    }

    pub fn transition(&mut self, phase: Phase, message: impl Into<String>) {
        let message = message.into();
        if self.status.phase != Some(phase) {
            self.status.history.push(Transition { at: now(), phase: format!("{phase:?}"), message: message.clone() });
            let excess = self.status.history.len().saturating_sub(HISTORY);
            self.status.history.drain(..excess);
        }
        self.status.phase = Some(phase);
        self.status.message = Some(message);
    }

    pub fn settle(&mut self, policy: &RemediationPolicy, phase: Phase, message: impl Into<String>) {
        let hours = match phase {
            Phase::Failed => 6,
            _ => policy.spec.limits.evaluation_interval_hours.max(1),
        };
        let next = Utc::now() + chrono::Duration::hours(i64::from(hours));
        self.status.next_evaluation = Some(next.to_rfc3339_opts(SecondsFormat::Secs, true));
        self.transition(phase, message);
    }

    pub fn conclude(&mut self, policy: &RemediationPolicy, phase: Phase, message: String) {
        self.settle(policy, phase, message);
        if self.status.decision.is_none() {
            self.status.next_evaluation = Some(now());
        }
    }

    pub fn reject(&mut self, option: &str) {
        if !option.is_empty() && !self.status.rejected.iter().any(|id| id == option) {
            if self.status.rejected.is_empty() {
                self.status.rejections.get_or_insert_default();
            }
            self.status.rejected.push(option.to_string());
        }
    }

    pub fn remember(&mut self, message: String) {
        self.status.history.push(Transition { at: now(), phase: format!("{:?}", self.phase()), message });
        let excess = self.status.history.len().saturating_sub(HISTORY);
        self.status.history.drain(..excess);
    }

    pub fn forget(&mut self, option: &str) {
        self.status.rejected.retain(|id| id != option);
    }

    pub fn chosen(&self) -> String {
        self.status.decision.as_ref().map(|decision| decision.option.clone()).unwrap_or_default()
    }

    pub fn announce(&mut self, title: String, lines: Vec<String>) {
        self.notice = Some(Message { title, lines, url: self.status.pull_request_url.clone() });
    }

    pub fn planned(&self) -> Option<DecisionSummary> {
        let replaced = self.before.phase == Some(Phase::Patching);
        self.before.proposed_decision.clone().or_else(|| self.before.decision.clone().filter(|_| !replaced))
    }

    pub async fn restart(&mut self, message: String) -> Result<Option<Duration>> {
        if self.status.refreshing {
            self.status.decision = self.planned();
        }
        self.transition(Phase::Pending, message);
        Ok(Some(SOON))
    }

    pub fn setback(&mut self, option: &str, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.reject(option);
            self.transition(Phase::Pending, message);
        }
    }

    pub fn held(&mut self, policy: &RemediationPolicy, phase: Phase, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.settle(policy, phase, message);
        }
    }

    pub fn note(&mut self, reason: &str) {
        self.status.message = Some(self.status.message.take().map_or_else(|| reason.to_string(), |message| format!("{reason}; {message}")));
    }

    pub fn explain(&mut self, note: &str) {
        let message = format!("{note}; {}", self.status.message.as_deref().unwrap_or_default());
        if let Some(last) = self.status.history.last_mut() {
            last.message = message.clone();
        }
        self.status.message = Some(message);
    }

    pub fn defer(&mut self, note: Option<&str>) -> bool {
        let compose = |message: &str| {
            let base = message.split_once(DEFERRED).map_or(message, |(_, rest)| rest);
            note.map_or_else(|| base.to_string(), |note| format!("{note}{DEFERRED}{base}"))
        };
        let message = self.status.message.as_deref().map(compose);
        let changed = message != self.status.message;
        self.status.message = message;
        if let Some(last) = self.status.history.last_mut() {
            last.message = compose(&last.message);
        }
        changed
    }
}
