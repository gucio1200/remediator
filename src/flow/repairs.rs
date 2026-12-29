use std::time::Duration;

use tracing::{info, warn};

use super::Orchestrator;
use super::trying::NO_PULL;
use crate::api::*;
use crate::check;
use crate::modules::forges::Refused;
use crate::modules::platforms;
use crate::r#try::rejections;

pub const REREAD: Duration = Duration::from_secs(300);
const STILL_FAILING: &str = " rollout still failing after ";
pub const FORGOTTEN: &str = "Forgot the rejection of ";
const REJECTING: [&str; 3] = ["Pending", "Rejected", "Reverting"];

pub fn waited_for_origin(message: &str) -> bool {
    message.contains(STILL_FAILING) && platforms::still_applying(message)
}

impl Orchestrator<'_> {
    pub async fn look_up_closings(&mut self, policy: &RemediationPolicy) -> Option<Duration> {
        if !rejections::owed(&self.status) {
            return None;
        }
        let found = async { rejections::look_up(self.ctx.forge(policy).await?.as_ref(), &self.branch(policy)).await }.await;
        let closings = match found {
            Ok(closings) => closings,
            Err(error) => {
                warn!(remediation = %self.name, "its closed pull requests could not be looked up: {error:#}");
                return error.downcast_ref::<Refused>().is_none().then_some(REREAD);
            }
        };
        for (number, option) in rejections::mistaken(&self.status.history, &closings) {
            if self.status.rejected.contains(&option) {
                self.forget(&option);
                let note = format!("Lifted the rejection of {option}: it does not follow from closed PR #{number}");
                info!(remediation = %self.name, "{note}");
                self.ctx.event(self.remediation, false, "RejectionLifted", &note).await;
                self.remember(note);
            }
        }
        self.status.rejections = Some(rejections::recorded(closings));
        None
    }

    pub async fn forget_origin_wait(&mut self, policy: &RemediationPolicy, findings: &[Finding]) {
        let Some(option) = self.origin_wait_rejection().filter(|option| self.status.rejected.contains(option)) else {
            return;
        };
        if !self.running_well(policy, findings).await {
            return;
        }
        self.forget(&option);
        self.status.next_evaluation = None;
        let note = format!("{FORGOTTEN}{option}: its rollout check only waited for a later commit, and the workloads run well on the current state");
        info!(remediation = %self.name, %option, "forgot a rejection from a rollout check that only waited for a later commit");
        self.ctx.event(self.remediation, false, "RejectionForgotten", &note).await;
        self.remember(note);
    }

    async fn running_well(&self, policy: &RemediationPolicy, findings: &[Finding]) -> bool {
        let workloads: Vec<WorkloadRef> = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
        let mut in_sync = false;
        for platform in platforms::select(self.ctx, policy).await {
            match platform.in_sync(self.ctx, &workloads).await {
                Ok(found) => in_sync |= found,
                Err(error) => warn!(remediation = %self.name, platform = platform.name(), error = %format!("{error:#}"), "the owners could not be checked"),
            }
        }
        in_sync && check::live::healthy(self.ctx, &workloads).await
    }

    fn origin_wait_rejection(&self) -> Option<String> {
        let index = self.status.history.iter().rposition(|entry| entry.phase == "Reverting" && waited_for_origin(&entry.message))?;
        let later = &self.status.history[index + 1..];
        if later.iter().any(|entry| entry.message.starts_with(FORGOTTEN)) {
            return None;
        }
        if later.iter().all(|entry| matches!(entry.phase.as_str(), "Reverted" | "Unverified")) {
            return Some(self.chosen());
        }
        let rejecting = later.iter().any(|entry| REJECTING.contains(&entry.phase.as_str()) || entry.message.starts_with(NO_PULL));
        if rejecting { None } else { self.status.rejected.last().cloned() }
    }
}
