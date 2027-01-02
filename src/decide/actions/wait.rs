use async_trait::async_trait;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, RemediationOption};

const KEEP: &str = "Keep the current version and evaluate again later";

pub struct Wait;

fn option(reason: Option<String>) -> RemediationOption {
    let notes = [KEEP.to_string()].into_iter().chain(reason).collect();
    RemediationOption { id: "wait".into(), action: ActionKind::Wait, notes, rank: u32::MAX, ..RemediationOption::default() }
}

pub fn for_better(reason: Option<String>) -> Vec<RemediationOption> {
    reason.map(|reason| option(Some(reason))).into_iter().collect()
}

pub fn message(option: &RemediationOption) -> String {
    option.notes.get(1).map_or("Waiting for an upstream fix".into(), |reason| format!("Waiting for a better version: {reason}"))
}

#[async_trait]
impl ActionModule for Wait {
    fn kind(&self) -> ActionKind {
        ActionKind::Wait
    }

    async fn options(&self, _input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        Ok(vec![option(None)])
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        anyhow::bail!("waiting needs no change in the repository")
    }
}
