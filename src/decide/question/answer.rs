use std::collections::BTreeSet;

use anyhow::{Context as _, bail, ensure};
use serde_json::Value;

use super::{MAX_CHANGES, options};
use crate::api::{Decision, RemediationOption, RemediationPolicy, Research, ValueChange};
use crate::decide::keys::{NAME_LIMIT, check_change};
use crate::tools::sanitize::Hosts;
use crate::tools::text::clip;
use crate::tools::yaml;

const SUMMARY_LIMIT: usize = 200;

pub fn validate(mut decision: Decision, research: &Research, policy: &RemediationPolicy, hosts: &Hosts) -> anyhow::Result<Decision> {
    let options = options(research);
    let Some(option) = options.iter().find(|option| option.id == decision.option) else {
        bail!("the answer chose {}, which is not one of the options", clip(&decision.option, NAME_LIMIT));
    };
    ensure!(
        decision.action == option.action,
        "the answer gives action {:?} for option {}, which is {:?}",
        decision.action,
        option.id,
        option.action
    );
    check_changes(&decision, option, research, hosts)?;
    if unprivileged(research) && !decision.changes.is_empty() {
        decision.changes.retain(|change| !keeps_unprivileged(change));
        ensure!(!decision.changes.is_empty(), "the answer only sets privileged to false, but nothing here runs privileged");
    }
    let limit = policy.spec.limits.exception_max_days;
    if let Some(days) = decision.exception_days {
        ensure!(days <= limit, "the answer asks for an exception of {days} days, the policy allows at most {limit}");
    }
    decision.summary = clip(&decision.summary.split_whitespace().collect::<Vec<_>>().join(" "), SUMMARY_LIMIT);
    Ok(decision)
}

fn unprivileged(research: &Research) -> bool {
    research.status.as_ref().and_then(|status| status.evidence.workload.as_ref()).is_some_and(|workload| !workload.privileged)
}

fn keeps_unprivileged(change: &ValueChange) -> bool {
    change.key.rsplit('.').next() == Some("privileged") && change.value.trim() == "false"
}

fn check_changes(decision: &Decision, option: &RemediationOption, research: &Research, hosts: &Hosts) -> anyhow::Result<()> {
    if decision.changes.is_empty() {
        return Ok(());
    }
    ensure!(option.requires_analyst, "option {} takes no changes from the analyst", option.id);
    ensure!(decision.changes.len() <= MAX_CHANGES, "the answer proposes {} changes, at most {MAX_CHANGES} are allowed", decision.changes.len());
    let files: BTreeSet<&str> = research.status.iter().flat_map(|status| &status.locations).map(|location| location.path.as_str()).collect();
    for change in &decision.changes {
        let key = clip(&change.key, NAME_LIMIT);
        ensure!(files.contains(change.file.as_str()), "the change of {key} edits {}, which is not a location of the target", clip(&change.file, NAME_LIMIT));
        check_change(change, option, hosts)?;
    }
    Ok(())
}

pub fn parse(text: &str) -> anyhow::Result<Decision> {
    let text = text.trim();
    ensure!(!text.is_empty(), "the analyst returned an empty answer");
    if let Ok(decision) = decision(text) {
        return Ok(decision);
    }
    let object = json_object(unfence(text)).context("the analyst answer holds no JSON object")?;
    decision(object).context("the analyst answer is not a valid decision")
}

fn decision(text: &str) -> serde_json::Result<Decision> {
    let mut answer: Value = serde_json::from_str(text)?;
    for value in answer.get_mut("changes").and_then(Value::as_array_mut).into_iter().flatten().filter_map(|change| change.get_mut("value")) {
        if let Some(list) = flow_list(value) {
            *value = Value::String(list);
        }
    }
    serde_json::from_value(answer)
}

fn flow_list(value: &Value) -> Option<String> {
    let list = match value {
        Value::Array(_) => value.clone(),
        Value::String(text) if text.trim_start().starts_with(['-', '[']) => yaml::value(text.trim())?,
        _ => return None,
    };
    let names = list.as_array()?.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?;
    Some(format!("[{}]", names.join(", ")))
}

pub fn unfence(text: &str) -> &str {
    let text = text.trim();
    let Some(start) = text.find("```") else {
        return text;
    };
    let rest = &text[start + 3..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let language = rest[..line_end].trim().chars().all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_');
    let body = if language { &rest[line_end..] } else { rest };
    body.rfind("```").map_or(body, |end| &body[..end]).trim()
}

fn json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    (start < end).then(|| &text[start..=end])
}
