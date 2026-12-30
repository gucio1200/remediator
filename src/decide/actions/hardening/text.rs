use std::collections::BTreeSet;

use anyhow::{anyhow, ensure};

use super::audit;
use super::controls::PLACEHOLDER;
use crate::api::{Decision, RemediationOption, ValueChange};
use crate::decide::actions::Rendered;
use crate::decide::keys;
use crate::modules::platforms;
use crate::tools::paths::TMP;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::text::clip;
use crate::tools::trial::volumes::listed;

pub const WORKLOAD_TITLE: &str = "Set the security context of ";
pub const RELEASE_TITLE: &str = "Harden the Helm values of ";
pub const CORRECTION_TITLE: &str = "Correct the run-as ids of ";
pub const TEMPORARY_TITLE: &str = "Mount a writable temporary directory in ";
const MAX_BULLETS: usize = 3;

pub fn preview(name: &str, option: &RemediationOption, hosts: &Hosts) -> anyhow::Result<(String, String)> {
    let rendered = release_rendered(name, option, None, hosts)?;
    Ok((rendered.title, rendered.body))
}

pub fn release_rendered(name: &str, option: &RemediationOption, decision: Option<&Decision>, hosts: &Hosts) -> anyhow::Result<Rendered> {
    let changes = if option.requires_analyst {
        decision.ok_or_else(|| anyhow!("option {} needs an analyst decision", option.id))?.changes.clone()
    } else {
        option.changes.clone()
    };
    ensure!(!changes.is_empty(), "option {} has no changes to propose", option.id);
    if let Some(change) = changes.iter().find(|change| change.value.contains(PLACEHOLDER)) {
        anyhow::bail!("the value for {} is a placeholder", change.key);
    }
    for change in &changes {
        keys::check_change(change, option, hosts)?;
    }
    ensure!(sanitize::name(name), "the name {} cannot be published", clip(name, 80));
    let title = if changes.iter().all(|change| correction(change, &option.changes).is_some()) {
        format!("{CORRECTION_TITLE}{name}")
    } else if changes.iter().all(|change| furnished(change, &option.changes).is_some()) {
        format!("{TEMPORARY_TITLE}{name}")
    } else {
        format!("{RELEASE_TITLE}{name}")
    };
    Ok(Rendered { title, body: release_body(name, &changes, &option.changes)?, changes, ..Rendered::default() })
}

pub fn correction(change: &ValueChange, offered: &[ValueChange]) -> Option<u64> {
    own(change, offered).and_then(audit::corrected_pull)
}

fn furnished(change: &ValueChange, offered: &[ValueChange]) -> Option<u64> {
    own(change, offered).and_then(audit::furnished_pull)
}

fn own<'a>(change: &ValueChange, offered: &'a [ValueChange]) -> Option<&'a ValueChange> {
    offered.iter().find(|own| own.file == change.file && own.document == change.document && own.key == change.key && own.value.trim() == change.value.trim())
}

pub fn release_body(name: &str, changes: &[ValueChange], offered: &[ValueChange]) -> anyhow::Result<String> {
    let mut items: Vec<String> = Vec::new();
    let mut corrected: Vec<(u64, String, Vec<String>)> = Vec::new();
    let mounted: BTreeSet<u64> = changes.iter().filter_map(|change| furnished(change, offered)).collect();
    for change in changes.iter().filter(|change| furnished(change, offered).is_none()) {
        if let Some(pull) = correction(change, offered) {
            let key = platforms::values_key(&change.key);
            let value = change.value.trim();
            ensure!(sanitize::key(key) && sanitize::value(value), "the change of {key} cannot be published");
            let key = sanitize::code(key);
            match corrected.iter_mut().find(|(known, set, _)| *known == pull && set == value) {
                Some((_, _, keys)) if keys.contains(&key) => {}
                Some((_, _, keys)) => keys.push(key),
                None => corrected.push((pull, value.to_string(), vec![key])),
            }
            continue;
        }
        let item = if let Some((kind, workload, settings)) = audit::describe_patch(&change.value) {
            ensure!(sanitize::name(&workload) && sanitize::name(&kind.to_ascii_lowercase()), "the post-renderer target cannot be published");
            ensure!(!settings.is_empty(), "the post-renderer for {workload} sets nothing");
            for setting in &settings {
                let safe = setting.split_whitespace().all(|word| sanitize::value(word) || sanitize::key(word));
                ensure!(safe, "the post-renderer setting {} cannot be published", clip(setting, 80));
            }
            format!("patch {kind} {} with a post-renderer that sets {}", sanitize::code(&workload), listed(&settings))
        } else {
            let key = platforms::values_key(&change.key);
            let value = change.value.trim();
            ensure!(sanitize::key(key) && sanitize::value(value), "the change of {key} cannot be published");
            match key.strip_suffix("[+]") {
                Some(list) => format!("add {} to {}", sanitize::code(value), sanitize::code(list)),
                None => format!("set {} to {}", sanitize::code(key), sanitize::code(value)),
            }
        };
        if !items.contains(&item) {
            items.push(item);
        }
    }
    let mut issues = Vec::new();
    if !items.is_empty() {
        issues.push(format!("- {name} leaves pod and container settings unset that its chart can tighten"));
    }
    let named = |pulls: &BTreeSet<u64>| listed(&pulls.iter().map(|pull| format!("PR #{pull}")).collect::<Vec<_>>());
    if !corrected.is_empty() {
        issues.push(format!("- {} set run-as ids for {name} that differ from the ids its evidence gives", named(&corrected.iter().map(|(pull, _, _)| *pull).collect())));
    }
    if !mounted.is_empty() {
        issues.push(format!("- {} made the root filesystem of {name} read-only and left no place for temporary files", named(&mounted)));
        items.push(format!("mount an empty volume on {} as a correction of {}", sanitize::code(TMP), named(&mounted)));
    }
    items.extend(corrected.iter().map(|(pull, value, keys)| format!("set {} to {} as a correction of PR #{pull}", listed(keys), sanitize::code(value))));
    let per_bullet = items.len().div_ceil(MAX_BULLETS).max(1);
    let bullets: Vec<String> = items.chunks(per_bullet).map(|chunk| format!("- {}", capitalized(&listed(chunk)))).collect();
    Ok(format!("Issue:\n{}\n\nSolution:\n{}", issues.join("\n"), bullets.join("\n")))
}

pub fn rendered(workload: &str, option: &RemediationOption, decision: Option<&Decision>, hosts: &Hosts) -> anyhow::Result<Rendered> {
    let changes = if option.requires_analyst {
        decision.ok_or_else(|| anyhow!("option {} needs an analyst decision", option.id))?.changes.clone()
    } else {
        option.changes.clone()
    };
    ensure!(!changes.is_empty(), "option {} has no changes to propose", option.id);
    if let Some(change) = changes.iter().find(|change| change.value.contains(PLACEHOLDER)) {
        anyhow::bail!("the value for {} is a placeholder", change.key);
    }
    for change in &changes {
        keys::check_change(change, option, hosts)?;
    }
    ensure!(sanitize::name(workload), "the workload name {} cannot be published", clip(workload, 80));
    Ok(Rendered { title: format!("{WORKLOAD_TITLE}{workload}"), body: body(workload, &changes)?, changes, ..Rendered::default() })
}

pub fn body(workload: &str, changes: &[ValueChange]) -> anyhow::Result<String> {
    let mut items: Vec<String> = Vec::new();
    for change in changes {
        let key = short_key(&change.key);
        let value = change.value.trim();
        ensure!(sanitize::key(key) && sanitize::value(value), "the change of {key} cannot be published");
        let item = match key.strip_suffix("[+]") {
            Some(list) => format!("add {} to {}", sanitize::code(value), sanitize::code(list)),
            None => format!("set {} to {}", sanitize::code(key), sanitize::code(value)),
        };
        if !items.contains(&item) {
            items.push(item);
        }
    }
    let per_bullet = items.len().div_ceil(MAX_BULLETS).max(1);
    let bullets: Vec<String> = items.chunks(per_bullet).map(|chunk| format!("- {}", capitalized(&listed(chunk)))).collect();
    Ok(format!("Issue:\n- {workload} has security context settings to update\n\nSolution:\n{}", bullets.join("\n")))
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| first.to_ascii_uppercase().to_string() + characters.as_str())
}

pub fn short_key(key: &str) -> &str {
    match key.rsplit_once("securityContext.") {
        Some((_, rest)) => rest,
        None => key.rsplit('.').next().unwrap_or(key),
    }
}
