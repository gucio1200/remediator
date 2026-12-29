use anyhow::{Context as _, bail, ensure};

use super::actions;
use crate::api::{AllowedKey, KeyScope, RemediationOption, ValueChange};
use crate::tools::sanitize::{self, Hosts};
use crate::tools::text::clip;
use crate::tools::workload::POD_PATHS;

pub const MAX_VALUE: usize = 500;
const MAX_ID: u32 = 2_147_483_647;
const CAPABILITY_LIMIT: usize = 32;
pub const NAME_LIMIT: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    Exactly(&'static str),
    RunAs(Option<u32>),
    Capability,
    DropList,
}

impl Allowed {
    pub fn accepts(self, value: &str) -> bool {
        match self {
            Allowed::Exactly(expected) => value == expected,
            Allowed::RunAs(id) => id.is_some_and(|id| {
                !value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u32>().is_ok_and(|found| (1..=MAX_ID).contains(&found) && found == id)
            }),
            Allowed::Capability => capability(value),
            Allowed::DropList => value.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).is_some_and(|items| {
                let names: Vec<&str> = items.split(',').map(str::trim).collect();
                names.iter().all(|name| capability(name)) && names.contains(&"ALL")
            }),
        }
    }

    fn describe(self) -> String {
        match self {
            Allowed::Exactly(expected) => expected.to_string(),
            Allowed::RunAs(Some(id)) => format!("{id}, the id the evidence gives for this key"),
            Allowed::RunAs(None) => "an id from evidence, and the evidence gives none for this key".to_string(),
            Allowed::Capability => "one capability name".to_string(),
            Allowed::DropList => "a list of capability names with ALL".to_string(),
        }
    }
}

pub fn check_change(change: &ValueChange, option: &RemediationOption, hosts: &Hosts) -> anyhow::Result<()> {
    let key = clip(&change.key, NAME_LIMIT);
    let hosts = &hosts.published_in(actions::names(option).iter().map(String::as_str));
    ensure!(sanitize::key(&change.key), "{key} is not a valid YAML path");
    ensure!(change.value.chars().count() <= MAX_VALUE, "the value for {key} is longer than {MAX_VALUE} characters");
    let found = key_findings(&change.key, hosts);
    ensure!(found.is_empty(), "{key} is not safe to publish: it has {}", found.join(", "));
    let found = sanitize::public_text(&change.value, hosts);
    ensure!(found.is_empty(), "the value for {key} is not safe to publish: it has {}", found.join(", "));
    if option.changes.iter().any(|own| same_place(own, change) && own.value.trim() == change.value.trim()) {
        return Ok(());
    }
    if !option.allowed_keys.is_empty() {
        return within(change, &option.allowed_keys);
    }
    if !option.changes.is_empty() {
        return offered(change, option);
    }
    let value = change.value.trim();
    let (allowed, placement) = setting(&change.key).with_context(|| format!("{key} is not a security context setting the analyst may change"))?;
    ensure!(allowed.accepts(value), "{key} accepts only {}, not {}", allowed.describe(), clip(value, NAME_LIMIT));
    match placement {
        Placement::Fits => Ok(()),
        Placement::Pod => bail!("{key} sets a field that only a container security context has, but the key is a pod security context"),
        Placement::Unknown => bail!("{key} sets a field that only a container security context has, under a key not known to render into one; only keys a render of the chart proved may be changed"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    Fits,
    Pod,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Context {
    Pod,
    Container,
}

fn context(parts: &[(&str, &str)]) -> Option<Context> {
    let at = parts.iter().rposition(|(name, brackets)| *name == "securityContext" && brackets.is_empty())?;
    let before = &parts[..at];
    for pod in POD_PATHS {
        let Some(rest) = after_prefix(before, pod) else {
            continue;
        };
        match rest {
            [] => return Some(Context::Pod),
            [("containers" | "initContainers", index)] if !index.is_empty() => return Some(Context::Container),
            _ => {}
        }
    }
    None
}

fn after_prefix<'p, 'a>(parts: &'p [(&'a str, &'a str)], names: &[&str]) -> Option<&'p [(&'a str, &'a str)]> {
    let head = parts.get(..names.len())?;
    head.iter().zip(names).all(|((name, brackets), wanted)| name == wanted && brackets.is_empty()).then(|| &parts[names.len()..])
}

fn same_place(own: &ValueChange, change: &ValueChange) -> bool {
    own.file == change.file && own.document == change.document && own.key == change.key
}

fn within(change: &ValueChange, allowed_keys: &[AllowedKey]) -> anyhow::Result<()> {
    let key = clip(&change.key, NAME_LIMIT);
    let value = change.value.trim();
    let mut refusal = None;
    for allowed in allowed_keys.iter().filter(|allowed| allowed.file == change.file && allowed.document == change.document) {
        let rest = if change.key == allowed.key {
            ""
        } else {
            match change.key.strip_prefix(allowed.key.as_str()).and_then(|rest| rest.strip_prefix('.')) {
                Some(rest) => rest,
                None => continue,
            }
        };
        let Some(rule) = scoped(allowed.scope, rest, allowed.run_as_id) else {
            continue;
        };
        if rule.accepts(value) {
            return Ok(());
        }
        refusal = Some(format!("{key} accepts only {}, not {}", rule.describe(), clip(value, NAME_LIMIT)));
    }
    bail!(refusal.unwrap_or_else(|| format!("{key} is not a security context setting the analyst may change")))
}

fn scoped(scope: KeyScope, rest: &str, run_as_id: Option<u32>) -> Option<Allowed> {
    let parts: Vec<(&str, &str)> = if rest.is_empty() { Vec::new() } else { rest.split('.').map(|part| part.find('[').map_or((part, ""), |at| part.split_at(at))).collect() };
    let names: Vec<&str> = parts.iter().map(|(name, _)| *name).collect();
    let last = parts.last().map_or("", |(_, brackets)| *brackets);
    let plain = parts.iter().all(|(_, brackets)| brackets.is_empty());
    match scope {
        KeyScope::PodField => rest.is_empty().then_some(Allowed::Exactly("false")),
        KeyScope::PodSecurityContext | KeyScope::CommonSecurityContext if plain => match names.as_slice() {
            ["runAsNonRoot"] | ["enabled"] => Some(Allowed::Exactly("true")),
            ["runAsUser" | "runAsGroup"] => Some(Allowed::RunAs(run_as_id)),
            ["fsGroup"] if scope == KeyScope::PodSecurityContext => Some(Allowed::RunAs(run_as_id)),
            ["seccompProfile", "type"] => Some(Allowed::Exactly("RuntimeDefault")),
            _ => None,
        },
        KeyScope::ContainerSecurityContext => {
            if let ["capabilities", "drop"] = names.as_slice() {
                return match last {
                    "" => Some(Allowed::DropList),
                    "[+]" => Some(Allowed::Capability),
                    index if position(index) => Some(Allowed::Exactly("ALL")),
                    _ => None,
                };
            }
            if !plain {
                return None;
            }
            match names.as_slice() {
                ["allowPrivilegeEscalation" | "privileged"] => Some(Allowed::Exactly("false")),
                ["readOnlyRootFilesystem" | "runAsNonRoot"] | ["enabled"] => Some(Allowed::Exactly("true")),
                ["runAsUser" | "runAsGroup"] => Some(Allowed::RunAs(run_as_id)),
                ["seccompProfile", "type"] => Some(Allowed::Exactly("RuntimeDefault")),
                ["capabilities", "add"] => Some(Allowed::Exactly("[]")),
                _ => None,
            }
        }
        KeyScope::PodSecurityContext | KeyScope::CommonSecurityContext | KeyScope::Unknown => None,
    }
}

fn key_findings(key: &str, hosts: &Hosts) -> Vec<String> {
    let segments = key.split(['.', '[', ']', '=']).filter(|segment| !segment.is_empty() && *segment != "+");
    let mut found: Vec<String> = Vec::new();
    for item in std::iter::once(key).chain(segments).flat_map(|text| sanitize::public_text(text, hosts)) {
        if !found.contains(&item) {
            found.push(item);
        }
    }
    found
}

fn offered(change: &ValueChange, option: &RemediationOption) -> anyhow::Result<()> {
    let key = clip(&change.key, NAME_LIMIT);
    let file = clip(&change.file, NAME_LIMIT);
    let own = option
        .changes
        .iter()
        .find(|own| own.file == change.file && own.document == change.document && own.key == change.key)
        .with_context(|| format!("{key} in {file} is not one of the changes option {} offers", option.id))?;
    ensure!(
        own.value.trim() == change.value.trim(),
        "{key} in {file} must keep the value {} that option {} offers",
        clip(own.value.trim(), NAME_LIMIT),
        option.id
    );
    Ok(())
}

fn setting(key: &str) -> Option<(Allowed, Placement)> {
    let parts: Vec<(&str, &str)> = key.split('.').map(|part| part.find('[').map_or((part, ""), |at| part.split_at(at))).collect();
    let names: Vec<&str> = parts.iter().map(|(name, _)| *name).collect();
    let last = parts.last()?.1;
    let (allowed, container_only) = match names.as_slice() {
        [.., "securityContext", "allowPrivilegeEscalation" | "privileged"] => (Allowed::Exactly("false"), true),
        [.., "securityContext", "readOnlyRootFilesystem"] => (Allowed::Exactly("true"), true),
        [.., "securityContext", "runAsNonRoot"] => (Allowed::Exactly("true"), false),
        [.., "securityContext", "runAsUser" | "runAsGroup"] => (Allowed::RunAs(None), false),
        [.., "securityContext", "capabilities", "drop"] => {
            let allowed = match last {
                "" => Allowed::DropList,
                "[+]" => Allowed::Capability,
                index if position(index) => Allowed::Exactly("ALL"),
                _ => return None,
            };
            return Some((allowed, placed(&parts, true)));
        }
        [.., "securityContext", "capabilities", "add"] => (Allowed::Exactly("[]"), true),
        [.., "securityContext", "seccompProfile", "type"] => (Allowed::Exactly("RuntimeDefault"), false),
        [.., "automountServiceAccountToken" | "hostNetwork" | "hostPID" | "hostIPC"] => return last.is_empty().then_some((Allowed::Exactly("false"), Placement::Fits)),
        _ => return None,
    };
    last.is_empty().then(|| (allowed, placed(&parts, container_only)))
}

fn placed(parts: &[(&str, &str)], container_only: bool) -> Placement {
    match context(parts) {
        _ if !container_only => Placement::Fits,
        Some(Context::Container) => Placement::Fits,
        Some(Context::Pod) => Placement::Pod,
        None => Placement::Unknown,
    }
}

fn position(brackets: &str) -> bool {
    brackets
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

fn capability(name: &str) -> bool {
    name.len() <= CAPABILITY_LIMIT
        && name.starts_with(|character: char| character.is_ascii_uppercase())
        && name.chars().all(|character| character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_')
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn check_change(change: &ValueChange, option: &RemediationOption) -> anyhow::Result<()> {
        super::check_change(change, option, &Hosts::default())
    }
}
