use std::collections::BTreeSet;

use anyhow::{Context as _, bail, ensure};
use serde_json::{Value, json};

use super::Request;
use crate::api::{ActionKind, Advisory, AllowedKey, Decision, Evidence, KeyScope, Location, RemediationOption, RemediationPolicy, Research, Risk, RuntimeFacts, ValueChange};
use crate::tools::sanitize::{self, Hosts};

pub const PROMPT_LIMIT: usize = 24_000;
pub const MAX_CHANGES: usize = 10;
pub const MAX_VALUE: usize = 500;
const SUMMARY_LIMIT: usize = 200;
const NAME_LIMIT: usize = 80;
const MAX_ID: u32 = 2_147_483_647;
const PATH_LIMIT: usize = 200;
const SEGMENT_LIMIT: usize = 128;
const CAPABILITY_LIMIT: usize = 32;
const SYSTEM_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allowed {
    Exactly(&'static str),
    RunAs(Option<u32>),
    Capability,
    DropList,
    MountPath,
}

impl Allowed {
    fn accepts(self, value: &str) -> bool {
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
            Allowed::MountPath => mount_path(value),
        }
    }

    fn describe(self) -> String {
        match self {
            Allowed::Exactly(expected) => expected.to_string(),
            Allowed::RunAs(Some(id)) => format!("{id}, the id the evidence gives for this key"),
            Allowed::RunAs(None) => "an id from evidence, and the evidence gives none for this key".to_string(),
            Allowed::Capability => "one capability name".to_string(),
            Allowed::DropList => "a list of capability names with ALL".to_string(),
            Allowed::MountPath => "an absolute path outside /dev, /proc and /sys".to_string(),
        }
    }
}

struct Budget {
    advisories: usize,
    releases: usize,
    excerpt: usize,
    items: usize,
    text: usize,
}

const BUDGETS: [Budget; 4] = [
    Budget { advisories: 25, releases: 6, excerpt: 3000, items: 40, text: 500 },
    Budget { advisories: 15, releases: 4, excerpt: 1500, items: 20, text: 300 },
    Budget { advisories: 8, releases: 3, excerpt: 600, items: 10, text: 200 },
    Budget { advisories: 4, releases: 1, excerpt: 250, items: 5, text: 120 },
];

pub fn request(research: &Research, policy: &RemediationPolicy) -> Request {
    let options = options(research);
    Request { system: system(policy), prompt: prompt(research, &options), schema: schema(&options) }
}

pub fn options(research: &Research) -> Vec<&RemediationOption> {
    let mut options: Vec<&RemediationOption> = research
        .status
        .iter()
        .flat_map(|status| &status.options)
        .filter(|option| !research.spec.rejected.contains(&option.id))
        .collect();
    options.sort_by_key(|option| option.rank);
    options
}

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

pub fn check_change(change: &ValueChange, option: &RemediationOption, hosts: &Hosts) -> anyhow::Result<()> {
    let key = clip(&change.key, NAME_LIMIT);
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
    let (allowed, placement) = setting(&change.key).with_context(|| format!("{key} is not a security context or persistence setting the analyst may change"))?;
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
    match after_prefix(before, &["spec", "values"]).unwrap_or(before) {
        [("controllers", ""), (_, ""), ("containers" | "initContainers", ""), (_, "")] => return Some(Context::Container),
        [("controllers", ""), (_, ""), ("containers" | "initContainers", selector)] if !selector.is_empty() => return Some(Context::Container),
        [("controllers", ""), (_, ""), ("pod", "")] | [("defaultPodOptions", "")] => return Some(Context::Pod),
        _ => {}
    }
    for pod in [["spec", "template", "spec"].as_slice(), ["spec", "jobTemplate", "spec", "template", "spec"].as_slice(), ["spec"].as_slice()] {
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
    bail!(refusal.unwrap_or_else(|| format!("{key} is not a security context or persistence setting the analyst may change")))
}

fn scoped(scope: KeyScope, rest: &str, run_as_id: Option<u32>) -> Option<Allowed> {
    let parts: Vec<(&str, &str)> = if rest.is_empty() { Vec::new() } else { rest.split('.').map(|part| part.find('[').map_or((part, ""), |at| part.split_at(at))).collect() };
    let names: Vec<&str> = parts.iter().map(|(name, _)| *name).collect();
    let last = parts.last().map_or("", |(_, brackets)| *brackets);
    let plain = parts.iter().all(|(_, brackets)| brackets.is_empty());
    match scope {
        KeyScope::PodField => rest.is_empty().then_some(Allowed::Exactly("false")),
        KeyScope::NetworkPolicy => (plain && names == ["enabled"]).then_some(Allowed::Exactly("true")),
        KeyScope::Persistence => persistence(&parts),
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
        KeyScope::PodSecurityContext | KeyScope::CommonSecurityContext => None,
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
    let root = match names.as_slice() {
        ["persistence", ..] => Some(0),
        ["spec", "values", "persistence", ..] => Some(2),
        _ => None,
    };
    if let Some(at) = root {
        return parts[..=at].iter().all(|(_, brackets)| brackets.is_empty()).then(|| persistence(&parts[at + 1..])).flatten().map(|allowed| (allowed, Placement::Fits));
    }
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

fn persistence(parts: &[(&str, &str)]) -> Option<Allowed> {
    match parts {
        [(_, ""), ("type", "")] => Some(Allowed::Exactly("emptyDir")),
        [(_, ""), ("globalMounts", index), (field, "")] if position(index) => mount(field),
        [(_, ""), ("advancedMounts", ""), (_, ""), (_, index), (field, "")] if position(index) => mount(field),
        _ => None,
    }
}

fn mount(field: &str) -> Option<Allowed> {
    match field {
        "path" => Some(Allowed::MountPath),
        "readOnly" => Some(Allowed::Exactly("true")),
        _ => None,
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

fn mount_path(value: &str) -> bool {
    value.len() <= PATH_LIMIT
        && value.strip_prefix('/').is_some_and(|rest| rest.split('/').all(path_segment))
        && !SYSTEM_PATHS.iter().any(|system| value == *system || value.strip_prefix(system).is_some_and(|rest| rest.starts_with('/')))
}

fn path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= SEGMENT_LIMIT
        && segment != "."
        && segment != ".."
        && segment.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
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
        Value::String(text) if text.trim_start().starts_with(['-', '[']) => serde_saphyr::from_str(text.trim()).ok()?,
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

pub fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(limit.saturating_sub(3)).collect();
    clipped.push_str("...");
    clipped
}

fn system(policy: &RemediationPolicy) -> String {
    let days = policy.spec.limits.exception_max_days;
    [
        "You are a platform security engineer for a GitOps homelab. Workloads run on Kubernetes and are deployed from a Git repository, so every change becomes a pull request.".to_string(),
        "The user message is JSON: the target image or workload, the remediation options the research found, ordered by the research ranking with the best first, the repository locations of the target and the evidence.".to_string(),
        "Choose the option to apply now. Rules:".to_string(),
        "- Choose exactly one option id from the options list and copy that option's action.".to_string(),
        "- Never invent versions, image tags, keys or files; use only what the input shows.".to_string(),
        "- Prefer the smallest change that removes the most serious findings.".to_string(),
        "- Weigh release notes and breaking changes, runtime facts, exposure and statefulness.".to_string(),
        "- Choose Wait when the fix is not released yet or the change is too risky now.".to_string(),
        format!("- Choose Exception only when no fix exists and runtime evidence shows the vulnerable packages are not loaded; then set exceptionDays to at most {days} and write a justification."),
        format!("- Only an option with requiresAnalyst takes changes: propose concrete changes limited to that option's files, which must be location paths, at most {MAX_CHANGES} of them. key is a dot path such as spec.values.securityContext.runAsNonRoot, with [N] for a list item by position, [name=x] for the list item named x and a trailing [+] to append to a list. value is the new YAML value as text, at most {MAX_VALUE} characters. document is null unless the option's own changes name one. Every other option gets an empty changes list."),
        "- When the chosen option lists its own changes and no allowedKeys, use only those changes and copy each one you keep with its file, document, key and value unchanged.".to_string(),
        "- When the chosen option lists allowedKeys, a render of the chart proved that each of those keys controls a setting. Keep any of the option's own changes unchanged and add changes only below an allowed key, in its file and document: below a ContainerSecurityContext key allowPrivilegeEscalation false, privileged false, readOnlyRootFilesystem true, runAsNonRoot true, runAsUser and runAsGroup the key's runAsId, seccompProfile.type RuntimeDefault, capabilities.drop a list that contains ALL, capabilities.add [] and enabled true; below a PodSecurityContext key runAsNonRoot true, runAsUser, runAsGroup and fsGroup the key's runAsId, seccompProfile.type RuntimeDefault and enabled true; below a CommonSecurityContext key, which the chart copies into both the pod and its containers, the same without fsGroup; a PodField key itself false; below a Persistence key <name>.type emptyDir and the mount fields below; below a NetworkPolicy key enabled true. runAsId comes from the rendered runAsUser or the numeric USER of the image; a key without runAsId takes no runAsUser, runAsGroup or fsGroup, and the notes say why. Set readOnlyRootFilesystem, capabilities and seccompProfile only where the runtime facts and the notes show the workload does not need what they take away.".to_string(),
        "- The notes of an option with allowedKeys name the settings that are still open. A setting they do not name is already in place or is the default, so never propose it, except a persistence or enabled change that an open setting needs. When every open setting is too risky to change now, choose Wait.".to_string(),
        "- Otherwise change only these settings and only to these values: securityContext allowPrivilegeEscalation false, privileged false, readOnlyRootFilesystem true, runAsNonRoot true, capabilities.drop a list that contains ALL or one capability name appended with [+], capabilities.add [], seccompProfile.type RuntimeDefault; automountServiceAccountToken, hostNetwork, hostPID and hostIPC false; persistence.<name>.type emptyDir and, for globalMounts[N] or advancedMounts.<controller>.<container>[N] of a persistence entry, path an absolute path and readOnly true. Never set a whole mapping.".to_string(),
        "- risk is how likely the change is to break the workload: Low, Medium or High.".to_string(),
        "- breakingChanges lists the breaking changes from the release notes that affect this target.".to_string(),
        "- summary is one short English sentence for a status column.".to_string(),
        "- upgradeNotes are short operator notes.".to_string(),
        "- rationale explains the choice in a few sentences; evidence lists the facts it relies on.".to_string(),
        "- summary, upgradeNotes, breakingChanges and every change value can appear in a public pull request: never put the words vulnerability, vulnerable or exploit, advisory ids, counts of findings, IP addresses or internal hostnames in them.".to_string(),
        "- exceptionDays and justification are null unless the action is Exception.".to_string(),
        "- Answer with a single JSON object that matches the schema and nothing else.".to_string(),
    ]
    .join("\n")
}

fn schema(options: &[&RemediationOption]) -> Value {
    let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
    let change = strict(json!({
        "file": {"type": "string"},
        "document": {"type": ["string", "null"]},
        "key": {"type": "string"},
        "value": {"type": "string"},
        "reason": {"type": "string"},
    }));
    strict(json!({
        "option": {"type": "string", "enum": ids},
        "action": {"type": "string", "enum": variants::<ActionKind>()},
        "risk": {"type": "string", "enum": variants::<Risk>()},
        "breakingChanges": strings(),
        "changes": {"type": "array", "items": change},
        "exceptionDays": {"type": ["integer", "null"]},
        "justification": {"type": ["string", "null"]},
        "rationale": {"type": "string"},
        "summary": {"type": "string"},
        "upgradeNotes": strings(),
        "evidence": strings(),
    }))
}

fn strict(properties: Value) -> Value {
    let required: Vec<String> = properties.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default();
    json!({"type": "object", "properties": properties, "required": required, "additionalProperties": false})
}

fn strings() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

fn variants<T: schemars::JsonSchema>() -> Vec<Value> {
    schemars::schema_for!(T).get("enum").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn prompt(research: &Research, options: &[&RemediationOption]) -> String {
    let mut text = String::new();
    for budget in &BUDGETS {
        text = facts(research, options, budget).to_string();
        if text.chars().count() <= PROMPT_LIMIT {
            break;
        }
    }
    text
}

fn facts(research: &Research, options: &[&RemediationOption], budget: &Budget) -> Value {
    let status = research.status.as_ref();
    let locations = status.map(|status| status.locations.as_slice()).unwrap_or_default();
    compact(json!({
        "target": research.spec.target,
        "options": options.iter().map(|option| option_facts(option, budget)).collect::<Vec<_>>(),
        "locations": locations.iter().take(budget.items).map(location_facts).collect::<Vec<_>>(),
        "evidence": status.map(|status| evidence_facts(&status.evidence, budget)),
    }))
}

fn option_facts(option: &RemediationOption, budget: &Budget) -> Value {
    json!({
        "id": option.id,
        "action": option.action,
        "requiresAnalyst": option.requires_analyst,
        "target": option.target.as_ref().map(ToString::to_string),
        "base": option.base.as_ref().map(ToString::to_string),
        "chartVersion": option.chart_version,
        "scan": option.scan,
        "notes": texts(&option.notes, budget),
        "changes": option.changes.iter().take(budget.items).map(|change| json!({
            "file": change.file,
            "document": change.document,
            "key": change.key,
            "value": clip(&change.value, budget.text),
            "reason": clip(&change.reason, budget.text),
        })).collect::<Vec<_>>(),
        "allowedKeys": option.allowed_keys.iter().take(budget.items).map(|allowed| json!({
            "file": allowed.file,
            "document": allowed.document,
            "key": allowed.key,
            "scope": allowed.scope,
            "runAsId": allowed.run_as_id,
        })).collect::<Vec<_>>(),
    })
}

fn location_facts(location: &Location) -> Value {
    json!({
        "path": location.path,
        "form": location.form,
        "platform": location.platform,
        "owner": location.owner.as_ref().map(|owner| format!("{}/{}", owner.kind, owner.name)),
        "valuesPath": location.values_path,
        "chart": location.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)),
    })
}

fn evidence_facts(evidence: &Evidence, budget: &Budget) -> Value {
    let advisories = top(&evidence.advisories, budget.advisories);
    let omitted = evidence.advisories.len() - advisories.len();
    json!({
        "baseline": evidence.baseline,
        "advisories": advisories.iter().map(|advisory| advisory_facts(advisory, budget)).collect::<Vec<_>>(),
        "omittedAdvisories": (omitted > 0).then_some(omitted),
        "releases": evidence.releases.iter().take(budget.releases).map(|release| json!({
            "tag": release.tag,
            "publishedAt": release.published_at,
            "excerpt": clip(&release.excerpt, budget.excerpt),
        })).collect::<Vec<_>>(),
        "upstreamIssues": evidence.upstream_issues.iter().take(budget.items).map(|issue| json!({
            "title": clip(&issue.title, budget.text),
            "state": issue.state,
            "url": issue.url,
        })).collect::<Vec<_>>(),
        "runtime": evidence.runtime.as_ref().map(|runtime| runtime_facts(runtime, &evidence.advisories, budget)),
        "exposure": texts(&evidence.exposure, budget),
        "workload": evidence.workload,
        "sourceRepository": evidence.source_repository,
    })
}

fn advisory_facts(advisory: &Advisory, budget: &Budget) -> Value {
    json!({
        "id": advisory.id,
        "severity": advisory.severity,
        "package": advisory.package,
        "packageType": advisory.package_type,
        "fixedIn": texts(&advisory.fixed_in, budget),
        "kev": advisory.kev.then_some(true),
        "epss": advisory.epss,
        "summary": clip(&advisory.summary, budget.text),
        "workaround": advisory.workaround.as_deref().map(|workaround| clip(workaround, budget.text)),
    })
}

fn runtime_facts(runtime: &RuntimeFacts, advisories: &[Advisory], budget: &Budget) -> Value {
    json!({
        "profileComplete": runtime.profile_complete,
        "loadedPackages": texts(&vulnerable_first(&runtime.loaded_packages, advisories), budget),
        "capabilities": texts(&runtime.capabilities, budget),
        "execs": texts(&runtime.execs, budget),
        "writes": texts(&runtime.writes, budget),
        "ingress": texts(&runtime.ingress, budget),
        "egress": texts(&runtime.egress, budget),
    })
}

fn top(advisories: &[Advisory], count: usize) -> Vec<&Advisory> {
    let mut sorted: Vec<&Advisory> = advisories.iter().collect();
    sorted.sort_by(|left, right| {
        right
            .kev
            .cmp(&left.kev)
            .then_with(|| severity(&right.severity).cmp(&severity(&left.severity)))
            .then_with(|| right.epss.unwrap_or(0.0).total_cmp(&left.epss.unwrap_or(0.0)))
    });
    sorted.truncate(count);
    sorted
}

fn severity(text: &str) -> u8 {
    match text.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn vulnerable_first<'a>(packages: &'a [String], advisories: &[Advisory]) -> Vec<&'a String> {
    let names: Vec<String> = advisories.iter().map(|advisory| advisory.package.to_ascii_lowercase()).filter(|name| !name.is_empty()).collect();
    let (mut vulnerable, others): (Vec<&String>, Vec<&String>) = packages.iter().partition(|package| {
        let package = package.to_ascii_lowercase();
        names.iter().any(|name| package.contains(name.as_str()))
    });
    vulnerable.extend(others);
    vulnerable
}

fn texts<S: AsRef<str>>(items: &[S], budget: &Budget) -> Vec<String> {
    let mut texts: Vec<String> = items.iter().take(budget.items).map(|item| clip(item.as_ref(), budget.text)).collect();
    if items.len() > budget.items {
        texts.push(format!("and {} more", items.len() - budget.items));
    }
    texts
}

fn compact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.into_iter().map(|(key, value)| (key, compact(value))).filter(|(_, value)| !blank(value)).collect()),
        Value::Array(items) => Value::Array(items.into_iter().map(compact).collect()),
        other => other,
    }
}

fn blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::api::{
        ImageTarget, LocationForm, ReleaseNote, RemediationPolicySpec, ResearchSpec, ResearchStatus, ScanSummary, StepPhase, Target, ValueChange, WorkloadFacts,
    };

    const VALUES: &str = "k8s/apps/media/prowlarr/app/helmrelease.yaml";

    pub fn check_change(change: &ValueChange, option: &RemediationOption) -> anyhow::Result<()> {
        super::check_change(change, option, &Hosts::default())
    }

    fn validate(decision: Decision, research: &Research, policy: &RemediationPolicy) -> anyhow::Result<Decision> {
        super::validate(decision, research, policy, &Hosts::default())
    }

    fn option(id: &str, action: ActionKind, requires_analyst: bool, rank: u32) -> RemediationOption {
        RemediationOption { id: id.into(), action, requires_analyst, rank, ..RemediationOption::default() }
    }

    fn research(options: Vec<RemediationOption>) -> Research {
        let spec = ResearchSpec {
            remediation: "prowlarr-0a1b2c3d4e".into(),
            target: Target::image("ghcr.io/home-operations/prowlarr"),
            seed: "seed".into(),
            rejected: vec!["bump-1.1.0".into()],
            ..ResearchSpec::default()
        };
        let mut research = Research::new("prowlarr-0a1b2c3d4e", spec);
        research.status = Some(ResearchStatus {
            phase: StepPhase::Completed,
            locations: vec![Location { platform: "flux".into(), form: LocationForm::HelmValues, path: VALUES.into(), ..Location::default() }],
            options,
            ..ResearchStatus::default()
        });
        research
    }

    fn standard() -> Research {
        let mut bump = option("bump-1.2.3", ActionKind::ImageBump, false, 0);
        bump.target = Some(ImageTarget { name: "ghcr.io/home-operations/prowlarr".into(), tag: Some("1.2.3".into()), digest: None });
        bump.notes = vec!["Minor update".into()];
        bump.scan = Some(ScanSummary { serious: 0, ..ScanSummary::default() });
        research(vec![
            option("wait", ActionKind::Wait, false, u32::MAX),
            option("hardening", ActionKind::Hardening, true, 2),
            option("bump-1.1.0", ActionKind::ImageBump, false, 1),
            bump,
            option("exception", ActionKind::Exception, false, 3),
        ])
    }

    fn policy() -> RemediationPolicy {
        RemediationPolicy::new("default", RemediationPolicySpec::default())
    }

    fn decision(option: &str, action: ActionKind) -> Decision {
        Decision { option: option.into(), action, rationale: "Smallest fix".into(), summary: "Bump to 1.2.3".into(), ..Decision::default() }
    }

    fn change(key: &str) -> ValueChange {
        ValueChange { file: VALUES.into(), key: key.into(), value: "true".into(), ..ValueChange::default() }
    }

    fn objects(value: &Value, found: &mut Vec<Value>) {
        match value {
            Value::Object(map) => {
                if map.contains_key("properties") {
                    found.push(value.clone());
                }
                map.values().for_each(|child| objects(child, found));
            }
            Value::Array(items) => items.iter().for_each(|child| objects(child, found)),
            _ => {}
        }
    }

    fn keys(value: &Value) -> BTreeSet<String> {
        value.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default()
    }

    #[test]
    fn schema_is_strict() {
        let request = request(&standard(), &policy());
        let mut found = Vec::new();
        objects(&request.schema, &mut found);
        assert_eq!(found.len(), 2);
        for object in &found {
            assert_eq!(object["type"], "object");
            assert_eq!(object["additionalProperties"], false);
            let required: BTreeSet<String> = object["required"].as_array().unwrap().iter().map(|key| key.as_str().unwrap().to_string()).collect();
            assert_eq!(required, keys(&object["properties"]));
        }
        let properties = &request.schema["properties"];
        assert_eq!(properties["option"]["enum"], json!(["bump-1.2.3", "hardening", "exception", "wait"]));
        assert_eq!(properties["risk"]["enum"], json!(["Low", "Medium", "High"]));
        assert_eq!(properties["exceptionDays"]["type"], json!(["integer", "null"]));
        assert_eq!(properties["justification"]["type"], json!(["string", "null"]));
        assert_eq!(properties["changes"]["items"]["properties"]["document"]["type"], json!(["string", "null"]));
        let actions = properties["action"]["enum"].as_array().unwrap();
        assert_eq!(actions.len(), 9);
        for action in actions {
            serde_json::from_value::<ActionKind>(action.clone()).unwrap();
        }
        assert!(actions.contains(&json!("ValuesImageOverride")));
    }

    #[test]
    fn schema_matches_the_decision_fields() {
        let schema = request(&standard(), &policy()).schema;
        let full = Decision {
            changes: vec![ValueChange { document: Some("HelmRelease/prowlarr".into()), reason: "drop root".into(), ..change("a.b") }],
            exception_days: Some(7),
            justification: Some("not loaded".into()),
            ..decision("hardening", ActionKind::Hardening)
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(keys(&value), keys(&schema["properties"]));
        assert_eq!(keys(&value["changes"][0]), keys(&schema["properties"]["changes"]["items"]["properties"]));
        let answer = json!({
            "option": "wait", "action": "Wait", "risk": "Low", "breakingChanges": [], "changes": [],
            "exceptionDays": null, "justification": null, "rationale": "No fix yet", "summary": "Waiting for a fix",
            "upgradeNotes": [], "evidence": ["no fixed version"],
        });
        let parsed: Decision = serde_json::from_value(answer).unwrap();
        assert_eq!(parsed.action, ActionKind::Wait);
        assert_eq!(parsed.exception_days, None);
    }

    #[test]
    fn prompt_lists_ranked_options_and_evidence() {
        let mut research = standard();
        let status = research.status.as_mut().unwrap();
        status.evidence.advisories = vec![
            Advisory { id: "A-1".into(), severity: "Medium".into(), package: "zlib".into(), ..Advisory::default() },
            Advisory { id: "A-2".into(), severity: "Critical".into(), package: "openssl".into(), ..Advisory::default() },
            Advisory { id: "A-3".into(), severity: "Low".into(), package: "curl".into(), kev: true, ..Advisory::default() },
        ];
        status.evidence.releases = vec![ReleaseNote { tag: "1.2.3".into(), excerpt: "Fixes a crash".into(), ..ReleaseNote::default() }];
        let request = request(&research, &policy());
        let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
        let ids: Vec<&str> = prompt["options"].as_array().unwrap().iter().map(|option| option["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["bump-1.2.3", "hardening", "exception", "wait"]);
        assert_eq!(prompt["options"][0]["target"], "ghcr.io/home-operations/prowlarr:1.2.3");
        assert_eq!(prompt["options"][1]["requiresAnalyst"], true);
        assert_eq!(prompt["locations"][0]["path"], VALUES);
        assert_eq!(prompt["target"]["image"]["name"], "ghcr.io/home-operations/prowlarr");
        let advisories: Vec<&str> = prompt["evidence"]["advisories"].as_array().unwrap().iter().map(|advisory| advisory["id"].as_str().unwrap()).collect();
        assert_eq!(advisories, ["A-3", "A-2", "A-1"]);
        assert_eq!(prompt["evidence"]["releases"][0]["excerpt"], "Fixes a crash");
        assert!(prompt["options"][0].get("changes").is_none());
        assert!(request.system.contains("at most 30"));
        assert!(request.system.contains("platform security engineer"));
        assert!(request.system.contains("every change value can appear in a public pull request: never put the words vulnerability, vulnerable or exploit"));
    }

    #[test]
    fn prompt_is_capped() {
        let mut research = standard();
        let status = research.status.as_mut().unwrap();
        status.evidence.advisories = (0..300)
            .map(|index| Advisory {
                id: format!("A-{index}"),
                severity: "High".into(),
                package: format!("package-{index}"),
                fixed_in: vec!["1.0.0".into(); 20],
                summary: "x".repeat(2000),
                workaround: Some("y".repeat(2000)),
                ..Advisory::default()
            })
            .collect();
        status.evidence.releases = (0..30).map(|index| ReleaseNote { tag: format!("1.{index}.0"), excerpt: "z".repeat(20_000), ..ReleaseNote::default() }).collect();
        status.evidence.exposure = vec!["w".repeat(1000); 100];
        status.evidence.runtime = Some(RuntimeFacts {
            profile_complete: true,
            loaded_packages: (0..1000).map(|index| format!("package-{index}")).collect(),
            execs: vec!["/bin/sh".repeat(50); 200],
            ..RuntimeFacts::default()
        });
        for option in &mut status.options {
            option.notes = vec!["n".repeat(3000); 30];
        }
        let request = request(&research, &policy());
        assert!(request.prompt.chars().count() <= PROMPT_LIMIT, "{}", request.prompt.chars().count());
        let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
        assert_eq!(prompt["options"].as_array().unwrap().len(), 4);
        assert!(prompt["evidence"]["omittedAdvisories"].as_u64().unwrap() > 200);
        assert!(prompt["evidence"]["runtime"]["loadedPackages"].as_array().unwrap().last().unwrap().as_str().unwrap().ends_with("more"));
    }

    #[test]
    fn loaded_vulnerable_packages_come_first() {
        let advisories = vec![Advisory { package: "OpenSSL".into(), ..Advisory::default() }];
        let packages = vec!["busybox".to_string(), "libopenssl3".to_string(), "zlib".to_string()];
        assert_eq!(vulnerable_first(&packages, &advisories), ["libopenssl3", "busybox", "zlib"]);
    }

    #[test]
    fn valid_decisions_pass() {
        let research = standard();
        let accepted = validate(decision("bump-1.2.3", ActionKind::ImageBump), &research, &policy()).unwrap();
        assert_eq!(accepted.option, "bump-1.2.3");
        let mut hardening = decision("hardening", ActionKind::Hardening);
        hardening.changes = vec![
            change("spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem"),
            ValueChange { value: "ALL".into(), ..change("spec.values.controllers.app.containers[name=app].securityContext.capabilities.drop[+]") },
            change("spec.values.persistence.tmp.globalMounts[0].readOnly"),
        ];
        assert_eq!(validate(hardening, &research, &policy()).unwrap().changes.len(), 3);
        let mut exception = decision("exception", ActionKind::Exception);
        exception.exception_days = Some(30);
        exception.summary = "Line one\n  line   two".into();
        assert_eq!(validate(exception, &research, &policy()).unwrap().summary, "Line one line two");
    }

    #[test]
    fn invalid_decisions_are_rejected() {
        let research = standard();
        let policy = policy();
        let error = |decision: Decision| format!("{:#}", validate(decision, &research, &policy).unwrap_err());
        assert!(error(decision("bump-9.9.9", ActionKind::ImageBump)).contains("not one of the options"));
        assert!(error(decision("bump-1.1.0", ActionKind::ImageBump)).contains("not one of the options"));
        assert!(error(decision("bump-1.2.3", ActionKind::Wait)).contains("gives action Wait"));
        let mut extra = decision("bump-1.2.3", ActionKind::ImageBump);
        extra.changes = vec![change("a.b")];
        assert!(error(extra).contains("takes no changes"));
        let mut many = decision("hardening", ActionKind::Hardening);
        many.changes = vec![change("a.b"); MAX_CHANGES + 1];
        assert!(error(many).contains("at most 10"));
        let mut elsewhere = decision("hardening", ActionKind::Hardening);
        elsewhere.changes = vec![ValueChange { file: "k8s/apps/other/app/helmrelease.yaml".into(), ..change("a.b") }];
        assert!(error(elsewhere).contains("not a location"));
        let mut long = decision("hardening", ActionKind::Hardening);
        long.changes = vec![ValueChange { value: "v".repeat(MAX_VALUE + 1), ..change("a.b") }];
        assert!(error(long).contains("longer than 500"));
        let mut days = decision("exception", ActionKind::Exception);
        days.exception_days = Some(31);
        assert!(error(days).contains("at most 30"));
        for key in ["", ".a", "a.", "a..b", "a[+].b", "a[x]", "[0]", "a[name=]", "a b", "a[0", "a[+][+]", "a[name=b.c]", "a[name=<b>]"] {
            let mut bad = decision("hardening", ActionKind::Hardening);
            bad.changes = vec![change(key)];
            assert!(error(bad).contains("not a valid YAML path"), "{key}");
        }
    }

    #[test]
    fn analyst_changes_keep_to_the_changes_the_option_offers() {
        let key = "spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem";
        let mut offering = option("harden:C-0017", ActionKind::Hardening, true, 2);
        offering.changes = vec![ValueChange { document: Some("HelmRelease/prowlarr".into()), ..change(key) }];
        let research = research(vec![offering]);
        let policy = policy();
        let answer = |changes: Vec<ValueChange>| Decision { changes, ..decision("harden:C-0017", ActionKind::Hardening) };
        let error = |changes: Vec<ValueChange>| format!("{:#}", validate(answer(changes), &research, &policy).unwrap_err());
        let same = ValueChange { document: Some("HelmRelease/prowlarr".into()), value: " true ".into(), ..change(key) };
        assert_eq!(validate(answer(vec![same]), &research, &policy).unwrap().changes.len(), 1);
        let other_value = ValueChange { document: Some("HelmRelease/prowlarr".into()), value: "false".into(), ..change(key) };
        let flipped = error(vec![other_value]);
        assert!(flipped.contains("must keep the value true that option harden:C-0017 offers"), "{flipped}");
        let other_key = ValueChange { document: Some("HelmRelease/prowlarr".into()), ..change("spec.values.controllers.app.pod.securityContext.runAsUser") };
        let added = error(vec![other_key]);
        assert!(added.contains("is not one of the changes option harden:C-0017 offers"), "{added}");
        let no_document = error(vec![change(key)]);
        assert!(no_document.contains("is not one of the changes"), "{no_document}");
    }

    #[test]
    fn free_analyst_changes_only_tighten_hardening_settings() {
        let research = standard();
        let policy = policy();
        let error = |key: &str, value: &str| {
            let mut answer = decision("hardening", ActionKind::Hardening);
            answer.changes = vec![ValueChange { value: value.into(), ..change(key) }];
            validate(answer, &research, &policy).err().map(|error| format!("{error:#}"))
        };
        for (key, value) in [
            ("spec.values.controllers.app.containers.app.securityContext.allowPrivilegeEscalation", "false"),
            ("spec.values.controllers.app.containers.app.securityContext.privileged", "false"),
            ("spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem", "true"),
            ("spec.values.controllers.app.pod.securityContext.runAsNonRoot", "true"),
            ("spec.values.controllers.app.containers.app.securityContext.capabilities.drop", "[ALL]"),
            ("spec.values.controllers.app.containers.app.securityContext.capabilities.drop", "[NET_RAW, ALL]"),
            ("spec.template.spec.containers[name=app].securityContext.capabilities.drop[+]", "NET_RAW"),
            ("spec.template.spec.containers[name=app].securityContext.capabilities.drop[0]", "ALL"),
            ("spec.template.spec.containers[name=app].securityContext.capabilities.add", "[]"),
            ("spec.values.defaultPodOptions.securityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.defaultPodOptions.automountServiceAccountToken", "false"),
            ("spec.template.spec.hostNetwork", "false"),
            ("spec.values.persistence.tmp.type", "emptyDir"),
            ("persistence.config.globalMounts[0].path", "/config"),
            ("spec.values.persistence.config.globalMounts[1].readOnly", "true"),
            ("spec.values.persistence.cache.advancedMounts.app.app[0].path", "/home/app/.cache"),
        ] {
            assert_eq!(error(key, value), None, "{key} = {value}");
        }
        for key in [
            "spec.values.service.app.type",
            "spec.values.persistence",
            "spec.values.persistence.tmp",
            "spec.values.persistence.host.hostPath",
            "spec.values.persistence.tmp.globalMounts[+]",
            "spec.values.controllers.persistence.tmp.type",
            "spec.values.controllers.app.containers.app.securityContext",
            "spec.values.controllers.app.containers.app.securityContext.capabilities",
            "spec.values.controllers.app.containers.app.securityContext.capabilities.add[+]",
            "spec.values.controllers.app.containers.app.securityContext.seLinuxOptions.type",
            "spec.values.controllers.app.containers.app.securityContext.seccompProfile.localhostProfile",
            "spec.values.controllers.app.containers.app.args[+]",
            "spec.values.controllers.app.containers.app.image.tag",
            "spec.values.ingress.app.annotations.add",
        ] {
            assert!(error(key, "false").is_some_and(|text| text.contains("is not a security context or persistence setting")), "{key}");
        }
        for (key, value) in [
            ("spec.values.securityContext.allowPrivilegeEscalation", "true"),
            ("spec.values.securityContext.allowPrivilegeEscalation", "\"false\""),
            ("spec.values.securityContext.runAsNonRoot", "false"),
            ("spec.values.controllers.app.pod.securityContext.runAsUser", "568"),
            ("spec.template.spec.securityContext.runAsGroup", "2147483647"),
            ("spec.values.securityContext.runAsUser", "0"),
            ("spec.values.securityContext.runAsUser", "007"),
            ("spec.values.securityContext.runAsUser", "+5"),
            ("spec.values.securityContext.runAsUser", "2147483648"),
            ("spec.values.securityContext.capabilities.drop", "[NET_RAW]"),
            ("spec.values.securityContext.capabilities.drop", "[ALL, sys_admin]"),
            ("spec.values.securityContext.capabilities.drop[0]", "NET_RAW"),
            ("spec.values.securityContext.capabilities.drop[+]", "net_raw"),
            ("spec.values.securityContext.capabilities.add", "[SYS_ADMIN]"),
            ("spec.values.securityContext.seccompProfile.type", "Unconfined"),
            ("spec.values.securityContext.seccompProfile.type", "Localhost"),
            ("spec.values.automountServiceAccountToken", "true"),
            ("spec.values.hostPID", "true"),
            ("spec.values.persistence.tmp.type", "hostPath"),
            ("spec.values.persistence.tmp.globalMounts[0].path", "/"),
            ("spec.values.persistence.tmp.globalMounts[0].path", "/proc/sys"),
            ("spec.values.persistence.tmp.globalMounts[0].path", "/data/../etc"),
            ("spec.values.persistence.tmp.globalMounts[0].path", "data"),
            ("spec.values.persistence.tmp.globalMounts[0].readOnly", "false"),
        ] {
            assert!(error(key, value).is_some_and(|text| text.contains(" accepts only ")), "{key} = {value}");
        }
        let unsafe_value = error("spec.values.securityContext.capabilities.drop", "[\"CVE-2099-0001\"]");
        assert!(unsafe_value.is_some_and(|text| text.contains("is not safe to publish: it has CVE id CVE-2099-0001")));
        let address = error("spec.values.securityContext.runAsUser", "192.0.2.10");
        assert!(address.is_some_and(|text| text.contains("the IP address 192.0.2.10")));
        let unsafe_key = error("spec.values.persistence.CVE-2099-0001.type", "emptyDir");
        assert!(unsafe_key.is_some_and(|text| text.contains("is not safe to publish: it has CVE id CVE-2099-0001")));
    }

    #[test]
    fn chart_proven_keys_open_upstream_layouts() {
        let allowed = |key: &str, scope: KeyScope| AllowedKey { file: VALUES.into(), document: Some("HelmRelease/loki".into()), key: key.into(), scope, run_as_id: None };
        let mut offering = option("harden-review:seccomp", ActionKind::Hardening, true, 15);
        offering.changes = vec![ValueChange { document: Some("HelmRelease/loki".into()), value: "RuntimeDefault".into(), ..change("spec.values.loki.podSecurityContext.seccompProfile.type") }];
        offering.allowed_keys = vec![
            allowed("spec.values.loki.containerSecurityContext", KeyScope::ContainerSecurityContext),
            allowed("spec.values.gateway.containerSecurityContext", KeyScope::ContainerSecurityContext),
            AllowedKey { run_as_id: Some(10001), ..allowed("spec.values.loki.podSecurityContext", KeyScope::PodSecurityContext) },
            allowed("spec.values.containerSecurityContext", KeyScope::ContainerSecurityContext),
            allowed("spec.values.serviceAccount.automountServiceAccountToken", KeyScope::PodField),
            allowed("spec.values.networkPolicy", KeyScope::NetworkPolicy),
            allowed("spec.values.persistence", KeyScope::Persistence),
        ];
        let research = research(vec![offering]);
        let policy = policy();
        let check = |key: &str, value: &str| {
            let answer = Decision {
                changes: vec![ValueChange { document: Some("HelmRelease/loki".into()), value: value.into(), ..change(key) }],
                ..decision("harden-review:seccomp", ActionKind::Hardening)
            };
            validate(answer, &research, &policy).err().map(|error| format!("{error:#}"))
        };
        for (key, value) in [
            ("spec.values.loki.podSecurityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.loki.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.gateway.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.containerSecurityContext.allowPrivilegeEscalation", "false"),
            ("spec.values.containerSecurityContext.readOnlyRootFilesystem", "true"),
            ("spec.values.containerSecurityContext.capabilities.drop", "[ALL]"),
            ("spec.values.containerSecurityContext.capabilities.drop[+]", "ALL"),
            ("spec.values.containerSecurityContext.enabled", "true"),
            ("spec.values.loki.podSecurityContext.runAsNonRoot", "true"),
            ("spec.values.loki.podSecurityContext.fsGroup", "10001"),
            ("spec.values.serviceAccount.automountServiceAccountToken", "false"),
            ("spec.values.networkPolicy.enabled", "true"),
            ("spec.values.persistence.tmp.type", "emptyDir"),
        ] {
            assert_eq!(check(key, value), None, "{key} = {value}");
        }
        for (key, value) in [
            ("spec.values.loki.containerSecurityContext.allowPrivilegeEscalation", "true"),
            ("spec.values.loki.containerSecurityContext.capabilities.add", "[NET_ADMIN]"),
            ("spec.values.loki.podSecurityContext.runAsUser", "0"),
            ("spec.values.loki.podSecurityContext.fsGroup", "root"),
            ("spec.values.loki.podSecurityContext.fsGroup", "1000"),
            ("spec.values.loki.podSecurityContext.runAsGroup", "010001"),
            ("spec.values.loki.containerSecurityContext.runAsGroup", "10001"),
            ("spec.values.serviceAccount.automountServiceAccountToken", "true"),
            ("spec.values.networkPolicy.enabled", "false"),
            ("spec.values.loki.podSecurityContext.seccompProfile.type", "Unconfined"),
        ] {
            assert!(check(key, value).is_some_and(|text| text.contains(" accepts only ")), "{key} = {value}");
        }
        for key in [
            "spec.values.loki.containerSecurityContext",
            "spec.values.loki.containerSecurityContextExtra.privileged",
            "spec.values.loki.podSecurityContext.allowPrivilegeEscalation",
            "spec.values.loki.podSecurityContext.sysctls[0].name",
            "spec.values.loki.containerSecurityContext.seLinuxOptions.type",
            "spec.values.sidecar.securityContext.seccompProfile.type",
            "spec.values.networkPolicy.egress.enabled",
            "spec.values.serviceAccount.automountServiceAccountToken.extra",
            "spec.values.persistence.host.hostPath",
            "spec.values.loki.image.tag",
        ] {
            assert!(check(key, "false").is_some_and(|text| text.contains("is not a security context or persistence setting")), "{key}");
        }
        let other_file = Decision {
            changes: vec![ValueChange { file: "k8s/apps/other/values.yaml".into(), document: Some("HelmRelease/loki".into()), value: "RuntimeDefault".into(), ..change("spec.values.containerSecurityContext.seccompProfile.type") }],
            ..decision("harden-review:seccomp", ActionKind::Hardening)
        };
        assert!(validate(other_file, &research, &policy).is_err());
        let other_document = Decision {
            changes: vec![ValueChange { document: None, value: "RuntimeDefault".into(), ..change("spec.values.containerSecurityContext.seccompProfile.type") }],
            ..decision("harden-review:seccomp", ActionKind::Hardening)
        };
        assert!(format!("{:#}", validate(other_document, &research, &policy).unwrap_err()).contains("is not a security context or persistence setting"));
        let request = request(&research, &policy);
        let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
        assert_eq!(prompt["options"][0]["allowedKeys"][0]["key"], "spec.values.loki.containerSecurityContext");
        assert_eq!(prompt["options"][0]["allowedKeys"][0]["scope"], "ContainerSecurityContext");
        assert_eq!(prompt["options"][0]["allowedKeys"][2]["runAsId"], 10001);
        assert!(request.system.contains("the key's runAsId") && !request.system.contains("a numeric id from 1"), "{}", request.system);
        assert!(request.system.contains("allowedKeys"));
        assert!(request.system.contains("When every open setting is too risky to change now, choose Wait."));
    }

    #[test]
    fn ids_below_allowed_keys_come_from_evidence() {
        let key = |key: &str, scope: KeyScope, run_as_id: Option<u32>| AllowedKey { file: VALUES.into(), document: None, key: key.into(), scope, run_as_id };
        let mut offering = option("harden-review:root-group", ActionKind::Hardening, true, 15);
        offering.allowed_keys = vec![
            key("spec.values.containerSecurityContext", KeyScope::ContainerSecurityContext, Some(65532)),
            key("spec.values.securityContext", KeyScope::PodSecurityContext, Some(65532)),
            key("spec.values.operator.containerSecurityContext", KeyScope::ContainerSecurityContext, Some(1000)),
            key("spec.values.app.securityContext", KeyScope::ContainerSecurityContext, None),
        ];
        let check = |key: &str, value: &str| check_change(&ValueChange { value: value.into(), ..change(key) }, &offering).err().map(|error| format!("{error:#}"));
        for (key, value) in [
            ("spec.values.containerSecurityContext.runAsUser", "65532"),
            ("spec.values.containerSecurityContext.runAsGroup", "65532"),
            ("spec.values.securityContext.fsGroup", "65532"),
            ("spec.values.operator.containerSecurityContext.runAsGroup", "1000"),
        ] {
            assert_eq!(check(key, value), None, "{key} = {value}");
        }
        assert_eq!(
            check("spec.values.containerSecurityContext.runAsGroup", "1000").as_deref(),
            Some("spec.values.containerSecurityContext.runAsGroup accepts only 65532, the id the evidence gives for this key, not 1000")
        );
        assert_eq!(
            check("spec.values.operator.containerSecurityContext.runAsGroup", "65532").as_deref(),
            Some("spec.values.operator.containerSecurityContext.runAsGroup accepts only 1000, the id the evidence gives for this key, not 65532")
        );
        assert_eq!(
            check("spec.values.app.securityContext.runAsGroup", "65532").as_deref(),
            Some("spec.values.app.securityContext.runAsGroup accepts only an id from evidence, and the evidence gives none for this key, not 65532")
        );
        for (key, value) in [("spec.values.securityContext.fsGroup", "0"), ("spec.values.securityContext.runAsUser", "065532"), ("spec.values.securityContext.runAsUser", "+65532")] {
            assert!(check(key, value).is_some_and(|text| text.contains(" accepts only 65532")), "{key} = {value}");
        }
        let free = option("hardening", ActionKind::Hardening, true, 2);
        let error = check_change(&ValueChange { value: "568".into(), ..change("spec.values.controllers.app.pod.securityContext.runAsUser") }, &free).unwrap_err();
        assert!(format!("{error:#}").contains("the evidence gives none"), "{error:#}");
    }

    #[test]
    fn privileged_false_is_dropped_where_nothing_runs_privileged() {
        let answer = |fields: &[(&str, &str)]| Decision {
            changes: fields.iter().map(|(field, value)| ValueChange { value: (*value).into(), ..change(&format!("spec.values.controllers.app.containers.app.securityContext.{field}")) }).collect(),
            ..decision("hardening", ActionKind::Hardening)
        };
        for (privileged, kept) in [(Some(false), false), (Some(true), true), (None, true)] {
            let mut research = standard();
            research.status.get_or_insert_default().evidence.workload = privileged.map(|privileged| WorkloadFacts { privileged, ..WorkloadFacts::default() });
            let mixed = validate(answer(&[("privileged", "false"), ("readOnlyRootFilesystem", "true")]), &research, &policy()).unwrap();
            assert_eq!(mixed.changes.iter().any(|change| change.key.ends_with(".privileged")), kept, "{privileged:?}");
            assert!(mixed.changes.iter().any(|change| change.key.ends_with(".readOnlyRootFilesystem")));
            assert_eq!(validate(answer(&[("privileged", "false")]), &research, &policy()).is_ok(), kept, "{privileged:?}");
            assert!(validate(decision("wait", ActionKind::Wait), &research, &policy()).is_ok());
        }
    }

    #[test]
    fn review_b_free_hardening_changes_cannot_raise_privileges() {
        let research = standard();
        let policy = policy();
        let accepted = |key: &str, value: &str| {
            let mut answer = decision("hardening", ActionKind::Hardening);
            answer.changes = vec![ValueChange { value: value.into(), ..change(key) }];
            validate(answer, &research, &policy).is_ok()
        };
        let raising = [
            ("spec.values.controllers.app.containers.app.securityContext.privileged", "true"),
            ("spec.values.controllers.app.containers.app.securityContext", "{privileged: true, runAsUser: 0}"),
            ("spec.template.spec.containers[name=app].securityContext.capabilities.add[+]", "SYS_ADMIN"),
            ("spec.values.persistence.host.type", "hostPath"),
            ("spec.values.persistence.host.hostPath", "/"),
        ];
        let passed: Vec<_> = raising.iter().filter(|(key, value)| accepted(key, value)).collect();
        assert!(passed.is_empty(), "privilege-raising analyst changes pass validation: {passed:?}");
    }

    #[test]
    fn review_b_offered_changes_keep_their_value() {
        let key = "spec.values.controllers.app.containers.app.securityContext.allowPrivilegeEscalation";
        let offered = RemediationOption { changes: vec![ValueChange { value: "false".into(), ..change(key) }], ..option("harden", ActionKind::Hardening, true, 1) };
        let found = research(vec![offered]);
        let mut answer = decision("harden", ActionKind::Hardening);
        answer.changes = vec![ValueChange { value: "true".into(), ..change(key) }];
        assert!(validate(answer, &found, &policy()).is_err(), "the analyst flipped an offered hardening value");
    }

    #[test]
    fn review_b_analyst_values_cannot_carry_markdown_or_mentions() {
        let research = standard();
        let mut answer = decision("hardening", ActionKind::Hardening);
        let value = "\"@octocat see [docs](https://evil.example/x) <img src=x>\"";
        answer.changes = vec![ValueChange { value: value.into(), ..change("spec.values.securityContext.seccompProfile.type") }];
        assert!(validate(answer, &research, &policy()).is_err(), "markdown, links and mentions reach the PR body");
    }

    #[test]
    fn free_container_fields_need_a_container_security_context() {
        let free = option("hardening", ActionKind::Hardening, true, 2);
        let check = |key: &str, value: &str| check_change(&ValueChange { value: value.into(), ..change(key) }, &free).err().map(|error| format!("{error:#}"));
        for (key, value) in [
            ("spec.values.controllers.app.containers.app.securityContext.allowPrivilegeEscalation", "false"),
            ("controllers.app.initContainers.init.securityContext.readOnlyRootFilesystem", "true"),
            ("spec.template.spec.containers[name=app].securityContext.privileged", "false"),
            ("spec.jobTemplate.spec.template.spec.containers[0].securityContext.capabilities.drop", "[ALL]"),
            ("spec.containers[name=app].securityContext.allowPrivilegeEscalation", "false"),
            ("spec.values.controllers.app.pod.securityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.template.spec.securityContext.runAsNonRoot", "true"),
            ("spec.values.securityContext.seccompProfile.type", "RuntimeDefault"),
            ("spec.values.controllers.app.containers[name=app].securityContext.readOnlyRootFilesystem", "true"),
        ] {
            assert_eq!(check(key, value), None, "{key}");
        }
        for key in [
            "spec.values.controllers.app.pod.securityContext.allowPrivilegeEscalation",
            "spec.template.spec.securityContext.allowPrivilegeEscalation",
            "spec.values.defaultPodOptions.securityContext.privileged",
        ] {
            assert_eq!(check(key, "false"), Some(format!("{key} sets a field that only a container security context has, but the key is a pod security context")));
        }
        for (key, value) in [
            ("spec.values.securityContext.allowPrivilegeEscalation", "false"),
            ("spec.values.securityContext.capabilities.drop", "[ALL]"),
            ("spec.values.operator.securityContext.readOnlyRootFilesystem", "true"),
            ("spec.template.spec.containers.securityContext.privileged", "false"),
        ] {
            assert_eq!(
                check(key, value),
                Some(format!("{key} sets a field that only a container security context has, under a key not known to render into one; only keys a render of the chart proved may be changed"))
            );
        }
    }

    #[test]
    fn changes_that_name_a_host_of_the_cluster_are_refused() {
        let hosts: Hosts = ["web.shop"].into_iter().collect();
        let cases = [
            ("spec.values.host", "web.shop:8080", "the value for spec.values.host is not safe to publish: it has the internal hostname web.shop"),
            ("spec.values.web.shop", "true", "spec.values.web.shop is not safe to publish: it has the internal hostname spec.values.web.shop"),
        ];
        for (key, value, refusal) in cases {
            let change = ValueChange { value: value.into(), ..change(key) };
            let offering = RemediationOption { changes: vec![change.clone()], ..option("hardening", ActionKind::Hardening, true, 2) };
            assert!(check_change(&change, &offering).is_ok(), "{key}");
            assert_eq!(super::check_change(&change, &offering, &hosts).unwrap_err().to_string(), refusal);
        }
    }

    #[test]
    fn checked_changes_can_be_rechecked_without_research() {
        let free = option("hardening", ActionKind::Hardening, true, 2);
        let good = ValueChange { value: "false".into(), ..change("spec.values.controllers.app.containers.app.securityContext.privileged") };
        assert!(check_change(&good, &free).is_ok());
        let raised = ValueChange { value: "true".into(), ..good.clone() };
        assert!(check_change(&raised, &free).is_err());
        let offering = RemediationOption { changes: vec![good.clone()], ..free.clone() };
        assert!(check_change(&good, &offering).is_ok());
        assert!(check_change(&raised, &offering).is_err());
    }

    #[test]
    fn list_values_in_any_form_become_flow_lists() {
        let answer = |value: &str| {
            format!(r#"{{"option":"harden","action":"Hardening","risk":"Low","rationale":"r","changes":[{{"file":"a.yaml","key":"spec.values.app.securityContext.capabilities.drop","value":{value}}}]}}"#)
        };
        for (value, expected) in [
            (r#""- ALL""#, "[ALL]"),
            (r#""- ALL\n- NET_RAW""#, "[ALL, NET_RAW]"),
            (r#"["ALL"]"#, "[ALL]"),
            (r#""['ALL']""#, "[ALL]"),
            (r#""[ALL]""#, "[ALL]"),
            (r#""[]""#, "[]"),
            (r#""false""#, "false"),
            (r#""-1""#, "-1"),
            (r#""- name: a""#, "- name: a"),
        ] {
            assert_eq!(parse(&answer(value)).unwrap().changes[0].value, expected, "{value}");
        }
        assert!(Allowed::DropList.accepts(&parse(&answer(r#""- ALL""#)).unwrap().changes[0].value));
    }

    #[test]
    fn fences_are_stripped() {
        let body = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"No fix"}"#;
        assert_eq!(unfence(&format!("```json\n{body}\n```")), body);
        assert_eq!(unfence(&format!("```\n{body}\n```")), body);
        assert_eq!(unfence(&format!("Here it is:\n```json\n{body}\n```\nDone.")), body);
        assert_eq!(unfence(&format!("```{body}```")), body);
        assert_eq!(unfence(body), body);
        for text in [body.to_string(), format!("```json\n{body}\n```"), format!("Answer: {body} as asked"), format!("```json {body}```")] {
            assert_eq!(parse(&text).unwrap().option, "wait", "{text}");
        }
        let inner = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"Use ```yaml``` blocks"}"#;
        assert_eq!(parse(inner).unwrap().rationale, "Use ```yaml``` blocks");
        assert!(format!("{:#}", parse("  ").unwrap_err()).contains("empty answer"));
        assert!(format!("{:#}", parse("no json here").unwrap_err()).contains("no JSON object"));
        assert!(format!("{:#}", parse(r#"{"option":"wait"}"#).unwrap_err()).contains("not a valid decision"));
    }

    #[test]
    fn clip_marks_cut_text() {
        assert_eq!(clip("short", 10), "short");
        assert_eq!(clip("abcdefghijkl", 8), "abcde...");
        assert_eq!(clip("zażółćgęśl", 6).chars().count(), 6);
    }
}
