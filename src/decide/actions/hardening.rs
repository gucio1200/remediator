use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, anyhow, ensure};
use async_trait::async_trait;
use serde_json::Value;
use serde_saphyr::granit_parser::{Event, Parser};
use tracing::info;

use super::{ActionModule, Input, Rendered};
use crate::api::{
    ActionKind, Candidate, Decision, Evidence, FailedControl, Finding, FindingType, FixPath, Location, LocationForm, ObjectRef, RemediationOption, RuntimeFacts,
    TargetType, ValueChange, WorkloadRef,
};
use crate::decide::evidence::runtime;
use crate::decide::keys;
use crate::modules::forges::Merged;
use crate::modules::platforms::release::charted;
use crate::modules::platforms::{self, Deployed, Release};
use crate::modules::sources;
use crate::tools::posture::{Check, ContainerEvidence, DEFAULT_CAPABILITIES};
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::text::clip;
use crate::tools::trial;
use crate::tools::trial::volumes::listed;
use crate::tools::workload::{self, View};

pub mod audit;
pub mod ladder;
pub mod node_defaults;
pub mod provenance;

const WORKLOAD_TITLE: &str = "Set the security context of ";
const RELEASE_TITLE: &str = "Harden the Helm values of ";
const CORRECTION_TITLE: &str = "Correct the run-as ids of ";
const PLACEHOLDER: &str = "YOUR_VALUE";
const RUNTIME_DEFAULT: &str = "RuntimeDefault";
const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];
const SYSTEM_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];
const SETUID_TOOLS: [&str; 25] = [
    "bbsuid",
    "chage",
    "chfn",
    "chsh",
    "dbus-daemon-launch-helper",
    "doas",
    "expiry",
    "fusermount",
    "fusermount3",
    "gpasswd",
    "ksu",
    "newgidmap",
    "newgrp",
    "newuidmap",
    "pam_extrausers_chkpwd",
    "pam_timestamp_check",
    "passwd",
    "ping",
    "pkexec",
    "s6-overlay-suexec",
    "su",
    "sudo",
    "unix2_chkpwd",
    "unix_chkpwd",
    "userhelper",
];
const EVIDENCE_LIMIT: usize = 30;
const MAX_BULLETS: usize = 3;
const NOTE_LIMIT: usize = 12;
const ERROR_LIMIT: usize = 200;
const CORRECTED: &str = "corrected-ids";
const RELEASE_GUIDANCE: &str = "allowedKeys lists the values keys that a render of the chart showed to change the pod or container securityContext, the service account token or the network policy of this release; change only fields under those keys";

pub struct Hardening;

#[async_trait]
impl ActionModule for Hardening {
    fn kind(&self) -> ActionKind {
        ActionKind::Hardening
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        if let Some(owner) = input.target.release.as_ref().filter(|_| input.target.kind == TargetType::Release) {
            let open = input.findings.iter().any(|finding| !finding.spec.controls.is_empty());
            return if open { release_options(input, owner, None).await } else { Ok(Vec::new()) };
        }
        let Some(workload) = input.target.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let controls = relevant_controls(input.findings);
        if controls.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(owner) = helm_owner(input.locations) {
            return if input.policy.spec.sources.values_audit.enabled { Ok(Vec::new()) } else { release_options(input, owner, Some(workload)).await };
        }
        if input.policy.spec.trial.enabled
            && let Some(reason) = workload::readable(&input.ctx.client, workload).await.as_ref().and_then(untrialable)
        {
            info!(workload = %workload.name, namespace = %workload.namespace, "no hardening option: the pod cannot be tried in the cluster: {reason}");
            return Ok(Vec::new());
        }
        let mut live = None;
        if needs_container_names(&controls) {
            live = workload::readable(&input.ctx.client, workload).await;
        }
        let mut containers = audit::RuntimeEvidence::new();
        if needs_containers(&controls) {
            containers = collect_evidence(&input.ctx.client, std::iter::once(workload)).await;
        }
        let facts = Facts {
            workload,
            locations: input.locations,
            files: &input.snapshot.files,
            evidence: input.evidence,
            live: live.as_ref(),
            containers: &containers,
        };
        Ok(plan(&controls, &facts))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        let (name, release) = match (input.target.release.as_ref(), input.target.workload.as_ref()) {
            (Some(release), _) => (release.name.as_str(), true),
            (None, Some(workload)) => (workload.name.as_str(), helm_owner(input.locations).is_some()),
            (None, None) => return Err(anyhow!("the remediation has no workload target")),
        };
        let hosts = input.ctx.hosts().await?;
        let strict = if release { release_rendered(name, option, decision, &hosts)? } else { rendered(name, option, decision, &hosts)? };
        let describe = |changes: &[ValueChange]| if release { release_body(name, changes, &option.changes) } else { body(name, changes) };
        Ok(laddered(strict, &input.snapshot.files, describe))
    }
}

fn laddered(strict: Rendered, files: &Files, describe: impl Fn(&[ValueChange]) -> anyhow::Result<String>) -> Rendered {
    let fallbacks = ladder::rungs(&strict.changes, files)
        .into_iter()
        .skip(1)
        .filter_map(|rung| Some(Candidate { name: rung.name.into(), body: describe(&rung.changes).ok()?, changes: rung.changes, ..Candidate::default() }))
        .collect();
    Rendered { candidate: ladder::STRICT.into(), fallbacks, ..strict }
}

fn untrialable(object: &Value) -> Option<String> {
    trial::untrialable(&trial::pod_spec(View::of(object)?.pod).ok()?)
}

fn helm_owner(locations: &[Location]) -> Option<&ObjectRef> {
    if locations.iter().any(|location| location.form == LocationForm::Manifest) {
        return None;
    }
    locations.iter().filter(|location| charted(location)).find_map(|location| location.owner.as_ref())
}

async fn release_options(input: &Input<'_>, owner: &ObjectRef, workload: Option<&WorkloadRef>) -> anyhow::Result<Vec<RemediationOption>> {
    let found = audited(input, owner, workload).await.inspect_err(|error| {
        info!(release = %owner.name, namespace = %owner.namespace.as_deref().unwrap_or_default(), "no hardening option: {error:#}");
    })?;
    Ok(audit_options(workload.map_or(&owner.name, |workload| &workload.name), &found))
}

async fn audited(input: &Input<'_>, owner: &ObjectRef, workload: Option<&WorkloadRef>) -> anyhow::Result<audit::Audit> {
    let (client, files) = (&input.ctx.client, &input.snapshot.files);
    let deployed = platforms::release(Some(client), &input.policy.spec.repository, files, owner).await?;
    let mut deployed = deployed.with_context(|| format!("{} {} is not in the repository", owner.kind, owner.name))?;
    platforms::share(client, &input.policy.spec.repository, files, &mut deployed).await?;
    let workloads: BTreeSet<WorkloadRef> = match workload {
        Some(workload) => BTreeSet::from([workload.clone()]),
        None => input.findings.iter().flat_map(|finding| finding.spec.workloads.iter().cloned()).collect(),
    };
    let evidence = collect_evidence(client, workloads.iter()).await;
    let scope = workload.map(|workload| format!("{}/{}", workload.kind, workload.name));
    let (merged, unread) = merged_pulls(input, &deployed.release).await;
    let mut found = audit_release(&deployed, files, &evidence, scope.as_deref(), mode(input), &merged).await?;
    if let Some(scope) = scope {
        ensure!(!found.workloads.is_empty(), "the chart renders no {scope}");
    }
    found.notes.extend(unread);
    Ok(found)
}

fn mode(input: &Input<'_>) -> Mode {
    Mode { seccomp_default: input.policy.spec.sources.seccomp_default, trial: input.policy.spec.trial.enabled }
}

async fn merged_pulls(input: &Input<'_>, release: &Release) -> (Vec<Merged>, Option<String>) {
    let prefix = &input.policy.spec.repository.branch_prefix;
    let paths: Vec<String> = release.sources.iter().map(|source| source.place.file.clone()).collect();
    if prefix.is_empty() || paths.is_empty() {
        return (Vec::new(), None);
    }
    let branch = format!("{prefix}{}", input.name);
    let read = async { input.ctx.forge(input.policy).await?.merged(&branch, &paths).await };
    match read.await {
        Ok(merged) => (merged, None),
        Err(error) => {
            let reason = clip(&format!("{error:#}"), ERROR_LIMIT);
            (Vec::new(), Some(format!("The pull requests merged from {branch} could not be read, so no run-as id they set is corrected: {reason}")))
        }
    }
}

pub async fn collect_evidence<'w>(client: &kube::Client, workloads: impl Iterator<Item = &'w WorkloadRef>) -> audit::RuntimeEvidence {
    let api = runtime::ApiServer::read(client).await.ok();
    let mut evidence = audit::RuntimeEvidence::new();
    for workload in workloads {
        let reference = WorkloadRef { container: None, ..workload.clone() };
        if let Ok(found) = runtime::container_evidence(client, &reference, api.as_ref()).await {
            evidence.entry(format!("{}/{}", reference.kind, reference.name)).or_default().extend(found);
        }
    }
    evidence
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Mode {
    pub seccomp_default: bool,
    pub trial: bool,
}

pub async fn audit_release(
    deployed: &Deployed,
    files: &Files,
    evidence: &audit::RuntimeEvidence,
    scope: Option<&str>,
    mode: Mode,
    merged: &[Merged],
) -> anyhow::Result<audit::Audit> {
    let release = &deployed.release;
    let chart = release.chart.as_ref().with_context(|| format!("the chart of {} {} is not known", release.owner.kind, release.owner.name))?;
    let helm = audit::HelmChart::pull(chart, &release.name, &release.namespace).await?.skipping_schema(release.skip_schema);
    let images = audit::RegistryImages::new();
    let owned = provenance::owned(release, merged);
    let subject = audit::Subject {
        files,
        deployed,
        evidence,
        scope,
        seccomp_default: mode.seccomp_default,
        trial: mode.trial,
        images: &images,
        owned: &owned,
    };
    audit::audit(&helm, &subject).await
}

fn check_ids(checks: impl IntoIterator<Item = Check>) -> String {
    let ids: BTreeSet<&str> = checks.into_iter().map(Check::id).collect();
    ids.into_iter().collect::<Vec<_>>().join("+")
}

fn option_ids(checks: impl IntoIterator<Item = Check>, corrected: bool) -> String {
    let checks = check_ids(checks);
    match (checks.is_empty(), corrected) {
        (_, false) => checks,
        (true, true) => CORRECTED.to_string(),
        (false, true) => format!("{checks}+{CORRECTED}"),
    }
}

fn describe_correction(correction: &audit::Correction) -> String {
    let key = platforms::values_key(&correction.key);
    format!("Sets {key} from {} to {}, the id its evidence gives, as a correction of PR #{}", correction.from, correction.to, correction.pull)
}

fn describe_fixed(fixed: &audit::Fixed) -> String {
    let field = fixed.check.field().unwrap_or_default();
    match &fixed.container {
        Some(container) => format!("{field} for {container} in {}", fixed.workload),
        None => format!("{field} for {}", fixed.workload),
    }
}

pub fn audit_options(name: &str, found: &audit::Audit) -> Vec<RemediationOption> {
    let fixed: BTreeSet<(&str, Option<&str>, Check)> = found.fixed.iter().map(|fixed| (fixed.workload.as_str(), fixed.container.as_deref(), fixed.check)).collect();
    let open: Vec<&audit::Found> = found
        .gaps
        .iter()
        .filter(|item| item.gap.check != Check::Resources && !fixed.contains(&(item.workload.as_str(), item.gap.container.as_deref(), item.gap.check)))
        .collect();
    let mut options = Vec::new();
    if !found.changes.is_empty() {
        let checks = found.checks();
        let fields: Vec<&str> = checks.iter().filter_map(|check| check.field()).collect();
        let mut notes = Vec::new();
        if !fields.is_empty() {
            notes.push(format!("Sets {} for {name} without an analyst; a render of the chart with the new values confirmed every setting", fields.join(", ")));
        }
        notes.extend(found.corrections.iter().take(NOTE_LIMIT).map(describe_correction));
        notes.extend(found.fixed.iter().take(NOTE_LIMIT).map(describe_fixed));
        options.push(RemediationOption {
            id: format!("harden:{}", option_ids(checks, !found.corrections.is_empty())),
            action: ActionKind::Hardening,
            changes: found.changes.clone(),
            notes,
            rank: 10,
            ..RemediationOption::default()
        });
    }
    if !open.is_empty() && !found.allowed.is_empty() {
        let mut notes = vec![RELEASE_GUIDANCE.to_string()];
        notes.extend(found.concerns.iter().take(NOTE_LIMIT).cloned());
        notes.extend(open.iter().take(NOTE_LIMIT).map(|item| format!("{}: {}", item.workload, item.gap.detail)));
        if found.waiting {
            notes.push("Some runtime profiles are not complete yet; waiting lets the research decide more settings without an analyst".into());
        }
        notes.extend(found.notes.iter().cloned());
        let checks: BTreeSet<Check> = open.iter().map(|item| item.gap.check).chain(found.checks()).collect();
        options.push(RemediationOption {
            id: format!("harden-review:{}", option_ids(checks, !found.corrections.is_empty())),
            action: ActionKind::Hardening,
            requires_analyst: true,
            changes: found.changes.clone(),
            notes,
            rank: 15,
            allowed_keys: found.allowed.clone(),
            ..RemediationOption::default()
        });
    }
    options
}

pub fn preview(name: &str, option: &RemediationOption, hosts: &Hosts) -> anyhow::Result<(String, String)> {
    let rendered = release_rendered(name, option, None, hosts)?;
    Ok((rendered.title, rendered.body))
}

fn release_rendered(name: &str, option: &RemediationOption, decision: Option<&Decision>, hosts: &Hosts) -> anyhow::Result<Rendered> {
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
    } else {
        format!("{RELEASE_TITLE}{name}")
    };
    Ok(Rendered { title, body: release_body(name, &changes, &option.changes)?, changes, ..Rendered::default() })
}

fn correction(change: &ValueChange, offered: &[ValueChange]) -> Option<u64> {
    offered
        .iter()
        .find(|own| own.file == change.file && own.document == change.document && own.key == change.key && own.value.trim() == change.value.trim())
        .and_then(audit::corrected_pull)
}

fn release_body(name: &str, changes: &[ValueChange], offered: &[ValueChange]) -> anyhow::Result<String> {
    let mut items: Vec<String> = Vec::new();
    let mut corrected: Vec<(u64, String, Vec<String>)> = Vec::new();
    for change in changes {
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
    if !corrected.is_empty() {
        let pulls: BTreeSet<u64> = corrected.iter().map(|(pull, _, _)| *pull).collect();
        let named: Vec<String> = pulls.iter().map(|pull| format!("PR #{pull}")).collect();
        issues.push(format!("- {} set run-as ids for {name} that differ from the ids its evidence gives", listed(&named)));
    }
    items.extend(corrected.iter().map(|(pull, value, keys)| format!("set {} to {} as a correction of PR #{pull}", listed(keys), sanitize::code(value))));
    let per_bullet = items.len().div_ceil(MAX_BULLETS).max(1);
    let bullets: Vec<String> = items.chunks(per_bullet).map(|chunk| format!("- {}", capitalized(&listed(chunk)))).collect();
    Ok(format!("Issue:\n{}\n\nSolution:\n{}", issues.join("\n"), bullets.join("\n")))
}

fn rendered(workload: &str, option: &RemediationOption, decision: Option<&Decision>, hosts: &Hosts) -> anyhow::Result<Rendered> {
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

fn body(workload: &str, changes: &[ValueChange]) -> anyhow::Result<String> {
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

fn short_key(key: &str) -> &str {
    match key.rsplit_once("securityContext.") {
        Some((_, rest)) => rest,
        None => key.rsplit('.').next().unwrap_or(key),
    }
}

struct Facts<'a> {
    workload: &'a WorkloadRef,
    locations: &'a [Location],
    files: &'a Files,
    evidence: &'a Evidence,
    live: Option<&'a Value>,
    containers: &'a audit::RuntimeEvidence,
}

#[derive(Clone, Debug, PartialEq)]
enum Setting {
    NoPrivilegeEscalation,
    ReadOnlyRootFilesystem,
    DropCapabilities(Vec<String>),
    SeccompRuntimeDefault,
    NoServiceAccountToken,
    Review(String),
}

#[derive(Clone, Debug, PartialEq)]
struct Fix {
    container: Option<String>,
    setting: Setting,
    placeholder: bool,
}

struct Control<'a> {
    source: &'a str,
    control: &'a FailedControl,
    fixes: Vec<Fix>,
}

fn relevant_controls(findings: &[Finding]) -> Vec<Control<'_>> {
    let mut controls: BTreeMap<&str, Control> = BTreeMap::new();
    for finding in findings.iter().filter(|finding| finding.spec.kind == FindingType::Posture) {
        let source = sources::title(&finding.spec.source);
        for control in &finding.spec.controls {
            let fixes: Vec<Fix> = control.fixes.iter().filter_map(classify).collect();
            if !fixes.is_empty() {
                controls.entry(control.id.as_str()).or_insert(Control { source, control, fixes });
            }
        }
    }
    controls.into_values().collect()
}

fn needs_container_names(controls: &[Control]) -> bool {
    controls.iter().any(|entry| entry.control.container.is_none() && entry.fixes.iter().any(|fix| fix.container.is_some()))
}

fn needs_containers(controls: &[Control]) -> bool {
    controls.iter().flat_map(|entry| &entry.fixes).any(|fix| matches!(fix.setting, Setting::NoServiceAccountToken | Setting::NoPrivilegeEscalation))
}

fn classify(fix: &FixPath) -> Option<Fix> {
    let placeholder = fix.value.trim() == PLACEHOLDER;
    match split_container(&fix.path) {
        Some((container, rest)) => container_setting(rest, &fix.value).map(|setting| Fix { container: Some(container.to_string()), setting, placeholder }),
        None => {
            let (_, rest) = workload::split_pod_key(&fix.path)?;
            pod_setting(rest).map(|setting| Fix { container: None, setting, placeholder })
        }
    }
}

fn split_container(path: &str) -> Option<(&str, &str)> {
    let mut offset = 0;
    for segment in path.split('.') {
        let end = offset + segment.len();
        if segment.split_once('[').is_some_and(|(list, _)| CONTAINER_LISTS.contains(&list)) {
            return Some((&path[..end], path.get(end + 1..).unwrap_or_default()));
        }
        offset = end + 1;
    }
    None
}

fn container_setting(rest: &str, value: &str) -> Option<Setting> {
    if rest.starts_with("ports[") && rest.ends_with(".hostPort") {
        return Some(needs_analyst("a host port"));
    }
    let security = rest.strip_prefix("securityContext")?.trim_start_matches('.');
    Some(match first_segment(security) {
        "allowPrivilegeEscalation" => Setting::NoPrivilegeEscalation,
        "privileged" if value == "false" => return None,
        "privileged" => needs_analyst("privileged mode"),
        "readOnlyRootFilesystem" => Setting::ReadOnlyRootFilesystem,
        "capabilities" if security.starts_with("capabilities.drop") => Setting::DropCapabilities(concrete_capability(value).into_iter().collect()),
        "capabilities" => needs_analyst("added capabilities"),
        "seccompProfile" => Setting::SeccompRuntimeDefault,
        "runAsNonRoot" | "runAsUser" | "runAsGroup" => non_root(),
        "" => needs_analyst("the securityContext"),
        other => needs_analyst(other),
    })
}

fn pod_setting(rest: &str) -> Option<Setting> {
    if rest == "automountServiceAccountToken" {
        return Some(Setting::NoServiceAccountToken);
    }
    if let Some(security) = rest.strip_prefix("securityContext") {
        return Some(match first_segment(security.trim_start_matches('.')) {
            "seccompProfile" => Setting::SeccompRuntimeDefault,
            "runAsNonRoot" | "runAsUser" | "runAsGroup" => non_root(),
            "" => needs_analyst("the pod securityContext"),
            other => needs_analyst(other),
        });
    }
    match first_segment(rest) {
        field @ ("hostPID" | "hostIPC" | "hostNetwork") => Some(needs_analyst(field)),
        "volumes" if rest.contains("hostPath") => Some(needs_analyst("a hostPath volume")),
        _ => None,
    }
}

fn needs_analyst(subject: &str) -> Setting {
    Setting::Review(format!("{subject} needs an analyst"))
}

fn non_root() -> Setting {
    Setting::Review("running as non-root needs an analyst because the image user is unknown".into())
}

fn first_segment(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or_default()
}

fn concrete_capability(value: &str) -> Option<String> {
    let capability = normalize_capability(value);
    (!capability.is_empty() && value.trim() != PLACEHOLDER).then_some(capability)
}

fn normalize_capability(value: &str) -> String {
    let upper = value.trim().to_ascii_uppercase();
    upper.strip_prefix("CAP_").unwrap_or(&upper).to_string()
}

#[derive(Debug)]
struct Review {
    source: String,
    id: String,
    name: String,
    fixes: Vec<FixPath>,
    changes: Vec<ValueChange>,
    concerns: Vec<String>,
}

impl Review {
    fn new(entry: &Control) -> Review {
        let FailedControl { id, name, fixes, .. } = entry.control;
        Review { source: entry.source.to_string(), id: id.clone(), name: name.clone(), fixes: fixes.clone(), changes: Vec::new(), concerns: Vec::new() }
    }

    fn label(&self) -> String {
        format!("{} {}", self.id, self.name)
    }

    fn deterministic(&self) -> bool {
        self.concerns.is_empty() && !self.changes.is_empty()
    }

    fn concern(&mut self, concern: String) {
        if !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

fn plan(controls: &[Control], facts: &Facts) -> Vec<RemediationOption> {
    if controls.is_empty() {
        return Vec::new();
    }
    let Some(location) = facts.locations.iter().find(|location| location.form == LocationForm::Manifest) else {
        return Vec::new();
    };
    let Some(text) = facts.files.get(&location.path) else {
        return Vec::new();
    };
    let documents = match parse_documents(text) {
        Ok(documents) => documents,
        Err(error) => return vec![analyst_only(controls, format!("{} could not be read: {error:#}", location.path))],
    };
    let Some(site) = Site::new(location, &documents, facts.workload) else {
        return vec![analyst_only(controls, format!("The settings of {} were not found in {}", facts.workload.name, location.path))];
    };
    let reviewer = Reviewer {
        site,
        runtime: facts.evidence.runtime.as_ref().filter(|runtime| runtime.profile_complete),
        privileged: facts.evidence.workload.as_ref().is_some_and(|workload| workload.privileged),
        live: facts.live,
        containers: facts.containers,
    };
    let reviews: Vec<Review> = controls.iter().map(|entry| reviewer.review(entry)).collect();
    options(&facts.workload.name, &reviews, reviewer.site.guidance())
}

fn analyst_only(controls: &[Control], note: String) -> RemediationOption {
    let mut notes = vec![note];
    notes.extend(controls.iter().map(|entry| fix_note(entry.source, &entry.control.id, &entry.control.fixes)));
    RemediationOption {
        id: option_id(controls.iter().map(|entry| entry.control.id.as_str())),
        action: ActionKind::Hardening,
        requires_analyst: true,
        notes,
        rank: 15,
        ..RemediationOption::default()
    }
}

fn options(workload: &str, reviews: &[Review], guidance: String) -> Vec<RemediationOption> {
    let deterministic: Vec<&Review> = reviews.iter().filter(|review| review.deterministic()).collect();
    let analyst: Vec<&Review> = reviews.iter().filter(|review| !review.concerns.is_empty()).collect();
    let mut options = Vec::new();
    if !deterministic.is_empty() {
        let labels: Vec<String> = deterministic.iter().map(|review| review.label()).collect();
        options.push(RemediationOption {
            id: option_id(deterministic.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            changes: merged_changes(&deterministic),
            notes: vec![format!("Fixes {} for {workload} without an analyst", labels.join(", "))],
            rank: 10,
            ..RemediationOption::default()
        });
    }
    if !analyst.is_empty() {
        let all: Vec<&Review> = deterministic.iter().chain(&analyst).copied().collect();
        let mut notes = vec![guidance];
        for review in &analyst {
            notes.push(format!("{}: {}", review.label(), review.concerns.join("; ")));
            notes.push(fix_note(&review.source, &review.id, &review.fixes));
        }
        options.push(RemediationOption {
            id: option_id(all.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            requires_analyst: true,
            changes: merged_changes(&all),
            notes,
            rank: 15,
            ..RemediationOption::default()
        });
    }
    options
}

fn option_id<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let ids: BTreeSet<&str> = ids.collect();
    format!("harden:{}", ids.into_iter().collect::<Vec<_>>().join("+"))
}

fn merged_changes(reviews: &[&Review]) -> Vec<ValueChange> {
    let mut merged: Vec<ValueChange> = Vec::new();
    for change in reviews.iter().flat_map(|review| &review.changes) {
        if !merged.iter().any(|known| known.file == change.file && known.document == change.document && known.key == change.key) {
            merged.push(change.clone());
        }
    }
    merged
}

fn fix_note(source: &str, id: &str, fixes: &[FixPath]) -> String {
    let paths: Vec<String> = fixes
        .iter()
        .map(|fix| match fix.value.as_str() {
            "" => format!("{} is flagged", fix.path),
            PLACEHOLDER => format!("{} needs a value", fix.path),
            value => format!("{} = {value}", fix.path),
        })
        .collect();
    format!("{id} {source} paths: {}", paths.join(", "))
}

struct Site<'a> {
    file: &'a str,
    document: String,
    root: &'a Node,
    pod: String,
}

impl<'a> Site<'a> {
    fn new(location: &'a Location, documents: &'a [Node], workload: &WorkloadRef) -> Option<Site<'a>> {
        let root = documents.iter().find(|document| {
            document.at("kind").and_then(Node::text) == Some(workload.kind.as_str())
                && document.at("metadata.name").and_then(Node::text) == Some(workload.name.as_str())
        })?;
        let (pod, _) = workload::split_pod_key(location.values_path.as_deref()?)?;
        Some(Site { file: &location.path, document: format!("{}/{}", workload.kind, workload.name), root, pod: pod.to_string() })
    }

    fn guidance(&self) -> String {
        format!("Edit {} in document {}; the pod spec is {}", self.file, self.document, self.pod)
    }

    fn get(&self, key: &str) -> Option<&'a Node> {
        self.root.at(key)
    }

    fn change(&self, key: String, value: &str, reason: &str) -> ValueChange {
        ValueChange { file: self.file.to_string(), document: Some(self.document.clone()), key, value: value.to_string(), reason: reason.to_string() }
    }

    fn container(&self, name: &str) -> Option<String> {
        ["containers", "initContainers"].into_iter().find_map(|list| {
            let key = format!("{}.{list}", self.pod);
            let found = self.get(&key)?.items().iter().any(|item| item.get("name").and_then(Node::text) == Some(name));
            found.then(|| format!("{key}[name={name}]"))
        })
    }

    fn only_container(&self, list: &str) -> Option<String> {
        let names: Vec<&str> = self.get(&format!("{}.{list}", self.pod))?.items().iter().filter_map(|item| item.get("name").and_then(Node::text)).collect();
        match names.as_slice() {
            [name] => Some(name.to_string()),
            _ => None,
        }
    }

    fn mounts(&self, container_key: &str) -> Vec<String> {
        let mounts = self.get(&format!("{container_key}.volumeMounts")).map(Node::items).unwrap_or_default();
        mounts.iter().filter_map(|mount| mount.get("mountPath").and_then(Node::text)).map(str::to_string).collect()
    }

    fn pod_seccomp(&self) -> Option<&'a str> {
        self.get(&format!("{}.securityContext.seccompProfile.type", self.pod)).and_then(Node::text).filter(|text| !text.is_empty())
    }
}

struct ContainerSite {
    name: String,
    key: String,
}

impl ContainerSite {
    fn field(&self, path: &str) -> String {
        format!("{}.securityContext.{path}", self.key)
    }
}

enum Outcome {
    Changes(Vec<ValueChange>),
    Done,
    Analyst(String),
}

struct Reviewer<'a> {
    site: Site<'a>,
    runtime: Option<&'a RuntimeFacts>,
    privileged: bool,
    live: Option<&'a Value>,
    containers: &'a audit::RuntimeEvidence,
}

impl Reviewer<'_> {
    fn review(&self, entry: &Control) -> Review {
        let mut review = Review::new(entry);
        let reason = format!("{} {} {}", entry.source, entry.control.id, entry.control.name);
        for fix in &entry.fixes {
            match self.outcome(entry, fix, &reason) {
                Outcome::Changes(changes) => {
                    if fix.placeholder {
                        review.concern(format!("{} gives no value, so {} is only a suggestion", entry.source, suggestion(&changes)));
                    }
                    review.changes.extend(changes);
                }
                Outcome::Done => {}
                Outcome::Analyst(concern) => review.concern(concern),
            }
        }
        review
    }

    fn outcome(&self, entry: &Control, fix: &Fix, reason: &str) -> Outcome {
        match (&fix.container, &fix.setting) {
            (_, Setting::Review(concern)) => Outcome::Analyst(concern.clone()),
            (Some(path), setting) => self.container_outcome(entry.control, path, setting, reason),
            (None, Setting::SeccompRuntimeDefault) => self.seccomp(None, reason),
            (None, Setting::NoServiceAccountToken) => self.service_account_token(reason),
            (None, _) => Outcome::Analyst(format!("{} named no container for a container setting", entry.source)),
        }
    }

    fn container_outcome(&self, control: &FailedControl, path: &str, setting: &Setting, reason: &str) -> Outcome {
        let Some(name) = self.container_name(control, path) else {
            return Outcome::Analyst(format!("the container at {path} is unknown"));
        };
        let Some(key) = self.site.container(&name) else {
            return Outcome::Analyst(format!("container {name} is not in {}", self.site.file));
        };
        let container = ContainerSite { name, key };
        if self.privileged || flag(self.site.get(&container.field("privileged"))) == Some(true) {
            return Outcome::Analyst(format!("{} runs privileged", container.name));
        }
        match setting {
            Setting::NoPrivilegeEscalation => self.no_privilege_escalation(&container, reason),
            Setting::ReadOnlyRootFilesystem => self.read_only_root(&container, reason),
            Setting::DropCapabilities(suggested) => self.drop_capabilities(&container, suggested, reason),
            Setting::SeccompRuntimeDefault => self.seccomp(Some(&container), reason),
            Setting::NoServiceAccountToken => self.service_account_token(reason),
            Setting::Review(concern) => Outcome::Analyst(concern.clone()),
        }
    }

    fn container_name(&self, control: &FailedControl, path: &str) -> Option<String> {
        control
            .container
            .clone()
            .or_else(|| self.live.and_then(|live| live_container_name(live, path)))
            .or_else(|| self.site.only_container(path.rsplit('.').next()?.split('[').next()?))
    }

    fn capabilities(&self, container: &ContainerSite, list: &str) -> Vec<String> {
        texts(self.site.get(&container.field(&format!("capabilities.{list}")))).iter().map(|value| normalize_capability(value)).collect()
    }

    fn no_privilege_escalation(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("allowPrivilegeEscalation");
        match flag(self.site.get(&key)) {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst(format!("{} sets allowPrivilegeEscalation to true", container.name)),
            None => {}
        }
        if self.capabilities(container, "add").iter().any(|capability| capability == "SYS_ADMIN") {
            return Outcome::Analyst(format!("{} adds SYS_ADMIN, which needs privilege escalation", container.name));
        }
        let recorded = self.containers.values().filter_map(|found| found.get(&container.name)).flat_map(|found| &found.execs);
        if let Some(tool) = setuid_tool(self.runtime.iter().flat_map(|runtime| &runtime.execs).chain(recorded)) {
            return Outcome::Analyst(format!("{} runs {tool}, which needs privilege escalation", container.name));
        }
        Outcome::Changes(vec![self.site.change(key, "false", reason)])
    }

    fn read_only_root(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("readOnlyRootFilesystem");
        match flag(self.site.get(&key)) {
            Some(true) => return Outcome::Done,
            Some(false) => return Outcome::Analyst(format!("{} sets readOnlyRootFilesystem to false", container.name)),
            None => {}
        }
        let Some(runtime) = self.runtime.filter(|runtime| runtime.writes.len() < EVIDENCE_LIMIT) else {
            return Outcome::Analyst(format!("no complete list of runtime writes shows where {} writes", container.name));
        };
        let mounts = self.site.mounts(&container.key);
        let unmounted: Vec<&str> = runtime
            .writes
            .iter()
            .map(String::as_str)
            .filter(|path| !SYSTEM_PATHS.iter().copied().chain(mounts.iter().map(String::as_str)).any(|directory| under(path, directory)))
            .collect();
        if let Some(path) = unmounted.iter().find(|path| !under(path, "/tmp")) {
            return Outcome::Analyst(format!("{} writes to {path}, which is not on a volume", container.name));
        }
        if !unmounted.is_empty() {
            return Outcome::Analyst(format!("{} writes to /tmp, which needs an emptyDir volume in the manifest", container.name));
        }
        Outcome::Changes(vec![self.site.change(key, "true", reason)])
    }

    fn drop_capabilities(&self, container: &ContainerSite, suggested: &[String], reason: &str) -> Outcome {
        let dropped = self.capabilities(container, "drop");
        if dropped.iter().any(|capability| capability == "ALL") {
            return Outcome::Done;
        }
        let drop_key = container.field("capabilities.drop");
        if let Some(runtime) = self.runtime.filter(|runtime| runtime.capabilities.len() < EVIDENCE_LIMIT) {
            let added = self.capabilities(container, "add");
            let mut changes = vec![self.site.change(drop_key, "[ALL]", reason)];
            let needed = add_back(runtime, &added, &dropped);
            if needed.len() > added.len() {
                changes.push(self.site.change(container.field("capabilities.add"), &flow(&needed), reason));
            }
            return Outcome::Changes(changes);
        }
        if suggested.is_empty() {
            return Outcome::Analyst(format!("no complete runtime profile shows which capabilities {} needs", container.name));
        }
        if suggested.iter().any(|capability| capability == "ALL") {
            return Outcome::Changes(vec![self.site.change(drop_key, "[ALL]", reason)]);
        }
        let mut merged = dropped.clone();
        merged.extend(suggested.iter().filter(|capability| !dropped.contains(capability)).cloned());
        if merged.len() > dropped.len() { Outcome::Changes(vec![self.site.change(drop_key, &flow(&merged), reason)]) } else { Outcome::Done }
    }

    fn seccomp(&self, container: Option<&ContainerSite>, reason: &str) -> Outcome {
        let own = container.and_then(|container| self.site.get(&container.field("seccompProfile.type"))).and_then(Node::text).filter(|text| !text.is_empty());
        let pod = self.site.pod_seccomp();
        if let Some(other) = [own, pod].into_iter().flatten().find(|kind| *kind != RUNTIME_DEFAULT) {
            return Outcome::Analyst(format!("seccompProfile is set to {other}"));
        }
        if own.is_some() || pod.is_some() {
            return Outcome::Done;
        }
        let owner = container.map_or(&self.site.pod, |container| &container.key);
        Outcome::Changes(vec![self.site.change(format!("{owner}.securityContext.seccompProfile.type"), RUNTIME_DEFAULT, reason)])
    }

    fn service_account_token(&self, reason: &str) -> Outcome {
        let key = format!("{}.automountServiceAccountToken", self.site.pod);
        match flag(self.site.get(&key)) {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst("automountServiceAccountToken is set to true".into()),
            None => {}
        }
        let containers: Vec<&ContainerEvidence> = self.containers.values().flat_map(BTreeMap::values).collect();
        let any = |wanted: fn(&ContainerEvidence) -> bool| containers.iter().any(|found| wanted(found));
        if containers.is_empty() || any(|found| !found.complete) {
            Outcome::Analyst("no complete list of runtime connections shows whether the workload calls the Kubernetes API".into())
        } else if any(|found| found.calls_api.is_none()) {
            Outcome::Analyst("the Kubernetes API addresses could not be read".into())
        } else if any(|found| found.calls_api == Some(true)) {
            Outcome::Analyst("the workload talks to the Kubernetes API".into())
        } else if any(|found| found.token) {
            Outcome::Analyst("the workload reads its service account token".into())
        } else {
            Outcome::Changes(vec![self.site.change(key, "false", reason)])
        }
    }
}

fn suggestion(changes: &[ValueChange]) -> String {
    changes.iter().map(|change| format!("{} = {}", short_key(&change.key), change.value)).collect::<Vec<_>>().join(", ")
}

fn add_back(runtime: &RuntimeFacts, added: &[String], dropped: &[String]) -> Vec<String> {
    let used: BTreeSet<String> = runtime
        .capabilities
        .iter()
        .map(|capability| normalize_capability(capability))
        .filter(|capability| DEFAULT_CAPABILITIES.contains(&capability.as_str()) && !dropped.contains(capability) && !added.contains(capability))
        .collect();
    added.iter().cloned().chain(used).collect()
}

fn setuid_tool<'e>(execs: impl IntoIterator<Item = &'e String>) -> Option<&'e str> {
    execs.into_iter().find_map(|exec| {
        let program = exec.split_whitespace().next()?;
        let name = program.rsplit('/').next()?;
        SETUID_TOOLS.contains(&name).then_some(name)
    })
}

fn under(path: &str, directory: &str) -> bool {
    let directory = directory.trim_end_matches('/');
    directory.is_empty() || path == directory || path.strip_prefix(directory).is_some_and(|rest| rest.starts_with('/'))
}

fn flow(items: &[String]) -> String {
    format!("[{}]", items.join(", "))
}

fn flag(node: Option<&Node>) -> Option<bool> {
    match node?.text()?.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn texts(node: Option<&Node>) -> Vec<String> {
    node.map(|node| node.items().iter().filter_map(Node::text).map(str::to_string).collect()).unwrap_or_default()
}

fn live_container_name(live: &Value, container_path: &str) -> Option<String> {
    let container = container_path.split('.').try_fold(live, |node, segment| match segment.split_once('[') {
        Some((key, index)) => node.get(key)?.get(index.strip_suffix(']')?.parse::<usize>().ok()?),
        None => node.get(segment),
    })?;
    container.get("name")?.as_str().map(str::to_string)
}

#[derive(Clone, Debug, PartialEq)]
enum Content {
    Scalar(String),
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Alias,
}

#[derive(Clone, Debug, PartialEq)]
struct Node {
    shared: bool,
    content: Content,
}

#[derive(Clone, Debug, PartialEq)]
enum Segment {
    Key(String),
    Index(usize),
    Match(String, String),
    Append,
}

impl Node {
    fn empty() -> Node {
        Node { shared: false, content: Content::Scalar(String::new()) }
    }

    fn get(&self, key: &str) -> Option<&Node> {
        self.entries().iter().find(|(name, _)| name == key).map(|(_, node)| node)
    }

    fn entries(&self) -> &[(String, Node)] {
        match &self.content {
            Content::Map(entries) => entries,
            _ => &[],
        }
    }

    fn items(&self) -> &[Node] {
        match &self.content {
            Content::Seq(items) => items,
            _ => &[],
        }
    }

    fn text(&self) -> Option<&str> {
        match &self.content {
            Content::Scalar(text) => Some(text),
            _ => None,
        }
    }

    fn child(&self, segment: &Segment) -> Option<&Node> {
        match segment {
            Segment::Key(key) => self.get(key),
            Segment::Index(index) => self.items().get(*index),
            Segment::Match(field, value) => self.items().iter().find(|item| item.get(field).and_then(Node::text) == Some(value.as_str())),
            Segment::Append => None,
        }
    }

    fn at(&self, key: &str) -> Option<&Node> {
        segments(key).iter().try_fold(self, |node, segment| node.child(segment))
    }

    fn shared_along(&self, key: &str) -> bool {
        let mut node = self;
        for segment in segments(key) {
            if node.shared {
                return true;
            }
            match node.child(&segment) {
                Some(child) => node = child,
                None => return false,
            }
        }
        node.shared
    }
}

fn segments(key: &str) -> Vec<Segment> {
    let mut found = Vec::new();
    for part in key.split('.').filter(|part| !part.is_empty()) {
        let mut pieces = part.split('[');
        if let Some(name) = pieces.next().filter(|name| !name.is_empty()) {
            found.push(Segment::Key(name.to_string()));
        }
        for piece in pieces {
            let inner = piece.trim_end_matches(']');
            found.push(match inner.split_once('=') {
                Some((field, value)) => Segment::Match(field.to_string(), value.to_string()),
                None if inner == "+" => Segment::Append,
                None => inner.parse::<usize>().map_or_else(|_| Segment::Key(inner.to_string()), Segment::Index),
            });
        }
    }
    found
}

fn parse_documents(text: &str) -> anyhow::Result<Vec<Node>> {
    let events: Vec<Event> = Parser::new_from_str(text)
        .map(|item| item.map(|(event, _)| event))
        .collect::<Result<_, _>>()
        .map_err(|error| anyhow!("invalid YAML: {error}"))?;
    let mut cursor = 0;
    let mut documents = Vec::new();
    while let Some(event) = events.get(cursor) {
        cursor += 1;
        if matches!(event, Event::DocumentStart { .. }) {
            documents.push(read_node(&events, &mut cursor));
        }
    }
    Ok(documents)
}

fn starts_node(event: &Event) -> bool {
    matches!(event, Event::Scalar { .. } | Event::Alias { .. } | Event::SequenceStart { .. } | Event::MappingStart { .. })
}

fn structural(event: &Event) -> bool {
    starts_node(event)
        || matches!(
            event,
            Event::SequenceEnd { .. }
                | Event::MappingEnd { .. }
                | Event::DocumentStart { .. }
                | Event::DocumentEnd { .. }
                | Event::StreamStart { .. }
                | Event::StreamEnd { .. }
        )
}

fn peek<'e, 'i>(events: &'e [Event<'i>], cursor: &mut usize) -> Option<&'e Event<'i>> {
    while events.get(*cursor).is_some_and(|event| !structural(event)) {
        *cursor += 1;
    }
    events.get(*cursor)
}

fn read_node(events: &[Event], cursor: &mut usize) -> Node {
    let Some(event) = peek(events, cursor).filter(|event| starts_node(event)) else {
        return Node::empty();
    };
    *cursor += 1;
    match event {
        Event::Scalar { value, anchor_id, .. } => Node { shared: *anchor_id != 0, content: Content::Scalar(value.to_string()) },
        Event::SequenceStart { anchor_id, .. } => read_sequence(events, cursor, *anchor_id != 0),
        Event::MappingStart { anchor_id, .. } => read_mapping(events, cursor, *anchor_id != 0),
        _ => Node { shared: true, content: Content::Alias },
    }
}

fn read_sequence(events: &[Event], cursor: &mut usize, shared: bool) -> Node {
    let mut items = Vec::new();
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::SequenceEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        items.push(read_node(events, cursor));
    }
    Node { shared, content: Content::Seq(items) }
}

fn read_mapping(events: &[Event], cursor: &mut usize, anchored: bool) -> Node {
    let mut entries = Vec::new();
    let mut shared = anchored;
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::MappingEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        let key = read_node(events, cursor);
        let value = read_node(events, cursor);
        let name = key.text().unwrap_or_default().to_string();
        shared |= name == "<<";
        entries.push((name, value));
    }
    Node { shared, content: Content::Map(entries) }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{FindingSpec, ObjectRef, WorkloadFacts};
    use crate::tools::yamledit;

    fn rendered(workload: &str, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        super::rendered(workload, option, decision, &Hosts::default())
    }

    const RELEASE_PATH: &str = "k8s/apps/default/web/app/helmrelease.yaml";
    const MANIFEST_PATH: &str = "k8s/apps/default/web/app/deployment.yaml";
    const WEB: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      securityContext:
        runAsUser: 568
      containers:
        - name: app
          image: registry.example/web:1.0.0
          volumeMounts:
            - name: config
              mountPath: /config
            - name: cache
              mountPath: /cache
        - name: helper
          image: registry.example/helper:1.0.0
          securityContext:
            allowPrivilegeEscalation: true
"#;
    const SHARED: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - &container
          name: app
          image: registry.example/web:1.0.0
        - <<: *container
          name: worker
          args: [run]
"#;
    const MANIFEST: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/example/web:1.0.0
        - name: sidecar
          image: ghcr.io/example/helper:1.0.0
          volumeMounts:
            - name: data
              mountPath: /data
"#;

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None }
    }

    fn release_location(platform: &str, form: LocationForm) -> Location {
        Location { platform: platform.into(), form, path: RELEASE_PATH.into(), owner: Some(ObjectRef { name: "web".into(), ..ObjectRef::default() }), ..Location::default() }
    }

    fn manifest_location() -> Location {
        Location { platform: "flux".into(), form: LocationForm::Manifest, path: MANIFEST_PATH.into(), values_path: Some("spec.template.spec".into()), ..Location::default() }
    }

    fn fix(path: &str, value: &str) -> FixPath {
        FixPath { path: format!("spec.template.spec.{path}"), value: value.into() }
    }

    fn control(id: &str, container: Option<&str>, fixes: Vec<FixPath>) -> FailedControl {
        FailedControl { id: id.into(), name: format!("Control {id}"), severity: "High".into(), container: container.map(Into::into), fixes }
    }

    fn escalation(container: &str, index: usize) -> FailedControl {
        let fixes = vec![
            fix(&format!("containers[{index}].securityContext.allowPrivilegeEscalation"), "false"),
            fix(&format!("containers[{index}].securityContext.privileged"), "false"),
        ];
        control("C-0016", Some(container), fixes)
    }

    fn immutable(container: &str, index: usize) -> FailedControl {
        control("C-0017", Some(container), vec![fix(&format!("containers[{index}].securityContext.readOnlyRootFilesystem"), "true")])
    }

    fn seccomp_control() -> FailedControl {
        control("C-0210", Some("app"), vec![fix("containers[0].securityContext.seccompProfile.type", RUNTIME_DEFAULT)])
    }

    fn linux_hardening() -> FailedControl {
        control("C-0055", Some("app"), vec![fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)])
    }

    fn net_raw(value: &str) -> FailedControl {
        control("C-0211", Some("app"), vec![fix("containers[0].securityContext.capabilities.drop[0]", value)])
    }

    fn non_root_control() -> FailedControl {
        control("C-0013", Some("app"), vec![fix("containers[0].securityContext.runAsNonRoot", "true")])
    }

    fn token() -> FailedControl {
        control("C-0034", None, vec![fix("automountServiceAccountToken", "false")])
    }

    fn runtime(writes: &[&str], capabilities: &[&str], egress: &[&str]) -> Evidence {
        let strings = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
        Evidence {
            runtime: Some(RuntimeFacts {
                profile_complete: true,
                writes: strings(writes),
                capabilities: strings(capabilities),
                egress: strings(egress),
                ..RuntimeFacts::default()
            }),
            ..Evidence::default()
        }
    }

    fn findings(controls: Vec<FailedControl>) -> Vec<Finding> {
        vec![Finding::new("posture", FindingSpec { source: "kubescape".into(), kind: FindingType::Posture, controls, ..FindingSpec::default() })]
    }

    struct Case {
        files: Files,
        locations: Vec<Location>,
        evidence: Evidence,
        live: Option<Value>,
        containers: audit::RuntimeEvidence,
    }

    impl Case {
        fn manifest(text: &str, evidence: Evidence) -> Case {
            Case { files: Files::from([(MANIFEST_PATH.to_string(), text.to_string())]), locations: vec![manifest_location()], evidence, live: None, containers: audit::RuntimeEvidence::new() }
        }

        fn options(&self, controls: Vec<FailedControl>) -> Vec<RemediationOption> {
            self.planned(&findings(controls))
        }

        fn planned(&self, findings: &[Finding]) -> Vec<RemediationOption> {
            let workload = workload();
            let facts = Facts {
                workload: &workload,
                locations: &self.locations,
                files: &self.files,
                evidence: &self.evidence,
                live: self.live.as_ref(),
                containers: &self.containers,
            };
            plan(&relevant_controls(findings), &facts)
        }
    }

    fn values(option: &RemediationOption) -> BTreeMap<String, String> {
        option.changes.iter().map(|change| (change.key.clone(), change.value.clone())).collect()
    }

    fn container_key(container: &str, field: &str) -> String {
        format!("spec.template.spec.containers[name={container}].securityContext.{field}")
    }

    #[test]
    fn classifies_kubescape_paths() {
        let setting = |path: &str, value: &str| classify(&fix(path, value)).map(|fix| fix.setting);
        let review = |path: &str, value: &str| matches!(setting(path, value), Some(Setting::Review(_)));
        assert_eq!(setting("containers[0].securityContext.allowPrivilegeEscalation", "false"), Some(Setting::NoPrivilegeEscalation));
        assert_eq!(setting("containers[0].securityContext.privileged", "false"), None);
        assert!(review("containers[1].securityContext.privileged", ""));
        assert_eq!(setting("containers[0].securityContext.readOnlyRootFilesystem", "true"), Some(Setting::ReadOnlyRootFilesystem));
        assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", "NET_RAW"), Some(Setting::DropCapabilities(vec!["NET_RAW".into()])));
        assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", PLACEHOLDER), Some(Setting::DropCapabilities(Vec::new())));
        assert!(review("containers[0].securityContext.capabilities.add[0]", ""));
        assert_eq!(setting("containers[0].securityContext.seccompProfile", PLACEHOLDER), Some(Setting::SeccompRuntimeDefault));
        assert_eq!(setting("securityContext.seccompProfile.type", RUNTIME_DEFAULT), Some(Setting::SeccompRuntimeDefault));
        assert!(review("containers[0].securityContext.runAsNonRoot", "true"));
        assert!(review("containers[0].securityContext.seLinuxOptions", PLACEHOLDER));
        assert!(review("securityContext.fsGroup", PLACEHOLDER));
        assert_eq!(setting("automountServiceAccountToken", "false"), Some(Setting::NoServiceAccountToken));
        assert!(review("hostNetwork", ""));
        assert!(review("volumes[0].hostPath.path", ""));
        assert!(review("containers[0].ports[0].hostPort", ""));
        assert_eq!(setting("containers[0].resources.limits.cpu", PLACEHOLDER), None);
        assert_eq!(setting("containers[0].env[0].value", ""), None);
        assert!(classify(&fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)).is_some_and(|fix| fix.placeholder));
        assert!(classify(&fix("containers[0].securityContext.readOnlyRootFilesystem", "true")).is_some_and(|fix| !fix.placeholder));
        let cron = classify(&FixPath { path: "spec.jobTemplate.spec.template.spec.initContainers[0].securityContext.readOnlyRootFilesystem".into(), value: "true".into() });
        assert_eq!(cron.and_then(|fix| fix.container).as_deref(), Some("spec.jobTemplate.spec.template.spec.initContainers[0]"));
    }

    #[test]
    fn maps_controls_to_the_manifest_of_the_workload() {
        let evidence = runtime(&["/config/web.db", "/cache/x", "/proc/self/oom_score_adj"], &["CHOWN", "NET_ADMIN", "CAP_SETUID"], &[]);
        let options = Case::manifest(WEB, evidence).options(vec![escalation("app", 0), immutable("app", 0), seccomp_control(), net_raw("NET_RAW")]);
        assert_eq!(options.len(), 1);
        let option = &options[0];
        assert_eq!(option.id, "harden:C-0016+C-0017+C-0210+C-0211");
        assert_eq!(option.action, ActionKind::Hardening);
        assert!(!option.requires_analyst);
        assert!(option.changes.iter().all(|change| change.file == MANIFEST_PATH && change.document.as_deref() == Some("Deployment/web")));
        let expected = BTreeMap::from([
            (container_key("app", "allowPrivilegeEscalation"), "false".to_string()),
            (container_key("app", "readOnlyRootFilesystem"), "true".to_string()),
            (container_key("app", "seccompProfile.type"), RUNTIME_DEFAULT.to_string()),
            (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
            (container_key("app", "capabilities.add"), "[CHOWN, SETUID]".to_string()),
        ]);
        assert_eq!(values(option), expected);
    }

    #[test]
    fn workloads_of_a_chart_are_left_to_its_render() {
        for platform in ["flux", "argocd"] {
            for form in [LocationForm::HelmValues, LocationForm::ChartDefault] {
                let rendered = release_location(platform, form);
                assert_eq!(helm_owner(&[Location::default(), rendered.clone()]).map(|owner| owner.name.as_str()), Some("web"), "{platform} {form:?}");
                assert_eq!(helm_owner(&[rendered.clone(), manifest_location()]), None, "{platform} {form:?}");
                let case = Case { locations: vec![rendered], ..Case::manifest(WEB, Evidence::default()) };
                assert!(case.options(vec![escalation("app", 0)]).is_empty(), "{platform} {form:?}");
            }
        }
        assert_eq!(helm_owner(&[Location { form: LocationForm::ImageSplit, ..release_location("repository", LocationForm::ImageSplit) }]), None);
        assert_eq!(helm_owner(&[]), None);
    }

    #[tokio::test]
    async fn a_release_without_a_render_gets_the_reason_instead_of_an_option() {
        let root = tempfile::tempdir().unwrap();
        let application = |name: &str, values: &str| json!({"apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": {"name": name, "namespace": "shop"}, "spec": {"destination": {"server": "https://kubernetes.default.svc"}, "source": {"repoURL": "s3://charts", "chart": "generic", "helm": {"values": values}}}});
        let release = |name: &str| json!({"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": name, "namespace": "shop"}});
        let files = Files::from([
            ("web.yaml".to_string(), "kind: HelmRelease\nmetadata:\n  name: web\n".to_string()),
            ("api.yaml".to_string(), application("api", "").to_string()),
            ("data.yaml".to_string(), application("data", "port: 1\n").to_string()),
        ]);
        let served = vec![
            ("/apis/argoproj.io/v1alpha1/namespaces/shop/applications/api", axum::http::StatusCode::OK, application("api", "")),
            ("/apis/argoproj.io/v1alpha1/namespaces/shop/applications/data", axum::http::StatusCode::OK, application("data", "port: 1\n")),
            ("/apis/helm.toolkit.fluxcd.io/v2/namespaces/shop/helmreleases/web", axum::http::StatusCode::OK, release("web")),
            ("/apis/helm.toolkit.fluxcd.io/v2/namespaces/shop/helmreleases/worker", axum::http::StatusCode::OK, release("worker")),
        ];
        let mut ctx = crate::context::tests::context(root.path(), "exit 0");
        ctx.client = crate::modules::sources::kubescape::tests::storage(served).await.0;
        let snapshot = crate::tools::repo::Snapshot { sha: "abc".into(), files };
        let (evidence, open, clean) = (Evidence::default(), findings(vec![seccomp_control()]), findings(Vec::new()));
        let cases = [
            ("HelmRelease", "web", "the chart of HelmRelease web is not known"),
            ("HelmRelease", "worker", "HelmRelease worker is not in the repository"),
            ("HelmRelease", "gone", "HelmRelease gone is not in the repository"),
            ("Application", "api", "chart generic has no oci:// or https:// repository"),
            ("Application", "data", "Application data keeps its values as text, so no key of them can be changed"),
        ];
        for (kind, name, reason) in cases {
            let api_version = if kind == "Application" { "argoproj.io/v1alpha1" } else { "helm.toolkit.fluxcd.io/v2" };
            let owner = ObjectRef { api_version: api_version.into(), kind: kind.into(), namespace: Some("shop".into()), name: name.into() };
            let locations = [Location { owner: Some(owner.clone()), ..release_location("gitops", LocationForm::HelmValues) }];
            let (whole, one) = (crate::api::Target::release(owner), crate::api::Target::workload(workload()));
            for (target, audited, controls, expected) in [(&whole, true, &open, Some(reason)), (&one, false, &open, Some(reason)), (&one, true, &open, None), (&whole, true, &clean, None)] {
                let mut policy = crate::api::RemediationPolicy::new("default", Default::default());
                policy.spec.sources.values_audit.enabled = audited;
                let input = Input { ctx: &ctx, policy: &policy, name, target, findings: controls, snapshot: &snapshot, locations: &locations, evidence: &evidence, rejected: &[] };
                let (found, logs) = crate::base::log::tests::captured(Hardening.options(&input)).await;
                let said = found.as_ref().err().map(|error| format!("{error:#}"));
                let lines: Vec<&str> = logs.iter().filter_map(|line| line["fields"]["message"].as_str()?.strip_prefix("no hardening option: ")).collect();
                assert_eq!(said.as_deref(), expected, "{kind} {name}, values audit {audited}");
                assert_eq!(lines, Vec::from_iter(expected), "{kind} {name}, values audit {audited}");
                assert!(found.is_err() || found.is_ok_and(|options| options.is_empty()), "{kind} {name}, values audit {audited}");
            }
        }
    }

    #[test]
    fn placeholder_values_need_an_analyst() {
        let options = Case::manifest(WEB, Evidence::default()).options(vec![linux_hardening()]);
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].id, "harden:C-0055");
        assert!(options[0].requires_analyst);
        assert_eq!(values(&options[0]), BTreeMap::from([(container_key("app", "seccompProfile.type"), RUNTIME_DEFAULT.to_string())]));
        assert!(options[0].notes.iter().any(|note| note.contains("Kubescape gives no value")));
        assert!(options[0].notes.iter().any(|note| note.contains("needs a value")));
        let complete = runtime(&[], &["CHOWN"], &[]);
        let drops = Case::manifest(WEB, complete).options(vec![net_raw(PLACEHOLDER)]);
        assert!(drops.iter().all(|option| option.requires_analyst));
        assert_eq!(values(&drops[0]).get(&container_key("app", "capabilities.drop")).map(String::as_str), Some("[ALL]"));
    }

    #[test]
    fn texts_name_the_source_that_reported_a_control() {
        for (source, title) in [("kubescape", "Kubescape"), ("scanner", "scanner")] {
            let mut findings = findings(vec![linux_hardening()]);
            findings[0].spec.source = source.into();
            let options = Case::manifest(WEB, Evidence::default()).planned(&findings);
            assert_eq!(options[0].changes[0].reason, format!("{title} C-0055 Control C-0055"));
            let value = format!("C-0055 Control C-0055: {title} gives no value, so seccompProfile.type = RuntimeDefault is only a suggestion");
            let paths = format!("C-0055 {title} paths: spec.template.spec.containers[0].securityContext.seccompProfile needs a value");
            assert_eq!(options[0].notes[1..], [value, paths.clone()]);
            let lost = Case::manifest(MANIFEST.replace("name: web", "name: api").as_str(), Evidence::default()).planned(&findings);
            assert_eq!(lost[0].notes[1..], [paths]);
        }
    }

    #[test]
    fn a_seccomp_profile_of_the_pod_covers_its_containers() {
        let unconfined = WEB.replace("runAsUser: 568", "seccompProfile:\n          type: Unconfined");
        let options = Case::manifest(&unconfined, Evidence::default()).options(vec![seccomp_control()]);
        assert_eq!(options.len(), 1);
        assert!(options[0].requires_analyst);
        assert!(options[0].notes.iter().any(|note| note.contains("Unconfined")));
        let already = WEB.replace("runAsUser: 568", "seccompProfile:\n          type: RuntimeDefault");
        assert!(Case::manifest(&already, Evidence::default()).options(vec![seccomp_control()]).is_empty());
    }

    #[test]
    fn analyst_controls_get_their_own_option() {
        let options = Case::manifest(WEB, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
        assert_eq!(options.len(), 2);
        assert_eq!(options[0].id, "harden:C-0016");
        assert!(!options[0].requires_analyst);
        assert_eq!(options[1].id, "harden:C-0013+C-0016");
        assert!(options[1].requires_analyst);
        assert_eq!(options[1].changes, options[0].changes);
        assert!(options[1].notes.iter().any(|note| note.contains("non-root")));
        assert!(options[1].notes.iter().any(|note| note.contains("runAsNonRoot = true")));
        assert!(options[1].notes[0].contains("Deployment/web"));
    }

    #[test]
    fn read_only_root_filesystem_needs_writes_on_volumes() {
        let outside = Case::manifest(WEB, runtime(&["/config/web.db", "/app/data/state"], &[], &[])).options(vec![immutable("app", 0)]);
        assert!(outside[0].requires_analyst);
        assert!(outside[0].notes.iter().any(|note| note.contains("/app/data/state")));
        assert!(Case::manifest(WEB, Evidence::default()).options(vec![immutable("app", 0)])[0].requires_analyst);
        let scratch = Case::manifest(WEB, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)]);
        assert!(scratch[0].requires_analyst && scratch[0].changes.is_empty());
        assert!(scratch[0].notes.iter().any(|note| note.contains("writes to /tmp, which needs an emptyDir volume")), "{:?}", scratch[0].notes);
        let covered = WEB.replace("mountPath: /cache", "mountPath: /tmp");
        let options = Case::manifest(&covered, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)]);
        assert_eq!(values(&options[0]), BTreeMap::from([(container_key("app", "readOnlyRootFilesystem"), "true".to_string())]));
        let many: Vec<String> = (0..EVIDENCE_LIMIT).map(|index| format!("/config/{index}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(Case::manifest(WEB, runtime(&many, &[], &[])).options(vec![immutable("app", 0)])[0].requires_analyst);
    }

    #[test]
    fn capability_drops_keep_existing_entries() {
        let image = "          image: registry.example/web:1.0.0\n";
        let dropped = WEB.replace(image, &format!("{image}          securityContext:\n            capabilities:\n              drop: [MKNOD]\n"));
        let union = Case::manifest(&dropped, Evidence::default()).options(vec![net_raw("NET_RAW")]);
        assert_eq!(values(&union[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[MKNOD, NET_RAW]".to_string())]));
        let all = Case::manifest(&dropped, runtime(&[], &["NET_BIND_SERVICE", "MKNOD"], &[])).options(vec![net_raw("NET_RAW")]);
        assert_eq!(
            values(&all[0]),
            BTreeMap::from([
                (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
                (container_key("app", "capabilities.add"), "[NET_BIND_SERVICE]".to_string()),
            ])
        );
        let suggested_all = Case::manifest(&dropped, Evidence::default()).options(vec![net_raw("ALL")]);
        assert_eq!(values(&suggested_all[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[ALL]".to_string())]));
        assert!(Case::manifest(&dropped.replace("[MKNOD]", "[ALL]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
        assert!(Case::manifest(&dropped.replace("[MKNOD]", "[NET_RAW]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
    }

    #[test]
    fn shared_yaml_values_get_local_overrides() {
        for (index, container) in ["app", "worker"].into_iter().enumerate() {
            let options = Case::manifest(SHARED, Evidence::default()).options(vec![escalation(container, index)]);
            let option = options.iter().find(|option| !option.requires_analyst).unwrap_or_else(|| panic!("{container}: {options:?}"));
            let mut content = SHARED.to_string();
            for change in &option.changes {
                content = yamledit::set(&content, change.document.as_deref(), &change.key, &change.value).unwrap_or_else(|error| panic!("{container}: {error:#}"));
                assert_eq!(yamledit::get(&content, change.document.as_deref(), &change.key).as_deref(), Some(change.value.as_str()), "{container}: {content}");
            }
            let before: Value = serde_saphyr::from_str(SHARED).unwrap();
            let after: Value = serde_saphyr::from_str(&content).unwrap_or_else(|error| panic!("{container}: {error}\n{content}"));
            let path = |index: usize| format!("/spec/template/spec/containers/{index}");
            assert_eq!(after.pointer(&format!("{}/securityContext/allowPrivilegeEscalation", path(index))), Some(&Value::Bool(false)), "{container}: {content}");
            assert_eq!(after.pointer(&path(1 - index)), before.pointer(&path(1 - index)), "{container} changed the other container: {content}");
        }
    }

    #[test]
    fn explicit_and_privileged_settings_need_an_analyst() {
        let explicit = Case::manifest(WEB, Evidence::default()).options(vec![escalation("helper", 1)]);
        assert!(explicit[0].requires_analyst);
        assert!(explicit[0].notes.iter().any(|note| note.contains("helper sets allowPrivilegeEscalation to true")));
        let mut privileged = runtime(&[], &[], &[]);
        privileged.workload = Some(WorkloadFacts { kind: "Deployment".into(), privileged: true, ..WorkloadFacts::default() });
        assert!(Case::manifest(WEB, privileged).options(vec![escalation("app", 0)])[0].requires_analyst);
        let setuid = Evidence { runtime: Some(RuntimeFacts { profile_complete: true, execs: vec!["/usr/bin/sudo".into()], ..RuntimeFacts::default() }), ..Evidence::default() };
        assert!(Case::manifest(WEB, setuid).options(vec![escalation("app", 0)])[0].requires_analyst);
        let privileged_mode = control("C-0057", Some("helper"), vec![fix("containers[1].securityContext.privileged", "")]);
        assert!(Case::manifest(WEB, Evidence::default()).options(vec![privileged_mode])[0].requires_analyst);
    }

    #[test]
    fn programs_that_gain_privileges_are_known_by_their_file_name() {
        let cases = [
            ("/usr/bin/sudo", Some("sudo")),
            ("/bin/bbsuid", Some("bbsuid")),
            ("/usr/sbin/unix_chkpwd", Some("unix_chkpwd")),
            ("/usr/bin/newuidmap 15 0 1000 1", Some("newuidmap")),
            ("passwd", Some("passwd")),
            ("/bin/ping -c 1 192.0.2.1", Some("ping")),
            ("/usr/bin/mount", None),
            ("/usr/bin/umount", None),
            ("/usr/bin/sum", None),
            ("/opt/sudo/run", None),
            ("", None),
        ];
        for (exec, expected) in cases {
            assert_eq!(setuid_tool(&["/bin/sh".to_string(), exec.to_string()]), expected, "{exec:?}");
        }
    }

    #[test]
    fn privilege_escalation_stays_where_the_full_record_of_the_container_shows_such_a_program() {
        let recorded = |container: &str, program: &str| {
            let execs = (0..EVIDENCE_LIMIT).map(|index| format!("/usr/bin/a{index:02}")).chain([program.to_string()]).collect();
            let found = BTreeMap::from([(container.to_string(), ContainerEvidence { execs, ..ContainerEvidence::default() })]);
            Case { containers: audit::RuntimeEvidence::from([("Deployment/web".to_string(), found)]), ..Case::manifest(MANIFEST, Evidence::default()) }
        };
        let kept = recorded("web", "/usr/bin/su").options(vec![escalation("web", 0)]);
        assert!(kept[0].requires_analyst && kept[0].notes.iter().any(|note| note.contains("web runs su, which needs privilege escalation")), "{:?}", kept[0].notes);
        for harmless in [recorded("web", "/usr/bin/sum"), recorded("sidecar", "/usr/bin/su")] {
            assert!(!harmless.options(vec![escalation("web", 0)])[0].requires_analyst);
        }
        let wanted = |fix| needs_containers(&relevant_controls(&findings(vec![fix])));
        assert!(wanted(escalation("web", 0)) && wanted(token()) && !wanted(immutable("web", 0)));
    }

    #[test]
    fn service_account_token_follows_the_recorded_api_use() {
        let quiet = ContainerEvidence { complete: true, calls_api: Some(false), ..ContainerEvidence::default() };
        let observed = |second: &ContainerEvidence| {
            let containers = BTreeMap::from([("app".to_string(), quiet.clone()), ("sidecar".to_string(), second.clone())]);
            audit::RuntimeEvidence::from([("Deployment/web".to_string(), containers)])
        };
        let cases = [
            (audit::RuntimeEvidence::new(), "no complete list of runtime connections shows whether the workload calls the Kubernetes API"),
            (observed(&ContainerEvidence { complete: false, ..quiet.clone() }), "no complete list of runtime connections shows whether the workload calls the Kubernetes API"),
            (observed(&ContainerEvidence { calls_api: None, ..quiet.clone() }), "the Kubernetes API addresses could not be read"),
            (observed(&ContainerEvidence { calls_api: Some(true), token: true, ..quiet.clone() }), "the workload talks to the Kubernetes API"),
            (observed(&ContainerEvidence { token: true, ..quiet.clone() }), "the workload reads its service account token"),
        ];
        for (containers, concern) in cases {
            let case = Case { containers, ..Case::manifest(MANIFEST, Evidence::default()) };
            let options = case.options(vec![token()]);
            assert!(options[0].requires_analyst && options[0].notes.iter().any(|note| note.contains(concern)), "{concern}: {:?}", options[0].notes);
        }
        let options = Case { containers: observed(&quiet), ..Case::manifest(MANIFEST, Evidence::default()) }.options(vec![token()]);
        assert!(!options[0].requires_analyst);
        assert_eq!(options[0].changes[0].key, "spec.template.spec.automountServiceAccountToken");
        assert_eq!(options[0].changes[0].value, "false");
        assert_eq!(options[0].changes[0].document.as_deref(), Some("Deployment/web"));
        let explicit = MANIFEST.replacen("    spec:\n", "    spec:\n      automountServiceAccountToken: true\n", 1);
        assert!(Case { containers: observed(&quiet), ..Case::manifest(&explicit, Evidence::default()) }.options(vec![token()])[0].requires_analyst);
    }

    #[test]
    fn manifests_use_container_names_in_keys() {
        let unnamed = control("C-0210", None, vec![fix("containers[1].securityContext.seccompProfile.type", RUNTIME_DEFAULT)]);
        let mut case = Case::manifest(MANIFEST, Evidence::default());
        assert!(case.options(vec![unnamed.clone()])[0].requires_analyst);
        case.live = Some(json!({"spec": {"template": {"spec": {"containers": [{"name": "web"}, {"name": "sidecar"}]}}}}));
        let options = case.options(vec![unnamed]);
        assert!(!options[0].requires_analyst);
        let seccomp = "spec.template.spec.containers[name=sidecar].securityContext.seccompProfile.type".to_string();
        assert_eq!(values(&options[0]), BTreeMap::from([(seccomp, RUNTIME_DEFAULT.to_string())]));
        let mounted = Case::manifest(MANIFEST, runtime(&["/data/cache"], &[], &[])).options(vec![immutable("sidecar", 1)]);
        let read_only = "spec.template.spec.containers[name=sidecar].securityContext.readOnlyRootFilesystem".to_string();
        assert_eq!(values(&mounted[0]), BTreeMap::from([(read_only, "true".to_string())]));
        assert!(Case::manifest(MANIFEST, runtime(&["/tmp/x"], &[], &[])).options(vec![immutable("sidecar", 1)])[0].requires_analyst);
    }

    #[test]
    fn manifests_are_edited_where_the_pod_of_their_kind_is() {
        for (api_version, kind, pod) in [("batch/v1", "CronJob", "spec.jobTemplate.spec.template.spec"), ("example.com/v1", "Worker", "spec.template.spec"), ("v1", "Pod", "spec")] {
            let parents: String = pod.split('.').enumerate().map(|(depth, step)| format!("{}{step}:\n", "  ".repeat(depth))).collect();
            let indent = "  ".repeat(pod.split('.').count());
            let text = format!("apiVersion: {api_version}\nkind: {kind}\nmetadata:\n  name: web\n{parents}{indent}containers:\n{indent}  - name: app\n{indent}    image: example/app:1\n");
            let findings = findings(vec![control("C-0210", Some("app"), vec![FixPath { path: format!("{pod}.containers[0].securityContext.seccompProfile.type"), value: RUNTIME_DEFAULT.into() }])]);
            let facts = Facts {
                workload: &WorkloadRef { api_version: api_version.into(), kind: kind.into(), ..workload() },
                locations: &[Location { values_path: Some(pod.into()), ..manifest_location() }],
                files: &Files::from([(MANIFEST_PATH.to_string(), text)]),
                evidence: &Evidence::default(),
                live: None,
                containers: &audit::RuntimeEvidence::new(),
            };
            let options = plan(&relevant_controls(&findings), &facts);
            let changes: Vec<_> = options.iter().map(values).collect();
            assert_eq!(changes, vec![BTreeMap::from([(format!("{pod}.containers[name=app].securityContext.seccompProfile.type"), RUNTIME_DEFAULT.to_string())])], "{kind}");
        }
    }

    #[test]
    fn nothing_to_fix_gives_no_option() {
        let case = Case::manifest(WEB, Evidence::default());
        assert!(case.options(Vec::new()).is_empty());
        assert!(case.options(vec![control("C-0270", Some("app"), vec![fix("containers[0].resources.limits.cpu", PLACEHOLDER)])]).is_empty());
        let renamed = Case::manifest(&WEB.replace("  name: web\n", "  name: other\n"), Evidence::default());
        let options = renamed.options(vec![immutable("app", 0)]);
        assert!(options[0].requires_analyst && options[0].changes.is_empty());
        assert_eq!(options[0].notes[0], format!("The settings of web were not found in {MANIFEST_PATH}"));
        let mut absent = Case::manifest(WEB, Evidence::default());
        absent.files.clear();
        assert!(absent.options(vec![immutable("app", 0)]).is_empty());
    }

    #[test]
    fn renders_options_and_decisions() {
        let options = Case::manifest(WEB, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
        let output = rendered("web", &options[0], None).unwrap();
        assert_eq!(output.title, "Set the security context of web");
        assert_eq!(output.body, "Issue:\n- web has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false`");
        assert_eq!(output.changes, options[0].changes);
        assert!(rendered("web", &options[1], None).is_err());
        let mut decision = Decision { option: options[1].id.clone(), action: ActionKind::Hardening, ..Decision::default() };
        assert!(rendered("web", &options[1], Some(&decision)).is_err());
        decision.changes = options[1].changes.clone();
        assert!(rendered("web", &options[1], Some(&decision)).unwrap().body.ends_with("Solution:\n- Set `allowPrivilegeEscalation` to `false`"));
        decision.changes.push(ValueChange { key: container_key("app", "runAsNonRoot"), value: "true".into(), ..options[1].changes[0].clone() });
        assert!(rendered("web", &options[1], Some(&decision)).is_err());
        let free = RemediationOption { changes: Vec::new(), ..options[1].clone() };
        let analysed = rendered("web", &free, Some(&decision)).unwrap();
        assert!(analysed.body.ends_with("Solution:\n- Set `allowPrivilegeEscalation` to `false`\n- Set `runAsNonRoot` to `true`"), "{}", analysed.body);
        for value in [PLACEHOLDER, "0", "true @octocat"] {
            decision.changes[1].value = value.into();
            assert!(rendered("web", &free, Some(&decision)).is_err(), "{value}");
        }
        let invented = ValueChange { key: container_key("app", "runAsUser"), value: "568".into(), ..options[1].changes[0].clone() };
        let error = rendered("web", &free, Some(&Decision { changes: vec![decision.changes[0].clone(), invented], ..decision.clone() })).unwrap_err();
        assert!(format!("{error:#}").contains("the evidence gives none"), "{error:#}");
        decision.changes[1].value = "true".into();
        assert!(rendered("Web <b>", &free, Some(&decision)).is_err());
        decision.changes[0].value = "true".into();
        assert!(rendered("web", &options[1], Some(&decision)).is_err());
    }

    #[test]
    fn pull_request_text_stays_short_and_neutral() {
        let change = |key: &str, value: &str| ValueChange { file: "k8s/app/helmrelease.yaml".into(), key: key.into(), value: value.into(), ..ValueChange::default() };
        let changes = vec![
            change(&container_key("app", "allowPrivilegeEscalation"), "false"),
            change(&container_key("app", "readOnlyRootFilesystem"), "true"),
            change(&container_key("app", "capabilities.drop[+]"), "NET_RAW"),
            change(&container_key("app", "runAsUser"), "568"),
            change("spec.template.spec.automountServiceAccountToken", "false"),
            change(&container_key("init", "allowPrivilegeEscalation"), "false"),
        ];
        let text = body("web", &changes).unwrap();
        assert_eq!(
            text,
            "Issue:\n- web has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false` and set `readOnlyRootFilesystem` to `true`\n- Add `NET_RAW` to `capabilities.drop` and set `runAsUser` to `568`\n- Set `automountServiceAccountToken` to `false`"
        );
        assert_eq!(sanitize::public_text(&text, &Hosts::default()), Vec::<String>::new());
        assert!(body("web", &[change(&container_key("app", "runAsUser"), "1`2")]).is_err());
    }

    #[test]
    fn corrections_are_labelled_only_when_the_option_offers_them() {
        let change = |key: &str, value: &str, reason: &str| ValueChange { file: RELEASE_PATH.into(), key: format!("spec.values.{key}"), value: value.into(), reason: reason.into(), ..ValueChange::default() };
        let webhook = change("webhook.containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
        let cainjector = change("cainjector.containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
        let tighten = change("webhook.containerSecurityContext.readOnlyRootFilesystem", "true", "");
        let offered = vec![webhook.clone(), cainjector.clone(), tighten.clone()];
        let issue = "Issue:\n- PR #5077 set run-as ids for issuer that differ from the ids its evidence gives\n\nSolution:\n";
        assert_eq!(
            release_body("issuer", &[webhook.clone(), cainjector.clone()], &offered).unwrap(),
            format!("{issue}- Set `webhook.containerSecurityContext.runAsGroup` and `cainjector.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077")
        );
        assert_eq!(
            release_body("issuer", &[tighten.clone(), webhook.clone()], &offered).unwrap(),
            "Issue:\n- issuer leaves pod and container settings unset that its chart can tighten\n- PR #5077 set run-as ids for issuer that differ from the ids its evidence gives\n\nSolution:\n- Set `webhook.containerSecurityContext.readOnlyRootFilesystem` to `true`\n- Set `webhook.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077"
        );
        let copied = ValueChange { reason: "the analyst kept it".into(), ..webhook.clone() };
        assert_eq!(release_body("issuer", &[copied], &offered).unwrap(), format!("{issue}- Set `webhook.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077"));
        let forged = change("containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
        let moved = ValueChange { value: "1000".into(), ..webhook.clone() };
        assert_eq!(
            release_body("issuer", &[forged, moved], &offered).unwrap(),
            "Issue:\n- issuer leaves pod and container settings unset that its chart can tighten\n\nSolution:\n- Set `containerSecurityContext.runAsGroup` to `65532`\n- Set `webhook.containerSecurityContext.runAsGroup` to `1000`"
        );
        let option = RemediationOption { id: "harden:corrected-ids".into(), action: ActionKind::Hardening, changes: vec![webhook.clone(), cainjector.clone()], ..RemediationOption::default() };
        let (title, _) = preview("issuer", &option, &Hosts::default()).unwrap();
        assert_eq!(title, "Correct the run-as ids of issuer");
        let option = RemediationOption { changes: offered, ..option };
        let (title, _) = preview("issuer", &option, &Hosts::default()).unwrap();
        assert_eq!(title, "Harden the Helm values of issuer");
        assert_eq!(option_ids([Check::ReadOnlyRoot], true), "read-only-root+corrected-ids");
        assert_eq!(option_ids([], true), "corrected-ids");
        assert_eq!(option_ids([Check::ReadOnlyRoot], false), "read-only-root");
    }

    #[test]
    fn short_keys_name_the_setting() {
        assert_eq!(short_key(&container_key("app", "capabilities.drop")), "capabilities.drop");
        assert_eq!(short_key("spec.template.spec.automountServiceAccountToken"), "automountServiceAccountToken");
    }

    #[test]
    fn reads_yaml_with_shared_nodes() {
        let text = "---\na: &base\n  b: 1\n  c: [x, y]\nd:\n  <<: *base\n  e: 2 # note\nf: *base\nlist:\n  - name: one\n    v: 1\n  - name: two\n    v: 2\n---\nsecond: true\n";
        let documents = parse_documents(text).unwrap();
        assert_eq!(documents.len(), 2);
        let root = &documents[0];
        assert!(root.shared_along("a.b"));
        assert!(root.shared_along("d.e"));
        assert!(root.shared_along("f"));
        assert!(!root.shared_along("list[0].v"));
        assert_eq!(root.at("a.c[1]").and_then(Node::text), Some("y"));
        assert_eq!(root.at("list[name=two].v").and_then(Node::text), Some("2"));
        assert_eq!(root.at("d.e").and_then(Node::text), Some("2"));
        assert!(root.at("list[name=three]").is_none());
        assert_eq!(flag(documents[1].get("second")), Some(true));
        assert!(parse_documents("a: [unclosed").is_err());
        let expected = vec![Segment::Key("a".into()), Segment::Index(0), Segment::Key("b".into()), Segment::Match("name".into(), "x".into()), Segment::Append];
        assert_eq!(segments("a[0].b[name=x][+]"), expected);
    }
}
