use std::collections::BTreeMap;

use crate::api::{FailedControl, Finding, FindingType, FixPath};
use crate::modules::sources;
use crate::tools::posture::normalize_capability;
use crate::tools::workload;

pub const PLACEHOLDER: &str = "YOUR_VALUE";
pub const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];

#[derive(Clone, Debug, PartialEq)]
pub enum Setting {
    NoPrivilegeEscalation,
    ReadOnlyRootFilesystem,
    DropCapabilities(Vec<String>),
    SeccompRuntimeDefault,
    NoServiceAccountToken,
    Review(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fix {
    pub container: Option<String>,
    pub setting: Setting,
    pub placeholder: bool,
}

pub struct Control<'a> {
    pub source: &'a str,
    pub control: &'a FailedControl,
    pub fixes: Vec<Fix>,
}

pub fn relevant_controls(findings: &[Finding]) -> Vec<Control<'_>> {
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

pub fn needs_container_names(controls: &[Control]) -> bool {
    controls.iter().any(|entry| entry.control.container.is_none() && entry.fixes.iter().any(|fix| fix.container.is_some()))
}

pub fn needs_containers(controls: &[Control]) -> bool {
    controls.iter().flat_map(|entry| &entry.fixes).any(|fix| matches!(fix.setting, Setting::NoServiceAccountToken | Setting::NoPrivilegeEscalation))
}

pub fn classify(fix: &FixPath) -> Option<Fix> {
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
