use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ActionKind, ImageTarget, ObjectRef, ScanSummary, StepPhase, Target, ValueChange, zero};

const FINDINGS_MARK: char = '#';

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Research",
    plural = "researches",
    namespaced,
    shortname = "rsch",
    category = "remediator",
    status = "ResearchStatus",
    printcolumn = r#"{"name":"Remediation","type":"string","jsonPath":".spec.remediation"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Options","type":"integer","jsonPath":".status.optionCount"}"#,
    printcolumn = r#"{"name":"Evidence","type":"string","jsonPath":".status.evidenceHash"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct ResearchSpec {
    pub remediation: String,
    pub target: Target,
    #[serde(default)]
    pub findings: Vec<String>,
    pub seed: String,
    #[serde(default)]
    pub rejected: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResearchStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub phase: StepPhase,
    #[serde(default)]
    pub clean: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_hash: Option<String>,
    #[serde(default)]
    pub locations: Vec<Location>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_hash: Option<String>,
    #[serde(default)]
    pub options: Vec<RemediationOption>,
    #[serde(default)]
    pub option_count: u32,
    #[serde(default)]
    pub evidence: Evidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
pub enum LocationForm {
    #[default]
    ImageInline,
    ImageSplit,
    HelmValues,
    Manifest,
    ChartDefault,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub platform: String,
    pub form: LocationForm,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart: Option<ChartRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageTarget>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct ChartRef {
    pub name: String,
    pub version: String,
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RemediationOption {
    pub id: String,
    pub action: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<ImageTarget>,
    #[serde(default)]
    pub requires_analyst: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart_version: Option<String>,
    #[serde(default)]
    pub changes: Vec<ValueChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanSummary>,
    #[serde(default, skip_serializing_if = "zero")]
    pub brings: u32,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub rank: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_keys: Vec<AllowedKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corrects: Vec<u64>,
}

pub fn narrowed(option: &str, findings: &str) -> String {
    format!("{option}{FINDINGS_MARK}{findings}")
}

pub fn whole(option: &str) -> &str {
    option.split_once(FINDINGS_MARK).map_or(option, |(whole, _)| whole)
}

pub fn rejected(option: &str, by: &[String]) -> bool {
    by.iter().any(|id| id == option || id == whole(option))
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyScope {
    #[default]
    ContainerSecurityContext,
    PodSecurityContext,
    CommonSecurityContext,
    PodField,
    #[serde(other)]
    #[schemars(skip)]
    Unknown,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct AllowedKey {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    pub key: String,
    pub scope: KeyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as_id: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ScanSummary>,
    #[serde(default)]
    pub releases: Vec<ReleaseNote>,
    #[serde(default)]
    pub advisories: Vec<Advisory>,
    #[serde(default)]
    pub upstream_issues: Vec<UpstreamIssue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeFacts>,
    #[serde(default)]
    pub exposure: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repository: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseNote {
    pub tag: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default)]
    pub excerpt: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Advisory {
    pub id: String,
    pub severity: String,
    pub package: String,
    #[serde(default)]
    pub package_type: String,
    #[serde(default)]
    pub fixed_in: Vec<String>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workaround: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamIssue {
    pub url: String,
    pub title: String,
    pub state: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeFacts {
    #[serde(default)]
    pub profile_complete: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub execs: Vec<String>,
    #[serde(default)]
    pub writes: Vec<String>,
    #[serde(default)]
    pub ingress: Vec<String>,
    #[serde(default)]
    pub egress: Vec<String>,
    #[serde(default)]
    pub loaded_packages: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadFacts {
    pub kind: String,
    #[serde(default)]
    pub replicas: u32,
    #[serde(default)]
    pub stateful: bool,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub host_access: bool,
}

#[cfg(test)]
mod tests {
    use kube::CustomResourceExt;
    use kube::api::ObjectList;
    use serde_json::json;

    use super::*;

    #[test]
    fn a_rejected_option_returns_with_new_findings_unless_all_of_it_was_rejected() {
        let (old, new) = (narrowed("patch:1.0.0", "0a1b2c3d"), narrowed("patch:1.0.0", "4e5f6a7b"));
        assert_eq!((old.as_str(), whole(&old), whole("bump:1.1.0")), ("patch:1.0.0#0a1b2c3d", "patch:1.0.0", "bump:1.1.0"));
        let once = vec![old.clone()];
        assert!(rejected(&old, &once) && !rejected(&new, &once));
        let always = vec!["patch:1.0.0".to_string()];
        assert!(rejected(&old, &always) && rejected(&new, &always) && !rejected("patch:1.1.0", &always));
    }

    #[test]
    fn a_key_scope_of_another_version_does_not_make_the_stored_research_unreadable() {
        let key = |scope: &str| json!({"file": "apps/web.yaml", "key": "spec.values.persistence", "scope": scope});
        let stored = json!({
            "apiVersion": "remediation.gucio1200.github.io/v1alpha1",
            "kind": "Research",
            "metadata": {"name": "web"},
            "spec": {"remediation": "web", "target": {"type": "Image"}, "seed": "a"},
            "status": {"phase": "Completed", "options": [{"id": "harden", "action": "Hardening", "allowedKeys": [key("Persistence"), key("PodField")]}]}
        });
        let list: ObjectList<Research> = serde_json::from_value(json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": [stored]})).unwrap();
        let options = list.items[0].status.clone().unwrap_or_default().options;
        let scopes: Vec<KeyScope> = options[0].allowed_keys.iter().map(|allowed| allowed.scope).collect();
        assert_eq!(scopes, [KeyScope::Unknown, KeyScope::PodField]);
        let schema = serde_json::to_string(&Research::crd()).unwrap();
        assert!(schema.contains("PodSecurityContext") && !schema.contains("Unknown"), "{schema}");
    }
}
