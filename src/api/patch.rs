use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ImageTarget, ScanSummary};
use super::packages::PackageUpdates;

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Patch",
    plural = "patches",
    namespaced,
    shortname = "rpatch",
    category = "remediator",
    status = "PatchStatus",
    printcolumn = r#"{"name":"Remediation","type":"string","jsonPath":".spec.remediation"}"#,
    printcolumn = r#"{"name":"Target","type":"string","jsonPath":".spec.target"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Waiting for","type":"string","jsonPath":".status.waitingFor"}"#,
    printcolumn = r#"{"name":"Job","type":"string","priority":1,"jsonPath":".status.job"}"#,
    printcolumn = r#"{"name":"Message","type":"string","priority":1,"jsonPath":".status.message"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct PatchSpec {
    pub remediation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub option: String,
    pub base: ImageTarget,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<ImageTarget>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum PatchPhase {
    #[default]
    Pending,
    Building,
    Publishing,
    Scanning,
    Succeeded,
    NothingToPatch,
    Unsupported,
    Failed,
}

impl PatchPhase {
    pub fn finished(self) -> bool {
        !matches!(self, PatchPhase::Pending | PatchPhase::Building | PatchPhase::Publishing | PatchPhase::Scanning)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum PatchWait {
    Build,
    PullRequest,
    Retry,
    Settings,
}

impl PatchWait {
    pub fn needs_help(self) -> bool {
        self == PatchWait::Settings
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PatchStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub phase: PatchPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<PatchWait>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patched: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_before: Option<ScanSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<PackageUpdates>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<String>,
}
