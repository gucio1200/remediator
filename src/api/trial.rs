use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::common::{Page, WorkloadRef};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Trial",
    namespaced,
    shortname = "rtrial",
    category = "remediator",
    status = "TrialStatus",
    printcolumn = r#"{"name":"Candidate","type":"string","jsonPath":".spec.candidate"}"#,
    printcolumn = r#"{"name":"Workload","type":"string","jsonPath":".spec.workload.name"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.reason"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct TrialSpec {
    pub remediation: String,
    pub proposal: String,
    pub candidate: String,
    pub workload: WorkloadRef,
    #[schemars(schema_with = "pod_spec")]
    pub control_pod: Value,
    #[schemars(schema_with = "pod_spec")]
    pub candidate_pod: Value,
    pub timeout_seconds: u32,
    pub ready_seconds: u32,
    #[serde(default)]
    pub copy_volumes: bool,
    #[serde(default = "super::policy::copy_limit")]
    pub copy_limit_gi: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub storage_class_copy_limits_gi: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prove_root: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compare_starts: bool,
}

fn pod_spec(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "object", "x-kubernetes-preserve-unknown-fields": true})
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TrialPhase {
    #[default]
    Pending,
    Running,
    Passed,
    Failed,
    Untested,
    Inconclusive,
}

impl TrialPhase {
    pub fn settled(self) -> bool {
        matches!(self, TrialPhase::Passed | TrialPhase::Failed | TrialPhase::Untested | TrialPhase::Inconclusive)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum PodOutcome {
    #[default]
    Waiting,
    Healthy,
    Running,
    Completed,
    Crashed,
    NotReady,
    Unscheduled,
    Blocked,
    Missing,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialPort {
    pub container: String,
    pub service: String,
    pub port: i32,
    #[serde(default)]
    pub opened: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbeKind {
    Startup,
    #[default]
    Readiness,
    Liveness,
}

impl Display for ProbeKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            ProbeKind::Startup => "startup",
            ProbeKind::Readiness => "readiness",
            ProbeKind::Liveness => "liveness",
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialProbe {
    pub container: String,
    pub probe: ProbeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialPod {
    pub name: String,
    #[serde(default)]
    pub outcome: PodOutcome,
    #[serde(default)]
    pub scheduled: bool,
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_to_ready: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<TrialPort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<TrialProbe>,
    #[serde(default)]
    pub restarts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub permission_errors: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excerpts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub looks: Vec<TrialLook>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialLook {
    pub container: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<Page>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writes: Option<TrialWrites>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialWrites {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub followed: Vec<String>,
    #[serde(default)]
    pub complete: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct WritableDirectory {
    pub container: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum VolumeData {
    Copy,
    ReadOnly,
    #[default]
    Empty,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialVolume {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    #[serde(default)]
    pub data: VolumeData,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UntestedChange {
    pub container: String,
    pub settings: Vec<String>,
    pub volumes: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub phase: TrialPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<TrialPod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<TrialPod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<TrialVolume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untested: Option<Vec<UntestedChange>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_only: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<WritableDirectory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub looked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use kube::CustomResourceExt;
    use serde_json::json;

    use super::*;

    #[test]
    fn a_trial_stored_without_a_copy_limit_gets_the_one_of_the_policy() {
        let workload = json!({"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "shop", "name": "web"});
        let stored = json!({
            "remediation": "web", "proposal": "web", "candidate": "strict", "workload": workload, "controlPod": {}, "candidatePod": {},
            "timeoutSeconds": 300, "readySeconds": 30, "copyVolumes": true, "cephfsCloneLimitGi": 10
        });
        let spec: TrialSpec = serde_json::from_value(stored).unwrap();
        assert_eq!((spec.copy_limit_gi, spec.storage_class_copy_limits_gi.len()), (10, 0));
        let crd = serde_json::to_value(Trial::crd()).unwrap();
        assert_eq!(crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["copyLimitGi"]["default"], 10);
    }
}
