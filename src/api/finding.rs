use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ImageTarget, ObjectRef, Severities, WorkloadRef};

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub name: String,
    pub source: String,
    #[serde(rename = "type")]
    pub kind: FindingType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<WorkloadRef>,
    #[serde(default)]
    pub severities: Severities,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<FailedControl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<ObjectRef>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
pub enum FindingType {
    #[default]
    Vulnerability,
    Posture,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct FailedControl {
    pub id: String,
    pub name: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default)]
    pub fixes: Vec<FixPath>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct FixPath {
    pub path: String,
    #[serde(default)]
    pub value: String,
}
