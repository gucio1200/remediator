use std::fmt::{Display, Formatter};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::zero;

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageUpdates {
    pub system: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built: Option<String>,
    pub installed: u32,
    pub updated: u32,
    pub updates: Vec<PackageUpdate>,
    #[serde(default)]
    pub more: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closes: Option<ClosedIds>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageUpdate {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    pub needed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closes: Option<ClosedIds>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClosedIds {
    pub ids: Vec<String>,
    #[serde(default)]
    pub more: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClosedFindings {
    pub before: u32,
    pub after: u32,
    #[serde(default, skip_serializing_if = "zero")]
    pub new: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closes: Option<ClosedIds>,
}

impl Display for PackageUpdate {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let name = &self.name;
        match (&self.before, &self.after) {
            (Some(before), Some(after)) => write!(formatter, "{name} {before} → {after}"),
            (None, Some(after)) => write!(formatter, "{name} {after} (new)"),
            (Some(before), None) => write!(formatter, "{name} {before} (removed)"),
            (None, None) => formatter.write_str(name),
        }
    }
}

impl ClosedIds {
    pub fn first(ids: impl IntoIterator<Item = String>, limit: usize) -> Option<ClosedIds> {
        let mut ids: Vec<String> = ids.into_iter().collect();
        let more = ids.len().saturating_sub(limit) as u32;
        ids.truncate(limit);
        (!ids.is_empty()).then_some(ClosedIds { ids, more })
    }
}
