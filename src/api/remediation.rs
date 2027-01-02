use std::collections::{BTreeMap, BTreeSet};

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ActionKind, Risk, Target, Transition};
use super::finding::Finding;

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Remediation",
    namespaced,
    shortname = "rem",
    category = "remediator",
    status = "RemediationStatus",
    printcolumn = r#"{"name":"Target","type":"string","jsonPath":".spec.target.*.name"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.reason"}"#,
    printcolumn = r#"{"name":"Action","type":"string","jsonPath":".status.decision.action"}"#,
    printcolumn = r#"{"name":"PR","type":"integer","jsonPath":".status.pullRequest"}"#,
    printcolumn = r#"{"name":"Critical","type":"integer","priority":1,"jsonPath":".status.serious.critical"}"#,
    printcolumn = r#"{"name":"High","type":"integer","priority":1,"jsonPath":".status.serious.high"}"#,
    printcolumn = r#"{"name":"Risk","type":"string","priority":1,"jsonPath":".status.decision.risk"}"#,
    printcolumn = r#"{"name":"Next","type":"string","priority":1,"jsonPath":".status.nextEvaluation"}"#,
    printcolumn = r#"{"name":"Problem","type":"string","priority":1,"jsonPath":".status.problem"}"#,
    printcolumn = r#"{"name":"Message","type":"string","priority":1,"jsonPath":".status.message"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct RemediationSpec {
    pub target: Target,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<Finding>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspend: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Deciding,
    Trying,
    PullRequest,
    Checking,
    Done,
    Waiting,
    Failed,
}

impl Phase {
    pub fn active(self) -> bool {
        matches!(self, Phase::Trying | Phase::PullRequest | Phase::Checking)
    }

    pub fn settled(self) -> bool {
        matches!(self, Phase::Done | Phase::Waiting | Phase::Failed)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Reason {
    #[default]
    Starting,
    Researching,
    Analyzing,
    Patching,
    Testing,
    Open,
    Verifying,
    Reverting,
    Clean,
    Verified,
    Excepted,
    NoFix,
    Deferred,
    NoAnalyst,
    Disabled,
    DryRun,
    NotInRepository,
    Blocked,
    TrialFailed,
    Inconclusive,
    Repeated,
    Withdrawn,
    Rejected,
    Unverified,
    ResearchFailed,
    AnalysisFailed,
    ProposalFailed,
    Reverted,
    RevertFailed,
}

impl Reason {
    pub fn phase(self) -> Phase {
        match self {
            Reason::Starting | Reason::Researching | Reason::Analyzing => Phase::Deciding,
            Reason::Patching | Reason::Testing => Phase::Trying,
            Reason::Open => Phase::PullRequest,
            Reason::Verifying | Reason::Reverting => Phase::Checking,
            Reason::Clean | Reason::Verified | Reason::Excepted => Phase::Done,
            Reason::NoFix
            | Reason::Deferred
            | Reason::NoAnalyst
            | Reason::Disabled
            | Reason::DryRun
            | Reason::NotInRepository
            | Reason::Blocked
            | Reason::TrialFailed
            | Reason::Inconclusive
            | Reason::Repeated
            | Reason::Withdrawn
            | Reason::Rejected
            | Reason::Unverified => Phase::Waiting,
            Reason::ResearchFailed | Reason::AnalysisFailed | Reason::ProposalFailed | Reason::Reverted | Reason::RevertFailed => Phase::Failed,
        }
    }

    pub fn routine(self) -> bool {
        matches!(self, Reason::Researching | Reason::Analyzing | Reason::Patching | Reason::Testing)
    }

    pub fn retried(self) -> bool {
        matches!(self, Reason::ResearchFailed | Reason::AnalysisFailed | Reason::ProposalFailed | Reason::RevertFailed)
    }

    pub fn outlasts_the_target(self) -> bool {
        self.phase() == Phase::Done || self == Reason::RevertFailed
    }

    pub fn warns(self) -> bool {
        self.phase() == Phase::Failed || matches!(self, Reason::Reverting | Reason::Rejected | Reason::Unverified)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DecisionSummary {
    pub action: ActionKind,
    pub option: String,
    pub risk: Risk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RejectedChange {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    pub key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Rejection {
    pub pull_request: u64,
    #[serde(default)]
    pub changes: Vec<RejectedChange>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Serious {
    #[serde(default)]
    pub critical: u32,
    #[serde(default)]
    pub high: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Known {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub images: BTreeMap<String, Serious>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    #[schemars(with = "Vec<String>")]
    pub workloads: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    #[schemars(with = "Vec<String>")]
    pub controls: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemediationStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<Phase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<Known>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub research: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revert_pull_request: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refreshing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_decision: Option<DecisionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serious: Option<Serious>,
    #[serde(default)]
    pub rejected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejections: Vec<Rejection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_evaluation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unobserved_since: Option<String>,
    #[serde(default)]
    pub history: Vec<Transition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl RemediationStatus {
    pub fn state(&self) -> Reason {
        self.reason.unwrap_or_default()
    }

    pub fn standing(&self) -> Reason {
        if self.refreshing { Reason::Open } else { self.state() }
    }

    pub fn has_open_pull_request(&self) -> bool {
        match self.state() {
            Reason::Open => true,
            Reason::Reverting => self.revert_pull_request.is_some(),
            _ => self.refreshing,
        }
    }
}
