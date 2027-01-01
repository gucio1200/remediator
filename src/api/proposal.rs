use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ActionKind, GateCheck, Replacement, ValueChange};
use super::packages::{ClosedFindings, PackageUpdates};
use super::trial::{TrialPhase, UntestedChange, WritableDirectory};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Proposal",
    namespaced,
    shortname = "prop",
    category = "remediator",
    status = "ProposalStatus",
    printcolumn = r#"{"name":"Action","type":"string","jsonPath":".spec.action"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"PR","type":"integer","jsonPath":".status.pullRequest.number"}"#,
    printcolumn = r#"{"name":"Checks","type":"string","jsonPath":".status.pullRequest.checks"}"#,
    printcolumn = r#"{"name":"Candidate","type":"string","priority":1,"jsonPath":".status.candidate"}"#,
    printcolumn = r#"{"name":"Title","type":"string","jsonPath":".spec.title"}"#,
    printcolumn = r#"{"name":"URL","type":"string","priority":1,"jsonPath":".status.pullRequest.url"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct ProposalSpec {
    pub remediation: String,
    pub action: ActionKind,
    pub title: String,
    pub body: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<PackageUpdates>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<ClosedFindings>,
    #[serde(default)]
    pub replacements: Vec<Replacement>,
    #[serde(default)]
    pub changes: Vec<ValueChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revert_of: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Candidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_candidates: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub name: String,
    pub body: String,
    #[serde(default)]
    pub replacements: Vec<Replacement>,
    #[serde(default)]
    pub changes: Vec<ValueChange>,
}

pub const DEFAULT_CANDIDATE: &str = "change";

impl ProposalSpec {
    pub fn candidate_name(&self) -> &str {
        if self.candidate.is_empty() { DEFAULT_CANDIDATE } else { &self.candidate }
    }

    pub fn candidates(&self) -> Vec<Candidate> {
        let top = Candidate {
            name: self.candidate_name().to_string(),
            body: self.body.clone(),
            replacements: self.replacements.clone(),
            changes: self.changes.clone(),
        };
        std::iter::once(top).chain(self.fallbacks.iter().cloned()).collect()
    }

    pub fn with_candidate(&self, candidate: &Candidate) -> ProposalSpec {
        ProposalSpec {
            candidate: candidate.name.clone(),
            body: candidate.body.clone(),
            replacements: candidate.replacements.clone(),
            changes: candidate.changes.clone(),
            fallbacks: Vec::new(),
            ..self.clone()
        }
    }

    pub fn with_added(mut self, added: &[ValueChange]) -> ProposalSpec {
        self.changes.extend_from_slice(added);
        self
    }

    pub fn promoted(&self, name: &str) -> Option<ProposalSpec> {
        let candidates = self.candidates();
        let position = candidates.iter().position(|candidate| candidate.name == name).filter(|position| *position > 0)?;
        let mut failed = self.failed_candidates.clone();
        failed.extend(candidates.iter().take(position).map(|candidate| candidate.name.clone()).filter(|name| !self.failed_candidates.contains(name)));
        let mut rest = candidates.into_iter().skip(position);
        let top = rest.next()?;
        Some(ProposalSpec { fallbacks: rest.collect(), failed_candidates: failed, ..self.with_candidate(&top) })
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum ProposalPhase {
    #[default]
    Pending,
    Outdated,
    Gated,
    Blocked,
    DryRun,
    Trialing,
    TrialFailed,
    Inconclusive,
    Unneeded,
    Repeated,
    Draft,
    Open,
    Merged,
    Closed,
    Failed,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PullRequestRef {
    pub number: u64,
    pub url: String,
    #[serde(default)]
    pub head_sha: String,
    #[serde(default)]
    pub checks: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conflicting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_sha: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProposalStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub phase: ProposalPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub gate: Vec<GateCheck>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked_by_hostnames: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<PullRequestRef>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub earlier_change: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_changes: Vec<ValueChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trials: Vec<TrialResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialResult {
    pub candidate: String,
    pub workload: String,
    pub trial: String,
    pub phase: TrialPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untested: Option<Vec<UntestedChange>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_only: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directories: Option<Vec<WritableDirectory>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> Candidate {
        Candidate { name: name.into(), body: format!("{name} body"), ..Candidate::default() }
    }

    #[test]
    fn promoting_a_fallback_remembers_the_candidates_that_failed() {
        let spec = ProposalSpec { candidate: "strict".into(), body: "strict body".into(), fallbacks: vec![named("keep-startup-caps"), named("minimal")], ..ProposalSpec::default() };
        assert_eq!(spec.candidates().iter().map(|candidate| candidate.name.as_str()).collect::<Vec<_>>(), ["strict", "keep-startup-caps", "minimal"]);
        assert!(spec.promoted("strict").is_none());
        assert!(spec.promoted("unknown").is_none());
        let second = spec.promoted("keep-startup-caps").unwrap();
        assert_eq!((second.candidate.as_str(), second.body.as_str()), ("keep-startup-caps", "keep-startup-caps body"));
        assert_eq!(second.failed_candidates, ["strict"]);
        assert_eq!(second.fallbacks, vec![named("minimal")]);
        let third = second.promoted("minimal").unwrap();
        assert_eq!(third.failed_candidates, ["strict", "keep-startup-caps"]);
        assert!(third.fallbacks.is_empty());
        let skipped = spec.promoted("minimal").unwrap();
        assert_eq!(skipped.failed_candidates, ["strict", "keep-startup-caps"]);
    }
}

