use std::collections::BTreeMap;

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::common::SecretKeyRef;

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "RemediationPolicy",
    namespaced,
    shortname = "rpol",
    category = "remediator",
    status = "RemediationPolicyStatus",
    printcolumn = r#"{"name":"Ready","type":"boolean","jsonPath":".status.ready"}"#,
    printcolumn = r#"{"name":"DryRun","type":"boolean","jsonPath":".spec.dryRun"}"#,
    printcolumn = r#"{"name":"Targets","type":"integer","jsonPath":".status.remediations"}"#,
    printcolumn = r#"{"name":"PRs","type":"integer","jsonPath":".status.openPullRequests"}"#,
    printcolumn = r#"{"name":"Waiting","type":"integer","jsonPath":".status.waiting"}"#,
    printcolumn = r#"{"name":"Failed","type":"integer","jsonPath":".status.failed"}"#,
    printcolumn = r#"{"name":"Message","type":"string","jsonPath":".status.message"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct RemediationPolicySpec {
    #[serde(default = "yes")]
    pub dry_run: bool,
    pub repository: RepositorySpec,
    #[serde(default)]
    pub platform: Platform,
    #[serde(default)]
    pub sources: SourcesSpec,
    #[serde(default)]
    pub scanner: ScannerSpec,
    #[serde(default)]
    pub actions: ActionsSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patching: Option<PatchingSpec>,
    #[serde(default)]
    pub analysts: Vec<AnalystSpec>,
    #[serde(default)]
    pub routing: RoutingSpec,
    #[serde(default)]
    pub limits: LimitsSpec,
    #[serde(default)]
    pub trial: TrialSettings,
    #[serde(default)]
    pub pull_requests: PullRequestsSpec,
    #[serde(default)]
    pub notifications: Vec<NotificationSpec>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySpec {
    #[serde(default)]
    pub provider: RepositoryProvider,
    pub owner: String,
    pub name: String,
    #[serde(default = "main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default = "branch_prefix")]
    pub branch_prefix: String,
    #[serde(default)]
    pub credentials_secret: String,
}

fn main_branch() -> String {
    "main".into()
}

fn branch_prefix() -> String {
    "remediation/".into()
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RepositoryProvider {
    #[default]
    GitHub,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Platform {
    #[default]
    Auto,
    Flux,
    ArgoCD,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SourcesSpec {
    #[serde(default)]
    pub kubescape: KubescapeSourceSpec,
    #[serde(default)]
    pub values_audit: ValuesAuditSourceSpec,
    #[serde(default)]
    pub exclude_namespaces: Vec<String>,
    #[serde(default)]
    pub seccomp_default: bool,
}

impl SourcesSpec {
    pub fn fingerprint(&self) -> String {
        fingerprint(self)
    }
}

fn fingerprint(settings: &impl Serialize) -> String {
    let encoded = serde_json::to_vec(settings).unwrap_or_default();
    hex::encode(&Sha256::digest(encoded)[..8])
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum ScannerType {
    #[default]
    Grype,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScannerSpec {
    #[serde(rename = "type", default)]
    pub kind: ScannerType,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValuesAuditSourceSpec {
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Default for ValuesAuditSourceSpec {
    fn default() -> Self {
        ValuesAuditSourceSpec { enabled: true }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KubescapeSourceSpec {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "yes")]
    pub vulnerabilities: bool,
    #[serde(default = "yes")]
    pub posture: bool,
    #[serde(default = "medium")]
    pub posture_minimum_severity: String,
}

fn medium() -> String {
    "Medium".into()
}

impl Default for KubescapeSourceSpec {
    fn default() -> Self {
        KubescapeSourceSpec { enabled: true, vulnerabilities: true, posture: true, posture_minimum_severity: medium() }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Mode {
    Disabled,
    DryRun,
    #[default]
    Propose,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActionsSpec {
    #[serde(default)]
    pub image_bump: Mode,
    #[serde(default)]
    pub image_patch: Mode,
    #[serde(default)]
    pub chart_bump: Mode,
    #[serde(default)]
    pub values_image_override: Mode,
    #[serde(default)]
    pub hardening: Mode,
    #[serde(default)]
    pub exception: Mode,
    #[serde(default)]
    pub apply_exceptions: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum PatcherType {
    #[default]
    CopaJob,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum RegistryAuthType {
    #[default]
    None,
    DockerConfigSecret,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryAuthSpec {
    #[serde(rename = "type", default)]
    pub kind: RegistryAuthType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SigningSpec {
    pub secret: String,
    #[serde(default)]
    pub transparency_log: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PatchResources {
    #[serde(default = "patch_cpu")]
    pub cpu: String,
    #[serde(default = "patch_memory")]
    pub memory: String,
    #[serde(default = "patch_storage")]
    pub storage: String,
}

fn patch_cpu() -> String {
    "2".into()
}

fn patch_memory() -> String {
    "4Gi".into()
}

fn patch_storage() -> String {
    "20Gi".into()
}

impl Default for PatchResources {
    fn default() -> Self {
        PatchResources { cpu: patch_cpu(), memory: patch_memory(), storage: patch_storage() }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PatchingSpec {
    #[serde(rename = "type", default)]
    pub kind: PatcherType,
    pub registry_prefix: String,
    #[serde(default = "linux_amd64")]
    pub platform: String,
    #[serde(default)]
    pub registry_auth: RegistryAuthSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningSpec>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_repository: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_workflow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub buildkit_config: String,
    #[serde(default)]
    pub resources: PatchResources,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_selector: BTreeMap<String, String>,
    #[serde(default = "single")]
    pub max_concurrent: u32,
    #[serde(default = "job_ttl")]
    pub ttl_seconds_after_finished: u32,
}

fn linux_amd64() -> String {
    "linux/amd64".into()
}

fn job_ttl() -> u32 {
    86400
}

impl Default for PatchingSpec {
    fn default() -> Self {
        PatchingSpec {
            kind: PatcherType::default(),
            registry_prefix: String::new(),
            platform: linux_amd64(),
            registry_auth: RegistryAuthSpec::default(),
            signing: None,
            package_repository: String::new(),
            package_workflow: String::new(),
            buildkit_config: String::new(),
            resources: PatchResources::default(),
            node_selector: BTreeMap::new(),
            max_concurrent: single(),
            ttl_seconds_after_finished: job_ttl(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum AnalystType {
    #[default]
    OpenAI,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnalystSpec {
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: AnalystType,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretKeyRef>,
    #[serde(default = "analyst_timeout")]
    pub timeout_seconds: u32,
}

fn analyst_timeout() -> u32 {
    300
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoutingSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_analyst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_analyst: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LimitsSpec {
    #[serde(default = "max_open")]
    pub max_open_pull_requests: u32,
    #[serde(default = "interval")]
    pub evaluation_interval_hours: u32,
    #[serde(default = "scan_timeout")]
    pub scan_timeout_seconds: u32,
    #[serde(default = "verification")]
    pub verification_minutes: u32,
    #[serde(default = "soak")]
    pub verification_soak_minutes: u32,
    #[serde(default = "watch_days")]
    pub verification_watch_days: u32,
    #[serde(default = "exception_days")]
    pub exception_max_days: u32,
    #[serde(default = "patch_timeout")]
    pub patch_timeout_minutes: u32,
}

fn max_open() -> u32 {
    5
}

fn interval() -> u32 {
    24
}

fn scan_timeout() -> u32 {
    900
}

fn verification() -> u32 {
    30
}

fn soak() -> u32 {
    10
}

fn watch_days() -> u32 {
    7
}

fn exception_days() -> u32 {
    30
}

fn patch_timeout() -> u32 {
    60
}

impl Default for LimitsSpec {
    fn default() -> Self {
        LimitsSpec {
            max_open_pull_requests: max_open(),
            evaluation_interval_hours: interval(),
            scan_timeout_seconds: scan_timeout(),
            verification_minutes: verification(),
            verification_soak_minutes: soak(),
            verification_watch_days: watch_days(),
            exception_max_days: exception_days(),
            patch_timeout_minutes: patch_timeout(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrialSettings {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "trial_timeout")]
    pub timeout_seconds: u32,
    #[serde(default = "ready_hold")]
    pub ready_seconds: u32,
    #[serde(default = "single")]
    pub max_concurrent: u32,
    #[serde(default = "copy_limit")]
    pub copy_limit_gi: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub storage_class_copy_limits_gi: BTreeMap<String, u32>,
}

fn trial_timeout() -> u32 {
    300
}

fn ready_hold() -> u32 {
    30
}

fn single() -> u32 {
    1
}

pub fn copy_limit() -> u32 {
    10
}

impl Default for TrialSettings {
    fn default() -> Self {
        TrialSettings {
            enabled: yes(),
            timeout_seconds: trial_timeout(),
            ready_seconds: ready_hold(),
            max_concurrent: single(),
            copy_limit_gi: copy_limit(),
            storage_class_copy_limits_gi: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PullRequestsSpec {
    #[serde(default = "yes")]
    pub packages: bool,
    #[serde(default)]
    pub vulnerabilities: bool,
}

impl Default for PullRequestsSpec {
    fn default() -> Self {
        PullRequestsSpec { packages: yes(), vulnerabilities: false }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum NotificationType {
    #[default]
    Discord,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSpec {
    #[serde(rename = "type", default)]
    pub kind: NotificationType,
    pub secret: SecretKeyRef,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemediationPolicyStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub remediations: u32,
    #[serde(default)]
    pub open_pull_requests: u32,
    #[serde(default)]
    pub waiting: u32,
    #[serde(default)]
    pub verified: u32,
    #[serde(default)]
    pub failed: u32,
    #[serde(default)]
    pub phases: BTreeMap<String, u32>,
    #[serde(default)]
    pub reasons: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl RemediationPolicySpec {
    pub fn fingerprint(&self) -> String {
        if self.scanner.kind == ScannerType::Grype { self.sources.fingerprint() } else { fingerprint(&(&self.sources, &self.scanner)) }
    }

    pub fn patched_prefix(&self) -> Option<&str> {
        self.patching.as_ref().map(|patching| patching.registry_prefix.as_str()).filter(|prefix| !prefix.is_empty())
    }

    pub fn mode(&self, action: super::common::ActionKind) -> Mode {
        use super::common::ActionKind::*;
        let mode = match action {
            ImageBump => self.actions.image_bump,
            ImagePatch if self.patching.is_none() => Mode::Disabled,
            ImagePatch => self.actions.image_patch,
            ChartBump => self.actions.chart_bump,
            ValuesImageOverride => self.actions.values_image_override,
            Hardening => self.actions.hardening,
            Exception if !self.actions.apply_exceptions && self.actions.exception == Mode::Propose => Mode::DryRun,
            Exception => self.actions.exception,
            Wait | NoAction => Mode::Propose,
        };
        match mode {
            Mode::Propose if self.dry_run => Mode::DryRun,
            other => other,
        }
    }

    pub fn analyst(&self, deep: bool) -> Option<&AnalystSpec> {
        let wanted = if deep { self.routing.deep_analyst.as_ref().or(self.routing.default_analyst.as_ref()) } else { self.routing.default_analyst.as_ref() };
        match wanted {
            Some(name) => self.analysts.iter().find(|analyst| &analyst.name == name),
            None => self.analysts.first(),
        }
    }

    pub fn fallback_analyst(&self, used: &str) -> Option<&AnalystSpec> {
        self.routing
            .default_analyst
            .as_ref()
            .and_then(|name| self.analysts.iter().find(|analyst| &analyst.name == name))
            .filter(|analyst| analyst.name != used)
            .or_else(|| self.analysts.iter().find(|analyst| analyst.name != used))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ActionKind;

    #[test]
    fn the_repository_provider_is_one_of_a_list_with_a_default() {
        let read = |provider: Option<&str>| {
            let mut repository = serde_json::json!({"owner": "example", "name": "gitops"});
            repository.as_object_mut().unwrap().extend(provider.map(|name| ("provider".to_string(), name.into())));
            serde_json::from_value::<RepositorySpec>(repository).map(|spec| spec.provider).map_err(|error| error.to_string())
        };
        assert_eq!(read(None), Ok(RepositoryProvider::GitHub));
        assert_eq!(read(Some("github")), Ok(RepositoryProvider::GitHub));
        assert!(read(Some("elsewhere")).unwrap_err().starts_with("unknown variant `elsewhere`, expected "));
        assert_eq!(serde_json::to_value(RepositoryProvider::GitHub).unwrap(), "github");
    }

    #[test]
    fn exceptions_need_an_explicit_opt_in() {
        let mut spec = RemediationPolicySpec { dry_run: false, ..RemediationPolicySpec::default() };
        assert_eq!(spec.mode(ActionKind::Exception), Mode::DryRun);
        assert_eq!(spec.mode(ActionKind::Hardening), Mode::Propose);
        spec.actions.apply_exceptions = true;
        assert_eq!(spec.mode(ActionKind::Exception), Mode::Propose);
        spec.actions.exception = Mode::Disabled;
        assert_eq!(spec.mode(ActionKind::Exception), Mode::Disabled);
        spec.actions.exception = Mode::Propose;
        spec.dry_run = true;
        assert_eq!(spec.mode(ActionKind::Exception), Mode::DryRun);
        let parsed: ActionsSpec = serde_json::from_value(serde_json::json!({"exception": "Propose"})).unwrap();
        assert!(!parsed.apply_exceptions);
    }

    #[test]
    fn the_fallback_is_another_analyst_and_the_default_one_comes_first() {
        let analyst = |name: &str| AnalystSpec { name: name.into(), ..AnalystSpec::default() };
        let fallback = |spec: &RemediationPolicySpec, used: &str| spec.fallback_analyst(used).map(|analyst| analyst.name.clone());
        let mut spec = RemediationPolicySpec { analysts: vec![analyst("fast"), analyst("deep"), analyst("spare")], ..RemediationPolicySpec::default() };
        assert_eq!(["fast", "deep", "spare"].map(|used| fallback(&spec, used)), ["deep", "fast", "fast"].map(|name| Some(name.to_string())));
        spec.routing.default_analyst = Some("spare".into());
        assert_eq!(["fast", "deep", "spare"].map(|used| fallback(&spec, used)), ["spare", "spare", "fast"].map(|name| Some(name.to_string())));
        spec.analysts.truncate(1);
        assert_eq!(fallback(&spec, "fast"), None);
    }

    #[test]
    fn trials_are_on_by_default_one_at_a_time() {
        let parsed: TrialSettings = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(parsed, TrialSettings { enabled: true, timeout_seconds: 300, ready_seconds: 30, max_concurrent: 1, copy_limit_gi: 10, storage_class_copy_limits_gi: BTreeMap::new() });
        assert_eq!(parsed, TrialSettings::default());
        let spec: RemediationPolicySpec = serde_json::from_value(serde_json::json!({"repository": {"owner": "example", "name": "gitops"}, "trial": {"enabled": false, "maxConcurrent": 2}})).unwrap();
        assert_eq!((spec.trial.enabled, spec.trial.max_concurrent, spec.trial.timeout_seconds), (false, 2, 300));
    }

    #[test]
    fn pull_requests_name_packages_but_no_vulnerabilities_by_default() {
        let read = |settings: serde_json::Value| serde_json::from_value::<PullRequestsSpec>(settings).unwrap();
        let both = |packages: bool, vulnerabilities: bool| PullRequestsSpec { packages, vulnerabilities };
        assert_eq!(read(serde_json::json!({})), both(true, false));
        assert_eq!(read(serde_json::json!({"packages": false, "vulnerabilities": true})), both(false, true));
        let spec: RemediationPolicySpec = serde_json::from_value(serde_json::json!({"repository": {"owner": "example", "name": "gitops"}})).unwrap();
        assert_eq!((&spec.pull_requests, RemediationPolicySpec::default().pull_requests), (&both(true, false), both(true, false)));
    }

    #[test]
    fn the_choice_of_a_scanner_kept_every_fingerprint() {
        let mut spec: RemediationPolicySpec = serde_json::from_value(serde_json::json!({"repository": {"owner": "example", "name": "gitops"}})).unwrap();
        assert_eq!(spec.scanner, ScannerSpec { kind: ScannerType::Grype });
        assert_eq!(spec.fingerprint(), "e6a1a53c627a7a52");
        spec.scanner = serde_json::from_value(serde_json::json!({"type": "Grype"})).unwrap();
        assert_eq!(spec.fingerprint(), "e6a1a53c627a7a52");
        spec.sources = serde_json::from_value(serde_json::json!({"kubescape": {"posture": false}, "excludeNamespaces": ["shop"], "seccompDefault": true})).unwrap();
        assert_eq!(spec.fingerprint(), "7def88d4426c64ec");
    }
}
