use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct ImageTarget {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadRef {
    pub api_version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

pub(super) fn zero(count: &u32) -> bool {
    *count == 0
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PageKind {
    #[default]
    Port,
    Probe,
    Web,
}

impl PageKind {
    fn unknown(&self) -> bool {
        *self == PageKind::Port
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    #[serde(default, skip_serializing_if = "PageKind::unknown")]
    pub kind: PageKind,
    pub port: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRef {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_version: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetType {
    #[default]
    Image,
    Workload,
    Release,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    #[serde(rename = "type")]
    pub kind: TargetType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ObjectRef>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Severities {
    #[serde(default)]
    pub critical: u32,
    #[serde(default)]
    pub high: u32,
    #[serde(default)]
    pub medium: u32,
    #[serde(default)]
    pub low: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relevant_critical: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relevant_high: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    #[serde(default)]
    pub serious: u32,
    #[serde(default)]
    pub fixable: u32,
    #[serde(default)]
    pub os_fixable: u32,
    #[serde(default)]
    pub kev: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionKind {
    ImageBump,
    ImagePatch,
    ChartBump,
    ValuesImageOverride,
    Hardening,
    Exception,
    Wait,
    #[default]
    NoAction,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    #[default]
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum StepPhase {
    #[default]
    Pending,
    Running,
    Completed,
    Failed,
}

impl Target {
    pub fn image(name: &str) -> Target {
        Target { kind: TargetType::Image, image: Some(ImageTarget { name: name.into(), tag: None, digest: None }), workload: None, release: None }
    }

    pub fn workload(workload: WorkloadRef) -> Target {
        Target { kind: TargetType::Workload, image: None, workload: Some(WorkloadRef { container: None, ..workload }), release: None }
    }

    pub fn release(release: ObjectRef) -> Target {
        Target { kind: TargetType::Release, image: None, workload: None, release: Some(release) }
    }

    pub fn slug(&self) -> String {
        match (&self.image, &self.workload, &self.release) {
            (Some(image), _, _) => slug(image.name.rsplit('/').next().unwrap_or(&image.name), &image.name),
            (None, Some(workload), _) => slug(
                &format!("{}-{}", workload.namespace, workload.name),
                &format!("{}/{}/{}/{}", workload.api_version, workload.kind, workload.namespace, workload.name),
            ),
            (None, None, Some(release)) => {
                let namespace = release.namespace.as_deref().unwrap_or_default();
                slug(&format!("{namespace}-{}-release", release.name), &format!("{}/{}/{namespace}/{}", release.api_version, release.kind, release.name))
            }
            (None, None, None) => slug("target", ""),
        }
    }
}

impl std::fmt::Display for ImageTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.name)?;
        if let Some(tag) = &self.tag {
            write!(formatter, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(formatter, "@{digest}")?;
        }
        Ok(())
    }
}

impl std::fmt::Display for WorkloadRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}/{}", self.kind, self.namespace, self.name)?;
        if let Some(container) = &self.container {
            write!(formatter, " ({container})")?;
        }
        Ok(())
    }
}

impl std::fmt::Display for ObjectRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.namespace {
            Some(namespace) => write!(formatter, "{} {namespace}/{}", self.kind, self.name),
            None => write!(formatter, "{} {}", self.kind, self.name),
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.image, &self.workload, &self.release) {
            (Some(image), _, _) => write!(formatter, "{image}"),
            (None, Some(workload), _) => write!(formatter, "{workload}"),
            (None, None, Some(release)) => write!(formatter, "{release}"),
            (None, None, None) => formatter.write_str("unknown target"),
        }
    }
}

pub fn slug(base: &str, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut clean = String::new();
    for character in base.to_ascii_lowercase().chars() {
        let character = if character.is_ascii_alphanumeric() { character } else { '-' };
        if !(character == '-' && (clean.is_empty() || clean.ends_with('-'))) {
            clean.push(character);
        }
    }
    let clean: String = clean.trim_end_matches('-').chars().take(40).collect();
    let clean = clean.trim_end_matches('-');
    let hash = hex::encode(&Sha256::digest(key.as_bytes())[..5]);
    if clean.is_empty() { format!("x-{hash}") } else { format!("{clean}-{hash}") }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct ValueChange {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    pub key: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Replacement {
    pub file: String,
    pub find: String,
    pub replace: String,
    #[serde(default = "one")]
    pub count: u32,
}

fn one() -> u32 {
    1
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GateCheck {
    pub name: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Transition {
    pub at: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SecretKeyRef {
    pub name: String,
    pub key: String,
}
