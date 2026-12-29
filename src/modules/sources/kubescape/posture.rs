use std::collections::BTreeMap;

use kube::api::DynamicObject;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::SOURCE;
use super::container::{names_containers, with_container};
use super::labels::workload_of;
use super::level::Level;
use super::storage::{reference, spec};
use crate::api::{FailedControl, Finding, FindingType, FixPath, ObjectRef, Severities, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::sources::Observed;
use crate::tools::workload::{self, Builtin};

pub const COMPLETE_SCAN: usize = 10;
pub const SCAN_KIND: &str = "WorkloadConfigurationScan";
const RESOURCE_CONTROLS: [&str; 7] = ["C-0004", "C-0009", "C-0050", "C-0268", "C-0269", "C-0270", "C-0271"];

pub async fn posture(cluster: &Cluster, objects: &[DynamicObject], minimum: Level, seccomp_default: bool) -> Vec<Observed> {
    let mut observed = Vec::new();
    for scan in objects.iter().filter_map(|object| scan_of(object, minimum)).filter_map(|scan| node_defaults(scan, seccomp_default)) {
        let live = if names_containers(&scan.controls) { workload::readable(&cluster.client, &scan.workload).await } else { None };
        observed.push(posture_finding(scan, live.as_ref()));
    }
    observed
}

pub struct Scan {
    workload: WorkloadRef,
    pub controls: Vec<FailedControl>,
    reference: ObjectRef,
}

pub fn scan_of(object: &DynamicObject, minimum: Level) -> Option<Scan> {
    let workload = workload_of(object.metadata.labels.as_ref()?)?;
    Builtin::named(&workload.kind)?;
    let spec = spec::<ScanSpec>(object)?;
    if spec.controls.len() < COMPLETE_SCAN {
        return None;
    }
    let controls: Vec<FailedControl> = spec.controls.into_iter().filter_map(|(key, control)| failed_control(key, control, minimum)).collect();
    (!controls.is_empty()).then(|| Scan { workload, controls, reference: reference(object, SCAN_KIND) })
}

fn failed_control(key: String, control: ScannedControl, minimum: Level) -> Option<FailedControl> {
    if !control.status.failed() {
        return None;
    }
    let level = Level::parse(&control.severity.severity).or_else(|| Level::from_score(control.severity.score_factor))?;
    if level < minimum {
        return None;
    }
    let id = if control.id.is_empty() { key } else { control.id };
    let fixes = fixes(&control.rules);
    if resource_control(&id, &fixes) {
        return None;
    }
    Some(FailedControl { id, name: control.name, severity: level.name().into(), container: None, fixes })
}

fn fixes(rules: &[ScannedRule]) -> Vec<FixPath> {
    let mut fixes: Vec<FixPath> = rules.iter().filter(|rule| rule.status.failed()).flat_map(|rule| &rule.paths).filter_map(fix).collect();
    fixes.sort_by(|left, right| (&left.path, &left.value).cmp(&(&right.path, &right.value)));
    fixes.dedup();
    fixes
}

fn fix(path: &RulePath) -> Option<FixPath> {
    if !path.fix_path.is_empty() {
        return Some(FixPath { path: path.fix_path.clone(), value: path.fix_path_value.clone() });
    }
    (!path.failed_path.is_empty()).then(|| FixPath { path: path.failed_path.clone(), value: String::new() })
}

fn resource_control(id: &str, fixes: &[FixPath]) -> bool {
    RESOURCE_CONTROLS.contains(&id)
        || (!fixes.is_empty() && fixes.iter().all(|fix| fix.path.contains(".resources.limits") || fix.path.contains(".resources.requests")))
}

pub fn node_defaults(mut scan: Scan, seccomp_default: bool) -> Option<Scan> {
    if seccomp_default {
        scan.controls.retain(|control| !seccomp_control(&control.fixes));
    }
    (!scan.controls.is_empty()).then_some(scan)
}

fn seccomp_control(fixes: &[FixPath]) -> bool {
    !fixes.is_empty() && fixes.iter().all(|fix| fix.path.contains(".seccompProfile"))
}

pub fn posture_finding(scan: Scan, live: Option<&Value>) -> Observed {
    let target = Target::workload(scan.workload.clone());
    let name = format!("kubescape-posture-{}", target.slug());
    Observed {
        target,
        finding: Finding {
            name,
            source: SOURCE.into(),
            kind: FindingType::Posture,
            image: None,
            workloads: vec![scan.workload],
            severities: Severities::default(),
            controls: scan.controls.into_iter().map(|control| with_container(control, live)).collect(),
            source_refs: vec![scan.reference],
        },
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScanSpec {
    #[serde(deserialize_with = "nullable")]
    controls: BTreeMap<String, ScannedControl>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScannedControl {
    #[serde(rename = "controlID")]
    id: String,
    name: String,
    severity: ControlSeverity,
    status: ScanStatus,
    #[serde(deserialize_with = "nullable")]
    rules: Vec<ScannedRule>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ControlSeverity {
    severity: String,
    score_factor: f64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScannedRule {
    status: ScanStatus,
    #[serde(deserialize_with = "nullable")]
    paths: Vec<RulePath>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RulePath {
    failed_path: String,
    fix_path: String,
    fix_path_value: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScanStatus {
    status: String,
}

impl ScanStatus {
    fn failed(&self) -> bool {
        self.status.eq_ignore_ascii_case("failed")
    }
}

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
