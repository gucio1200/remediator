use async_trait::async_trait;

use super::{Collected, Observed, Source};
use crate::api::{ActionKind, FailedControl, Finding, FindingType, FixPath, Mode, ObjectRef, RemediationPolicy, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::{forges, platforms};
use crate::tools::posture::{self, Check, Workload};
use crate::tools::workload;

const SOURCE: &str = "own-changes";
const CONTROL: &str = "temporary-directory";

pub struct OwnChanges;

#[async_trait]
impl Source for OwnChanges {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn title(&self) -> &'static str {
        "Own changes"
    }

    fn enabled(&self, policy: &RemediationPolicy) -> bool {
        policy.spec.sources.values_audit.enabled && policy.spec.mode(ActionKind::Hardening) != Mode::Disabled && !policy.spec.repository.branch_prefix.is_empty()
    }

    async fn collect(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Collected> {
        let prefix = &policy.spec.repository.branch_prefix;
        let setting = Check::ReadOnlyRoot.field().unwrap_or_default();
        let changed = forges::build(cluster, policy).await?.merged_branches(prefix, setting).await?;
        if changed.is_empty() {
            return Ok(Collected::default());
        }
        let mut observed = Vec::new();
        for platform in platforms::configured(policy) {
            for (owner, workloads) in platform.releases(&cluster.client).await? {
                if !changed.contains(&format!("{prefix}{}", Target::release(owner.clone()).slug())) {
                    continue;
                }
                for reference in &workloads {
                    let live = workload::readable(&cluster.client, reference).await;
                    observed.extend(live.as_ref().and_then(Workload::from_document).and_then(|workload| finding(&owner, reference, &workload)));
                }
            }
        }
        Ok(Collected { observed, ..Collected::default() })
    }
}

pub fn finding(owner: &ObjectRef, reference: &WorkloadRef, workload: &Workload) -> Option<Observed> {
    let controls: Vec<FailedControl> = workload
        .containers()
        .into_iter()
        .filter(|container| posture::posture(&workload.pod, container.spec).lacks_temporary())
        .map(|container| FailedControl {
            id: CONTROL.into(),
            name: "Read-only root without a writable /tmp".into(),
            severity: "Medium".into(),
            fixes: vec![FixPath { path: format!("{}.volumeMounts", workload.container_path(&container.name).unwrap_or_default()), value: String::new() }],
            container: Some(container.name),
        })
        .collect();
    if controls.is_empty() {
        return None;
    }
    let name = format!("{SOURCE}-{}", Target::workload(reference.clone()).slug());
    let finding = Finding { name, source: SOURCE.into(), kind: FindingType::Posture, workloads: vec![reference.clone()], controls, ..Finding::default() };
    Some(Observed { target: Target::release(owner.clone()), finding })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn found(containers: Value) -> Vec<(Option<String>, String)> {
        let owner = ObjectRef { api_version: "example.com/v1".into(), kind: "Release".into(), namespace: Some("shop".into()), name: "catalog".into() };
        let reference = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "shop".into(), name: "catalog".into(), container: None };
        let document = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "catalog"}, "spec": {"template": {"spec": {"containers": containers}}}});
        let Some(Observed { target, finding }) = finding(&owner, &reference, &Workload::from_document(&document).unwrap()) else {
            return Vec::new();
        };
        assert_eq!((target, finding.source.as_str(), finding.workloads.as_slice()), (Target::release(owner), SOURCE, [reference].as_slice()));
        assert!(finding.name.starts_with("own-changes-shop-catalog-"), "{}", finding.name);
        assert!(finding.controls.iter().all(|control| control.id == CONTROL));
        finding.controls.into_iter().map(|control| (control.container, control.fixes[0].path.clone())).collect()
    }

    #[test]
    fn a_read_only_root_without_a_place_for_temporary_files_is_found() {
        let container = |name: &str, read_only: bool, mounts: Value| json!({"name": name, "image": "example/app", "securityContext": {"readOnlyRootFilesystem": read_only}, "volumeMounts": mounts});
        let tmp = json!([{"name": "tmp", "mountPath": "/tmp"}]);
        let data = json!([{"name": "data", "mountPath": "/data"}, {"name": "scratch", "mountPath": "/tmp/scratch"}]);
        assert_eq!(found(json!([container("app", true, data.clone()), container("sidecar", true, tmp.clone()), container("helper", false, json!([]))])), [(Some("app".to_string()), "spec.template.spec.containers[0].volumeMounts".to_string())]);
        assert!(found(json!([container("app", true, tmp), container("helper", false, data)])).is_empty());
    }
}
