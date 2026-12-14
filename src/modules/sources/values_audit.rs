use std::collections::BTreeMap;

use async_trait::async_trait;
use k8s_openapi::api::core::v1::ServiceAccount;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind};
use serde_json::Value;
use tracing::warn;

use super::{Observed, Source};
use crate::api::{FailedControl, FindingSpec, FindingType, FixPath, ObjectRef, RemediationPolicy, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::platforms::flux;
use crate::tools::posture::{self, Check, Gap, WORKLOAD_KINDS, Workload};

const SOURCE: &str = "values-audit";
const HELM_RELEASE_API: &str = "helm.toolkit.fluxcd.io/v2";

pub struct ValuesAudit;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub namespace: String,
    pub name: String,
    pub group: String,
    pub version: String,
    pub kind: String,
}

impl Entry {
    pub fn reference(&self) -> WorkloadRef {
        let api_version = if self.group.is_empty() { self.version.clone() } else { format!("{}/{}", self.group, self.version) };
        WorkloadRef { api_version, kind: self.kind.clone(), namespace: self.namespace.clone(), name: self.name.clone(), container: None }
    }
}

#[async_trait]
impl Source for ValuesAudit {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn enabled(&self, policy: &RemediationPolicy) -> bool {
        policy.spec.sources.values_audit.enabled
    }

    async fn collect(&self, ctx: &Context, policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>> {
        let seccomp_default = policy.spec.sources.values_audit.seccomp_default;
        let releases = flux::list_helm_releases(&ctx.client).await?;
        let mut automount: BTreeMap<(String, String), Option<bool>> = BTreeMap::new();
        let mut observed = Vec::new();
        for release in &releases {
            let Some(owner) = release_ref(release) else {
                continue;
            };
            for entry in inventory(release) {
                let object = match live(&ctx.client, &entry).await {
                    Ok(Some(object)) => object,
                    Ok(None) => continue,
                    Err(error) => {
                        warn!(workload = %entry.name, error = %format!("{error:#}"), "values audit could not read a workload");
                        continue;
                    }
                };
                let Some(workload) = Workload::from_document(&object) else {
                    continue;
                };
                let account = (entry.namespace.clone(), workload.service_account().to_string());
                if workload.pod.get("automountServiceAccountToken").is_none() && !automount.contains_key(&account) {
                    let found = account_automount(&ctx.client, &account.0, &account.1).await;
                    automount.insert(account.clone(), found);
                }
                let accounts: BTreeMap<String, bool> = automount.get(&account).copied().flatten().map(|value| (account.1.clone(), value)).into_iter().collect();
                let gaps: Vec<Gap> = workload.gaps(&accounts).into_iter().filter(|gap| !(seccomp_default && gap.check == Check::Seccomp)).collect();
                if let Some(item) = finding(&owner, &entry, &workload, &gaps) {
                    observed.push(item);
                }
            }
        }
        Ok(observed)
    }
}

fn release_ref(release: &Value) -> Option<ObjectRef> {
    let name = flux::text(release, "/metadata/name")?;
    let namespace = flux::text(release, "/metadata/namespace")?;
    Some(ObjectRef { api_version: HELM_RELEASE_API.into(), kind: "HelmRelease".into(), namespace: Some(namespace.into()), name: name.into() })
}

pub fn inventory(release: &Value) -> Vec<Entry> {
    let entries = release.pointer("/status/inventory/entries").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut found: Vec<Entry> = entries
        .iter()
        .filter_map(|entry| {
            let id = entry.get("id")?.as_str()?;
            let version = entry.get("v")?.as_str()?;
            let parts: Vec<&str> = id.split('_').collect();
            let [namespace, name, group, kind] = parts.as_slice() else {
                return None;
            };
            let known = WORKLOAD_KINDS.iter().any(|(known, api_version)| known == kind && api_version.rsplit_once('/').map_or("", |(group, _)| group) == *group);
            (known && !namespace.is_empty() && !name.is_empty()).then(|| Entry {
                namespace: namespace.to_string(),
                name: name.to_string(),
                group: group.to_string(),
                version: version.to_string(),
                kind: kind.to_string(),
            })
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

async fn live(client: &kube::Client, entry: &Entry) -> anyhow::Result<Option<Value>> {
    let plural = format!("{}s", entry.kind.to_ascii_lowercase());
    let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(&entry.group, &entry.version, &entry.kind), &plural);
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &entry.namespace, &resource);
    let Some(object) = api.get_opt(&entry.name).await? else {
        return Ok(None);
    };
    let mut value = serde_json::to_value(object)?;
    if let Some(map) = value.as_object_mut() {
        map.entry("kind").or_insert_with(|| Value::String(entry.kind.clone()));
    }
    Ok(Some(value))
}

async fn account_automount(client: &kube::Client, namespace: &str, name: &str) -> Option<bool> {
    let api: Api<ServiceAccount> = Api::namespaced(client.clone(), namespace);
    match api.get_opt(name).await {
        Ok(found) => found.and_then(|account| account.automount_service_account_token),
        Err(error) => {
            warn!(service_account = %name, error = %format!("{error:#}"), "values audit could not read a service account");
            None
        }
    }
}

pub fn finding(owner: &ObjectRef, entry: &Entry, workload: &Workload, gaps: &[Gap]) -> Option<Observed> {
    let controls: Vec<FailedControl> = gaps
        .iter()
        .filter(|gap| gap.check != Check::Resources)
        .map(|gap| FailedControl {
            id: gap.check.id().into(),
            name: gap.check.title().into(),
            severity: if gap.check.automatic() { "Medium".into() } else { "Low".into() },
            container: gap.container.clone(),
            fixes: vec![FixPath { path: posture::fix_path(workload, gap), value: gap.check.wanted().unwrap_or_default().into() }],
        })
        .collect();
    if controls.is_empty() {
        return None;
    }
    let reference = entry.reference();
    let name = format!("{SOURCE}-{}", Target::workload(reference.clone()).slug());
    Some(Observed {
        name,
        target: Target::release(owner.clone()),
        spec: FindingSpec { source: SOURCE.into(), kind: FindingType::Posture, workloads: vec![reference], controls, ..FindingSpec::default() },
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::TargetType;

    fn release() -> Value {
        json!({
            "metadata": {"name": "loki", "namespace": "monitoring"},
            "status": {"inventory": {"entries": [
                {"id": "monitoring_loki-read_apps_StatefulSet", "v": "v1"},
                {"id": "monitoring_loki-gateway_apps_Deployment", "v": "v1"},
                {"id": "monitoring_loki-gateway_apps_Deployment", "v": "v1"},
                {"id": "monitoring_loki__ServiceAccount", "v": "v1"},
                {"id": "monitoring_loki-canary_apps_DaemonSet", "v": "v1"},
                {"id": "monitoring_loki-backup_batch_CronJob", "v": "v1"},
                {"id": "monitoring_loki-gateway_policy_PodDisruptionBudget", "v": "v1"},
                {"id": "broken", "v": "v1"},
                {"id": "monitoring_loki-other_example.com_Deployment", "v": "v1"}
            ]}}
        })
    }

    #[test]
    fn reads_workloads_from_the_release_inventory() {
        let found = inventory(&release());
        let names: Vec<(&str, &str)> = found.iter().map(|entry| (entry.kind.as_str(), entry.name.as_str())).collect();
        assert_eq!(names, [("CronJob", "loki-backup"), ("DaemonSet", "loki-canary"), ("Deployment", "loki-gateway"), ("StatefulSet", "loki-read")]);
        assert_eq!(found[0].reference().api_version, "batch/v1");
        assert_eq!(found[2].reference().api_version, "apps/v1");
        assert!(inventory(&json!({"metadata": {"name": "empty"}})).is_empty());
    }

    #[test]
    fn findings_target_the_release_per_workload() {
        let owner = release_ref(&release()).unwrap();
        let entry = inventory(&release()).into_iter().find(|entry| entry.kind == "Deployment").unwrap();
        let document = json!({
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "loki-gateway"},
            "spec": {"template": {"spec": {"containers": [{"name": "nginx", "image": "example/nginx", "resources": {"requests": {"cpu": "1m", "memory": "1Mi"}, "limits": {"memory": "2Mi"}}}]}}}
        });
        let workload = Workload::from_document(&document).unwrap();
        let gaps = workload.gaps(&BTreeMap::new());
        let item = finding(&owner, &entry, &workload, &gaps).unwrap();
        assert_eq!(item.target.kind, TargetType::Release);
        assert_eq!(item.target.release.as_ref().map(|release| release.name.as_str()), Some("loki"));
        assert!(item.name.starts_with("values-audit-monitoring-loki-gateway-"));
        assert_eq!(item.spec.workloads[0].name, "loki-gateway");
        let ids: Vec<&str> = item.spec.controls.iter().map(|control| control.id.as_str()).collect();
        assert!(ids.contains(&"seccomp") && ids.contains(&"service-account-token") && ids.contains(&"read-only-root"), "{ids:?}");
        assert!(!ids.contains(&"resources"));
        let seccomp = item.spec.controls.iter().find(|control| control.id == "seccomp").unwrap();
        assert_eq!(seccomp.severity, "Medium");
        assert_eq!(seccomp.container.as_deref(), Some("nginx"));
        assert_eq!(seccomp.fixes[0].path, "spec.template.spec.containers[0].securityContext.seccompProfile.type");
        assert_eq!(seccomp.fixes[0].value, "RuntimeDefault");
        let root = item.spec.controls.iter().find(|control| control.id == "root-group").unwrap();
        assert_eq!(root.severity, "Low");
        let only_resources = vec![Gap { check: Check::Resources, container: Some("nginx".into()), detail: String::new() }];
        assert!(finding(&owner, &entry, &workload, &only_resources).is_none());
    }
}
