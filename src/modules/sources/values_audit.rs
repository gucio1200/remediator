use std::collections::BTreeMap;

use async_trait::async_trait;
use k8s_openapi::api::core::v1::ServiceAccount;
use kube::api::{Api, ApiResource, DynamicObject};
use kube::core::GroupVersion;
use serde_json::Value;
use tracing::warn;

use super::{Observed, Source};
use crate::api::{FailedControl, FindingSpec, FindingType, FixPath, ObjectRef, RemediationPolicy, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::platforms;
use crate::tools::posture::{self, Check, Gap, Workload};

const SOURCE: &str = "values-audit";

pub struct ValuesAudit;

#[async_trait]
impl Source for ValuesAudit {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn enabled(&self, policy: &RemediationPolicy) -> bool {
        policy.spec.sources.values_audit.enabled
    }

    async fn collect(&self, ctx: &Context, policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>> {
        let seccomp_default = policy.spec.sources.seccomp_default;
        let mut releases = Vec::new();
        for platform in platforms::configured(policy) {
            releases.extend(platform.releases(&ctx.client).await?);
        }
        let mut automount: BTreeMap<(String, String), Option<bool>> = BTreeMap::new();
        let mut observed = Vec::new();
        for (owner, workloads) in &releases {
            for reference in workloads {
                let object = match live(&ctx.client, reference).await {
                    Ok(Some(object)) => object,
                    Ok(None) => continue,
                    Err(error) => {
                        warn!(workload = %reference.name, error = %format!("{error:#}"), "values audit could not read a workload");
                        continue;
                    }
                };
                let Some(workload) = Workload::from_document(&object) else {
                    continue;
                };
                let account = (reference.namespace.clone(), workload.service_account().to_string());
                if workload.pod.get("automountServiceAccountToken").is_none() && !automount.contains_key(&account) {
                    let found = account_automount(&ctx.client, &account.0, &account.1).await;
                    automount.insert(account.clone(), found);
                }
                let accounts: BTreeMap<String, bool> = automount.get(&account).copied().flatten().map(|value| (account.1.clone(), value)).into_iter().collect();
                let gaps: Vec<Gap> = workload.gaps(&accounts).into_iter().filter(|gap| !(seccomp_default && gap.check == Check::Seccomp)).collect();
                if let Some(item) = finding(owner, reference, &workload, &gaps) {
                    observed.push(item);
                }
            }
        }
        Ok(observed)
    }
}

async fn live(client: &kube::Client, reference: &WorkloadRef) -> anyhow::Result<Option<Value>> {
    let resource = ApiResource::from_gvk(&reference.api_version.parse::<GroupVersion>()?.with_kind(&reference.kind));
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &reference.namespace, &resource);
    let Some(object) = api.get_opt(&reference.name).await? else {
        return Ok(None);
    };
    let mut value = serde_json::to_value(object)?;
    if let Some(map) = value.as_object_mut() {
        map.entry("kind").or_insert_with(|| Value::String(reference.kind.clone()));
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

pub fn finding(owner: &ObjectRef, reference: &WorkloadRef, workload: &Workload, gaps: &[Gap]) -> Option<Observed> {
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
    let name = format!("{SOURCE}-{}", Target::workload(reference.clone()).slug());
    Some(Observed {
        name,
        target: Target::release(owner.clone()),
        spec: FindingSpec { source: SOURCE.into(), kind: FindingType::Posture, workloads: vec![reference.clone()], controls, ..FindingSpec::default() },
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::TargetType;

    #[test]
    fn findings_target_the_release_per_workload() {
        let owner = ObjectRef { api_version: "example.com/v1".into(), kind: "Release".into(), namespace: Some("monitoring".into()), name: "loki".into() };
        let reference = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "monitoring".into(), name: "loki-gateway".into(), container: None };
        let document = json!({
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "loki-gateway"},
            "spec": {"template": {"spec": {"containers": [{"name": "nginx", "image": "example/nginx", "resources": {"requests": {"cpu": "1m", "memory": "1Mi"}, "limits": {"memory": "2Mi"}}}]}}}
        });
        let workload = Workload::from_document(&document).unwrap();
        let gaps = workload.gaps(&BTreeMap::new());
        let item = finding(&owner, &reference, &workload, &gaps).unwrap();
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
        assert!(finding(&owner, &reference, &workload, &only_resources).is_none());
    }
}
