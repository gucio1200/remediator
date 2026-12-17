use k8s_openapi::Resource;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{ConfigMap, PersistentVolumeClaim, Pod, PodSpec, Service, ServiceAccount};
use k8s_openapi::api::networking::v1::{Ingress, NetworkPolicy};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::tools::workload::{self, View};

const LISTED: usize = 8;
const NAME_LIMIT: usize = 80;

type Check = fn(&Value) -> Option<Vec<String>>;

const CHECKS: [Check; 19] = [
    checked::<Deployment>,
    checked::<StatefulSet>,
    checked::<DaemonSet>,
    checked::<ReplicaSet>,
    checked::<Job>,
    checked::<CronJob>,
    checked::<Pod>,
    checked::<Service>,
    checked::<ServiceAccount>,
    checked::<ConfigMap>,
    checked::<PersistentVolumeClaim>,
    checked::<NetworkPolicy>,
    checked::<Ingress>,
    checked::<PodDisruptionBudget>,
    checked::<Role>,
    checked::<RoleBinding>,
    checked::<ClusterRole>,
    checked::<ClusterRoleBinding>,
    checked::<HorizontalPodAutoscaler>,
];

#[cfg(test)]
pub fn problems(manifests: &str) -> Vec<String> {
    problems_in(&crate::tools::posture::documents(manifests))
}

pub fn problems_in(documents: &[Value]) -> Vec<String> {
    let mut found = Vec::new();
    for document in documents {
        let Some(mut problems) = CHECKS.iter().find_map(|check| check(document)).or_else(|| pod_problems(document)) else {
            continue;
        };
        problems.extend(lone_group(document));
        let text = |pointer: &str| clipped(document.pointer(pointer).and_then(Value::as_str).unwrap_or_default());
        let object = format!("{}/{}", text("/kind"), text("/metadata/name"));
        found.extend(problems.into_iter().map(|problem| format!("{object}: {problem}")));
    }
    found
}

fn pod_problems(document: &Value) -> Option<Vec<String>> {
    let view = View::of(document)?;
    let problems = strict::<PodSpec>(view.pod).err().unwrap_or_default();
    Some(problems.into_iter().map(|problem| format!("/{}: {problem}", view.path.join("/"))).collect())
}

fn lone_group(document: &Value) -> Option<String> {
    let path = workload::pod_path(document)?;
    let context = path.iter().try_fold(document, |node, step| node.get(step))?.get("securityContext")?;
    let sets = |field: &str| context.get(field).is_some_and(|value| !value.is_null());
    (sets("runAsGroup") && !sets("runAsUser")).then(|| format!("/{}/securityContext sets runAsGroup without runAsUser, so the container runtime refuses the pod", path.join("/")))
}

fn checked<T: Resource + DeserializeOwned + Serialize>(document: &Value) -> Option<Vec<String>> {
    let api_version = document.get("apiVersion").and_then(Value::as_str);
    let kind = document.get("kind").and_then(Value::as_str);
    (api_version == Some(T::API_VERSION) && kind == Some(T::KIND)).then(|| strict::<T>(document).err().unwrap_or_default())
}

pub fn strict<T: DeserializeOwned + Serialize>(value: &Value) -> Result<T, Vec<String>> {
    let typed: T = serde_json::from_value(value.clone()).map_err(|error| vec![redacted(&error.to_string())])?;
    let known = serde_json::to_value(&typed).map_err(|error| vec![redacted(&error.to_string())])?;
    let mut found = Vec::new();
    unknown(value, &known, "", &mut found);
    if found.is_empty() { Ok(typed) } else { Err(found) }
}

fn unknown(original: &Value, known: &Value, pointer: &str, found: &mut Vec<String>) {
    match (original, known) {
        (Value::Object(fields), Value::Object(kept)) => {
            let shown = if pointer.is_empty() { "/" } else { pointer };
            let extra: Vec<String> = fields.iter().filter(|(name, value)| !value.is_null() && !kept.contains_key(*name)).map(|(name, _)| clipped(name)).collect();
            if !extra.is_empty() {
                found.push(format!("{shown} has unknown fields {}", listed(&extra)));
            }
            let required = |name: &str| !(pointer.is_empty() && name == "metadata");
            let missing: Vec<String> = kept.keys().filter(|name| required(name) && fields.get(*name).is_none_or(Value::is_null)).map(|name| clipped(name)).collect();
            if !missing.is_empty() {
                found.push(format!("{shown} is missing required fields {}", listed(&missing)));
            }
            for (name, value) in fields {
                if let Some(other) = kept.get(name) {
                    unknown(value, other, &format!("{pointer}/{}", escaped(name)), found);
                }
            }
        }
        (Value::Array(items), Value::Array(kept)) if items.len() == kept.len() => {
            for (index, (item, other)) in items.iter().zip(kept).enumerate() {
                unknown(item, other, &format!("{pointer}/{index}"), found);
            }
        }
        _ => {}
    }
}

fn listed(names: &[String]) -> String {
    let shown = names.iter().take(LISTED).cloned().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(LISTED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

fn escaped(name: &str) -> String {
    clipped(&name.replace('~', "~0").replace('/', "~1"))
}

fn clipped(text: &str) -> String {
    text.chars().take(NAME_LIMIT).collect()
}

fn redacted(text: &str) -> String {
    let mut shown = String::new();
    let mut quoted = false;
    for character in text.chars() {
        if character == '"' {
            shown.push(character);
            if !quoted {
                shown.push('…');
            }
            quoted = !quoted;
        } else if !quoted {
            shown.push(character);
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const DEPLOYMENT: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: snmp-exporter\n  creationTimestamp: null\nspec:\n  selector:\n    matchLabels:\n      app: snmp\n  strategy:\n    rollingUpdate:\n      maxUnavailable: 25%\n  template:\n    metadata:\n      labels:\n        app: snmp\n    spec:\n      securityContext:\n{pod}      containers:\n        - name: snmp-exporter\n          image: quay.io/prometheus/snmp-exporter:v0.29.0\n          ports:\n            - containerPort: 9116\n          resources:\n            limits:\n              cpu: 1\n              memory: 64Mi\n          securityContext:\n            readOnlyRootFilesystem: true\n            runAsNonRoot: true\n            runAsUser: 1000\n      volumes:\n        - name: tmp\n          emptyDir: {}\n";

    fn deployment(pod: &str) -> String {
        DEPLOYMENT.replace("{pod}", pod)
    }

    #[test]
    fn container_fields_in_the_pod_security_context_are_unknown_fields() {
        let valid = deployment("        runAsNonRoot: true\n        fsGroup: 1000\n        seccompProfile:\n          type: RuntimeDefault\n");
        assert!(problems(&valid).is_empty(), "{:?}", problems(&valid));
        let misplaced = deployment("        allowPrivilegeEscalation: false\n        capabilities:\n          drop:\n            - ALL\n        privileged: false\n        readOnlyRootFilesystem: true\n        runAsGroup: 1000\n        runAsNonRoot: true\n        runAsUser: 1000\n        seccompProfile:\n          type: RuntimeDefault\n");
        assert_eq!(
            problems(&misplaced),
            vec!["Deployment/snmp-exporter: /spec/template/spec/securityContext has unknown fields allowPrivilegeEscalation, capabilities, privileged, readOnlyRootFilesystem".to_string()]
        );
    }

    #[test]
    fn a_pod_with_a_group_needs_a_user_of_its_own() {
        let refused = |object: &str, pod: &str| vec![format!("{object}: {pod}/securityContext sets runAsGroup without runAsUser, so the container runtime refuses the pod")];
        let lone = deployment("        runAsGroup: 1000\n");
        assert_eq!(problems(&lone), refused("Deployment/snmp-exporter", "/spec/template/spec"));
        assert!(problems(&deployment("        runAsGroup: 1000\n        runAsUser: 1000\n")).is_empty());
        let beside = deployment("        runAsNonRoot: true\n").replace("            runAsUser: 1000\n", "            runAsGroup: 1000\n            runAsUser: 1000\n");
        assert!(problems(&beside).is_empty(), "{:?}", problems(&beside));
        let pod = json!({"restartPolicy": "Never", "containers": [{"name": "app", "image": "example:1"}], "securityContext": {"runAsGroup": 1000}});
        let cron = json!({"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "a"}, "spec": {"schedule": "@daily", "jobTemplate": {"spec": {"template": {"spec": pod}}}}});
        let bare = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "b"}, "spec": pod});
        assert_eq!(problems_in(&[cron, bare]), [refused("CronJob/a", "/spec/jobTemplate/spec/template/spec"), refused("Pod/b", "/spec")].concat());
    }

    #[test]
    fn wrong_types_unknown_kinds_and_secrets_are_handled() {
        let typed = deployment("        runAsNonRoot: \"yes please\"\n");
        let found = problems(&typed);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("Deployment/snmp-exporter: invalid type: string \"…\""), "{found:?}");
        assert!(!found[0].contains("yes please"), "{found:?}");
        let unnamed = deployment("").replace("        - name: snmp-exporter\n          image:", "        - image:");
        assert_eq!(problems(&unnamed), vec!["Deployment/snmp-exporter: /spec/template/spec/containers/0 is missing required fields name".to_string()]);
        let unselected = deployment("").replace("  selector:\n    matchLabels:\n      app: snmp\n", "");
        assert_eq!(problems(&unselected), vec!["Deployment/snmp-exporter: /spec is missing required fields selector".to_string()]);
        let others = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: a\nspec:\n  anything: 1\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: b\nstringData:\n  token: 5\nwhatever: true\n---\napiVersion: batch/v1beta1\nkind: CronJob\nmetadata:\n  name: c\nspec:\n  unknown: 1\n";
        assert!(problems(others).is_empty(), "{:?}", problems(others));
        let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: d\nspec:\n  podSelector: {}\n  ingress:\n    - from:\n        - podSelector: {}\n      port: 80\n";
        assert_eq!(problems(policy), vec!["NetworkPolicy/d: /spec/ingress/0 has unknown fields port".to_string()]);
    }

    #[test]
    fn pod_templates_of_custom_kinds_are_checked() {
        let worker = |pod: Value| json!({"apiVersion": "example.com/v1", "kind": "Worker", "metadata": {"name": "web"}, "spec": {"size": 3, "template": {"spec": pod}}});
        let container = json!({"name": "app", "image": "example:1"});
        let sound = json!({"containers": [container], "securityContext": {"runAsUser": 1000, "runAsGroup": 1000}});
        assert_eq!(problems_in(&[worker(sound)]), Vec::<String>::new());
        let broken = json!({"containers": [container], "securityContext": {"privileged": false, "runAsGroup": 1000}});
        assert_eq!(
            problems_in(&[worker(broken)]),
            vec![
                "Worker/web: /spec/template/spec: /securityContext has unknown fields privileged".to_string(),
                "Worker/web: /spec/template/spec/securityContext sets runAsGroup without runAsUser, so the container runtime refuses the pod".to_string()
            ]
        );
        let overrides = json!({"containers": [{"name": "app", "mode": "fast"}], "securityContext": {"runAsGroup": 1000}});
        let database = json!({"apiVersion": "example.com/v1", "kind": "Database", "metadata": {"name": "web"}, "spec": overrides});
        let region = json!({"apiVersion": "example.com/v1", "kind": "Region", "metadata": {"name": "web"}, "spec": {"template": {"spec": {"project": "web"}}}});
        assert_eq!(problems_in(&[database, region]), Vec::<String>::new());
    }

    #[test]
    fn pod_specs_parse_strictly() {
        let valid = json!({"containers": [{"name": "app", "image": "example:1", "securityContext": {"allowPrivilegeEscalation": false}}], "securityContext": {"runAsNonRoot": true}});
        assert!(strict::<PodSpec>(&valid).is_ok());
        let mut misplaced = valid.clone();
        misplaced["securityContext"]["allowPrivilegeEscalation"] = json!(false);
        misplaced["containers"][0]["securityContext"]["fsGroup"] = json!(1000);
        misplaced["shareProcessNamespace"] = Value::Null;
        assert_eq!(
            strict::<PodSpec>(&misplaced).err(),
            Some(vec!["/containers/0/securityContext has unknown fields fsGroup".to_string(), "/securityContext has unknown fields allowPrivilegeEscalation".to_string()])
        );
    }
}
