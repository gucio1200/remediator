use std::collections::BTreeMap;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
use kube::api::{ApiResource, GroupVersionKind};
use serde_json::Value;

use super::{PolicyApi, matches};

const NAMESPACE_LABEL: &str = "io.kubernetes.pod.namespace";
const OWN_LABELS: &str = "io.cilium.k8s.policy.";

pub struct Cilium;

impl PolicyApi for Cilium {
    fn resource(&self) -> ApiResource {
        ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("cilium.io", "v2", "CiliumNetworkPolicy"), "ciliumnetworkpolicies")
    }

    fn selects(&self, policy: &Value, namespace: &str, labels: &BTreeMap<String, String>) -> bool {
        let mut pod = labels.clone();
        pod.insert(NAMESPACE_LABEL.into(), namespace.into());
        let rules = policy.get("spec").into_iter().chain(policy.get("specs").and_then(Value::as_array).into_iter().flatten());
        rules.filter(|rule| rule.get("nodeSelector").is_none()).any(|rule| match rule.get("endpointSelector") {
            Some(selector) => serde_json::from_value::<LabelSelector>(selector.clone()).ok().is_none_or(|selector| matches(Some(&plain(&selector)), &pod)),
            None => false,
        })
    }
}

fn plain(selector: &LabelSelector) -> LabelSelector {
    LabelSelector {
        match_labels: selector
            .match_labels
            .as_ref()
            .map(|pairs| pairs.iter().filter_map(|(key, value)| pod_label(key).map(|key| (key, value.clone()))).collect()),
        match_expressions: selector.match_expressions.as_ref().map(|requirements| {
            requirements
                .iter()
                .filter_map(|requirement| pod_label(&requirement.key).map(|key| LabelSelectorRequirement { key, ..requirement.clone() }))
                .collect()
        }),
    }
}

fn pod_label(key: &str) -> Option<String> {
    let key = key.strip_prefix("k8s:").or_else(|| key.strip_prefix("any:")).unwrap_or(key);
    (!key.starts_with(OWN_LABELS)).then(|| key.to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::labels;
    use super::*;

    #[test]
    fn policies_select_by_endpoint_labels() {
        let pod = labels(&[("app.kubernetes.io/name", "web")]);
        let selects = |policy: &Value, namespace: &str| Cilium.selects(policy, namespace, &pod);
        let own = json!({"spec": {"endpointSelector": {"matchLabels": {"k8s:app.kubernetes.io/name": "web", "k8s:io.kubernetes.pod.namespace": "default"}}}});
        assert!(selects(&own, "default"));
        assert!(!selects(&own, "media"));
        let cluster = json!({"spec": {"endpointSelector": {"matchLabels": {"any:app.kubernetes.io/name": "web", "io.cilium.k8s.policy.cluster": "default"}}}});
        assert!(selects(&cluster, "default"));
        let everything = json!({"specs": [{"endpointSelector": {"matchLabels": {"app": "other"}}}, {"endpointSelector": {}}]});
        assert!(selects(&everything, "default"));
        let nodes = json!({"spec": {"nodeSelector": {}, "endpointSelector": {}}});
        assert!(!selects(&nodes, "default"));
        let nobody = json!({"spec": {"ingress": [{}]}});
        assert!(!selects(&nobody, "default"));
        let other = json!({"spec": {"endpointSelector": {"matchLabels": {"app.kubernetes.io/name": "db"}}}});
        assert!(!selects(&other, "default"));
    }
}
