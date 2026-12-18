use std::collections::BTreeMap;

use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicySpec};
use kube::api::ApiResource;
use serde::Deserialize;
use serde_json::Value;

use super::{PolicyApi, matches};

pub struct Standard;

impl PolicyApi for Standard {
    fn resource(&self) -> ApiResource {
        ApiResource::erase::<NetworkPolicy>(&())
    }

    fn selects(&self, policy: &Value, _namespace: &str, labels: &BTreeMap<String, String>) -> bool {
        policy.get("spec").is_some_and(|spec| NetworkPolicySpec::deserialize(spec).ok().is_none_or(|spec| matches(spec.pod_selector.as_ref(), labels)))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::labels;
    use super::*;

    #[test]
    fn policies_select_by_pod_labels() {
        let pod = labels(&[("app", "web")]);
        let cases = [
            (json!({"spec": {"podSelector": {"matchLabels": {"app": "web"}}}}), true),
            (json!({"spec": {"podSelector": {}}}), true),
            (json!({"spec": {"policyTypes": ["Ingress"]}}), true),
            (json!({"spec": {"podSelector": {"matchLabels": {"app": "data"}}}}), false),
            (json!({}), false),
            (json!({"spec": {"podSelector": "unreadable"}}), true),
        ];
        for (policy, expected) in cases {
            assert_eq!(Standard.selects(&policy, "shop", &pod), expected, "{policy}");
        }
    }
}
