mod cilium;
mod standard;

use std::collections::BTreeMap;

use anyhow::Context as _;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use serde_json::Value;

use crate::api::WorkloadRef;
use crate::context::Context;

pub trait PolicyApi: Send + Sync {
    fn resource(&self) -> ApiResource;
    fn selects(&self, policy: &Value, namespace: &str, labels: &BTreeMap<String, String>) -> bool;
}

pub fn all() -> Vec<Box<dyn PolicyApi>> {
    vec![Box::new(standard::Standard), Box::new(cilium::Cilium)]
}

pub fn known(kind: &str) -> bool {
    all().iter().any(|api| api.resource().kind == kind)
}

pub async fn selected(ctx: &Context, workload: &WorkloadRef, labels: &BTreeMap<String, String>) -> anyhow::Result<bool> {
    for api in all() {
        let resource = api.resource();
        let policies: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
        match policies.list(&ListParams::default()).await {
            Ok(list) if list.items.iter().any(|policy| api.selects(&policy.data, &workload.namespace, labels)) => return Ok(true),
            Ok(_) => {}
            Err(kube::Error::Api(status)) if status.is_not_found() => {}
            Err(error) => return Err(error).with_context(|| format!("listing the {}.{} of {}", resource.plural, resource.group, workload.namespace)),
        }
    }
    Ok(false)
}

fn matches(selector: Option<&LabelSelector>, labels: &BTreeMap<String, String>) -> bool {
    let Some(selector) = selector else {
        return true;
    };
    let labels_match = selector.match_labels.iter().flatten().all(|(key, value)| labels.get(key) == Some(value));
    let expressions_match = selector.match_expressions.iter().flatten().all(|requirement| {
        let value = labels.get(&requirement.key);
        let values = requirement.values.as_deref().unwrap_or_default();
        match requirement.operator.as_str() {
            "In" => value.is_some_and(|value| values.contains(value)),
            "NotIn" => value.is_none_or(|value| !values.contains(value)),
            "Exists" => value.is_some(),
            "DoesNotExist" => value.is_none(),
            _ => true,
        }
    });
    labels_match && expressions_match
}

#[cfg(test)]
pub mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use serde_json::json;

    use super::*;
    use crate::context::tests::context;
    use crate::modules::sources::kubescape::tests::storage;

    pub fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn selector(value: Value) -> LabelSelector {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn selectors_match_pod_labels() {
        let pod = labels(&[("app", "web"), ("tier", "front")]);
        assert!(matches(None, &pod));
        assert!(matches(Some(&LabelSelector::default()), &pod));
        assert!(matches(Some(&selector(json!({"matchLabels": {"app": "web"}}))), &pod));
        assert!(!matches(Some(&selector(json!({"matchLabels": {"app": "db"}}))), &pod));
        let expression = |operator: &str, values: Value| selector(json!({"matchExpressions": [{"key": "tier", "operator": operator, "values": values}]}));
        assert!(matches(Some(&expression("In", json!(["front", "back"]))), &pod));
        assert!(!matches(Some(&expression("NotIn", json!(["front"]))), &pod));
        assert!(matches(Some(&expression("Exists", Value::Null)), &pod));
        assert!(!matches(Some(&expression("DoesNotExist", Value::Null)), &pod));
    }

    const STANDARD: &str = "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies";
    const CILIUM: &str = "/apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies";

    async fn answered(objects: Vec<(&str, StatusCode, Value)>) -> (anyhow::Result<bool>, Arc<Mutex<Vec<String>>>) {
        let (client, requests) = storage(objects).await;
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = client;
        let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "shop".into(), name: "web".into(), container: None };
        (selected(&ctx, &workload, &labels(&[("app", "web")])).await, requests)
    }

    fn listed(spec: Value) -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": [{"metadata": {"name": "web", "namespace": "shop"}, "spec": spec}]})
    }

    #[tokio::test]
    async fn a_policy_of_any_api_covers_the_pods_and_a_missing_api_covers_none() {
        let (web, other) = (json!({"matchLabels": {"app": "web"}}), json!({"matchLabels": {"app": "data"}}));
        let standard = |selector: &Value| (STANDARD, StatusCode::OK, listed(json!({"podSelector": selector})));
        let cilium = |selector: &Value| (CILIUM, StatusCode::OK, listed(json!({"endpointSelector": selector})));
        let cases = [
            (vec![standard(&web)], true),
            (vec![standard(&other), cilium(&web)], true),
            (vec![standard(&other), cilium(&other)], false),
            (vec![standard(&other)], false),
            (vec![], false),
        ];
        for (index, (objects, expected)) in cases.into_iter().enumerate() {
            assert_eq!(answered(objects).await.0.unwrap(), expected, "case {index}");
        }
        let status = json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "message": "no", "code": 403});
        let (refused, _) = answered(vec![standard(&other), (CILIUM, StatusCode::FORBIDDEN, status)]).await;
        assert_eq!(refused.unwrap_err().to_string(), "listing the ciliumnetworkpolicies.cilium.io of shop");
    }

    #[test]
    fn policy_kinds_are_known() {
        for (kind, expected) in [("NetworkPolicy", true), ("CiliumNetworkPolicy", true), ("Deployment", false), ("", false)] {
            assert_eq!(known(kind), expected, "{kind:?}");
        }
    }
}
