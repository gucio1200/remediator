use std::collections::BTreeMap;

use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use kube::ResourceExt;
use kube::core::{Selector, SelectorExt};

use super::pod::{Role, labels};
use crate::api::LABEL_TRIAL;

const HANDLED_SECONDS: i64 = 5;
const DIRECTIONS: [&str; 2] = ["Ingress", "Egress"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Isolation {
    Missing,
    Fresh,
    Open(String),
    Closed,
}

pub fn deny_all(trial: &str, namespace: &str) -> NetworkPolicy {
    let label = BTreeMap::from([(LABEL_TRIAL.to_string(), trial.to_string())]);
    let selector = LabelSelector { match_labels: Some(label.clone()), match_expressions: None };
    NetworkPolicy {
        metadata: ObjectMeta { name: Some(trial.to_string()), namespace: Some(namespace.to_string()), labels: Some(label), ..ObjectMeta::default() },
        spec: Some(NetworkPolicySpec { pod_selector: Some(selector), policy_types: Some(DIRECTIONS.map(String::from).to_vec()), ingress: None, egress: None }),
    }
}

pub fn isolation(trial: &str, policies: &[NetworkPolicy], now: i64) -> Isolation {
    let wanted = deny_all(trial, "").spec;
    let Some(own) = policies.iter().find(|policy| policy.name_any() == trial && policy.spec == wanted && policy.metadata.deletion_timestamp.is_none()) else {
        return Isolation::Missing;
    };
    if let Some(open) = policies.iter().find(|policy| opens(policy, trial)) {
        return Isolation::Open(open.name_any());
    }
    let created = own.metadata.creation_timestamp.as_ref().map(|time| time.0.as_second()).unwrap_or_default();
    if now - created < HANDLED_SECONDS { Isolation::Fresh } else { Isolation::Closed }
}

fn opens(policy: &NetworkPolicy, trial: &str) -> bool {
    let Some(spec) = &policy.spec else {
        return false;
    };
    let allows = spec.ingress.as_ref().is_some_and(|rules| !rules.is_empty()) || spec.egress.as_ref().is_some_and(|rules| !rules.is_empty());
    let selector = Selector::try_from(spec.pod_selector.clone().unwrap_or_default());
    allows && selector.map_or(true, |selector| [Role::Control, Role::Candidate].iter().any(|role| selector.matches(&labels(trial, *role))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const NOW: i64 = 1_797_242_400;

    fn own(age: i64) -> NetworkPolicy {
        let mut policy = deny_all("web-strict", "shop");
        policy.metadata.creation_timestamp = serde_json::from_value(json!(chrono::DateTime::from_timestamp(NOW - age, 0).unwrap().to_rfc3339())).unwrap();
        policy
    }

    fn other(spec: Value) -> NetworkPolicy {
        serde_json::from_value(json!({"metadata": {"name": "shared"}, "spec": spec})).unwrap()
    }

    #[test]
    fn the_policy_of_a_trial_denies_its_pods_everything() {
        let expected = json!({
            "metadata": {"name": "web-strict", "namespace": "shop", "labels": {"remediation.gucio1200.github.io/trial": "web-strict"}},
            "spec": {"podSelector": {"matchLabels": {"remediation.gucio1200.github.io/trial": "web-strict"}}, "policyTypes": ["Ingress", "Egress"]}
        });
        let mut shown = serde_json::to_value(own(0)).unwrap();
        shown["metadata"].as_object_mut().unwrap().remove("creationTimestamp");
        for field in ["apiVersion", "kind"] {
            shown.as_object_mut().unwrap().remove(field);
        }
        assert_eq!(shown, expected);
    }

    #[test]
    fn trial_pods_are_cut_off_once_the_policy_had_time_to_work() {
        assert_eq!(isolation("web-strict", &[], NOW), Isolation::Missing);
        assert_eq!(isolation("web-strict", &[own(4)], NOW), Isolation::Fresh);
        assert_eq!(isolation("web-strict", &[own(5)], NOW), Isolation::Closed);
        assert_eq!(isolation("api-strict", &[own(5)], NOW), Isolation::Missing);
        let mut changed = own(60);
        changed.spec.as_mut().unwrap().policy_types = Some(vec!["Ingress".into()]);
        assert_eq!(isolation("web-strict", &[changed], NOW), Isolation::Missing);
        let mut leaving = own(60);
        leaving.metadata.deletion_timestamp = leaving.metadata.creation_timestamp.clone();
        assert_eq!(isolation("web-strict", &[leaving], NOW), Isolation::Missing);
    }

    #[test]
    fn a_policy_that_lets_trial_pods_through_opens_them() {
        let allow = json!([{}]);
        let cases = [
            (json!({"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}), false),
            (json!({"podSelector": {}, "ingress": allow}), true),
            (json!({"podSelector": {}, "egress": [{"ports": [{"port": 53, "protocol": "UDP"}]}]}), true),
            (json!({"ingress": allow}), true),
            (json!({"podSelector": {"matchLabels": {"app": "web"}}, "ingress": allow}), false),
            (json!({"podSelector": {"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["web"]}]}, "ingress": allow}), true),
            (json!({"podSelector": {"matchExpressions": [{"key": LABEL_TRIAL, "operator": "DoesNotExist"}]}, "ingress": allow}), false),
            (json!({"podSelector": {"matchLabels": {"remediation.gucio1200.github.io/trial-role": "candidate"}}, "ingress": allow}), true),
            (json!({"podSelector": {"matchExpressions": [{"key": "app", "operator": "Unknown"}]}, "ingress": allow}), true),
        ];
        for (spec, open) in cases {
            let expected = if open { Isolation::Open("shared".into()) } else { Isolation::Closed };
            assert_eq!(isolation("web-strict", &[other(spec.clone()), own(60)], NOW), expected, "{spec}");
        }
    }
}
