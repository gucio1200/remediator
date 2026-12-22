use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use k8s_openapi::api::networking::v1::{IPBlock, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::modules::profilers::{Neighbor, Traffic};

const POLICY_TYPES: [&str; 2] = ["Ingress", "Egress"];
const ANY_ADDRESS: &str = "*";
const ANY_RANGE: &str = "0.0.0.0/0";
const IGNORED_LABELS: [&str; 13] = [
    "app.kubernetes.io/instance",
    "app.kubernetes.io/version",
    "app.kubernetes.io/managed-by",
    "app.kubernetes.io/created-by",
    "app.kubernetes.io/owner",
    "app.kubernetes.io/revision",
    "statefulset.kubernetes.io/pod-name",
    "apps.kubernetes.io/pod-index",
    "scheduler.alpha.kubernetes.io/node-selector",
    "pod-template-hash",
    "controller-revision-hash",
    "pod-template-generation",
    "helm.sh/chart",
];

#[derive(PartialEq)]
struct Rule {
    peers: Vec<NetworkPolicyPeer>,
    ports: Vec<(i32, String)>,
}

pub(super) fn policy(traffic: &Traffic) -> NetworkPolicySpec {
    let ingress = rules(&traffic.ingress).into_iter().map(|rule| NetworkPolicyIngressRule { from: non_empty(rule.peers), ports: ports(rule.ports) }).collect();
    let egress = rules(&traffic.egress).into_iter().map(|rule| NetworkPolicyEgressRule { to: non_empty(rule.peers), ports: ports(rule.ports) }).collect();
    NetworkPolicySpec {
        pod_selector: Some(normalized(&traffic.pods, &[])),
        policy_types: Some(POLICY_TYPES.map(String::from).to_vec()),
        ingress: Some(ingress),
        egress: Some(egress),
    }
}

fn rules(neighbors: &[Neighbor]) -> Vec<Rule> {
    let mut found: Vec<Rule> = Vec::new();
    for rule in neighbors.iter().filter_map(rule) {
        if !found.contains(&rule) {
            found.push(rule);
        }
    }
    merged(found)
}

fn rule(neighbor: &Neighbor) -> Option<Rule> {
    if unresolved(neighbor) {
        return None;
    }
    let mut peers = Vec::new();
    if let Some(pods) = &neighbor.pods {
        peers.push(NetworkPolicyPeer { pod_selector: Some(normalized(pods, &IGNORED_LABELS)), ..NetworkPolicyPeer::default() });
    }
    if let Some(namespaces) = &neighbor.namespaces {
        let namespaces = Some(normalized(namespaces, &[]));
        match peers.first_mut() {
            Some(peer) => peer.namespace_selector = namespaces,
            None => peers.push(NetworkPolicyPeer { namespace_selector: namespaces, ..NetworkPolicyPeer::default() }),
        }
    }
    if !neighbor.ranges.is_empty() {
        let ranges: Vec<String> = neighbor.ranges.iter().filter_map(|entry| listed_range(entry)).collect();
        if ranges.is_empty() && peers.is_empty() {
            return None;
        }
        peers.extend(ranges.into_iter().map(range_peer));
    } else if !neighbor.address.is_empty() {
        peers.push(range_peer(address_range(&neighbor.address)));
    }
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    for port in &neighbor.ports {
        let Some(number) = port.number else {
            continue;
        };
        let key = (number, port.protocol.to_uppercase());
        if seen.insert(key.clone()) {
            ports.push(key);
        }
    }
    if ports.is_empty() && (!neighbor.ports.is_empty() || peers.is_empty()) {
        return None;
    }
    Some(Rule { peers, ports })
}

fn unresolved(neighbor: &Neighbor) -> bool {
    let named = neighbor.service.is_some() || !neighbor.entity.is_empty();
    named && neighbor.pods.is_none() && neighbor.namespaces.is_none() && neighbor.ranges.is_empty() && neighbor.address.is_empty()
}

fn normalized(selector: &LabelSelector, ignored: &[&str]) -> LabelSelector {
    let labels: BTreeMap<String, String> =
        selector.match_labels.iter().flatten().filter(|(key, _)| !ignored.contains(&key.as_str())).map(|(key, value)| (key.clone(), value.clone())).collect();
    let expressions: Vec<LabelSelectorRequirement> = selector
        .match_expressions
        .iter()
        .flatten()
        .map(|requirement| LabelSelectorRequirement { values: requirement.values.clone().filter(|values| !values.is_empty()), ..requirement.clone() })
        .collect();
    LabelSelector { match_labels: (!labels.is_empty()).then_some(labels), match_expressions: non_empty(expressions) }
}

fn listed_range(entry: &str) -> Option<String> {
    if let Some((address, bits)) = entry.rsplit_once('/') {
        return (address.parse::<Ipv4Addr>().is_ok() && prefix_bits(bits)).then(|| entry.to_string());
    }
    if entry == ANY_ADDRESS {
        return Some(ANY_RANGE.to_string());
    }
    entry.parse::<Ipv4Addr>().is_ok().then(|| format!("{entry}/32"))
}

fn prefix_bits(bits: &str) -> bool {
    let canonical = bits.len() == 1 || bits.starts_with(|first: char| first.is_ascii_digit() && first != '0');
    canonical && bits.parse::<u8>().is_ok_and(|bits| bits <= 32)
}

fn address_range(address: &str) -> String {
    let suffix = match address.parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) if address.to_ipv4_mapped().is_none() => "/128",
        _ => "/32",
    };
    format!("{address}{suffix}")
}

fn range_peer(cidr: String) -> NetworkPolicyPeer {
    NetworkPolicyPeer { ip_block: Some(IPBlock { cidr, except: None }), ..NetworkPolicyPeer::default() }
}

fn merged(rules: Vec<Rule>) -> Vec<Rule> {
    let mut by_port: BTreeMap<(i32, String), BTreeSet<String>> = BTreeMap::new();
    let mut keys = Vec::new();
    let mut kept = Vec::new();
    for rule in rules {
        let selects = rule.peers.iter().any(|peer| peer.pod_selector.is_some() || peer.namespace_selector.is_some());
        if selects || rule.ports.is_empty() {
            kept.push(rule);
            continue;
        }
        for port in rule.ports {
            if !by_port.contains_key(&port) {
                keys.push(port.clone());
            }
            for block in rule.peers.iter().filter_map(|peer| peer.ip_block.as_ref()) {
                by_port.entry(port.clone()).or_default().insert(block.cidr.clone());
            }
        }
    }
    keys.sort();
    let mut merged: Vec<Rule> = keys
        .into_iter()
        .map(|port| {
            let peers = by_port.get(&port).into_iter().flatten().cloned().map(range_peer).collect();
            Rule { peers, ports: vec![port] }
        })
        .collect();
    merged.extend(kept);
    merged
}

fn ports(ports: Vec<(i32, String)>) -> Option<Vec<NetworkPolicyPort>> {
    non_empty(ports.into_iter().map(|(port, protocol)| NetworkPolicyPort { port: Some(IntOrString::Int(port)), protocol: Some(protocol), end_port: None }).collect())
}

fn non_empty<T>(items: Vec<T>) -> Option<Vec<T>> {
    (!items.is_empty()).then_some(items)
}

#[cfg(test)]
mod tests {
    use kube::api::DynamicObject;
    use serde::Deserialize;
    use serde_json::Value;

    use super::*;
    use crate::api::WorkloadRef;
    use crate::modules::profilers::kubescape::tests::traffic;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        workload: Workload,
        profiles: Vec<DynamicObject>,
        policy: Value,
    }

    #[derive(Deserialize)]
    struct Workload {
        kind: String,
        namespace: String,
        name: String,
    }

    fn checked(fixture: &str) -> usize {
        let cases: Vec<Case> = serde_json::from_str(fixture).unwrap();
        for case in &cases {
            let Workload { kind, namespace, name } = &case.workload;
            let target = WorkloadRef { kind: kind.clone(), namespace: namespace.clone(), name: name.clone(), ..WorkloadRef::default() };
            let generated = serde_json::to_value(traffic(&target, &case.profiles).unwrap().as_ref().map(policy)).unwrap();
            assert_eq!(generated, case.policy, "case: {}", case.name);
        }
        cases.len()
    }

    #[test]
    fn matches_the_upstream_operator_fixture() {
        assert_eq!(checked(include_str!("testdata/operator.json")), 1);
    }

    #[test]
    fn matches_the_upstream_generator_on_edge_cases() {
        assert_eq!(checked(include_str!("testdata/cases.json")), 14);
    }
}
