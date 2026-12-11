use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use anyhow::Context as _;
use k8s_openapi::api::networking::v1::{IPBlock, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::DynamicObject;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

use crate::api::WorkloadRef;

pub(super) const NAME_LABEL: &str = "kubescape.io/workload-name";
const MAX_NEIGHBORS: usize = 1000;
const MAX_PORTS: usize = 10_000;
const MAX_ADDRESSES: usize = 10_000;
const KIND_LABEL: &str = "kubescape.io/workload-kind";
const STATUS_ANNOTATION: &str = "kubescape.io/status";
const MANAGED_BY_ANNOTATION: &str = "kubescape.io/managed-by";
const MANAGED_BY_USER: &str = "User";
const AVAILABLE: [&str; 2] = ["ready", "completed"];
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

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Spec {
    #[serde(deserialize_with = "nullable")]
    match_labels: BTreeMap<String, String>,
    #[serde(deserialize_with = "nullable")]
    match_expressions: Vec<LabelSelectorRequirement>,
    #[serde(deserialize_with = "nullable")]
    ingress: Vec<Neighbor>,
    #[serde(deserialize_with = "nullable")]
    egress: Vec<Neighbor>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Neighbor {
    #[serde(deserialize_with = "nullable")]
    ports: Vec<Port>,
    pod_selector: Option<LabelSelector>,
    namespace_selector: Option<LabelSelector>,
    #[serde(deserialize_with = "nullable")]
    ip_address: String,
    #[serde(deserialize_with = "nullable")]
    ip_addresses: Vec<String>,
    #[serde(deserialize_with = "nullable")]
    service_ref_name: String,
    service_selector: Option<IgnoredAny>,
    #[serde(deserialize_with = "nullable")]
    entity: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Port {
    #[serde(deserialize_with = "nullable")]
    protocol: String,
    port: Option<i32>,
}

#[derive(PartialEq)]
struct Rule {
    peers: Vec<NetworkPolicyPeer>,
    ports: Vec<(i32, String)>,
}

#[derive(Default)]
pub(super) struct Observed {
    specs: Vec<Spec>,
    neighbors: usize,
    ports: usize,
    addresses: usize,
}

#[derive(Debug)]
pub(super) struct TooLarge(pub(super) String);

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

pub(super) fn belongs(workload: &WorkloadRef, profile: &DynamicObject) -> bool {
    let label = |key: &str| profile.metadata.labels.as_ref().and_then(|labels| labels.get(key)).map(String::as_str);
    let annotation = |key: &str| profile.metadata.annotations.as_ref().and_then(|annotations| annotations.get(key)).map(String::as_str);
    let available = annotation(MANAGED_BY_ANNOTATION) == Some(MANAGED_BY_USER) || annotation(STATUS_ANNOTATION).is_some_and(|status| AVAILABLE.contains(&status));
    profile.metadata.namespace.as_deref() == Some(workload.namespace.as_str())
        && label(KIND_LABEL).is_some_and(|kind| kind.eq_ignore_ascii_case(&workload.kind))
        && label(NAME_LABEL) == Some(workload.name.as_str())
        && available
}

impl Observed {
    pub(super) fn add(&mut self, workload: &WorkloadRef, profile: &DynamicObject) -> anyhow::Result<()> {
        if !belongs(workload, profile) {
            return Ok(());
        }
        let spec = match profile.data.get("spec").filter(|spec| !spec.is_null()) {
            Some(spec) => Spec::deserialize(spec).with_context(|| format!("reading the container profile {}", profile.metadata.name.as_deref().unwrap_or_default()))?,
            None => Spec::default(),
        };
        for neighbor in spec.ingress.iter().chain(&spec.egress) {
            self.neighbors += 1;
            self.ports += neighbor.ports.len();
            self.addresses += neighbor.ip_addresses.len() + usize::from(!neighbor.ip_address.is_empty());
        }
        let exceeded = [(self.neighbors, MAX_NEIGHBORS, "neighbors"), (self.ports, MAX_PORTS, "ports"), (self.addresses, MAX_ADDRESSES, "addresses")];
        if let Some((_, limit, what)) = exceeded.into_iter().find(|(count, limit, _)| count > limit) {
            return Err(TooLarge(format!("the container profiles of {} record more than {limit} {what}", workload.name)).into());
        }
        self.specs.push(spec);
        Ok(())
    }

    pub(super) fn policy(self) -> Option<NetworkPolicySpec> {
        let first = self.specs.first()?;
        let pods = LabelSelector { match_labels: Some(first.match_labels.clone()), match_expressions: Some(first.match_expressions.clone()) };
        let ingress = rules(self.specs.iter().flat_map(|spec| &spec.ingress));
        let egress = rules(self.specs.iter().flat_map(|spec| &spec.egress));
        Some(NetworkPolicySpec {
            pod_selector: Some(normalized(&pods, &[])),
            policy_types: Some(POLICY_TYPES.map(String::from).to_vec()),
            ingress: Some(ingress.into_iter().map(|rule| NetworkPolicyIngressRule { from: non_empty(rule.peers), ports: ports(rule.ports) }).collect()),
            egress: Some(egress.into_iter().map(|rule| NetworkPolicyEgressRule { to: non_empty(rule.peers), ports: ports(rule.ports) }).collect()),
        })
    }
}

impl fmt::Display for TooLarge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for TooLarge {}

fn rules<'a>(neighbors: impl Iterator<Item = &'a Neighbor>) -> Vec<Rule> {
    let mut found: Vec<Rule> = Vec::new();
    for rule in neighbors.filter_map(rule) {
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
    if let Some(pods) = &neighbor.pod_selector {
        peers.push(NetworkPolicyPeer { pod_selector: Some(normalized(pods, &IGNORED_LABELS)), ..NetworkPolicyPeer::default() });
    }
    if let Some(namespaces) = &neighbor.namespace_selector {
        let namespaces = Some(normalized(namespaces, &[]));
        match peers.first_mut() {
            Some(peer) => peer.namespace_selector = namespaces,
            None => peers.push(NetworkPolicyPeer { namespace_selector: namespaces, ..NetworkPolicyPeer::default() }),
        }
    }
    if !neighbor.ip_addresses.is_empty() {
        let ranges: Vec<String> = neighbor.ip_addresses.iter().filter_map(|entry| listed_range(entry)).collect();
        if ranges.is_empty() && peers.is_empty() {
            return None;
        }
        peers.extend(ranges.into_iter().map(range_peer));
    } else if !neighbor.ip_address.is_empty() {
        peers.push(range_peer(address_range(&neighbor.ip_address)));
    }
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    for port in &neighbor.ports {
        let Some(number) = port.port else {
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
    let service = !neighbor.service_ref_name.is_empty() || neighbor.service_selector.is_some() || !neighbor.entity.is_empty();
    service && neighbor.pod_selector.is_none() && neighbor.namespace_selector.is_none() && neighbor.ip_addresses.is_empty() && neighbor.ip_address.is_empty()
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
    use serde_json::{Value, json};

    use super::*;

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

    fn workload(kind: &str, namespace: &str, name: &str) -> WorkloadRef {
        WorkloadRef { api_version: String::new(), kind: kind.into(), namespace: namespace.into(), name: name.into(), container: None }
    }

    fn policy(workload: &WorkloadRef, profiles: &[DynamicObject]) -> anyhow::Result<Option<NetworkPolicySpec>> {
        let mut observed = Observed::default();
        for profile in profiles {
            observed.add(workload, profile)?;
        }
        Ok(observed.policy())
    }

    fn crowded(name: &str, neighbors: usize, ports: usize) -> DynamicObject {
        let neighbor = |index: usize| json!({"identifier": format!("n{index}"), "ipAddress": "192.0.2.1", "ports": (0..ports).map(|port| json!({"protocol": "TCP", "port": port})).collect::<Vec<_>>()});
        serde_json::from_value(json!({
            "metadata": {
                "name": name,
                "namespace": "default",
                "labels": {"kubescape.io/workload-kind": "Deployment", "kubescape.io/workload-name": "web"},
                "annotations": {"kubescape.io/status": "completed"}
            },
            "spec": {"egress": (0..neighbors).map(neighbor).collect::<Vec<_>>()}
        }))
        .unwrap()
    }

    fn checked(fixture: &str) -> usize {
        let cases: Vec<Case> = serde_json::from_str(fixture).unwrap();
        for case in &cases {
            let target = workload(&case.workload.kind, &case.workload.namespace, &case.workload.name);
            let generated = serde_json::to_value(policy(&target, &case.profiles).unwrap()).unwrap();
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

    #[test]
    fn malformed_profiles_are_errors() {
        let profile: DynamicObject = serde_json::from_value(json!({
            "metadata": {
                "name": "replicaset-web-7d9c5-app-1a2b",
                "namespace": "default",
                "labels": {"kubescape.io/workload-kind": "Deployment", "kubescape.io/workload-name": "web"},
                "annotations": {"kubescape.io/status": "completed"}
            },
            "spec": {"egress": "everything"}
        }))
        .unwrap();
        let error = policy(&workload("Deployment", "default", "web"), &[profile]).unwrap_err();
        assert_eq!(error.to_string(), "reading the container profile replicaset-web-7d9c5-app-1a2b");
    }

    #[test]
    fn oversized_profiles_give_no_policy() {
        let web = workload("Deployment", "default", "web");
        assert!(policy(&web, &[crowded("app", MAX_NEIGHBORS, 1)]).unwrap().is_some());
        let neighbors = policy(&web, &[crowded("app", MAX_NEIGHBORS / 2 + 1, 1), crowded("metrics", MAX_NEIGHBORS / 2, 1)]).unwrap_err();
        assert!(neighbors.downcast_ref::<TooLarge>().is_some(), "{neighbors}");
        assert_eq!(neighbors.to_string(), "the container profiles of web record more than 1000 neighbors");
        assert!(policy(&web, &[crowded("app", 1, MAX_PORTS)]).unwrap().is_some());
        let ports = policy(&web, &[crowded("app", 2, MAX_PORTS / 2 + 1)]).unwrap_err();
        assert!(ports.downcast_ref::<TooLarge>().is_some(), "{ports}");
        assert_eq!(ports.to_string(), "the container profiles of web record more than 10000 ports");
        let mut listed = crowded("app", 1, 1);
        listed.data["spec"]["egress"][0]["ipAddresses"] = json!((0..=MAX_ADDRESSES).map(|index| format!("198.51.100.{}", index % 256)).collect::<Vec<_>>());
        let addresses = policy(&web, &[listed]).unwrap_err();
        assert!(addresses.downcast_ref::<TooLarge>().is_some(), "{addresses}");
        assert_eq!(addresses.to_string(), "the container profiles of web record more than 10000 addresses");
    }
}
