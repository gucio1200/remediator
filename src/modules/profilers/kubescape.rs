use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::Context as _;
use async_trait::async_trait;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
use kube::api::{Api, ApiResource, DynamicObject, GetParams, GroupVersionKind, ListParams};
use kube::core::Status;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

use super::{Neighbor, Port, Profile, Profiler, Service, Traffic};
use crate::api::WorkloadRef;
use crate::tools::body::capped;

const KIND_LABEL: &str = "kubescape.io/workload-kind";
const NAME_LABEL: &str = "kubescape.io/workload-name";
const CONTAINER_LABEL: &str = "kubescape.io/workload-container-name";
const SERIES_ANNOTATION: &str = "kubescape.io/report-series-id";
const STATUS_ANNOTATION: &str = "kubescape.io/status";
const COMPLETION_ANNOTATION: &str = "kubescape.io/completion";
const MANAGED_BY_ANNOTATION: &str = "kubescape.io/managed-by";
const MANAGED_BY_USER: &str = "User";
const AVAILABLE: [&str; 2] = ["ready", "completed"];
const WRITE_FLAGS: [&str; 5] = ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"];
const LABEL_LENGTH: usize = 63;
const MAX_PROFILE_BYTES: usize = 5 << 20;
const MAX_NEIGHBORS: usize = 1000;
const MAX_PORTS: usize = 10_000;
const MAX_ADDRESSES: usize = 10_000;

pub struct Kubescape;

#[async_trait]
impl Profiler for Kubescape {
    fn origin(&self) -> &'static str {
        "the Kubescape container profiles"
    }

    async fn profiles(&self, client: &kube::Client, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> anyhow::Result<Vec<Profile>> {
        let api = api(client, workload);
        let listed = listed(&api, workload, |status| status.is_not_found() || status.is_forbidden()).await;
        let listed = listed.with_context(|| format!("list container profiles of {}/{}", workload.namespace, workload.name))?;
        let mut found = Vec::new();
        for name in newest(workload, containers, &listed) {
            if let Some(profile) = read(client, &api, name, ["request", "read"]).await? {
                found.push(Profile::from(&profile));
            }
        }
        Ok(found)
    }

    async fn traffic(&self, client: &kube::Client, workload: &WorkloadRef) -> anyhow::Result<Option<Traffic>> {
        let api = api(client, workload);
        let listed = listed(&api, workload, Status::is_not_found).await.with_context(|| format!("listing the container profiles of {}", workload.name))?;
        let mut observed = Observed::default();
        for name in listed.iter().filter(|profile| available(workload, profile)).filter_map(|profile| profile.metadata.name.as_deref()) {
            if let Some(profile) = read(client, &api, name, ["requesting", "reading"]).await? {
                observed.add(workload, &profile)?;
            }
        }
        Ok(observed.traffic)
    }
}

fn api(client: &kube::Client, workload: &WorkloadRef) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "ContainerProfile");
    Api::namespaced_with(client.clone(), &workload.namespace, &ApiResource::from_gvk_with_plural(&gvk, "containerprofiles"))
}

async fn listed(api: &Api<DynamicObject>, workload: &WorkloadRef, absent: impl Fn(&Status) -> bool) -> kube::Result<Vec<DynamicObject>> {
    if workload.name.is_empty() || workload.name.len() > LABEL_LENGTH {
        return Ok(Vec::new());
    }
    match api.list(&ListParams::default().labels(&format!("{NAME_LABEL}={}", workload.name))).await {
        Ok(list) => Ok(list.items),
        Err(kube::Error::Api(status)) if absent(&status) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

async fn read(client: &kube::Client, api: &Api<DynamicObject>, name: &str, [request, read]: [&str; 2]) -> anyhow::Result<Option<DynamicObject>> {
    let get = kube::core::Request::new(api.resource_url()).get(name, &GetParams::default()).with_context(|| format!("{request} the container profile {name}"))?;
    let body = match client.request_stream(get).await {
        Ok(body) => body,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("{read} the container profile {name}")),
    };
    let body = capped(body, MAX_PROFILE_BYTES).await.with_context(|| format!("{read} the container profile {name}"))?;
    let body = body.ok_or_else(|| TooLarge(format!("the container profile {name} is larger than {} MiB", MAX_PROFILE_BYTES >> 20)))?;
    serde_json::from_slice(&body).map(Some).with_context(|| format!("the container profile {name} is not a Kubernetes object"))
}

#[derive(Debug)]
struct TooLarge(String);

impl fmt::Display for TooLarge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for TooLarge {}

fn label<'a>(profile: &'a DynamicObject, key: &str) -> Option<&'a str> {
    profile.metadata.labels.as_ref().and_then(|labels| labels.get(key)).map(String::as_str)
}

fn annotation<'a>(profile: &'a DynamicObject, key: &str) -> Option<&'a str> {
    profile.metadata.annotations.as_ref().and_then(|annotations| annotations.get(key)).map(String::as_str)
}

fn newest<'a>(workload: &WorkloadRef, containers: Option<&BTreeSet<String>>, profiles: &'a [DynamicObject]) -> Vec<&'a str> {
    let mut newest: BTreeMap<&str, &DynamicObject> = BTreeMap::new();
    for profile in profiles.iter().filter(|profile| learned(workload, profile) && !series(profile)) {
        let container = label(profile, CONTAINER_LABEL).unwrap_or_default();
        if containers.is_some_and(|wanted| !wanted.contains(container)) {
            continue;
        }
        let newer = newest.get(container).is_none_or(|current| profile.metadata.creation_timestamp > current.metadata.creation_timestamp);
        if newer {
            newest.insert(container, profile);
        }
    }
    newest.into_values().filter_map(|profile| profile.metadata.name.as_deref()).collect()
}

fn learned(workload: &WorkloadRef, profile: &DynamicObject) -> bool {
    label(profile, NAME_LABEL).unwrap_or_default() == workload.name && label(profile, KIND_LABEL).unwrap_or_default().eq_ignore_ascii_case(&workload.kind)
}

fn series(profile: &DynamicObject) -> bool {
    let name = profile.metadata.name.as_deref().unwrap_or_default();
    let suffixed = name.rsplit_once('-').is_some_and(|(_, tail)| tail.len() == 32 && tail.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    suffixed || annotation(profile, SERIES_ANNOTATION).is_some()
}

fn complete(profile: &DynamicObject) -> bool {
    annotation(profile, STATUS_ANNOTATION) == Some("completed") && annotation(profile, COMPLETION_ANNOTATION) == Some("complete")
}

fn available(workload: &WorkloadRef, profile: &DynamicObject) -> bool {
    let usable = annotation(profile, MANAGED_BY_ANNOTATION) == Some(MANAGED_BY_USER) || annotation(profile, STATUS_ANNOTATION).is_some_and(|status| AVAILABLE.contains(&status));
    profile.metadata.namespace.as_deref() == Some(workload.namespace.as_str())
        && label(profile, KIND_LABEL).is_some_and(|kind| kind.eq_ignore_ascii_case(&workload.kind))
        && label(profile, NAME_LABEL) == Some(workload.name.as_str())
        && usable
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LearnedSpec {
    capabilities: Option<Vec<String>>,
    execs: Option<Vec<Exec>>,
    opens: Option<Vec<Open>>,
    syscalls: Option<Vec<String>>,
    ingress: Option<Vec<LearnedPeer>>,
    egress: Option<Vec<LearnedPeer>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Exec {
    path: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Open {
    path: String,
    flags: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct LearnedPeer {
    identifier: String,
    dns: String,
    dns_names: Option<Vec<String>>,
    ports: Option<Vec<LearnedPort>>,
    pod_selector: Option<Labels>,
    namespace_selector: Option<Labels>,
    ip_address: String,
    ip_addresses: Option<Vec<String>>,
    service_ref_namespace: String,
    service_ref_name: String,
    service_selector: Option<Labels>,
    entity: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Labels {
    match_labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LearnedPort {
    name: String,
    protocol: String,
    port: Option<i32>,
}

impl From<&DynamicObject> for Profile {
    fn from(profile: &DynamicObject) -> Profile {
        let spec = profile.data.get("spec").and_then(|spec| LearnedSpec::deserialize(spec).ok()).unwrap_or_default();
        let opens = spec.opens.unwrap_or_default();
        Profile {
            container: label(profile, CONTAINER_LABEL).unwrap_or_default().to_string(),
            complete: complete(profile),
            capabilities: spec.capabilities.unwrap_or_default(),
            execs: spec.execs.into_iter().flatten().map(|exec| exec.path).collect(),
            writes: opens.iter().filter(|open| writes(open)).map(|open| open.path.clone()).collect(),
            opens: opens.into_iter().map(|open| open.path).collect(),
            syscalls: spec.syscalls.unwrap_or_default(),
            ingress: spec.ingress.into_iter().flatten().map(Neighbor::from).collect(),
            egress: spec.egress.into_iter().flatten().map(Neighbor::from).collect(),
        }
    }
}

fn writes(open: &Open) -> bool {
    open.flags.iter().flatten().any(|flag| WRITE_FLAGS.contains(&flag.as_str()))
}

impl From<LearnedPeer> for Neighbor {
    fn from(peer: LearnedPeer) -> Neighbor {
        let known = !peer.service_ref_name.is_empty() || peer.service_selector.is_some();
        Neighbor {
            identifier: peer.identifier,
            dns_names: peer.dns_names.into_iter().flatten().chain([peer.dns]).collect(),
            service: known.then(|| Service { namespace: peer.service_ref_namespace, name: peer.service_ref_name, selector: peer.service_selector.map(LabelSelector::from) }),
            pods: peer.pod_selector.map(LabelSelector::from),
            namespaces: peer.namespace_selector.map(LabelSelector::from),
            entity: peer.entity,
            address: peer.ip_address,
            ranges: peer.ip_addresses.unwrap_or_default(),
            ports: peer.ports.into_iter().flatten().map(Port::from).collect(),
        }
    }
}

impl From<Labels> for LabelSelector {
    fn from(labels: Labels) -> LabelSelector {
        LabelSelector { match_labels: labels.match_labels, match_expressions: None }
    }
}

impl From<LearnedPort> for Port {
    fn from(port: LearnedPort) -> Port {
        let number = port.port.or_else(|| port.name.rsplit('-').next()?.parse().ok());
        Port { name: port.name, protocol: port.protocol, number }
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", expecting = "struct Spec")]
struct TrafficSpec {
    #[serde(deserialize_with = "nullable")]
    match_labels: BTreeMap<String, String>,
    #[serde(deserialize_with = "nullable")]
    match_expressions: Vec<LabelSelectorRequirement>,
    #[serde(deserialize_with = "nullable")]
    ingress: Vec<TrafficPeer>,
    #[serde(deserialize_with = "nullable")]
    egress: Vec<TrafficPeer>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", expecting = "struct Neighbor")]
struct TrafficPeer {
    #[serde(deserialize_with = "nullable")]
    ports: Vec<TrafficPort>,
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
#[serde(default, expecting = "struct Port")]
struct TrafficPort {
    #[serde(deserialize_with = "nullable")]
    protocol: String,
    port: Option<i32>,
}

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

impl From<TrafficPeer> for Neighbor {
    fn from(peer: TrafficPeer) -> Neighbor {
        let known = !peer.service_ref_name.is_empty() || peer.service_selector.is_some();
        Neighbor {
            service: known.then(|| Service { name: peer.service_ref_name, ..Service::default() }),
            pods: peer.pod_selector,
            namespaces: peer.namespace_selector,
            entity: peer.entity,
            address: peer.ip_address,
            ranges: peer.ip_addresses,
            ports: peer.ports.into_iter().map(|port| Port { protocol: port.protocol, number: port.port, ..Port::default() }).collect(),
            ..Neighbor::default()
        }
    }
}

#[derive(Default)]
struct Observed {
    traffic: Option<Traffic>,
    neighbors: usize,
    ports: usize,
    addresses: usize,
}

impl Observed {
    fn add(&mut self, workload: &WorkloadRef, profile: &DynamicObject) -> anyhow::Result<()> {
        if !available(workload, profile) {
            return Ok(());
        }
        let spec = match profile.data.get("spec").filter(|spec| !spec.is_null()) {
            Some(spec) => TrafficSpec::deserialize(spec).with_context(|| format!("reading the container profile {}", profile.metadata.name.as_deref().unwrap_or_default()))?,
            None => TrafficSpec::default(),
        };
        self.count(workload, &spec)?;
        let pods = LabelSelector { match_labels: Some(spec.match_labels), match_expressions: Some(spec.match_expressions) };
        let traffic = self.traffic.get_or_insert_with(|| Traffic { pods, ..Traffic::default() });
        traffic.ingress.extend(spec.ingress.into_iter().map(Neighbor::from));
        traffic.egress.extend(spec.egress.into_iter().map(Neighbor::from));
        Ok(())
    }

    fn count(&mut self, workload: &WorkloadRef, spec: &TrafficSpec) -> anyhow::Result<()> {
        for peer in spec.ingress.iter().chain(&spec.egress) {
            self.neighbors += 1;
            self.ports += peer.ports.len();
            self.addresses += peer.ip_addresses.len() + usize::from(!peer.ip_address.is_empty());
        }
        let exceeded = [(self.neighbors, MAX_NEIGHBORS, "neighbors"), (self.ports, MAX_PORTS, "ports"), (self.addresses, MAX_ADDRESSES, "addresses")];
        match exceeded.into_iter().find(|(count, limit, _)| count > limit) {
            Some((_, limit, what)) => Err(TooLarge(format!("the container profiles of {} record more than {limit} {what}", workload.name)).into()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::http::StatusCode;
    use serde_json::{Value, json};

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;

    const SERIES_SUFFIX: &str = "0123456789abcdef0123456789abcdef";
    const PROFILES: &str = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/store/containerprofiles";

    fn workload(kind: &str, name: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: "store".into(), name: name.into(), container: None }
    }

    pub(crate) fn profile(name: &str, workload: &str, container: &str, created: &str, completion: &str, spec: Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "ContainerProfile",
            "metadata": {
                "name": name,
                "namespace": "store",
                "creationTimestamp": created,
                "labels": {KIND_LABEL: "Deployment", NAME_LABEL: workload, CONTAINER_LABEL: container},
                "annotations": {STATUS_ANNOTATION: "completed", COMPLETION_ANNOTATION: completion}
            },
            "spec": spec
        }))
        .unwrap()
    }

    pub(crate) fn app_spec() -> Value {
        json!({
            "architectures": ["amd64"],
            "capabilities": ["NET_BIND_SERVICE", "CHOWN"],
            "execs": [{"path": "/app/bin/Shop", "args": ["/app/bin/Shop", "--nobrowser"]}, {"path": "/bin/sh"}],
            "opens": [
                {"path": "/config/shop.db", "flags": ["O_RDWR", "O_CREAT", "O_CLOEXEC"]},
                {"path": "/etc/ssl/certs/ca-certificates.crt", "flags": ["O_RDONLY", "O_CLOEXEC"]},
                {"path": "/usr/lib/libssl.so.3", "flags": ["O_RDONLY", "O_CLOEXEC"]},
                {"path": "/usr/lib/libsqlite3.so", "flags": ["O_RDONLY"]},
                {"path": "/tmp/upload", "flags": null}
            ],
            "syscalls": ["read", "write"],
            "ingress": [{
                "identifier": "a1", "type": "internal", "dns": "", "dnsNames": null, "ipAddress": "",
                "ports": [{"name": "TCP-8989", "protocol": "TCP", "port": 8989}],
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}},
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "network"}}
            }],
            "egress": [
                {"identifier": "b1", "type": "external", "dns": "", "dnsNames": ["updates.example.com."], "ipAddress": "",
                 "ports": [{"name": "", "protocol": "TCP", "port": 443}], "podSelector": null, "namespaceSelector": null},
                {"identifier": "b2", "type": "internal", "dns": "", "dnsNames": null, "ipAddress": "", "ports": [],
                 "serviceRefNamespace": "depot", "serviceRefName": "transfer"},
                {"identifier": "b3", "type": "internal", "dns": "", "ipAddress": "", "entity": "host", "ports": null}
            ]
        })
    }

    pub(crate) fn neighbor(fields: Value) -> Neighbor {
        serde_json::from_value::<LearnedPeer>(fields).unwrap().into()
    }

    pub(crate) fn traffic(workload: &WorkloadRef, profiles: &[DynamicObject]) -> anyhow::Result<Option<Traffic>> {
        let mut observed = Observed::default();
        for profile in profiles {
            observed.add(workload, profile)?;
        }
        Ok(observed.traffic)
    }

    #[test]
    fn newest_learned_profile_per_container_wins() {
        let profiles = vec![
            profile("replicaset-shop-aaa-app-1111", "shop", "app", "2026-11-01T10:00:00Z", "complete", json!({"capabilities": ["SYS_ADMIN"]})),
            profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", app_spec()),
            profile(&format!("replicaset-shop-bbb-app-2222-{SERIES_SUFFIX}"), "shop", "app", "2026-12-05T10:00:00Z", "complete", json!({"capabilities": ["SYS_PTRACE"]})),
            profile("replicaset-shop-bbb-exporter-3333", "shop", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": null, "execs": [{"path": "/exporter"}]})),
            profile("replicaset-shop-mcp-ccc-app-4444", "shop-mcp", "app", "2026-12-06T10:00:00Z", "complete", json!({"capabilities": ["NET_RAW"]})),
        ];
        assert_eq!(newest(&workload("Deployment", "shop"), None, &profiles), vec!["replicaset-shop-bbb-app-2222", "replicaset-shop-bbb-exporter-3333"]);
        let wanted = BTreeSet::from(["app".to_string()]);
        assert_eq!(newest(&workload("Deployment", "shop"), Some(&wanted), &profiles), vec!["replicaset-shop-bbb-app-2222"]);
    }

    #[test]
    fn series_and_foreign_profiles_are_ignored() {
        let mut annotated = profile("replicaset-shop-bbb-app-5555", "shop", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        annotated.metadata.annotations.get_or_insert_default().insert(SERIES_ANNOTATION.into(), "series".into());
        let suffixed = profile(&format!("replicaset-shop-bbb-app-{SERIES_SUFFIX}"), "shop", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        let profiles = vec![annotated, suffixed];
        assert!(newest(&workload("Deployment", "shop"), None, &profiles).is_empty());
        let other = vec![profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", app_spec())];
        assert!(newest(&workload("StatefulSet", "shop"), None, &other).is_empty());
        assert_eq!(newest(&workload("deployment", "shop"), None, &other).len(), 1);
    }

    #[test]
    fn broken_specs_count_as_empty() {
        let odd = profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", json!({"capabilities": "all"}));
        let found = Profile::from(&odd);
        assert!(found.complete);
        assert!(found.capabilities.is_empty());
    }

    fn crowded(name: &str, neighbors: usize, ports: usize) -> DynamicObject {
        let neighbor = |index: usize| json!({"identifier": format!("n{index}"), "ipAddress": "192.0.2.1", "ports": (0..ports).map(|port| json!({"protocol": "TCP", "port": port})).collect::<Vec<_>>()});
        profile(name, "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"egress": (0..neighbors).map(neighbor).collect::<Vec<_>>()}))
    }

    #[test]
    fn malformed_profiles_are_errors() {
        let malformed = profile("replicaset-web-7d9c5-app-1a2b", "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"egress": "everything"}));
        let error = traffic(&workload("Deployment", "web"), &[malformed]).unwrap_err();
        assert_eq!(error.to_string(), "reading the container profile replicaset-web-7d9c5-app-1a2b");
    }

    #[test]
    fn malformed_profiles_say_what_was_expected() {
        let cases = [
            (json!("all"), "struct Spec"),
            (json!({"egress": "all"}), "a sequence"),
            (json!({"egress": ["all"]}), "struct Neighbor"),
            (json!({"ingress": [{"ports": ["all"]}]}), "struct Port"),
        ];
        for (spec, expected) in cases {
            let malformed = profile("app", "web", "app", "2026-12-01T10:00:00Z", "complete", spec);
            let error = traffic(&workload("Deployment", "web"), &[malformed]).unwrap_err();
            assert_eq!(format!("{error:#}"), format!("reading the container profile app: invalid type: string \"all\", expected {expected}"));
        }
    }

    #[test]
    fn oversized_profiles_give_no_traffic() {
        let web = workload("Deployment", "web");
        assert!(traffic(&web, &[crowded("app", MAX_NEIGHBORS, 1)]).unwrap().is_some());
        let neighbors = traffic(&web, &[crowded("app", MAX_NEIGHBORS / 2 + 1, 1), crowded("metrics", MAX_NEIGHBORS / 2, 1)]).unwrap_err();
        assert!(neighbors.downcast_ref::<TooLarge>().is_some(), "{neighbors}");
        assert_eq!(neighbors.to_string(), "the container profiles of web record more than 1000 neighbors");
        assert!(traffic(&web, &[crowded("app", 1, MAX_PORTS)]).unwrap().is_some());
        let ports = traffic(&web, &[crowded("app", 2, MAX_PORTS / 2 + 1)]).unwrap_err();
        assert!(ports.downcast_ref::<TooLarge>().is_some(), "{ports}");
        assert_eq!(ports.to_string(), "the container profiles of web record more than 10000 ports");
        let mut listed = crowded("app", 1, 1);
        listed.data["spec"]["egress"][0]["ipAddresses"] = json!((0..=MAX_ADDRESSES).map(|index| format!("198.51.100.{}", index % 256)).collect::<Vec<_>>());
        let addresses = traffic(&web, &[listed]).unwrap_err();
        assert!(addresses.downcast_ref::<TooLarge>().is_some(), "{addresses}");
        assert_eq!(addresses.to_string(), "the container profiles of web record more than 10000 addresses");
    }

    fn refused(code: u16, reason: &str) -> Value {
        json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": reason, "message": "no", "code": code})
    }

    fn listing(profiles: &[&DynamicObject]) -> Value {
        json!({"apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1", "kind": "ContainerProfileList", "metadata": {}, "items": profiles})
    }

    pub(crate) async fn recorded(profiles: &[&DynamicObject], others: Vec<(&str, StatusCode, Value)>) -> kube::Client {
        let paths: Vec<String> = profiles.iter().map(|stored| format!("{PROFILES}/{}", stored.metadata.name.as_deref().unwrap())).collect();
        let bodies = paths.iter().map(String::as_str).zip(profiles).map(|(path, stored)| (path, StatusCode::OK, json!(stored)));
        storage(bodies.chain([(PROFILES, StatusCode::OK, listing(profiles))]).chain(others).collect()).await.0
    }

    #[tokio::test]
    async fn a_refused_list_means_no_profiles_but_unreadable_traffic() {
        let cases = [
            (StatusCode::NOT_FOUND, "NotFound", Ok(0), Ok(false)),
            (StatusCode::FORBIDDEN, "Forbidden", Ok(0), Err("listing the container profiles of web")),
            (StatusCode::INTERNAL_SERVER_ERROR, "InternalError", Err("list container profiles of store/web"), Err("listing the container profiles of web")),
        ];
        for (status, reason, profiles, observed) in cases {
            let (client, _) = storage(vec![(PROFILES, status, refused(status.as_u16(), reason))]).await;
            let web = workload("Deployment", "web");
            let found = Kubescape.profiles(&client, &web, None).await.map(|found| found.len()).map_err(|error| error.to_string());
            assert_eq!(found, profiles.map_err(str::to_string), "{reason}");
            let found = Kubescape.traffic(&client, &web).await.map(|found| found.is_some()).map_err(|error| error.to_string());
            assert_eq!(found, observed.map_err(str::to_string), "{reason}");
        }
    }

    #[tokio::test]
    async fn a_name_that_no_label_holds_is_not_looked_up() {
        for name in [String::new(), "w".repeat(LABEL_LENGTH + 1)] {
            let (client, requests) = storage(Vec::new()).await;
            let worker = workload("Deployment", &name);
            assert!(Kubescape.profiles(&client, &worker, None).await.unwrap().is_empty());
            assert!(Kubescape.traffic(&client, &worker).await.unwrap().is_none());
            assert!(requests.lock().unwrap().is_empty(), "{name:?}");
        }
    }

    #[tokio::test]
    async fn runtime_facts_and_traffic_come_from_profiles_picked_by_their_own_rules() {
        let old = profile("replicaset-web-aaa-app-1111", "web", "app", "2026-11-01T10:00:00Z", "complete", json!({"egress": [{"ipAddress": "192.0.2.1"}]}));
        let new = profile("replicaset-web-bbb-app-2222", "web", "app", "2026-12-01T10:00:00Z", "partial", json!({"egress": [{"ipAddress": "192.0.2.2"}]}));
        let mut learning = profile("replicaset-web-ccc-app-3333", "web", "app", "2026-12-02T10:00:00Z", "partial", json!({"egress": [{"ipAddress": "192.0.2.3"}]}));
        learning.metadata.annotations.get_or_insert_default().insert(STATUS_ANNOTATION.into(), "learning".into());
        let gone = profile("replicaset-web-ddd-app-4444", "web", "sidecar", "2026-12-03T10:00:00Z", "complete", json!({}));
        let deleted = format!("{PROFILES}/replicaset-web-ddd-app-4444");
        let client = recorded(&[&old, &new, &learning, &gone], vec![(deleted.as_str(), StatusCode::NOT_FOUND, refused(404, "NotFound"))]).await;
        let web = workload("Deployment", "web");
        let addresses = |neighbors: &[Neighbor]| neighbors.iter().map(|neighbor| neighbor.address.clone()).collect::<Vec<_>>();
        let profiles = Kubescape.profiles(&client, &web, None).await.unwrap();
        assert_eq!(profiles.iter().map(|profile| (profile.container.as_str(), profile.complete, addresses(&profile.egress))).collect::<Vec<_>>(), [("app", false, vec!["192.0.2.3".to_string()])]);
        let traffic = Kubescape.traffic(&client, &web).await.unwrap().unwrap();
        assert_eq!(addresses(&traffic.egress), ["192.0.2.1", "192.0.2.2"]);
    }

    #[tokio::test]
    async fn read_failures_name_the_profile() {
        const NAME: &str = "replicaset-web-bbb-app-2222";
        let path = format!("{PROFILES}/{NAME}");
        let stored = profile(NAME, "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"padding": "x".repeat(MAX_PROFILE_BYTES)}));
        let cases = [
            (StatusCode::FORBIDDEN, refused(403, "Forbidden"), ["read the container profile replicaset-web-bbb-app-2222", "reading the container profile replicaset-web-bbb-app-2222"]),
            (StatusCode::OK, json!(stored), ["the container profile replicaset-web-bbb-app-2222 is larger than 5 MiB"; 2]),
            (StatusCode::OK, json!(["web"]), ["the container profile replicaset-web-bbb-app-2222 is not a Kubernetes object"; 2]),
        ];
        let web = workload("Deployment", "web");
        let listed = profile(NAME, "web", "app", "2026-12-01T10:00:00Z", "complete", json!({}));
        for (status, body, [runtime, observed]) in cases {
            let (client, _) = storage(vec![(PROFILES, StatusCode::OK, listing(&[&listed])), (path.as_str(), status, body)]).await;
            assert_eq!(Kubescape.profiles(&client, &web, None).await.unwrap_err().to_string(), runtime);
            assert_eq!(Kubescape.traffic(&client, &web).await.unwrap_err().to_string(), observed);
        }
    }
}
