use std::collections::{BTreeMap, BTreeSet};
use std::iter::once;
use std::net::IpAddr;

use anyhow::{Context as _, Result, ensure};
use futures::{AsyncRead, AsyncReadExt};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::{Api, ApiResource, DynamicObject, GetParams, GroupVersionKind, ListParams};
use serde::Deserialize;

use super::{limited, optional};
use crate::api::{RuntimeFacts, WorkloadRef};
use crate::context::Context;
use crate::tools::posture::ContainerEvidence;

const KIND_LABEL: &str = "kubescape.io/workload-kind";
const NAME_LABEL: &str = "kubescape.io/workload-name";
const CONTAINER_LABEL: &str = "kubescape.io/workload-container-name";
const SERIES_ANNOTATION: &str = "kubescape.io/report-series-id";
const STATUS_ANNOTATION: &str = "kubescape.io/status";
const COMPLETION_ANNOTATION: &str = "kubescape.io/completion";
const WRITE_FLAGS: [&str; 5] = ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"];
const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";
const MAX_PROFILE_BYTES: usize = 5 << 20;
const TOKEN_PATHS: [&str; 2] = ["/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount"];
const API_NAMESPACE: &str = "default";
const API_SERVICE: &str = "kubernetes";
const API_NAMES: [&str; 2] = ["kubernetes.default", "kube-apiserver"];
const API_PORT: i32 = 6443;
const ANY_LABEL: [&str; 2] = ["*", "\u{22EF}"];

pub struct Profile {
    complete: bool,
    container: String,
    spec: ProfileSpec,
}

impl From<&DynamicObject> for Profile {
    fn from(profile: &DynamicObject) -> Profile {
        Profile { complete: complete(profile), container: label(profile, CONTAINER_LABEL).to_string(), spec: spec(profile) }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProfileSpec {
    capabilities: Option<Vec<String>>,
    execs: Option<Vec<Exec>>,
    opens: Option<Vec<Open>>,
    syscalls: Option<Vec<String>>,
    ingress: Option<Vec<Neighbor>>,
    egress: Option<Vec<Neighbor>>,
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
struct Neighbor {
    identifier: String,
    dns: String,
    dns_names: Option<Vec<String>>,
    ports: Option<Vec<Port>>,
    pod_selector: Option<Selector>,
    namespace_selector: Option<Selector>,
    ip_address: String,
    ip_addresses: Option<Vec<String>>,
    service_ref_namespace: String,
    service_ref_name: String,
    service_selector: Option<Selector>,
    entity: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Selector {
    match_labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Port {
    name: String,
    protocol: String,
    port: Option<i32>,
}

pub struct ApiServer {
    addresses: Vec<IpAddr>,
    labels: BTreeMap<String, String>,
}

impl ApiServer {
    pub async fn read(client: &kube::Client) -> Result<ApiServer> {
        let services = Api::<Service>::namespaced(client.clone(), API_NAMESPACE);
        let service = services.get(API_SERVICE).await.with_context(|| format!("read the Service {API_NAMESPACE}/{API_SERVICE}"))?;
        let slices = Api::<EndpointSlice>::namespaced(client.clone(), API_NAMESPACE);
        let params = ListParams::default().labels(&format!("kubernetes.io/service-name={API_SERVICE}"));
        let slices = slices.list(&params).await.with_context(|| format!("list the endpoints of {API_NAMESPACE}/{API_SERVICE}"))?;
        let endpoints = slices.into_iter().flat_map(|slice| slice.endpoints.into_iter().flatten()).flat_map(|endpoint| endpoint.addresses);
        let own = service.spec.and_then(|spec| spec.cluster_ips).unwrap_or_default();
        let addresses: Vec<IpAddr> = own.into_iter().chain(endpoints).filter_map(|address| address.parse().ok()).collect();
        ensure!(!addresses.is_empty(), "the Service {API_NAMESPACE}/{API_SERVICE} has no address");
        Ok(ApiServer { addresses, labels: service.metadata.labels.unwrap_or_default() })
    }

    fn reached_by(&self, neighbor: &Neighbor) -> bool {
        let [pods, namespaces, services] = [&neighbor.pod_selector, &neighbor.namespace_selector, &neighbor.service_selector].map(|selector| labels(selector.as_ref()));
        let texts = [pods, namespaces, services].into_iter().flatten().flatten().flat_map(|(key, value)| [key, value]);
        let mut names = dns_names(neighbor).chain(once(&neighbor.service_ref_name)).chain(texts);
        let own = |wanted: &BTreeMap<String, String>| wanted.iter().all(|(key, value)| self.labels.get(key) == Some(value));
        !neighbor.entity.is_empty()
            || (neighbor.service_ref_namespace == API_NAMESPACE && neighbor.service_ref_name == API_SERVICE)
            || names.any(|name| names_api(name))
            || neighbor.ports.iter().flatten().any(|port| number(port) == Some(API_PORT))
            || [pods, services].into_iter().flatten().any(own)
            || addresses(neighbor).any(|block| self.addresses.iter().any(|address| holds(block, *address)))
    }
}

fn container_profiles() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "ContainerProfile"), "containerprofiles")
}

pub async fn profiles(ctx: &Context, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> Result<Vec<Profile>> {
    profiles_with(&ctx.client, workload, containers).await
}

pub async fn profiles_with(client: &kube::Client, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> Result<Vec<Profile>> {
    if workload.name.is_empty() || workload.name.len() > 63 {
        return Ok(Vec::new());
    }
    let api = Api::<DynamicObject>::namespaced_with(client.clone(), &workload.namespace, &container_profiles());
    let params = ListParams::default().labels(&format!("{NAME_LABEL}={}", workload.name));
    let listed = optional(api.list(&params).await.map(|list| list.items)).with_context(|| format!("list container profiles of {}/{}", workload.namespace, workload.name))?;
    let mut found = Vec::new();
    for name in chosen(workload, containers, &listed) {
        if let Some(profile) = read(client, &api, name).await? {
            found.push(Profile::from(&profile));
        }
    }
    Ok(found)
}

pub async fn container_evidence(client: &kube::Client, workload: &WorkloadRef, api: Option<&ApiServer>) -> Result<BTreeMap<String, ContainerEvidence>> {
    Ok(evidence(&profiles_with(client, workload, None).await?, api))
}

pub fn evidence(profiles: &[Profile], api: Option<&ApiServer>) -> BTreeMap<String, ContainerEvidence> {
    profiles
        .iter()
        .filter(|profile| !profile.container.is_empty())
        .map(|profile| {
            let spec = &profile.spec;
            let opens = || spec.opens.iter().flatten();
            let found = ContainerEvidence {
                complete: profile.complete,
                capabilities: spec.capabilities.iter().flatten().map(|capability| crate::tools::posture::normalize_capability(capability)).collect(),
                execs: spec.execs.iter().flatten().map(|exec| exec.path.clone()).filter(|path| !path.is_empty()).collect(),
                writes: opens().filter(|open| writes(open)).map(|open| open.path.clone()).collect(),
                syscalls: spec.syscalls.iter().flatten().cloned().collect(),
                calls_api: api.map(|api| spec.egress.iter().flatten().any(|neighbor| api.reached_by(neighbor))),
                token: opens().any(|open| TOKEN_PATHS.iter().any(|token| open.path.starts_with(token))),
            };
            (profile.container.clone(), found)
        })
        .collect()
}

fn chosen<'a>(workload: &WorkloadRef, containers: Option<&BTreeSet<String>>, profiles: &'a [DynamicObject]) -> Vec<&'a str> {
    let mut newest: BTreeMap<&str, &DynamicObject> = BTreeMap::new();
    for profile in profiles.iter().filter(|profile| belongs(profile, workload) && !series(profile)) {
        let container = label(profile, CONTAINER_LABEL);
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

async fn read(client: &kube::Client, api: &Api<DynamicObject>, name: &str) -> Result<Option<DynamicObject>> {
    let request = kube::core::Request::new(api.resource_url()).get(name, &GetParams::default()).with_context(|| format!("request the container profile {name}"))?;
    let body = match client.request_stream(request).await {
        Ok(body) => body,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read the container profile {name}")),
    };
    let body = capped(body, MAX_PROFILE_BYTES).await.with_context(|| format!("read the container profile {name}"))?;
    let body = body.with_context(|| format!("the container profile {name} is larger than {} MiB", MAX_PROFILE_BYTES >> 20))?;
    serde_json::from_slice(&body).map(Some).with_context(|| format!("the container profile {name} is not a Kubernetes object"))
}

pub(crate) async fn capped(body: impl AsyncRead + Unpin, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut read = Vec::new();
    body.take(limit as u64 + 1).read_to_end(&mut read).await?;
    Ok((read.len() <= limit).then_some(read))
}

pub fn facts(profiles: &[Profile]) -> Option<RuntimeFacts> {
    if profiles.is_empty() {
        return None;
    }
    let specs = profiles.iter().map(|profile| &profile.spec);
    let opens = || specs.clone().flat_map(|spec| spec.opens.iter().flatten());
    Some(RuntimeFacts {
        profile_complete: profiles.iter().all(|profile| profile.complete),
        capabilities: limited(specs.clone().flat_map(|spec| spec.capabilities.iter().flatten().cloned())),
        execs: limited(specs.clone().flat_map(|spec| spec.execs.iter().flatten().map(|exec| exec.path.clone()))),
        writes: limited(opens().filter(|open| writes(open)).map(|open| open.path.clone())),
        ingress: limited(specs.clone().flat_map(|spec| spec.ingress.iter().flatten().map(peer))),
        egress: limited(specs.clone().flat_map(|spec| spec.egress.iter().flatten().map(peer))),
        loaded_packages: limited(opens().filter_map(|open| library(&open.path))),
    })
}

fn label<'a>(profile: &'a DynamicObject, key: &str) -> &'a str {
    profile.metadata.labels.as_ref().and_then(|labels| labels.get(key)).map(String::as_str).unwrap_or_default()
}

fn annotation<'a>(profile: &'a DynamicObject, key: &str) -> Option<&'a str> {
    profile.metadata.annotations.as_ref().and_then(|annotations| annotations.get(key)).map(String::as_str)
}

fn belongs(profile: &DynamicObject, workload: &WorkloadRef) -> bool {
    label(profile, NAME_LABEL) == workload.name && label(profile, KIND_LABEL).eq_ignore_ascii_case(&workload.kind)
}

fn series(profile: &DynamicObject) -> bool {
    let name = profile.metadata.name.as_deref().unwrap_or_default();
    let suffixed = name.rsplit_once('-').is_some_and(|(_, tail)| tail.len() == 32 && tail.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    suffixed || annotation(profile, SERIES_ANNOTATION).is_some()
}

fn complete(profile: &DynamicObject) -> bool {
    annotation(profile, STATUS_ANNOTATION) == Some("completed") && annotation(profile, COMPLETION_ANNOTATION) == Some("complete")
}

fn spec(profile: &DynamicObject) -> ProfileSpec {
    profile.data.get("spec").cloned().and_then(|spec| serde_json::from_value(spec).ok()).unwrap_or_default()
}

fn writes(open: &Open) -> bool {
    open.flags.iter().flatten().any(|flag| WRITE_FLAGS.contains(&flag.as_str()))
}

fn library(path: &str) -> Option<String> {
    let file = path.rsplit('/').next().unwrap_or(path);
    (file.ends_with(".so") || file.contains(".so.")).then(|| file.to_string())
}

fn labels(selector: Option<&Selector>) -> Option<&BTreeMap<String, String>> {
    selector?.match_labels.as_ref().filter(|labels| !labels.is_empty())
}

fn names_api(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let mut labels = name.split('.');
    let mut next = |wanted: &str| labels.next().is_some_and(|label| label == wanted || ANY_LABEL.contains(&label));
    API_NAMES.iter().any(|known| name.contains(known)) || (next(API_SERVICE) && next(API_NAMESPACE))
}

fn dns_names(neighbor: &Neighbor) -> impl Iterator<Item = &String> {
    neighbor.dns_names.iter().flatten().chain(once(&neighbor.dns))
}

fn addresses(neighbor: &Neighbor) -> impl Iterator<Item = &String> {
    neighbor.ip_addresses.iter().flatten().chain(once(&neighbor.ip_address)).filter(|address| !address.is_empty())
}

fn number(port: &Port) -> Option<i32> {
    port.port.or_else(|| port.name.rsplit('-').next()?.parse().ok())
}

fn holds(block: &str, address: IpAddr) -> bool {
    let (start, length) = block.split_once('/').unwrap_or((block, ""));
    let Ok(start) = start.parse() else {
        return true;
    };
    let ((start, width), (address, family)) = (aligned(start), aligned(address));
    let length = if length.is_empty() { Some(width) } else { length.parse().ok().filter(|length| *length <= width) };
    width == family && length.is_none_or(|length| (start ^ address).checked_shr(u128::BITS - length).unwrap_or_default() == 0)
}

fn aligned(address: IpAddr) -> (u128, u32) {
    match address.to_canonical() {
        IpAddr::V4(address) => (u128::from(u32::from(address)) << 96, 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    }
}

fn selector(selector: Option<&Selector>) -> Option<String> {
    let parts: Vec<String> = labels(selector)?
        .iter()
        .map(|(key, value)| if key == NAMESPACE_NAME_LABEL { value.clone() } else { format!("{key}={value}") })
        .collect();
    Some(parts.join(","))
}

fn peer_target(neighbor: &Neighbor) -> String {
    if let Some(name) = dns_names(neighbor).map(|name| name.trim_end_matches('.')).find(|name| !name.is_empty()) {
        return name.to_string();
    }
    if !neighbor.service_ref_name.is_empty() {
        return format!("service {}/{}", neighbor.service_ref_namespace, neighbor.service_ref_name);
    }
    match (selector(neighbor.pod_selector.as_ref()), selector(neighbor.namespace_selector.as_ref())) {
        (Some(pods), Some(namespaces)) => return format!("pods {pods} in {namespaces}"),
        (Some(pods), None) => return format!("pods {pods}"),
        (None, Some(namespaces)) => return format!("namespace {namespaces}"),
        (None, None) => {}
    }
    if !neighbor.entity.is_empty() {
        return neighbor.entity.clone();
    }
    addresses(neighbor).next().unwrap_or(&neighbor.identifier).to_string()
}

fn peer(neighbor: &Neighbor) -> String {
    let ports: Vec<String> = neighbor
        .ports
        .iter()
        .flatten()
        .map(|port| match port.port {
            _ if !port.name.is_empty() => port.name.clone(),
            Some(number) => format!("{}-{number}", port.protocol),
            None => port.protocol.clone(),
        })
        .filter(|port| !port.is_empty())
        .collect();
    let target = peer_target(neighbor);
    if ports.is_empty() { target } else { format!("{target} {}", ports.join(",")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERIES_SUFFIX: &str = "0123456789abcdef0123456789abcdef";

    fn workload(kind: &str, name: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: "media".into(), name: name.into(), container: None }
    }

    fn profile(name: &str, workload: &str, container: &str, created: &str, completion: &str, spec: serde_json::Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "ContainerProfile",
            "metadata": {
                "name": name,
                "namespace": "media",
                "creationTimestamp": created,
                "labels": {KIND_LABEL: "Deployment", NAME_LABEL: workload, CONTAINER_LABEL: container},
                "annotations": {STATUS_ANNOTATION: "completed", COMPLETION_ANNOTATION: completion}
            },
            "spec": spec
        }))
        .unwrap()
    }

    fn app_spec() -> serde_json::Value {
        json!({
            "architectures": ["amd64"],
            "capabilities": ["NET_BIND_SERVICE", "CHOWN"],
            "execs": [{"path": "/app/bin/Sonarr", "args": ["/app/bin/Sonarr", "--nobrowser"]}, {"path": "/bin/sh"}],
            "opens": [
                {"path": "/config/sonarr.db", "flags": ["O_RDWR", "O_CREAT", "O_CLOEXEC"]},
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
                "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: "network"}}
            }],
            "egress": [
                {"identifier": "b1", "type": "external", "dns": "", "dnsNames": ["updates.example.com."], "ipAddress": "",
                 "ports": [{"name": "", "protocol": "TCP", "port": 443}], "podSelector": null, "namespaceSelector": null},
                {"identifier": "b2", "type": "internal", "dns": "", "dnsNames": null, "ipAddress": "", "ports": [],
                 "serviceRefNamespace": "downloads", "serviceRefName": "qbittorrent"},
                {"identifier": "b3", "type": "internal", "dns": "", "ipAddress": "", "entity": "host", "ports": null}
            ]
        })
    }

    #[test]
    fn newest_learned_profile_per_container_wins() {
        let profiles = vec![
            profile("replicaset-sonarr-aaa-app-1111", "sonarr", "app", "2026-11-01T10:00:00Z", "complete", json!({"capabilities": ["SYS_ADMIN"]})),
            profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec()),
            profile(&format!("replicaset-sonarr-bbb-app-2222-{SERIES_SUFFIX}"), "sonarr", "app", "2026-12-05T10:00:00Z", "complete", json!({"capabilities": ["SYS_PTRACE"]})),
            profile("replicaset-sonarr-bbb-exporter-3333", "sonarr", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": null, "execs": [{"path": "/exporter"}]})),
            profile("replicaset-sonarr-mcp-ccc-app-4444", "sonarr-mcp", "app", "2026-12-06T10:00:00Z", "complete", json!({"capabilities": ["NET_RAW"]})),
        ];
        assert_eq!(chosen(&workload("Deployment", "sonarr"), None, &profiles), vec!["replicaset-sonarr-bbb-app-2222", "replicaset-sonarr-bbb-exporter-3333"]);
        let found = facts(&[Profile::from(&profiles[1]), Profile::from(&profiles[3])]).unwrap();
        assert!(!found.profile_complete);
        assert_eq!(found.capabilities, vec!["CHOWN", "NET_BIND_SERVICE"]);
        assert_eq!(found.execs, vec!["/app/bin/Sonarr", "/bin/sh", "/exporter"]);
        assert_eq!(found.writes, vec!["/config/sonarr.db"]);
        assert_eq!(found.loaded_packages, vec!["libsqlite3.so", "libssl.so.3"]);
        assert_eq!(found.ingress, vec!["pods app.kubernetes.io/name=envoy in network TCP-8989"]);
        assert_eq!(found.egress, vec!["host", "service downloads/qbittorrent", "updates.example.com TCP-443"]);
        let wanted = BTreeSet::from(["app".to_string()]);
        assert_eq!(chosen(&workload("Deployment", "sonarr"), Some(&wanted), &profiles), vec!["replicaset-sonarr-bbb-app-2222"]);
        assert!(facts(&[Profile::from(&profiles[1])]).unwrap().profile_complete);
    }

    #[test]
    fn evidence_stays_per_container_and_untruncated() {
        let mut spec = app_spec();
        spec["opens"].as_array_mut().unwrap().push(json!({"path": "/var/run/secrets/kubernetes.io/serviceaccount/token", "flags": ["O_RDONLY"]}));
        spec["syscalls"] = json!((0..40).map(|number| format!("call{number}")).collect::<Vec<_>>());
        let profiles = [
            Profile::from(&profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", spec)),
            Profile::from(&profile("replicaset-sonarr-bbb-exporter-3333", "sonarr", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": ["cap_net_raw"]}))),
        ];
        let found = evidence(&profiles, None);
        let app = &found["app"];
        assert!(app.complete && app.token);
        assert_eq!(app.syscalls.len(), 40);
        assert_eq!(app.capabilities, BTreeSet::from(["CHOWN".to_string(), "NET_BIND_SERVICE".to_string()]));
        assert_eq!(app.writes, BTreeSet::from(["/config/sonarr.db".to_string()]));
        assert!(app.execs.contains("/app/bin/Sonarr"));
        assert_eq!(app.calls_api, None);
        let exporter = &found["exporter"];
        assert!(!exporter.complete && !exporter.token);
        assert_eq!(exporter.capabilities, BTreeSet::from(["NET_RAW".to_string()]));
    }

    fn api_server() -> ApiServer {
        let labels = BTreeMap::from([("component".to_string(), "apiserver".to_string()), ("provider".to_string(), "kubernetes".to_string())]);
        ApiServer { addresses: ["10.96.0.1", "192.0.2.10", "fd00::10"].iter().map(|address| address.parse().unwrap()).collect(), labels }
    }

    #[test]
    fn peers_that_are_the_api_server_are_recognised() {
        let peer = |fields: serde_json::Value| serde_json::from_value::<Neighbor>(fields).unwrap();
        let web = json!([{"name": "TCP-443", "protocol": "TCP", "port": 443}]);
        let pods = |labels: serde_json::Value, namespace: &str| json!({"podSelector": {"matchLabels": labels}, "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: namespace}}, "ports": web});
        let api = [
            json!({"ipAddress": "10.96.0.1", "ports": web}),
            json!({"ipAddress": "192.0.2.10", "ports": [{"name": "TCP-9100", "protocol": "TCP", "port": 9100}]}),
            json!({"ipAddresses": ["198.51.100.7", "::ffff:192.0.2.10"]}),
            json!({"ipAddress": "fd00:0:0::10", "ports": web}),
            json!({"ipAddress": "192.0.2.10", "dns": "api.example.com.", "dnsNames": ["api.example.com."], "ports": web}),
            json!({"ipAddresses": ["192.0.2.0/24"], "ports": web}),
            json!({"ipAddresses": ["192.0.2.10/32"]}),
            json!({"ipAddresses": ["0.0.0.0/0"]}),
            json!({"ipAddresses": ["fd00::/64"]}),
            json!({"ipAddresses": ["*"]}),
            json!({"ipAddresses": ["198.51.100.0/33"]}),
            json!({"ipAddresses": ["unreadable"]}),
            json!({"ipAddress": "198.51.100.7", "ports": [{"name": "TCP-6443", "protocol": "TCP", "port": 6443}]}),
            json!({"ipAddress": "198.51.100.7", "ports": [{"name": "TCP-6443", "protocol": "TCP", "port": null}]}),
            json!({"dnsNames": ["cache.example.com.", "Kubernetes.default.svc.cluster.local."]}),
            json!({"dns": "_https._tcp.kubernetes.default.svc"}),
            json!({"dnsNames": ["*.default.svc.cluster.local."]}),
            json!({"dnsNames": ["kubernetes.*"]}),
            json!({"dnsNames": ["kubernetes.\u{22EF}.svc.cluster.local."]}),
            json!({"serviceRefNamespace": "default", "serviceRefName": "kubernetes", "ports": web}),
            json!({"serviceSelector": {"matchLabels": {"component": "apiserver"}}}),
            json!({"entity": "host"}),
            pods(json!({"component": "apiserver", "provider": "kubernetes"}), "default"),
            pods(json!({"component": "kube-apiserver", "tier": "control-plane"}), "kube-system"),
            pods(json!({"apiserver": "true"}), "platform-kube-apiserver"),
        ];
        for fields in api {
            assert!(api_server().reached_by(&peer(fields.clone())), "{fields}");
        }
        let other = [
            json!({"ipAddress": "192.0.2.100", "ports": web}),
            json!({"ipAddress": "192.0.2.1", "ports": web}),
            json!({"ipAddress": "10.96.0.10", "ports": [{"name": "UDP-53", "protocol": "UDP", "port": 53}]}),
            json!({"ipAddress": "198.51.100.7", "ports": [{"name": "TCP-16443", "protocol": "TCP", "port": null}]}),
            json!({"ipAddresses": ["192.0.2.12/30", "198.51.100.0/24", "fd00:1::/64", "a60:1::/32"], "ports": web}),
            json!({"dnsNames": ["updates.example.com."], "ipAddress": "198.51.100.7", "ports": web}),
            json!({"dnsNames": ["*.example.com.", "kubernetes.example.com.", "default.*", "*.svc.cluster.local."], "ports": web}),
            json!({"serviceRefNamespace": "default", "serviceRefName": "kubernetes-dashboard"}),
            json!({"serviceRefNamespace": "shop", "serviceRefName": "kubernetes"}),
            json!({"podSelector": {}, "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: "default"}}, "ports": web}),
            pods(json!({}), "default"),
            pods(json!({"component": "web", "provider": "kubernetes"}), "default"),
            pods(json!({"component": "apiserver", "app": "shop"}), "shop"),
        ];
        for fields in other {
            assert!(!api_server().reached_by(&peer(fields.clone())), "{fields}");
        }
    }

    #[test]
    fn api_use_is_a_fact_per_container_and_unknown_without_the_api_server() {
        let (mut talks, mut silent) = (app_spec(), app_spec());
        talks["egress"][2] = json!({"ipAddress": "192.0.2.10"});
        silent["egress"][2] = json!({"ipAddress": "198.51.100.7"});
        let profiles = [
            Profile::from(&profile("replicaset-web-bbb-app-2222", "web", "app", "2026-12-01T10:00:00Z", "complete", talks)),
            Profile::from(&profile("replicaset-web-bbb-sidecar-3333", "web", "sidecar", "2026-12-01T10:00:00Z", "complete", silent)),
            Profile::from(&profile("replicaset-web-bbb-idle-4444", "web", "idle", "2026-12-01T10:00:00Z", "complete", json!({}))),
        ];
        let calls = |api: Option<&ApiServer>| evidence(&profiles, api).into_iter().map(|(container, found)| (container, found.calls_api)).collect::<Vec<_>>();
        assert_eq!(calls(Some(&api_server())), [("app".to_string(), Some(true)), ("idle".to_string(), Some(false)), ("sidecar".to_string(), Some(false))]);
        assert!(calls(None).iter().all(|(_, calls)| calls.is_none()));
    }

    #[tokio::test]
    async fn the_api_server_is_described_by_its_service_and_endpoints() {
        use axum::http::StatusCode;

        use crate::modules::sources::kubescape::tests::storage;

        const SERVICE: &str = "/api/v1/namespaces/default/services/kubernetes";
        const SLICES: &str = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices";
        let service = |addresses: serde_json::Value| {
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "labels": {"component": "apiserver"}}, "spec": {"clusterIPs": addresses}})
        };
        let slices = |addresses: serde_json::Value| {
            let slice = json!({"metadata": {"name": "kubernetes"}, "addressType": "IPv4", "endpoints": [{"addresses": addresses}], "ports": []});
            json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList", "metadata": {}, "items": [slice]})
        };
        let refused = || json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "message": "no", "code": 403});
        let read = |objects: Vec<(&'static str, StatusCode, serde_json::Value)>| async { ApiServer::read(&storage(objects).await.0).await };

        let found = read(vec![(SERVICE, StatusCode::OK, service(json!(["10.96.0.1"]))), (SLICES, StatusCode::OK, slices(json!(["192.0.2.10", "192.0.2.11"])))]).await.unwrap();
        assert_eq!(found.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.96.0.1", "192.0.2.10", "192.0.2.11"]);
        assert_eq!(found.labels, BTreeMap::from([("component".to_string(), "apiserver".to_string())]));
        let cases = [
            (vec![(SLICES, StatusCode::OK, slices(json!(["192.0.2.10"])))], "read the Service default/kubernetes"),
            (vec![(SERVICE, StatusCode::OK, service(json!(["10.96.0.1"]))), (SLICES, StatusCode::FORBIDDEN, refused())], "list the endpoints of default/kubernetes"),
            (vec![(SERVICE, StatusCode::OK, service(json!(["None"]))), (SLICES, StatusCode::OK, slices(json!([])))], "the Service default/kubernetes has no address"),
        ];
        for (objects, expected) in cases {
            assert_eq!(read(objects).await.err().map(|error| error.to_string()).as_deref(), Some(expected));
        }
    }

    #[test]
    fn series_and_foreign_profiles_are_ignored() {
        let mut annotated = profile("replicaset-sonarr-bbb-app-5555", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        annotated.metadata.annotations.get_or_insert_default().insert(SERIES_ANNOTATION.into(), "series".into());
        let suffixed = profile(&format!("replicaset-sonarr-bbb-app-{SERIES_SUFFIX}"), "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        let profiles = vec![annotated, suffixed];
        assert!(chosen(&workload("Deployment", "sonarr"), None, &profiles).is_empty());
        let other = vec![profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec())];
        assert!(chosen(&workload("StatefulSet", "sonarr"), None, &other).is_empty());
        assert_eq!(chosen(&workload("deployment", "sonarr"), None, &other).len(), 1);
        assert!(facts(&[]).is_none());
    }

    #[test]
    fn broken_specs_count_as_empty() {
        let odd = profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", json!({"capabilities": "all"}));
        let found = facts(&[Profile::from(&odd)]).unwrap();
        assert!(found.profile_complete);
        assert!(found.capabilities.is_empty());
    }

    #[tokio::test]
    async fn profile_reads_stop_at_the_cap() {
        let body = br#"{"metadata":{"name":"replicaset-sonarr-bbb-app-2222"}}"#;
        assert_eq!(capped(&body[..], body.len()).await.unwrap().as_deref(), Some(&body[..]));
        assert_eq!(capped(&body[..], body.len() - 1).await.unwrap(), None);
    }
}
