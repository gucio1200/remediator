use std::collections::BTreeMap;
use std::iter::once;
use std::net::IpAddr;

use anyhow::{Context as _, Result, ensure};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, ListParams};

use super::limited;
use crate::api::{RuntimeFacts, WorkloadRef};
use crate::modules::profilers::{self, Neighbor, Profile};
use crate::tools::posture::{ContainerEvidence, normalize_capability};

const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";
const TOKEN_PATHS: [&str; 2] = ["/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount"];
const API_NAMESPACE: &str = "default";
const API_SERVICE: &str = "kubernetes";
const API_NAMES: [&str; 2] = ["kubernetes.default", "kube-apiserver"];
const API_PORT: i32 = 6443;
const ANY_LABEL: [&str; 2] = ["*", "\u{22EF}"];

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
        let service = neighbor.service.as_ref();
        let [pods, namespaces, services] = [neighbor.pods.as_ref(), neighbor.namespaces.as_ref(), service.and_then(|service| service.selector.as_ref())].map(labels);
        let texts = [pods, namespaces, services].into_iter().flatten().flatten().flat_map(|(key, value)| [key, value]);
        let mut names = neighbor.dns_names.iter().chain(service.map(|service| &service.name)).chain(texts);
        let own = |wanted: &BTreeMap<String, String>| wanted.iter().all(|(key, value)| self.labels.get(key) == Some(value));
        !neighbor.entity.is_empty()
            || service.is_some_and(|service| service.namespace == API_NAMESPACE && service.name == API_SERVICE)
            || names.any(|name| names_api(name))
            || neighbor.ports.iter().any(|port| port.number == Some(API_PORT))
            || [pods, services].into_iter().flatten().any(own)
            || addresses(neighbor).any(|block| self.addresses.iter().any(|address| holds(block, *address)))
    }
}

pub async fn container_evidence(client: &kube::Client, workload: &WorkloadRef, api: Option<&ApiServer>) -> Result<BTreeMap<String, ContainerEvidence>> {
    Ok(evidence(&profilers::profiles(client, workload, None).await?, api))
}

pub fn evidence(profiles: &[Profile], api: Option<&ApiServer>) -> BTreeMap<String, ContainerEvidence> {
    profiles
        .iter()
        .filter(|profile| !profile.container.is_empty())
        .map(|profile| {
            let found = ContainerEvidence {
                complete: profile.complete,
                capabilities: profile.capabilities.iter().map(|capability| normalize_capability(capability)).collect(),
                execs: profile.execs.iter().filter(|path| !path.is_empty()).cloned().collect(),
                files: !profile.opens.is_empty(),
                writes: profile.writes.iter().cloned().collect(),
                syscalls: profile.syscalls.iter().cloned().collect(),
                calls_api: api.map(|api| profile.egress.iter().any(|neighbor| api.reached_by(neighbor))),
                token: profile.opens.iter().any(|path| TOKEN_PATHS.iter().any(|token| path.starts_with(token))),
            };
            (profile.container.clone(), found)
        })
        .collect()
}

pub fn facts(profiles: &[Profile]) -> Option<RuntimeFacts> {
    if profiles.is_empty() {
        return None;
    }
    Some(RuntimeFacts {
        profile_complete: profiles.iter().all(|profile| profile.complete && !profile.opens.is_empty()),
        capabilities: limited(profiles.iter().flat_map(|profile| profile.capabilities.iter().cloned())),
        execs: limited(profiles.iter().flat_map(|profile| profile.execs.iter().cloned())),
        writes: limited(profiles.iter().flat_map(|profile| profile.writes.iter().cloned())),
        ingress: limited(profiles.iter().flat_map(|profile| profile.ingress.iter().map(peer))),
        egress: limited(profiles.iter().flat_map(|profile| profile.egress.iter().map(peer))),
        loaded_packages: limited(profiles.iter().flat_map(|profile| profile.opens.iter().filter_map(|path| library(path)))),
    })
}

fn library(path: &str) -> Option<String> {
    let file = path.rsplit('/').next().unwrap_or(path);
    (file.ends_with(".so") || file.contains(".so.")).then(|| file.to_string())
}

fn labels(selector: Option<&LabelSelector>) -> Option<&BTreeMap<String, String>> {
    selector?.match_labels.as_ref().filter(|labels| !labels.is_empty())
}

fn names_api(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let mut labels = name.split('.');
    let mut next = |wanted: &str| labels.next().is_some_and(|label| label == wanted || ANY_LABEL.contains(&label));
    API_NAMES.iter().any(|known| name.contains(known)) || (next(API_SERVICE) && next(API_NAMESPACE))
}

fn addresses(neighbor: &Neighbor) -> impl Iterator<Item = &String> {
    neighbor.ranges.iter().chain(once(&neighbor.address)).filter(|address| !address.is_empty())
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

fn selector(selector: Option<&LabelSelector>) -> Option<String> {
    let parts: Vec<String> = labels(selector)?
        .iter()
        .map(|(key, value)| if key == NAMESPACE_NAME_LABEL { value.clone() } else { format!("{key}={value}") })
        .collect();
    Some(parts.join(","))
}

fn peer_target(neighbor: &Neighbor) -> String {
    if let Some(name) = neighbor.dns_names.iter().map(|name| name.trim_end_matches('.')).find(|name| !name.is_empty()) {
        return name.to_string();
    }
    if let Some(service) = neighbor.service.as_ref().filter(|service| !service.name.is_empty()) {
        return format!("service {}/{}", service.namespace, service.name);
    }
    match (selector(neighbor.pods.as_ref()), selector(neighbor.namespaces.as_ref())) {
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
        .map(|port| match port.number {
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
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;
    use crate::modules::profilers::kubescape::tests::{app_spec, neighbor, profile};

    #[test]
    fn facts_join_the_profiles_of_a_workload() {
        let profiles = [
            Profile::from(&profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", app_spec())),
            Profile::from(&profile("replicaset-shop-bbb-exporter-3333", "shop", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": null, "execs": [{"path": "/exporter"}]}))),
        ];
        let found = facts(&profiles).unwrap();
        assert!(!found.profile_complete);
        assert_eq!(found.capabilities, vec!["CHOWN", "NET_BIND_SERVICE"]);
        assert_eq!(found.execs, vec!["/app/bin/Shop", "/bin/sh", "/exporter"]);
        assert_eq!(found.writes, vec!["/config/shop.db"]);
        assert_eq!(found.loaded_packages, vec!["libsqlite3.so", "libssl.so.3"]);
        assert_eq!(found.ingress, vec!["pods app.kubernetes.io/name=envoy in network TCP-8989"]);
        assert_eq!(found.egress, vec!["host", "service depot/transfer", "updates.example.com TCP-443"]);
        assert!(facts(&profiles[..1]).unwrap().profile_complete);
        assert!(facts(&[]).is_none());
        let mut blind = app_spec();
        blind["opens"] = json!(null);
        let blind = [Profile::from(&profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", blind))];
        assert!(blind[0].complete && !facts(&blind).unwrap().profile_complete);
        assert!(!evidence(&blind, None)["app"].files);
    }

    #[test]
    fn evidence_stays_per_container_and_untruncated() {
        let mut spec = app_spec();
        spec["opens"].as_array_mut().unwrap().push(json!({"path": "/var/run/secrets/kubernetes.io/serviceaccount/token", "flags": ["O_RDONLY"]}));
        spec["syscalls"] = json!((0..40).map(|number| format!("call{number}")).collect::<Vec<_>>());
        let profiles = [
            Profile::from(&profile("replicaset-shop-bbb-app-2222", "shop", "app", "2026-12-01T10:00:00Z", "complete", spec)),
            Profile::from(&profile("replicaset-shop-bbb-exporter-3333", "shop", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": ["cap_net_raw"]}))),
        ];
        let found = evidence(&profiles, None);
        let app = &found["app"];
        assert!(app.complete && app.files && app.token);
        assert_eq!(app.syscalls.len(), 40);
        assert_eq!(app.capabilities, BTreeSet::from(["CHOWN".to_string(), "NET_BIND_SERVICE".to_string()]));
        assert_eq!(app.writes, BTreeSet::from(["/config/shop.db".to_string()]));
        assert!(app.execs.contains("/app/bin/Shop"));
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
            assert!(api_server().reached_by(&neighbor(fields.clone())), "{fields}");
        }
        let other = [
            json!({"ipAddress": "192.0.2.100", "ports": web}),
            json!({"ipAddress": "192.0.2.1", "ports": web}),
            json!({"ipAddress": "10.96.0.10", "ports": [{"name": "UDP-53", "protocol": "UDP", "port": 53}]}),
            json!({"ipAddress": "198.51.100.7", "ports": [{"name": "TCP-16443", "protocol": "TCP", "port": null}]}),
            json!({"ipAddresses": ["192.0.2.12/30", "198.51.100.0/24", "fd00:1::/64", "a60:1::/32"], "ports": web}),
            json!({"dnsNames": ["updates.example.com."], "ipAddress": "198.51.100.7", "ports": web}),
            json!({"dnsNames": ["*.example.com.", "kubernetes.example.com.", "default.*", "*.svc.cluster.local."], "ports": web}),
            json!({"serviceRefNamespace": "default", "serviceRefName": "kubernetes-web"}),
            json!({"serviceRefNamespace": "shop", "serviceRefName": "kubernetes"}),
            json!({"podSelector": {}, "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: "default"}}, "ports": web}),
            pods(json!({}), "default"),
            pods(json!({"component": "web", "provider": "kubernetes"}), "default"),
            pods(json!({"component": "apiserver", "app": "shop"}), "shop"),
        ];
        for fields in other {
            assert!(!api_server().reached_by(&neighbor(fields.clone())), "{fields}");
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
}
