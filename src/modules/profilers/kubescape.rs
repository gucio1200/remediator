use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, ApiResource, DynamicObject, GetParams, GroupVersionKind, ListParams};
use serde::Deserialize;

use super::{Neighbor, Port, Profile, Profiler, Service};
use crate::api::WorkloadRef;
use crate::tools::body::capped;

const KIND_LABEL: &str = "kubescape.io/workload-kind";
const NAME_LABEL: &str = "kubescape.io/workload-name";
const CONTAINER_LABEL: &str = "kubescape.io/workload-container-name";
const SERIES_ANNOTATION: &str = "kubescape.io/report-series-id";
const STATUS_ANNOTATION: &str = "kubescape.io/status";
const COMPLETION_ANNOTATION: &str = "kubescape.io/completion";
const WRITE_FLAGS: [&str; 5] = ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"];
const LABEL_LENGTH: usize = 63;
const MAX_PROFILE_BYTES: usize = 5 << 20;

pub struct Kubescape;

#[async_trait]
impl Profiler for Kubescape {
    async fn profiles(&self, client: &kube::Client, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> anyhow::Result<Vec<Profile>> {
        let api = api(client, workload);
        let listed = listed(&api, workload).await.with_context(|| format!("list container profiles of {}/{}", workload.namespace, workload.name))?;
        let mut found = Vec::new();
        for name in newest(workload, containers, &listed) {
            if let Some(profile) = read(client, &api, name).await? {
                found.push(Profile::from(&profile));
            }
        }
        Ok(found)
    }
}

fn api(client: &kube::Client, workload: &WorkloadRef) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "ContainerProfile");
    Api::namespaced_with(client.clone(), &workload.namespace, &ApiResource::from_gvk_with_plural(&gvk, "containerprofiles"))
}

async fn listed(api: &Api<DynamicObject>, workload: &WorkloadRef) -> kube::Result<Vec<DynamicObject>> {
    if workload.name.is_empty() || workload.name.len() > LABEL_LENGTH {
        return Ok(Vec::new());
    }
    match api.list(&ListParams::default().labels(&format!("{NAME_LABEL}={}", workload.name))).await {
        Ok(list) => Ok(list.items),
        Err(kube::Error::Api(status)) if status.is_not_found() || status.is_forbidden() => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

async fn read(client: &kube::Client, api: &Api<DynamicObject>, name: &str) -> anyhow::Result<Option<DynamicObject>> {
    let get = kube::core::Request::new(api.resource_url()).get(name, &GetParams::default()).with_context(|| format!("request the container profile {name}"))?;
    let body = match client.request_stream(get).await {
        Ok(body) => body,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read the container profile {name}")),
    };
    let body = capped(body, MAX_PROFILE_BYTES).await.with_context(|| format!("read the container profile {name}"))?;
    let body = body.ok_or_else(|| anyhow!("the container profile {name} is larger than {} MiB", MAX_PROFILE_BYTES >> 20))?;
    serde_json::from_slice(&body).map(Some).with_context(|| format!("the container profile {name} is not a Kubernetes object"))
}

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

    fn refused(code: u16, reason: &str) -> Value {
        json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": reason, "message": "no", "code": code})
    }

    fn listing(profiles: &[&DynamicObject]) -> Value {
        json!({"apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1", "kind": "ContainerProfileList", "metadata": {}, "items": profiles})
    }

    #[tokio::test]
    async fn a_refused_list_means_no_profiles() {
        let cases = [
            (StatusCode::NOT_FOUND, "NotFound", Ok(0)),
            (StatusCode::FORBIDDEN, "Forbidden", Ok(0)),
            (StatusCode::INTERNAL_SERVER_ERROR, "InternalError", Err("list container profiles of store/web")),
        ];
        for (status, reason, profiles) in cases {
            let (client, _) = storage(vec![(PROFILES, status, refused(status.as_u16(), reason))]).await;
            let found = Kubescape.profiles(&client, &workload("Deployment", "web"), None).await.map(|found| found.len()).map_err(|error| error.to_string());
            assert_eq!(found, profiles.map_err(str::to_string), "{reason}");
        }
    }

    #[tokio::test]
    async fn a_name_that_no_label_holds_is_not_looked_up() {
        for name in [String::new(), "w".repeat(LABEL_LENGTH + 1)] {
            let (client, requests) = storage(Vec::new()).await;
            assert!(Kubescape.profiles(&client, &workload("Deployment", &name), None).await.unwrap().is_empty());
            assert!(requests.lock().unwrap().is_empty(), "{name:?}");
        }
    }

    #[tokio::test]
    async fn the_newest_profile_counts_while_it_is_learning_and_a_deleted_one_is_skipped() {
        let completed = profile("replicaset-web-bbb-app-2222", "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"egress": [{"ipAddress": "192.0.2.2"}]}));
        let mut learning = profile("replicaset-web-ccc-app-3333", "web", "app", "2026-12-02T10:00:00Z", "partial", json!({"egress": [{"ipAddress": "192.0.2.3"}]}));
        learning.metadata.annotations.get_or_insert_default().insert(STATUS_ANNOTATION.into(), "learning".into());
        let deleted = profile("replicaset-web-ddd-app-4444", "web", "sidecar", "2026-12-03T10:00:00Z", "complete", json!({}));
        let paths = [&completed, &learning].map(|stored| format!("{PROFILES}/{}", stored.metadata.name.as_deref().unwrap()));
        let (client, _) = storage(vec![
            (PROFILES, StatusCode::OK, listing(&[&completed, &learning, &deleted])),
            (paths[0].as_str(), StatusCode::OK, json!(completed)),
            (paths[1].as_str(), StatusCode::OK, json!(learning)),
        ])
        .await;
        let profiles = Kubescape.profiles(&client, &workload("Deployment", "web"), None).await.unwrap();
        let found: Vec<(&str, bool, &str)> = profiles.iter().map(|profile| (profile.container.as_str(), profile.complete, profile.egress[0].address.as_str())).collect();
        assert_eq!(found, [("app", false, "192.0.2.3")]);
    }

    #[tokio::test]
    async fn read_failures_name_the_profile() {
        const NAME: &str = "replicaset-web-bbb-app-2222";
        let path = format!("{PROFILES}/{NAME}");
        let stored = profile(NAME, "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"padding": "x".repeat(MAX_PROFILE_BYTES)}));
        let cases = [
            (StatusCode::FORBIDDEN, refused(403, "Forbidden"), "read the container profile replicaset-web-bbb-app-2222"),
            (StatusCode::OK, json!(stored), "the container profile replicaset-web-bbb-app-2222 is larger than 5 MiB"),
            (StatusCode::OK, json!(["web"]), "the container profile replicaset-web-bbb-app-2222 is not a Kubernetes object"),
        ];
        let listed = profile(NAME, "web", "app", "2026-12-01T10:00:00Z", "complete", json!({}));
        for (status, body, expected) in cases {
            let (client, _) = storage(vec![(PROFILES, StatusCode::OK, listing(&[&listed])), (path.as_str(), status, body)]).await;
            assert_eq!(Kubescape.profiles(&client, &workload("Deployment", "web"), None).await.unwrap_err().to_string(), expected);
        }
    }
}
