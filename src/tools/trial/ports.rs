use k8s_openapi::api::core::v1::{Container, ContainerStatus, PodSpec, Probe, Service, ServicePort, TCPSocketAction};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;

use super::pod::containers_mut;
use crate::api::TrialPort;

const TCP: &str = "TCP";
const ALWAYS: &str = "Always";
const PERIOD_SECONDS: i32 = 5;
const TIMEOUT_SECONDS: i32 = 5;
const FAILURE_THRESHOLD: i32 = 3;

fn tcp(protocol: Option<&String>) -> bool {
    protocol.is_none_or(|protocol| protocol == TCP)
}

fn long_running(spec: &PodSpec) -> Vec<&Container> {
    let sidecars = spec.init_containers.iter().flatten().filter(|container| container.restart_policy.as_deref() == Some(ALWAYS));
    spec.containers.iter().chain(sidecars).collect()
}

fn owner<'a>(running: &[&'a Container], port: &ServicePort) -> Option<(&'a Container, i32)> {
    if !tcp(port.protocol.as_ref()) {
        return None;
    }
    let target = port.target_port.clone().unwrap_or(IntOrString::Int(port.port));
    let mut declared = running.iter().flat_map(|container| container.ports.iter().flatten().map(move |port| (*container, port))).filter(|(_, port)| {
        tcp(port.protocol.as_ref())
            && match &target {
                IntOrString::Int(number) => port.container_port == *number,
                IntOrString::String(name) => port.name.as_ref() == Some(name),
            }
    });
    match (declared.next(), running, &target) {
        (Some((container, port)), ..) => Some((container, port.container_port)),
        (None, [only], IntOrString::Int(number)) => Some((only, *number)),
        _ => None,
    }
}

pub fn target(spec: &PodSpec, port: &ServicePort) -> Option<(String, i32)> {
    owner(&long_running(spec), port).map(|(container, port)| (container.name.clone(), port))
}

fn checks(spec: &PodSpec, services: &[Service]) -> Vec<TrialPort> {
    let running = long_running(spec);
    let mut checks: Vec<TrialPort> = Vec::new();
    for service in services {
        for (container, port) in service.spec.iter().flat_map(|spec| spec.ports.iter().flatten()).filter_map(|port| owner(&running, port)) {
            let probed = container.readiness_probe.is_some() || container.startup_probe.is_some();
            if !probed && !checks.iter().any(|check| check.container == container.name) {
                checks.push(TrialPort { container: container.name.clone(), service: service.name_any(), port, opened: false });
            }
        }
    }
    checks
}

pub fn add(spec: &mut PodSpec, services: &[Service]) -> Vec<TrialPort> {
    let checks = checks(spec, services);
    for container in containers_mut(spec) {
        if let Some(check) = checks.iter().find(|check| check.container == container.name) {
            container.readiness_probe = Some(Probe {
                tcp_socket: Some(TCPSocketAction { port: IntOrString::Int(check.port), ..TCPSocketAction::default() }),
                period_seconds: Some(PERIOD_SECONDS),
                timeout_seconds: Some(TIMEOUT_SECONDS),
                failure_threshold: Some(FAILURE_THRESHOLD),
                ..Probe::default()
            });
        }
    }
    checks
}

pub fn opened(checks: &[TrialPort], containers: &[&ContainerStatus]) -> Vec<TrialPort> {
    let ready = |name: &str| containers.iter().any(|container| container.name == name && container.ready);
    checks.iter().map(|check| TrialPort { opened: ready(&check.container), ..check.clone() }).collect()
}

pub fn only_closed(checks: &[TrialPort], containers: &[&ContainerStatus]) -> bool {
    let closed = |container: &ContainerStatus| checks.iter().any(|check| check.container == container.name && !check.opened);
    let running = |container: &ContainerStatus| container.state.as_ref().is_some_and(|state| state.running.is_some());
    containers.iter().any(|container| closed(container)) && containers.iter().all(|container| container.ready || (closed(container) && running(container)))
}

#[cfg(test)]
pub mod tests {
    use super::super::pod_spec;
    use super::*;
    use serde_json::{Value, json};

    pub fn service(name: &str, ports: Value) -> Service {
        serde_json::from_value(json!({"metadata": {"name": name, "namespace": "store"}, "spec": {"selector": {"app": "library"}, "ports": ports}})).unwrap()
    }

    fn added(pod: &Value, services: &[Service]) -> (Vec<(String, i32)>, Value) {
        let mut spec = pod_spec(pod).unwrap();
        let before = serde_json::to_value(&spec).unwrap();
        let checks = add(&mut spec, services);
        let after = serde_json::to_value(&spec).unwrap();
        assert_eq!(checks.is_empty(), before == after);
        assert!(checks.iter().all(|check| !check.opened && services.iter().any(|service| service.name_any() == check.service)));
        (checks.into_iter().map(|check| (check.container, check.port)).collect(), after)
    }

    fn one(container: &str, port: i32) -> Vec<(String, i32)> {
        vec![(container.to_string(), port)]
    }

    #[test]
    fn the_check_lands_on_the_container_that_declares_the_target_port() {
        let pod = json!({
            "containers": [
                {"name": "proxy", "ports": [{"name": "https", "containerPort": 8443}]},
                {"name": "app", "ports": [{"name": "web", "containerPort": 3000}]}
            ]
        });
        let (checks, spec) = added(&pod, &[service("library", json!([{"port": 80, "targetPort": "web"}]))]);
        assert_eq!(checks, one("app", 3000));
        assert_eq!(spec["containers"][1]["readinessProbe"], json!({"tcpSocket": {"port": 3000}, "periodSeconds": 5, "timeoutSeconds": 5, "failureThreshold": 3}));
        assert!(spec["containers"][0].get("readinessProbe").is_none());
        assert_eq!(added(&pod, &[service("library", json!([{"port": 443, "targetPort": 8443}]))]).0, one("proxy", 8443));
        assert_eq!(added(&pod, &[service("library", json!([{"port": 3000}]))]).0, one("app", 3000));
        for unknown in [json!([{"port": 80, "targetPort": 9000}]), json!([{"port": 80, "targetPort": "metrics"}])] {
            assert!(added(&pod, &[service("library", unknown)]).0.is_empty());
        }
    }

    #[test]
    fn an_undeclared_port_belongs_to_the_only_container_that_keeps_running() {
        let undeclared = [service("library", json!([{"port": 80, "targetPort": 8095}]))];
        let alone = json!({"initContainers": [{"name": "setup"}], "containers": [{"name": "app"}]});
        assert_eq!(added(&alone, &undeclared).0, one("app", 8095));
        assert!(added(&alone, &[service("library", json!([{"port": 80, "targetPort": "web"}]))]).0.is_empty());
        let sidecar = json!({"initContainers": [{"name": "vpn", "restartPolicy": "Always"}], "containers": [{"name": "app"}]});
        assert!(added(&sidecar, &undeclared).0.is_empty());
        let declared = json!({"initContainers": [{"name": "vpn", "restartPolicy": "Always", "ports": [{"containerPort": 8095}]}], "containers": [{"name": "app"}]});
        let (checks, spec) = added(&declared, &undeclared);
        assert_eq!(checks, one("vpn", 8095));
        assert_eq!(spec["initContainers"][0]["readinessProbe"]["tcpSocket"]["port"], 8095);
    }

    #[test]
    fn udp_services_and_containers_with_their_own_probe_get_no_check() {
        let tcp = [service("library", json!([{"port": 80, "targetPort": 8095, "protocol": "TCP"}]))];
        let alone = json!({"containers": [{"name": "app"}]});
        assert!(added(&alone, &[service("dns", json!([{"port": 53, "protocol": "UDP"}]))]).0.is_empty());
        assert!(added(&alone, &[service("headless", json!(null))]).0.is_empty());
        assert!(added(&alone, &[]).0.is_empty());
        let other = json!({"containers": [{"name": "app", "ports": [{"containerPort": 8095, "protocol": "UDP"}]}, {"name": "sidecar"}]});
        assert!(added(&other, &tcp).0.is_empty());
        for probe in ["readinessProbe", "startupProbe"] {
            let own = json!({"containers": [{"name": "app", probe: {"httpGet": {"path": "/health", "port": 8095}}}]});
            assert!(added(&own, &tcp).0.is_empty(), "{probe}");
        }
        let alive = json!({"containers": [{"name": "app", "livenessProbe": {"httpGet": {"path": "/health", "port": 8095}}}]});
        assert_eq!(added(&alive, &tcp).0, one("app", 8095));
    }

    #[test]
    fn each_container_gets_one_check_on_its_first_tcp_port() {
        let services = [
            service("controller", json!([{"name": "stun", "port": 3478, "protocol": "UDP"}, {"name": "inform", "port": 8080}, {"name": "https", "port": 8443}])),
            service("metrics", json!([{"port": 9090, "targetPort": "metrics"}])),
        ];
        assert_eq!(added(&json!({"containers": [{"name": "app"}]}), &services).0, one("app", 8080));
        let pair = json!({"containers": [{"name": "app", "ports": [{"containerPort": 8080}, {"containerPort": 8443}]}, {"name": "exporter", "ports": [{"name": "metrics", "containerPort": 9100}]}]});
        assert_eq!(added(&pair, &services).0, [one("app", 8080), one("exporter", 9100)].concat());
    }
}
