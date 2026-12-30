use anyhow::Result;
use k8s_openapi::api::core::v1::{PodSpec, Probe, Service, ServicePort};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;
use kube::api::DynamicObject;

use super::exposure::{Neighbourhood, around, backends};
use crate::api::{Page, WorkloadRef};
use crate::context::Context;
use crate::tools::trial::ports;

const ROOT: &str = "/";
const HOST: &str = "host";
const LISTED: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub container: String,
    pub page: Page,
    pub web: bool,
}

pub async fn pages(ctx: &Context, reference: &WorkloadRef, spec: &PodSpec) -> Result<Vec<Opening>> {
    Ok(around(ctx, reference).await?.map(|found| openings(&found, &reference.namespace, spec)).unwrap_or_default())
}

pub fn openings(found: &Neighbourhood, namespace: &str, spec: &PodSpec) -> Vec<Opening> {
    let mut pages: Vec<Opening> = Vec::new();
    let mut add = |container: &str, port: i32, host: Option<&str>, path: &str, web: bool| {
        let page = Page { port, host: host.map(String::from), path: path.to_string(), status: None };
        if let Some(known) = pages.iter_mut().find(|known| known.container == container && known.page == page) {
            known.web |= web;
        } else if pages.iter().filter(|known| known.container == container).count() < LISTED {
            pages.push(Opening { container: container.to_string(), page, web });
        }
    };
    for service in &found.services {
        for port in service.spec.iter().flat_map(|spec| spec.ports.iter().flatten()) {
            let Some((container, number)) = ports::target(spec, port) else {
                continue;
            };
            let public: Vec<(Option<String>, String)> = routed(&found.routes, namespace, service, port).into_iter().chain(entered(&found.ingresses, service, port)).collect();
            let host = public.iter().find_map(|(host, _)| host.as_deref());
            add(&container, number, host, ROOT, !public.is_empty());
            for (host, path) in &public {
                add(&container, number, host.as_deref(), path, true);
            }
        }
    }
    for container in &spec.containers {
        for probe in [&container.readiness_probe, &container.liveness_probe, &container.startup_probe].into_iter().flatten() {
            if let Some((port, host, path)) = probed(probe, container.ports.iter().flatten().map(|port| (port.name.as_deref(), port.container_port))) {
                add(&container.name, port, host.as_deref(), &path, true);
            }
        }
    }
    pages
}

fn probed<'a>(probe: &Probe, mut declared: impl Iterator<Item = (Option<&'a str>, i32)>) -> Option<(i32, Option<String>, String)> {
    let get = probe.http_get.as_ref().filter(|get| get.scheme.as_deref().unwrap_or("HTTP") == "HTTP")?;
    let port = match &get.port {
        IntOrString::Int(port) => *port,
        IntOrString::String(name) => declared.find(|(known, _)| *known == Some(name.as_str()))?.1,
    };
    let host = get.http_headers.iter().flatten().find(|header| header.name.eq_ignore_ascii_case(HOST)).map(|header| header.value.clone());
    Some((port, host, get.path.clone().unwrap_or_else(|| ROOT.into())))
}

fn plain(path: Option<&str>, kind: Option<&str>) -> String {
    let literal = !matches!(kind, Some("RegularExpression" | "ImplementationSpecific"));
    path.filter(|path| literal && path.starts_with(ROOT)).unwrap_or(ROOT).to_string()
}

fn routed(routes: &[DynamicObject], namespace: &str, service: &Service, port: &ServicePort) -> Vec<(Option<String>, String)> {
    let name = service.name_any();
    let mut found = Vec::new();
    for route in routes {
        let (hosts, backends) = backends(route, namespace);
        let host = hosts.into_iter().find(|host| !host.contains('*'));
        for backend in backends.into_iter().filter(|backend| backend.service == name && backend.port.is_none_or(|wanted| wanted == port.port)) {
            if backend.paths.is_empty() {
                found.push((host.clone(), ROOT.to_string()));
            }
            found.extend(backend.paths.iter().map(|path| (host.clone(), plain(path.value.as_deref(), path.kind.as_deref()))));
        }
    }
    found
}

fn entered(ingresses: &[Ingress], service: &Service, port: &ServicePort) -> Vec<(Option<String>, String)> {
    let name = service.name_any();
    let mut found = Vec::new();
    for rule in ingresses.iter().filter_map(|ingress| ingress.spec.as_ref()).flat_map(|spec| spec.rules.iter().flatten()) {
        let host = rule.host.clone().filter(|host| !host.contains('*'));
        for path in rule.http.iter().flat_map(|http| &http.paths) {
            let Some(backend) = path.backend.service.as_ref().filter(|backend| backend.name == name) else {
                continue;
            };
            let same = backend.port.as_ref().is_none_or(|wanted| wanted.number.is_none_or(|number| number == port.port) && (wanted.name.is_none() || wanted.name == port.name));
            if same {
                found.push((host.clone(), plain(path.path.as_deref(), Some(&path.path_type))));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::tools::trial::pod_spec;
    use crate::tools::trial::ports::tests::service;

    fn route(hostnames: Value, matches: Value, backend: Value) -> DynamicObject {
        let spec = json!({"hostnames": hostnames, "rules": [{"matches": matches, "backendRefs": [backend]}]});
        serde_json::from_value(json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "library"}, "spec": spec})).unwrap()
    }

    fn listed(found: &Neighbourhood, spec: Value) -> Vec<(String, i32, Option<String>, String)> {
        let spec = pod_spec(&spec).unwrap();
        openings(found, "store", &spec).into_iter().map(|opening| (opening.container, opening.page.port, opening.page.host, opening.page.path)).collect()
    }

    fn page(container: &str, port: i32, host: Option<&str>, path: &str) -> (String, i32, Option<String>, String) {
        (container.into(), port, host.map(String::from), path.into())
    }

    #[test]
    fn the_pages_of_an_app_come_from_its_routes_services_and_probes() {
        let web = service("library", json!([{"name": "http", "port": 80, "targetPort": "web"}, {"name": "metrics", "port": 9090}]));
        let matches = json!([{"path": {"type": "PathPrefix", "value": "/ui"}}, {"path": {"type": "RegularExpression", "value": "/a.*"}}]);
        let routes = vec![
            route(json!(["*.example.com", "library.example.com"]), matches, json!({"name": "library", "port": 80})),
            route(json!(["other.example.com"]), json!([]), json!({"name": "other", "port": 80})),
            route(json!(["metrics.example.com"]), json!([]), json!({"name": "library", "port": 9090})),
        ];
        let found = Neighbourhood { services: vec![web], routes, ..Neighbourhood::default() };
        let probe = json!({"httpGet": {"path": "/health", "port": "web", "httpHeaders": [{"name": "Host", "value": "localhost"}]}});
        let spec = json!({"containers": [
            {"name": "app", "ports": [{"name": "web", "containerPort": 3000}], "readinessProbe": probe, "livenessProbe": {"tcpSocket": {"port": 3000}}},
            {"name": "exporter", "ports": [{"containerPort": 9090}], "livenessProbe": {"httpGet": {"port": 9090, "scheme": "HTTPS"}}}
        ]});
        let library = Some("library.example.com");
        let expected = [
            page("app", 3000, library, "/"),
            page("app", 3000, library, "/ui"),
            page("exporter", 9090, Some("metrics.example.com"), "/"),
            page("app", 3000, Some("localhost"), "/health"),
        ];
        assert_eq!(listed(&found, spec), expected);
    }

    #[test]
    fn an_ingress_names_the_host_and_the_path_too() {
        let ingress = |backend: Value| -> Ingress {
            let path = json!({"path": "/shelf", "pathType": "Prefix", "backend": {"service": backend}});
            serde_json::from_value(json!({"metadata": {"name": "library"}, "spec": {"rules": [{"host": "library.example.com", "http": {"paths": [path]}}]}})).unwrap()
        };
        let services = vec![service("library", json!([{"name": "http", "port": 80, "targetPort": 8080}]))];
        let spec = json!({"containers": [{"name": "app"}]});
        let library = Some("library.example.com");
        for (backend, own) in [(json!({"name": "library", "port": {"number": 80}}), true), (json!({"name": "library", "port": {"name": "http"}}), true), (json!({"name": "library", "port": {"number": 81}}), false), (json!({"name": "other", "port": {"number": 80}}), false)] {
            let found = Neighbourhood { services: services.clone(), ingresses: vec![ingress(backend)], ..Neighbourhood::default() };
            let expected = if own { vec![page("app", 8080, library, "/"), page("app", 8080, library, "/shelf")] } else { vec![page("app", 8080, None, "/")] };
            assert_eq!(listed(&found, spec.clone()), expected);
        }
        assert!(listed(&Neighbourhood::default(), spec).is_empty());
    }
}
