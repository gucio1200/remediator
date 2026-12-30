use anyhow::Result;
use k8s_openapi::api::core::v1::{PodSpec, Probe, Service, ServicePort};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;
use kube::api::DynamicObject;

use super::exposure::{Neighbourhood, around, backends};
use crate::api::{Page, PageKind, WorkloadRef};
use crate::context::Context;
use crate::tools::trial::ports;

const ROOT: &str = "/";
const HOST: &str = "host";
const LISTED: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub container: String,
    pub page: Page,
}

pub async fn pages(ctx: &Context, reference: &WorkloadRef, spec: &PodSpec) -> Result<Vec<Opening>> {
    Ok(around(ctx, reference).await?.map(|found| openings(&found, &reference.namespace, spec)).unwrap_or_default())
}

pub fn openings(found: &Neighbourhood, namespace: &str, spec: &PodSpec) -> Vec<Opening> {
    let mut pages: Vec<Opening> = Vec::new();
    let add = |pages: &mut Vec<Opening>, container: &str, kind: PageKind, port: i32, host: Option<&str>, path: &str| {
        let own = |known: &Opening| known.container == container;
        let same = |known: &Opening| own(known) && (known.page.port, known.page.host.as_deref(), known.page.path.as_str()) == (port, host, path);
        if let Some(known) = pages.iter_mut().find(|known| same(known)) {
            known.page.kind = known.page.kind.max(kind);
        } else if pages.iter().filter(|known| own(known)).count() < LISTED {
            pages.push(Opening { container: container.to_string(), page: Page { kind, port, host: host.map(String::from), path: path.to_string(), status: None } });
        }
    };
    for service in &found.services {
        for port in service.spec.iter().flat_map(|spec| spec.ports.iter().flatten()) {
            let Some((container, number)) = ports::target(spec, port) else {
                continue;
            };
            let public: Vec<(Option<String>, String)> = routed(&found.routes, namespace, service, port).into_iter().chain(entered(&found.ingresses, service, port)).collect();
            let host = public.iter().find_map(|(host, _)| host.as_deref());
            add(&mut pages, &container, if public.is_empty() { PageKind::Port } else { PageKind::Web }, number, host, ROOT);
            for (host, path) in &public {
                add(&mut pages, &container, PageKind::Web, number, host.as_deref(), path);
            }
        }
    }
    for container in &spec.containers {
        for probe in [&container.readiness_probe, &container.liveness_probe, &container.startup_probe].into_iter().flatten() {
            if let Some((port, host, path)) = probed(probe, container.ports.iter().flatten().map(|port| (port.name.as_deref(), port.container_port))) {
                pages.iter_mut().filter(|known| known.container == container.name && known.page.port == port && known.page.kind == PageKind::Port).for_each(|known| known.page.kind = PageKind::Web);
                add(&mut pages, &container.name, PageKind::Probe, port, host.as_deref(), &path);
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

    use super::PageKind::{Port, Probe, Web};
    use super::*;
    use crate::tools::trial::pod_spec;
    use crate::tools::trial::ports::tests::service;

    fn route(hostnames: Value, matches: Value, backend: Value) -> DynamicObject {
        let spec = json!({"hostnames": hostnames, "rules": [{"matches": matches, "backendRefs": [backend]}]});
        serde_json::from_value(json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "library"}, "spec": spec})).unwrap()
    }

    fn listed(found: &Neighbourhood, spec: Value) -> Vec<Opening> {
        openings(found, "store", &pod_spec(&spec).unwrap())
    }

    fn page(kind: PageKind, container: &str, port: i32, host: Option<&str>, path: &str) -> Opening {
        Opening { container: container.into(), page: Page { kind, port, host: host.map(String::from), path: path.into(), status: None } }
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
            page(Web, "app", 3000, library, "/"),
            page(Web, "app", 3000, library, "/ui"),
            page(Web, "exporter", 9090, Some("metrics.example.com"), "/"),
            page(Probe, "app", 3000, Some("localhost"), "/health"),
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
            let expected = if own { vec![page(Web, "app", 8080, library, "/"), page(Web, "app", 8080, library, "/shelf")] } else { vec![page(Port, "app", 8080, None, "/")] };
            assert_eq!(listed(&found, spec.clone()), expected);
        }
        assert!(listed(&Neighbourhood::default(), spec).is_empty());
    }

    #[test]
    fn a_port_that_only_a_service_names_is_not_known_to_serve_pages() {
        let services = vec![service("library", json!([{"name": "http", "port": 80, "targetPort": 8080}, {"name": "broker", "port": 1883}]))];
        let found = Neighbourhood { services, ..Neighbourhood::default() };
        let probed = |path: &str| json!({"containers": [{"name": "app", "readinessProbe": {"httpGet": {"path": path, "port": 8080}}, "livenessProbe": {"tcpSocket": {"port": 1883}}}]});
        let broker = page(Port, "app", 1883, None, "/");
        assert_eq!(listed(&found, json!({"containers": [{"name": "app"}]})), [page(Port, "app", 8080, None, "/"), broker.clone()]);
        assert_eq!(listed(&found, probed("/")), [page(Web, "app", 8080, None, "/"), broker.clone()]);
        assert_eq!(listed(&found, probed("/health")), [page(Web, "app", 8080, None, "/"), broker, page(Probe, "app", 8080, None, "/health")]);
        assert_eq!(listed(&Neighbourhood::default(), probed("/health")), [page(Probe, "app", 8080, None, "/health")]);
    }
}
