use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, DynamicObject, ListParams};
use serde::Deserialize;

use super::optional;
use crate::api::WorkloadRef;
use crate::base::hosts::http_routes;
use crate::context::Context;
use crate::tools::workload::{self, Live, View};

#[derive(Default)]
pub struct Neighbourhood {
    pub services: Vec<Service>,
    pub routes: Vec<DynamicObject>,
    pub ingresses: Vec<Ingress>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RouteSpec {
    hostnames: Vec<String>,
    parent_refs: Vec<Reference>,
    rules: Vec<RouteRule>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RouteRule {
    backend_refs: Vec<Reference>,
    matches: Vec<RouteMatch>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RouteMatch {
    path: Option<RoutePath>,
}

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub struct RoutePath {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub value: Option<String>,
}

pub struct Backend {
    pub service: String,
    pub port: Option<i32>,
    pub paths: Vec<RoutePath>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Reference {
    group: Option<String>,
    kind: Option<String>,
    namespace: Option<String>,
    name: String,
    port: Option<i32>,
}

impl Reference {
    fn is_service(&self, own: &str) -> bool {
        self.kind.as_deref().unwrap_or("Service") == "Service" && self.group.as_deref().unwrap_or_default().is_empty() && self.namespace.as_deref().unwrap_or(own) == own
    }
}

pub async fn neighbourhood(ctx: &Context, namespace: &str) -> Result<Neighbourhood> {
    let everything = ListParams::default();
    let services = Api::<Service>::namespaced(ctx.client.clone(), namespace).list(&everything).await.map(|list| list.items);
    let routes = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), namespace, &http_routes()).list(&everything).await.map(|list| list.items);
    let ingresses = Api::<Ingress>::namespaced(ctx.client.clone(), namespace).list(&everything).await.map(|list| list.items);
    Ok(Neighbourhood {
        services: optional(services).with_context(|| format!("list Services in {namespace}"))?,
        routes: optional(routes).with_context(|| format!("list HTTPRoutes in {namespace}"))?,
        ingresses: optional(ingresses).with_context(|| format!("list Ingresses in {namespace}"))?,
    })
}

async fn labels(ctx: &Context, reference: &WorkloadRef) -> Result<Option<BTreeMap<String, String>>> {
    let Live::Found(object) = workload::live(&ctx.client, reference).await? else {
        return Ok(None);
    };
    Ok(View::of(&object).map(|view| view.labels()))
}

pub async fn services(ctx: &Context, reference: &WorkloadRef) -> Result<Vec<Service>> {
    let Some(labels) = labels(ctx, reference).await? else {
        return Ok(Vec::new());
    };
    let found = Api::<Service>::namespaced(ctx.client.clone(), &reference.namespace).list(&ListParams::default()).await.map(|list| list.items);
    let services = optional(found).with_context(|| format!("list Services in {}", reference.namespace))?;
    Ok(services.into_iter().filter(|service| selects(service, &labels)).collect())
}

pub async fn around(ctx: &Context, reference: &WorkloadRef) -> Result<Option<Neighbourhood>> {
    let Some(labels) = labels(ctx, reference).await? else {
        return Ok(None);
    };
    let mut found = neighbourhood(ctx, &reference.namespace).await?;
    found.services.retain(|service| selects(service, &labels));
    Ok(Some(found))
}

pub fn backends(route: &DynamicObject, namespace: &str) -> (Vec<String>, Vec<Backend>) {
    let spec = route_spec(route);
    let mut found = Vec::new();
    for rule in &spec.rules {
        let paths: Vec<RoutePath> = rule.matches.iter().filter_map(|entry| entry.path.clone()).collect();
        for backend in rule.backend_refs.iter().filter(|backend| backend.is_service(namespace)) {
            found.push(Backend { service: backend.name.clone(), port: backend.port, paths: paths.clone() });
        }
    }
    (spec.hostnames, found)
}

pub fn describe(namespace: &str, pod_labels: &BTreeMap<String, String>, around: &Neighbourhood) -> Vec<String> {
    let selected: Vec<&Service> = around.services.iter().filter(|service| selects(service, pod_labels)).collect();
    let names: Vec<String> = selected.iter().filter_map(|service| service.metadata.name.clone()).collect();
    let mut found: Vec<String> = selected.iter().map(|service| service_line(namespace, service)).collect();
    found.extend(around.routes.iter().filter(|route| route_reaches(route, namespace, &names)).map(|route| route_line(namespace, route)));
    found.extend(around.ingresses.iter().filter(|ingress| ingress_reaches(ingress, &names)).map(|ingress| ingress_line(namespace, ingress)));
    found
}

fn selects(service: &Service, pod_labels: &BTreeMap<String, String>) -> bool {
    let selector = service.spec.as_ref().and_then(|spec| spec.selector.as_ref());
    selector.is_some_and(|selector| !selector.is_empty() && selector.iter().all(|(key, value)| pod_labels.get(key) == Some(value)))
}

fn service_line(namespace: &str, service: &Service) -> String {
    let spec = service.spec.as_ref();
    let headless = spec.and_then(|spec| spec.cluster_ip.as_deref()) == Some("None");
    let kind = match spec.and_then(|spec| spec.type_.clone()) {
        _ if headless => "headless".to_string(),
        Some(kind) => kind,
        None => "ClusterIP".to_string(),
    };
    format!("Service {namespace}/{} ({kind})", service.metadata.name.as_deref().unwrap_or_default())
}

fn route_spec(route: &DynamicObject) -> RouteSpec {
    route.data.get("spec").cloned().and_then(|spec| serde_json::from_value(spec).ok()).unwrap_or_default()
}

fn route_reaches(route: &DynamicObject, namespace: &str, services: &[String]) -> bool {
    route_spec(route).rules.iter().flat_map(|rule| rule.backend_refs.iter()).any(|backend| backend.is_service(namespace) && services.contains(&backend.name))
}

fn route_line(namespace: &str, route: &DynamicObject) -> String {
    let name = route.metadata.name.as_deref().unwrap_or_default();
    let parents: Vec<String> = route_spec(route)
        .parent_refs
        .iter()
        .map(|parent| match &parent.namespace {
            Some(scope) => format!("{scope}/{}", parent.name),
            None => parent.name.clone(),
        })
        .collect();
    if parents.is_empty() { format!("HTTPRoute {namespace}/{name}") } else { format!("HTTPRoute {namespace}/{name} via {}", parents.join(", ")) }
}

fn ingress_reaches(ingress: &Ingress, services: &[String]) -> bool {
    let Some(spec) = ingress.spec.as_ref() else {
        return false;
    };
    let paths = spec.rules.iter().flatten().filter_map(|rule| rule.http.as_ref()).flat_map(|http| http.paths.iter().map(|path| &path.backend));
    spec.default_backend.iter().chain(paths).filter_map(|backend| backend.service.as_ref()).any(|service| services.contains(&service.name))
}

fn ingress_line(namespace: &str, ingress: &Ingress) -> String {
    let name = ingress.metadata.name.as_deref().unwrap_or_default();
    match ingress.spec.as_ref().and_then(|spec| spec.ingress_class_name.as_deref()) {
        Some(class) => format!("Ingress {namespace}/{name} (class {class})"),
        None => format!("Ingress {namespace}/{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn service(name: &str, selector: serde_json::Value, kind: Option<&str>, cluster_ip: Option<&str>) -> Service {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "store"},
            "spec": {"selector": selector, "type": kind, "clusterIP": cluster_ip, "ports": [{"port": 80}]}
        }))
        .unwrap()
    }

    fn route(name: &str, backend: serde_json::Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": "store"},
            "spec": {
                "parentRefs": [{"name": "envoy-external", "namespace": "network", "sectionName": "https"}, {"name": "envoy-internal"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [backend]}]
            }
        }))
        .unwrap()
    }

    fn ingress(name: &str, backend: &str) -> Ingress {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "store"},
            "spec": {
                "ingressClassName": "nginx",
                "rules": [{"http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": backend, "port": {"number": 80}}}}]}}]
            }
        }))
        .unwrap()
    }

    #[test]
    fn finds_services_routes_and_ingresses_of_the_pods() {
        let labels: BTreeMap<String, String> = [("app.kubernetes.io/name", "shop"), ("app.kubernetes.io/instance", "shop")].into_iter().map(|(key, value)| (key.into(), value.into())).collect();
        let around = Neighbourhood {
            services: vec![
                service("shop", json!({"app.kubernetes.io/name": "shop"}), None, None),
                service("shop-lb", json!({"app.kubernetes.io/name": "shop", "app.kubernetes.io/instance": "shop"}), Some("LoadBalancer"), None),
                service("shop-headless", json!({"app.kubernetes.io/name": "shop"}), Some("ClusterIP"), Some("None")),
                service("orders", json!({"app.kubernetes.io/name": "orders"}), Some("NodePort"), None),
                service("external", serde_json::Value::Null, Some("ExternalName"), None),
            ],
            routes: vec![
                route("shop", json!({"name": "shop", "port": 80})),
                route("orders", json!({"name": "orders", "port": 80})),
                route("elsewhere", json!({"name": "shop", "namespace": "other", "port": 80})),
                route("mirror", json!({"group": "example.io", "kind": "Bucket", "name": "shop"})),
            ],
            ingresses: vec![ingress("shop", "shop-lb"), ingress("orders", "orders")],
        };
        assert_eq!(
            describe("store", &labels, &around),
            vec![
                "Service store/shop (ClusterIP)",
                "Service store/shop-lb (LoadBalancer)",
                "Service store/shop-headless (headless)",
                "HTTPRoute store/shop via network/envoy-external, envoy-internal",
                "Ingress store/shop (class nginx)",
            ]
        );
    }

    #[test]
    fn nothing_selects_unlabelled_pods() {
        let around = Neighbourhood { services: vec![service("shop", json!({"app": "shop"}), None, None)], ..Neighbourhood::default() };
        assert!(describe("store", &BTreeMap::new(), &around).is_empty());
    }
}
