use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::Ingress;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams, ObjectList};
use serde::Deserialize;
use serde_json::Value;

use super::optional;
use crate::api::WorkloadRef;
use crate::context::Context;
use crate::tools::sanitize::Hosts;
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
    parent_refs: Vec<Reference>,
    rules: Vec<RouteRule>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RouteRule {
    backend_refs: Vec<Reference>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Reference {
    group: Option<String>,
    kind: Option<String>,
    namespace: Option<String>,
    name: String,
}

fn http_routes() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("gateway.networking.k8s.io", "v1", "HTTPRoute"), "httproutes")
}

#[derive(Debug)]
pub struct Unlisted(Vec<(&'static str, kube::Error)>);

impl std::fmt::Display for Unlisted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named = |refused: bool| {
            let names: Vec<&str> = self.0.iter().filter(|(_, error)| forbidden(error) == refused).map(|(resource, _)| *resource).collect();
            (!names.is_empty()).then(|| names.join(", "))
        };
        let refused = named(true).map(|names| format!("the operator has no right to list {names} in all namespaces"));
        let failed = named(false).map(|names| format!("{names} could not be listed"));
        formatter.write_str(&refused.into_iter().chain(failed).collect::<Vec<_>>().join(", and "))
    }
}

impl std::error::Error for Unlisted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.first().map(|(_, error)| error as _)
    }
}

fn forbidden(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(status) if status.is_forbidden())
}

impl Unlisted {
    fn items<K: Clone>(&mut self, resource: &'static str, listed: kube::Result<ObjectList<K>>) -> Vec<K> {
        match listed {
            Ok(list) => list.items,
            Err(error) => {
                self.0.push((resource, error));
                Vec::new()
            }
        }
    }
}

pub async fn hosts(client: &Client) -> Result<Hosts, Unlisted> {
    let everything = ListParams::default();
    let (services, ingresses) = (Api::<Service>::all(client.clone()), Api::<Ingress>::all(client.clone()));
    let routes = Api::<DynamicObject>::all_with(client.clone(), &http_routes());
    let (services, ingresses, routes) = tokio::join!(services.list_metadata(&everything), ingresses.list(&everything), routes.list(&everything));
    let mut unlisted = Unlisted(Vec::new());
    let services = unlisted.items("services", services);
    let ingresses = unlisted.items("ingresses.networking.k8s.io", ingresses);
    let routes = match routes {
        Err(kube::Error::Api(status)) if status.is_not_found() => Vec::new(),
        routes => unlisted.items("httproutes.gateway.networking.k8s.io", routes),
    };
    if !unlisted.0.is_empty() {
        return Err(unlisted);
    }
    let services = services.iter().map(|service| format!("{}.{}", service.metadata.name.as_deref().unwrap_or_default(), service.metadata.namespace.as_deref().unwrap_or_default()));
    Ok(services.chain(ingresses.iter().flat_map(ingress_hosts)).chain(routes.iter().flat_map(route_hosts)).collect())
}

fn ingress_hosts(ingress: &Ingress) -> Vec<String> {
    let Some(spec) = ingress.spec.as_ref() else {
        return Vec::new();
    };
    let rules = spec.rules.iter().flatten().filter_map(|rule| rule.host.clone());
    rules.chain(spec.tls.iter().flatten().flat_map(|tls| tls.hosts.iter().flatten().cloned())).collect()
}

fn route_hosts(route: &DynamicObject) -> Vec<String> {
    let hostnames = route.data["spec"]["hostnames"].as_array();
    hostnames.into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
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

pub async fn services(ctx: &Context, reference: &WorkloadRef) -> Result<Vec<Service>> {
    let Live::Found(object) = workload::live(&ctx.client, reference).await? else {
        return Ok(Vec::new());
    };
    let Some(view) = View::of(&object) else {
        return Ok(Vec::new());
    };
    let found = Api::<Service>::namespaced(ctx.client.clone(), &reference.namespace).list(&ListParams::default()).await.map(|list| list.items);
    let services = optional(found).with_context(|| format!("list Services in {}", reference.namespace))?;
    let labels = view.labels();
    Ok(services.into_iter().filter(|service| selects(service, &labels)).collect())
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
    route_spec(route).rules.iter().flat_map(|rule| rule.backend_refs.iter()).any(|backend| {
        backend.kind.as_deref().unwrap_or("Service") == "Service"
            && backend.group.as_deref().unwrap_or_default().is_empty()
            && backend.namespace.as_deref().unwrap_or(namespace) == namespace
            && services.contains(&backend.name)
    })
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
    use axum::http::StatusCode;

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;
    use serde_json::json;

    fn service(name: &str, selector: serde_json::Value, kind: Option<&str>, cluster_ip: Option<&str>) -> Service {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "media"},
            "spec": {"selector": selector, "type": kind, "clusterIP": cluster_ip, "ports": [{"port": 80}]}
        }))
        .unwrap()
    }

    fn route(name: &str, backend: serde_json::Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": "media"},
            "spec": {
                "parentRefs": [{"name": "envoy-external", "namespace": "network", "sectionName": "https"}, {"name": "envoy-internal"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [backend]}]
            }
        }))
        .unwrap()
    }

    fn ingress(name: &str, backend: &str) -> Ingress {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "media"},
            "spec": {
                "ingressClassName": "nginx",
                "rules": [{"http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": backend, "port": {"number": 80}}}}]}}]
            }
        }))
        .unwrap()
    }

    #[test]
    fn finds_services_routes_and_ingresses_of_the_pods() {
        let labels: BTreeMap<String, String> = [("app.kubernetes.io/name", "sonarr"), ("app.kubernetes.io/instance", "sonarr")].into_iter().map(|(key, value)| (key.into(), value.into())).collect();
        let around = Neighbourhood {
            services: vec![
                service("sonarr", json!({"app.kubernetes.io/name": "sonarr"}), None, None),
                service("sonarr-lb", json!({"app.kubernetes.io/name": "sonarr", "app.kubernetes.io/instance": "sonarr"}), Some("LoadBalancer"), None),
                service("sonarr-headless", json!({"app.kubernetes.io/name": "sonarr"}), Some("ClusterIP"), Some("None")),
                service("radarr", json!({"app.kubernetes.io/name": "radarr"}), Some("NodePort"), None),
                service("external", serde_json::Value::Null, Some("ExternalName"), None),
            ],
            routes: vec![
                route("sonarr", json!({"name": "sonarr", "port": 80})),
                route("radarr", json!({"name": "radarr", "port": 80})),
                route("elsewhere", json!({"name": "sonarr", "namespace": "other", "port": 80})),
                route("mirror", json!({"group": "example.io", "kind": "Bucket", "name": "sonarr"})),
            ],
            ingresses: vec![ingress("sonarr", "sonarr-lb"), ingress("radarr", "radarr")],
        };
        assert_eq!(
            describe("media", &labels, &around),
            vec![
                "Service media/sonarr (ClusterIP)",
                "Service media/sonarr-lb (LoadBalancer)",
                "Service media/sonarr-headless (headless)",
                "HTTPRoute media/sonarr via network/envoy-external, envoy-internal",
                "Ingress media/sonarr (class nginx)",
            ]
        );
    }

    const SERVICES: &str = "/api/v1/services";
    const INGRESSES: &str = "/apis/networking.k8s.io/v1/ingresses";
    const ROUTES: &str = "/apis/gateway.networking.k8s.io/v1/httproutes";

    fn listed(items: Value) -> (StatusCode, Value) {
        (StatusCode::OK, json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}))
    }

    async fn read(answers: &[(&str, &(StatusCode, Value))]) -> Result<Hosts, Unlisted> {
        let (client, _) = storage(answers.iter().map(|(path, (status, body))| (*path, *status, body.clone())).collect()).await;
        hosts(&client).await
    }

    #[tokio::test]
    async fn the_hostnames_of_the_cluster_come_from_services_ingresses_and_routes() {
        let services = listed(json!([{"metadata": {"name": "web", "namespace": "shop"}}, {"metadata": {"name": "data", "namespace": "shop"}}]));
        let ingresses = listed(json!([
            {"metadata": {"name": "web", "namespace": "shop"}, "spec": {"rules": [{"host": "shop.example.org"}, {}], "tls": [{"hosts": ["cart.example.org"]}, {}]}},
            {"metadata": {"name": "fallback", "namespace": "shop"}}
        ]));
        let routes = listed(json!([
            {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "api", "namespace": "shop"}, "spec": {"hostnames": ["api.example.org", "*.apps.example.org"]}},
            {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "any", "namespace": "shop"}, "spec": {}}
        ]));
        let found = read(&[(SERVICES, &services), (INGRESSES, &ingresses), (ROUTES, &routes)]).await.unwrap();
        let expected = ["web.shop", "data.shop", "shop.example.org", "cart.example.org", "api.example.org", "*.apps.example.org"];
        assert_eq!(found, expected.into_iter().collect());
        let without_routes = read(&[(SERVICES, &services), (INGRESSES, &ingresses)]).await.unwrap();
        assert_eq!(without_routes, expected.into_iter().take(4).collect());
    }

    #[tokio::test]
    async fn hostnames_that_cannot_be_read_are_an_error_that_names_the_missing_rights() {
        let failed = |status: StatusCode, reason: &str| {
            (status, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": reason, "message": "no", "code": status.as_u16()}))
        };
        let (refused, broken, none) = (failed(StatusCode::FORBIDDEN, "Forbidden"), failed(StatusCode::INTERNAL_SERVER_ERROR, "InternalError"), listed(json!([])));
        let cases = [
            (&refused, &none, &none, "the operator has no right to list services in all namespaces"),
            (&none, &refused, &none, "the operator has no right to list ingresses.networking.k8s.io in all namespaces"),
            (&none, &none, &refused, "the operator has no right to list httproutes.gateway.networking.k8s.io in all namespaces"),
            (&refused, &refused, &none, "the operator has no right to list services, ingresses.networking.k8s.io in all namespaces"),
            (&none, &broken, &none, "ingresses.networking.k8s.io could not be listed"),
            (&broken, &none, &refused, "the operator has no right to list httproutes.gateway.networking.k8s.io in all namespaces, and services could not be listed"),
        ];
        for (services, ingresses, routes, reason) in cases {
            let error = read(&[(SERVICES, services), (INGRESSES, ingresses), (ROUTES, routes)]).await.unwrap_err();
            assert_eq!(error.to_string(), reason);
            assert!(std::error::Error::source(&error).is_some_and(|source| source.to_string().contains("no")), "{error:?}");
        }
    }

    #[test]
    fn nothing_selects_unlabelled_pods() {
        let around = Neighbourhood { services: vec![service("sonarr", json!({"app": "sonarr"}), None, None)], ..Neighbourhood::default() };
        assert!(describe("media", &BTreeMap::new(), &around).is_empty());
    }
}
