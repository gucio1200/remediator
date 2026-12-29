use std::sync::Arc;
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::Ingress;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams, ObjectList};
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::warn;

use crate::tools::sanitize::Hosts;

const HOSTS_REFRESH: Duration = Duration::from_secs(300);
const HOSTS_RETRY: Duration = Duration::from_secs(60);
pub const HOSTS_UNKNOWN: &str = "Nothing can be published before the hostnames of the cluster are known";

pub fn http_routes() -> ApiResource {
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

pub fn unpublishable(error: &anyhow::Error) -> Option<String> {
    let cause = error.chain().find_map(|cause| cause.downcast_ref::<Unlisted>())?;
    Some(format!("{HOSTS_UNKNOWN}: {cause}"))
}

#[derive(Default)]
pub struct KnownHosts(Mutex<Option<(Instant, Arc<Hosts>)>>);

impl KnownHosts {
    pub async fn read(&self, client: &Client) -> anyhow::Result<Arc<Hosts>> {
        let mut known = self.0.lock().await;
        if let Some((due, hosts)) = known.as_ref()
            && Instant::now() < *due
        {
            return Ok(hosts.clone());
        }
        let (wait, hosts) = match (hosts(client).await, known.take()) {
            (Ok(hosts), _) => (HOSTS_REFRESH, Arc::new(hosts)),
            (Err(error), Some((_, hosts))) => {
                warn!(error = %format!("{:#}", anyhow::Error::new(error)), "the hostnames of the cluster could not be read again, the last ones stay");
                (HOSTS_RETRY, hosts)
            }
            (Err(error), None) => return Err(anyhow::Error::new(error).context(HOSTS_UNKNOWN)),
        };
        *known = Some((Instant::now() + wait, hosts.clone()));
        Ok(hosts)
    }
}

#[cfg(test)]
pub mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;

    pub fn known(hosts: Hosts) -> KnownHosts {
        KnownHosts(Mutex::new(Some((Instant::now() + HOSTS_REFRESH, Arc::new(hosts)))))
    }

    pub async fn set(known: &KnownHosts, hosts: Option<Hosts>) {
        *known.0.lock().await = hosts.map(|hosts| (Instant::now() + HOSTS_REFRESH, Arc::new(hosts)));
    }

    pub async fn expire(known: &KnownHosts) {
        known.0.lock().await.as_mut().unwrap().0 = Instant::now();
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
}
