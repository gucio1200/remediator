use std::collections::BTreeMap;

use k8s_openapi::api::admissionregistration::v1::{MutatingWebhookConfiguration, ValidatingWebhookConfiguration};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::{Api, ListParams};
use serde_json::Value;
use tracing::warn;

use super::live::Labels;
use super::signals::{self, Consumer};
use crate::context::Context;

pub async fn hooks(ctx: &Context, consumers: &[Consumer]) -> Vec<signals::Hook> {
    if consumers.is_empty() {
        return Vec::new();
    }
    let mut configurations: Vec<Value> = Vec::new();
    match Api::<ValidatingWebhookConfiguration>::all(ctx.client.clone()).list(&ListParams::default()).await {
        Ok(list) => configurations.extend(list.items.iter().filter_map(|item| serde_json::to_value(item).ok())),
        Err(error) => warn!(error = %format!("{error:#}"), "validating webhooks could not be listed"),
    }
    match Api::<MutatingWebhookConfiguration>::all(ctx.client.clone()).list(&ListParams::default()).await {
        Ok(list) => configurations.extend(list.items.iter().filter_map(|item| serde_json::to_value(item).ok())),
        Err(error) => warn!(error = %format!("{error:#}"), "mutating webhooks could not be listed"),
    }
    let mut services: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut found = Vec::new();
    for hook in configurations.iter().flat_map(signals::hooks) {
        let owners: Vec<&Labels> = consumers.iter().filter(|consumer| consumer.namespace == hook.namespace).map(|consumer| &consumer.labels).collect();
        if owners.is_empty() {
            continue;
        }
        if !services.contains_key(&hook.namespace) {
            let listed = Api::<Service>::namespaced(ctx.client.clone(), &hook.namespace).list(&ListParams::default()).await;
            services.insert(hook.namespace.clone(), listed.map(|list| list.items.iter().filter_map(|item| serde_json::to_value(item).ok()).collect()).unwrap_or_default());
        }
        let service = services.get(&hook.namespace).and_then(|items| items.iter().find(|item| item.pointer("/metadata/name").and_then(Value::as_str) == Some(hook.service.as_str())));
        if service.is_some_and(|service| owners.iter().any(|labels| signals::selects(service, labels))) && !found.iter().any(|known: &signals::Hook| known.name == hook.name) {
            found.push(hook);
        }
    }
    found
}

pub async fn hook_problems(ctx: &Context, hook: &signals::Hook) -> Vec<String> {
    let mut problems = Vec::new();
    if !hook.ca {
        problems.push(format!("webhook {} has no caBundle", hook.name));
    }
    let api = Api::<EndpointSlice>::namespaced(ctx.client.clone(), &hook.namespace);
    match api.list(&ListParams::default().labels(&format!("kubernetes.io/service-name={}", hook.service))).await {
        Ok(list) => {
            let slices: Vec<Value> = list.items.iter().filter_map(|item| serde_json::to_value(item).ok()).collect();
            if signals::ready_endpoints(&slices) == 0 {
                problems.push(format!("webhook {} has no ready endpoints behind service {}/{}", hook.name, hook.namespace, hook.service));
            }
        }
        Err(error) => warn!(webhook = %hook.name, error = %format!("{error:#}"), "the webhook endpoints could not be listed"),
    }
    problems
}
