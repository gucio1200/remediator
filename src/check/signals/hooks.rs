use std::collections::BTreeMap;

use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub struct Consumer {
    pub namespace: String,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub name: String,
    pub namespace: String,
    pub service: String,
    pub ca: bool,
}

pub fn hooks(configuration: &Value) -> Vec<Hook> {
    configuration
        .get("webhooks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|webhook| {
            let config = webhook.get("clientConfig")?;
            let service = config.get("service")?;
            Some(Hook {
                name: webhook.get("name")?.as_str()?.to_string(),
                namespace: service.get("namespace")?.as_str()?.to_string(),
                service: service.get("name")?.as_str()?.to_string(),
                ca: config.get("caBundle").and_then(Value::as_str).is_some_and(|bundle| !bundle.trim().is_empty()),
            })
        })
        .collect()
}

pub fn selects(service: &Value, labels: &BTreeMap<String, String>) -> bool {
    let Some(selector) = service.pointer("/spec/selector").and_then(Value::as_object).filter(|selector| !selector.is_empty()) else {
        return false;
    };
    selector.iter().all(|(key, value)| value.as_str().is_some_and(|value| labels.get(key).map(String::as_str) == Some(value)))
}

pub fn ready_endpoints(slices: &[Value]) -> usize {
    slices
        .iter()
        .flat_map(|slice| slice.get("endpoints").and_then(Value::as_array).into_iter().flatten())
        .filter(|endpoint| endpoint.pointer("/conditions/ready").and_then(Value::as_bool) != Some(false))
        .count()
}
