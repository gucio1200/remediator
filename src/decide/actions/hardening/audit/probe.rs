use anyhow::Result;
use serde_json::{Value, json};

use super::candidates::{Candidate, Shape};
use super::effect::{Effect, MARKER, effect};
use super::place::Spot;
use super::render::{Rendered, Renderer};
use super::values::set_at;
use crate::tools::posture::RUNTIME_DEFAULT;

pub struct Probed {
    pub candidate: Candidate,
    pub effect: Option<Effect>,
    pub shared: bool,
    pub spot: Result<Spot, String>,
}

fn with_fields(values: &Value, path: &[String], fields: &[(&str, Value)], toggled: bool) -> Value {
    let mut probed = values.clone();
    let mut fields: Vec<(String, Value)> = fields.iter().map(|(leaf, value)| ((*leaf).to_string(), value.clone())).collect();
    if toggled {
        fields.push(("enabled".into(), Value::Bool(true)));
    }
    for (leaf, value) in fields {
        let full: Vec<String> = path.iter().cloned().chain(leaf.split('.').map(str::to_string)).collect();
        set_at(&mut probed, &full, value);
    }
    probed
}

fn pod_probe() -> Vec<(&'static str, Value)> {
    vec![("seccompProfile.type", json!(RUNTIME_DEFAULT)), ("runAsNonRoot", json!(true))]
}

fn container_probe() -> Vec<(&'static str, Value)> {
    vec![("allowPrivilegeEscalation", json!(false)), ("readOnlyRootFilesystem", json!(true)), ("capabilities.drop", json!(["ALL"])), ("capabilities.add", json!([]))]
}

pub async fn probe(renderer: &mut Renderer<'_>, values: &Value, baseline: &Rendered, candidate: &Candidate) -> Option<Option<Effect>> {
    match candidate.shape {
        Shape::Context => {
            let all: Vec<(&str, Value)> = pod_probe().into_iter().chain(container_probe()).collect();
            let mut combined = match renderer.probe(&with_fields(values, &candidate.path, &all, candidate.toggled)).await? {
                Ok(rendered) => Some(effect(baseline, &rendered)),
                Err(_) => {
                    let mut combined: Option<Effect> = None;
                    for fields in [pod_probe(), container_probe()] {
                        if let Some(Ok(rendered)) = renderer.probe(&with_fields(values, &candidate.path, &fields, candidate.toggled)).await {
                            combined.get_or_insert_with(Effect::default).absorb(effect(baseline, &rendered));
                        }
                    }
                    combined
                }
            };
            if combined.as_ref().is_none_or(|effect| effect.workloads.is_empty()) {
                let marker = [(MARKER.0, json!(MARKER.1))];
                if let Some(Ok(rendered)) = renderer.probe(&with_fields(values, &candidate.path, &marker, candidate.toggled)).await {
                    combined.get_or_insert_with(Effect::default).absorb(effect(baseline, &rendered));
                }
            }
            Some(combined)
        }
        Shape::PodField => {
            let mut probed = values.clone();
            set_at(&mut probed, &candidate.path, Value::Bool(false));
            Some(renderer.probe(&probed).await?.ok().map(|rendered| effect(baseline, &rendered)))
        }
    }
}
