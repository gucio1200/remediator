use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, TypeMeta};
use kube::core::GroupVersion;
use kube::discovery::{self, Scope};
use serde_json::Value;
use tracing::warn;

use crate::api::WorkloadRef;

pub type PodPath = &'static [&'static str];

const OWN_POD: PodPath = &["spec"];
pub const POD_PATHS: [PodPath; 3] = [&["spec", "jobTemplate", "spec", "template", "spec"], &["spec", "template", "spec"], OWN_POD];
const STRATEGIES: [&str; 2] = ["/spec/strategy", "/spec/updateStrategy"];
const UPDATED: [&str; 2] = ["/status/updatedNumberScheduled", "/status/updatedReplicas"];
const READY: [&str; 2] = ["/status/numberReady", "/status/readyReplicas"];
const AVAILABLE: [&str; 2] = ["/status/numberAvailable", "/status/availableReplicas"];
const PER_NODE: [&str; 4] = ["/status/currentNumberScheduled", "/status/updatedNumberScheduled", "/status/numberReady", "/status/numberAvailable"];

pub struct Builtin {
    pub kind: &'static str,
    pub api_version: &'static str,
    rolls_out: bool,
}

pub static BUILTIN: [Builtin; 8] = [
    Builtin { kind: "Deployment", api_version: "apps/v1", rolls_out: true },
    Builtin { kind: "StatefulSet", api_version: "apps/v1", rolls_out: true },
    Builtin { kind: "DaemonSet", api_version: "apps/v1", rolls_out: true },
    Builtin { kind: "ReplicaSet", api_version: "apps/v1", rolls_out: false },
    Builtin { kind: "Job", api_version: "batch/v1", rolls_out: false },
    Builtin { kind: "CronJob", api_version: "batch/v1", rolls_out: true },
    Builtin { kind: "Pod", api_version: "v1", rolls_out: false },
    Builtin { kind: "ReplicationController", api_version: "v1", rolls_out: false },
];

impl Builtin {
    pub fn named(kind: &str) -> Option<&'static Builtin> {
        BUILTIN.iter().find(|known| known.kind.eq_ignore_ascii_case(kind))
    }

    pub fn of(api_version: &str, kind: &str) -> Option<&'static Builtin> {
        BUILTIN.iter().find(|known| known.api_version == api_version && known.kind == kind)
    }

    pub fn group(&self) -> &'static str {
        self.api_version.split_once('/').map_or("", |(group, _)| group)
    }
}

pub fn rolls_out(api_version: &str, kind: &str) -> bool {
    Builtin::of(api_version, kind).is_some_and(|known| known.rolls_out)
}

pub fn pod_path(document: &Value) -> Option<PodPath> {
    let own = text(document, "/apiVersion") == "v1" && text(document, "/kind") == "Pod";
    let present = || POD_PATHS.into_iter().filter(move |path| own || *path != OWN_POD).filter(|path| at(document, path).is_some_and(Value::is_object));
    present().find(|path| at(document, path).is_some_and(has_containers)).or_else(|| present().next())
}

pub fn split_pod_key(key: &str) -> Option<(&str, &str)> {
    POD_PATHS.iter().map(|path| path.join(".")).find_map(|pod| {
        let rest = key.strip_prefix(&pod)?;
        let rest = if rest.is_empty() { rest } else { rest.strip_prefix('.')? };
        Some((&key[..pod.len()], rest))
    })
}

pub fn strings(entries: Option<&Value>) -> BTreeMap<String, String> {
    let entries = entries.and_then(Value::as_object).into_iter().flatten();
    entries.filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string()))).collect()
}

fn at<'a>(document: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(document, |node, step| node.get(step))
}

fn has_containers(pod: &Value) -> bool {
    pod.get("containers").and_then(Value::as_array).is_some_and(|containers| !containers.is_empty())
}

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object.pointer(pointer).and_then(Value::as_str).unwrap_or_default()
}

fn whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    pub path: PodPath,
    pub pod: &'a Value,
    object: &'a Value,
}

impl<'a> View<'a> {
    pub fn of(object: &'a Value) -> Option<View<'a>> {
        let path = pod_path(object)?;
        let pod = at(object, path).filter(|pod| has_containers(pod))?;
        Some(View { path, pod, object })
    }

    pub fn kind(&self) -> &'a str {
        text(self.object, "/kind")
    }

    pub fn metadata(&self, field: &str) -> Option<&'a Value> {
        let (_, template) = self.path.split_last()?;
        at(self.object, template)?.get("metadata")?.get(field)
    }

    pub fn labels(&self) -> BTreeMap<String, String> {
        strings(self.metadata("labels"))
    }

    pub fn annotations(&self) -> BTreeMap<String, String> {
        strings(self.metadata("annotations"))
    }

    pub fn replicas(&self) -> i64 {
        let owner = at(self.object, &self.path[..self.path.len().saturating_sub(2)]);
        let wanted = ["replicas", "parallelism"].iter().find_map(|field| whole(owner?.get(field)?));
        self.first(&["/status/desiredNumberScheduled"]).or(wanted).unwrap_or_else(|| i64::from(self.first(&PER_NODE).is_none()))
    }

    pub fn claims(&self) -> Vec<String> {
        let claims = self.object.pointer("/spec/volumeClaimTemplates").and_then(Value::as_array);
        claims.into_iter().flatten().filter_map(|claim| claim.pointer("/metadata/name")?.as_str()).map(String::from).collect()
    }

    pub fn ordered(&self) -> bool {
        self.object.pointer("/spec/podManagementPolicy").is_some()
    }

    pub fn selector(&self) -> LabelSelector {
        let selector = self.object.pointer("/spec/selector");
        let typed: LabelSelector = selector.and_then(|selector| serde_json::from_value(selector.clone()).ok()).unwrap_or_default();
        if typed == LabelSelector::default() { LabelSelector { match_labels: Some(strings(selector)), ..typed } } else { typed }
    }

    pub fn schedule(&self) -> Option<Schedule> {
        self.object.pointer("/spec/jobTemplate")?;
        Some(Schedule {
            schedule: self.object.pointer("/spec/schedule")?.as_str()?.to_string(),
            suspended: self.object.pointer("/spec/suspend").and_then(Value::as_bool).unwrap_or_default(),
            uid: text(self.object, "/metadata/uid").to_string(),
        })
    }

    pub fn progress(&self) -> Result<Progress> {
        let (observed, updated) = (self.first(&["/status/observedGeneration"]), self.first(&UPDATED));
        if !rolls_out(text(self.object, "/apiVersion"), self.kind()) {
            ensure!(updated.is_some() || STRATEGIES.iter().any(|strategy| self.object.pointer(strategy).is_some()), "it has no update strategy and no count of updated pods");
            ensure!(observed.is_some(), "its status does not say which generation is rolled out");
        }
        Ok(Progress {
            generation: self.first(&["/metadata/generation"]).unwrap_or_default(),
            observed: observed.unwrap_or_default(),
            desired: self.replicas(),
            updated: updated.unwrap_or_default(),
            ready: self.first(&READY).unwrap_or_default(),
            available: self.first(&AVAILABLE).unwrap_or_default(),
        })
    }

    fn first(&self, pointers: &[&str]) -> Option<i64> {
        pointers.iter().find_map(|pointer| whole(self.object.pointer(pointer)?))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    pub schedule: String,
    pub suspended: bool,
    pub uid: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Progress {
    generation: i64,
    observed: i64,
    desired: i64,
    updated: i64,
    ready: i64,
    available: i64,
}

impl Progress {
    pub fn verdict(&self) -> (bool, String) {
        if self.observed < self.generation {
            return (false, format!("generation {} is not observed yet", self.generation));
        }
        let rolled_out = [self.updated, self.ready, self.available].iter().all(|count| *count == self.desired);
        (rolled_out, format!("{}/{} updated, {} ready, {} available", self.updated, self.desired, self.ready, self.available))
    }
}

#[derive(Debug, PartialEq)]
pub enum Live {
    Found(Value),
    Missing,
    Unreadable(String),
}

pub async fn live(client: &Client, reference: &WorkloadRef) -> Result<Live> {
    let reading = || format!("reading {} {}/{}", reference.kind, reference.namespace, reference.name);
    let Some(resource) = resource(client, reference).await.with_context(reading)? else {
        return Ok(Live::Unreadable(format!("the cluster offers the operator no namespaced {} in API version {:?}", reference.kind, reference.api_version)));
    };
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &reference.namespace, &resource);
    let mut object = match api.get_opt(&reference.name).await {
        Ok(Some(object)) => object,
        Ok(None) => return Ok(Live::Missing),
        Err(kube::Error::Api(status)) if status.is_forbidden() => return Ok(Live::Unreadable(format!("the operator may not get {}", full_name(&resource)))),
        Err(error) => return Err(error).with_context(reading),
    };
    object.types = Some(TypeMeta { api_version: resource.api_version, kind: resource.kind });
    Ok(Live::Found(serde_json::to_value(object).with_context(reading)?))
}

pub async fn readable(client: &Client, reference: &WorkloadRef) -> Option<Value> {
    let reason = match live(client, reference).await {
        Ok(Live::Found(object)) => return Some(object),
        Ok(Live::Missing) => return None,
        Ok(Live::Unreadable(reason)) => reason,
        Err(error) => format!("{error:#}"),
    };
    warn!(kind = %reference.kind, namespace = %reference.namespace, workload = %reference.name, reason = %reason, "the workload is not readable");
    None
}

async fn resource(client: &Client, reference: &WorkloadRef) -> kube::Result<Option<ApiResource>> {
    let stated = Some(reference.api_version.as_str()).filter(|version| !version.is_empty());
    let Some(api_version) = stated.or_else(|| Some(Builtin::named(&reference.kind)?.api_version)) else {
        return Ok(None);
    };
    let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
    let api = GroupVersion::gv(group, version);
    if Builtin::of(api_version, &reference.kind).is_some() {
        return Ok(Some(ApiResource::from_gvk(&api.with_kind(&reference.kind))));
    }
    let served = match discovery::pinned_group(client, &api).await {
        Ok(group) => group.versioned_resources(version),
        Err(kube::Error::Api(status)) if status.is_not_found() || status.is_forbidden() => return Ok(None),
        Err(error) => return Err(error),
    };
    let wanted = served.into_iter().find(|(resource, capabilities)| capabilities.scope == Scope::Namespaced && resource.kind.eq_ignore_ascii_case(&reference.kind));
    Ok(wanted.map(|(resource, _)| resource))
}

fn full_name(resource: &ApiResource) -> String {
    if resource.group.is_empty() { resource.plural.clone() } else { format!("{}.{}", resource.plural, resource.group) }
}
