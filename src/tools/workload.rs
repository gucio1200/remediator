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

pub fn ends(kind: &str) -> bool {
    matches!(kind, "Job" | "CronJob")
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
        self.first(&["/status/desiredNumberScheduled"]).or(wanted).unwrap_or(1)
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
            last_run: text(self.object, "/status/lastScheduleTime").to_string(),
            last_success: text(self.object, "/status/lastSuccessfulTime").to_string(),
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
    pub last_run: String,
    pub last_success: String,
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

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
    use k8s_openapi::api::batch::v1::{CronJob, Job};
    use k8s_openapi::api::core::v1::{Pod, ReplicationController};
    use serde_json::json;

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;

    const GROUP: &str = "/apis/example.com/v1";

    fn pod() -> Value {
        json!({"containers": [{"name": "app", "image": "example/app:1"}]})
    }

    fn object(api_version: &str, kind: &str, spec: Value, status: Value) -> Value {
        json!({"apiVersion": api_version, "kind": kind, "metadata": {"name": "web", "namespace": "shop", "generation": 2, "uid": "c0ffee"}, "spec": spec, "status": status})
    }

    fn verdict(object: &Value) -> Result<(bool, String), String> {
        let progress = View::of(object).expect("a pod template").progress();
        progress.map(|progress| progress.verdict()).map_err(|reason| reason.to_string())
    }

    fn refused(code: u16, reason: &str) -> Value {
        json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "message": reason, "reason": reason, "code": code})
    }

    #[test]
    fn a_pod_template_is_found_by_structure() {
        let cases = [
            ("apps/v1", "Deployment", json!({"template": {"spec": pod()}}), Some("spec.template.spec")),
            ("batch/v1", "CronJob", json!({"jobTemplate": {"spec": {"template": {"spec": pod()}}}}), Some("spec.jobTemplate.spec.template.spec")),
            ("v1", "Pod", pod(), Some("spec")),
            ("example.com/v1", "Worker", json!({"template": {"spec": pod()}}), Some("spec.template.spec")),
            ("example.com/v1", "Nightly", json!({"jobTemplate": {"spec": {"template": {"spec": pod()}}}}), Some("spec.jobTemplate.spec.template.spec")),
            ("example.com/v1", "Database", pod(), None),
            ("example.com/v1", "Pod", pod(), None),
            ("example.com/v1", "Region", json!({"template": {"spec": {"project": "web"}}}), None),
            ("example.com/v1", "Database", json!({"containers": [{"name": "app"}], "template": {"spec": {"containers": []}}}), None),
            ("v1", "ConfigMap", Value::Null, None),
        ];
        for (api_version, kind, spec, path) in cases {
            let object = object(api_version, kind, spec, json!({}));
            let found = View::of(&object).map(|view| (view.path.join("."), view.pod.clone()));
            assert_eq!(found, path.map(|path| (path.to_string(), pod())), "{api_version} {kind}");
        }
    }

    #[test]
    fn a_patch_body_needs_only_the_path_to_its_pod() {
        let settings = json!({"automountServiceAccountToken": false});
        let cases = [
            ("apps/v1", "Deployment", json!({"template": {"spec": settings}}), Some("spec.template.spec")),
            ("batch/v1", "CronJob", json!({"jobTemplate": {"spec": {"template": {"spec": settings}}}}), Some("spec.jobTemplate.spec.template.spec")),
            ("v1", "Pod", settings.clone(), Some("spec")),
            ("example.com/v1", "Database", settings.clone(), None),
        ];
        for (api_version, kind, spec, path) in cases {
            let body = object(api_version, kind, spec, Value::Null);
            assert_eq!(pod_path(&body).map(|path| path.join(".")).as_deref(), path, "{api_version} {kind}");
            assert!(View::of(&body).is_none(), "{api_version} {kind}");
        }
    }

    #[test]
    fn dotted_keys_split_behind_the_pod_spec() {
        let cases = [
            ("spec.jobTemplate.spec.template.spec.containers[0].image", Some(("spec.jobTemplate.spec.template.spec", "containers[0].image"))),
            ("spec.template.spec.hostPID", Some(("spec.template.spec", "hostPID"))),
            ("spec.template.spec", Some(("spec.template.spec", ""))),
            ("spec.hostPID", Some(("spec", "hostPID"))),
            ("spec.template.special.hostPID", Some(("spec", "template.special.hostPID"))),
            ("special.hostPID", None),
            ("metadata.name", None),
        ];
        for (key, parts) in cases {
            assert_eq!(split_pod_key(key), parts, "{key}");
        }
    }

    #[test]
    fn labels_and_annotations_belong_to_the_pods() {
        let template = json!({"metadata": {"labels": {"app": "web"}, "annotations": {"checksum": "1a"}}, "spec": pod()});
        let labelled = |api_version: &str, kind: &str, spec: Value| {
            let mut object = object(api_version, kind, spec, Value::Null);
            object["metadata"]["labels"] = json!({"own": "yes"});
            object
        };
        let found = |object: Value| View::of(&object).map(|view| (view.labels(), view.annotations())).unwrap();
        let entries = |key: &str, value: &str| BTreeMap::from([(key.to_string(), value.to_string())]);
        assert_eq!(found(labelled("apps/v1", "Deployment", json!({"template": template}))), (entries("app", "web"), entries("checksum", "1a")));
        assert_eq!(found(labelled("batch/v1", "CronJob", json!({"jobTemplate": {"spec": {"template": template}}}))), (entries("app", "web"), entries("checksum", "1a")));
        assert_eq!(found(labelled("v1", "Pod", pod())), (entries("own", "yes"), BTreeMap::new()));
        assert_eq!(found(labelled("apps/v1", "Deployment", json!({"template": {"spec": pod()}}))), (BTreeMap::new(), BTreeMap::new()));
    }

    #[test]
    fn missing_counts_are_zero_and_never_finish_a_rollout_early() {
        let replicas = json!({"replicas": 2, "template": {"spec": pod()}});
        let nodes = json!({"template": {"spec": pod()}});
        let cases = [
            ("Deployment", &replicas, json!({}), (false, "generation 2 is not observed yet")),
            ("Deployment", &replicas, json!({"observedGeneration": 1, "updatedReplicas": 2, "readyReplicas": 2, "availableReplicas": 2}), (false, "generation 2 is not observed yet")),
            ("Deployment", &replicas, json!({"observedGeneration": 2}), (false, "0/2 updated, 0 ready, 0 available")),
            ("Deployment", &replicas, json!({"observedGeneration": 2, "updatedReplicas": 2, "readyReplicas": 2}), (false, "2/2 updated, 2 ready, 0 available")),
            ("StatefulSet", &replicas, json!({"observedGeneration": 2, "updatedReplicas": 2, "readyReplicas": 2, "availableReplicas": 2}), (true, "2/2 updated, 2 ready, 2 available")),
            ("StatefulSet", &nodes, json!({"observedGeneration": 2, "readyReplicas": 1, "availableReplicas": 1}), (false, "0/1 updated, 1 ready, 1 available")),
            ("DaemonSet", &nodes, json!({}), (false, "generation 2 is not observed yet")),
            ("DaemonSet", &nodes, json!({"observedGeneration": 2, "desiredNumberScheduled": 3, "numberReady": 3}), (false, "0/3 updated, 3 ready, 0 available")),
            ("DaemonSet", &nodes, json!({"observedGeneration": 2, "desiredNumberScheduled": 0, "numberReady": 0}), (true, "0/0 updated, 0 ready, 0 available")),
        ];
        for (kind, spec, status, (done, text)) in cases {
            assert_eq!(verdict(&object("apps/v1", kind, spec.clone(), status.clone())), Ok((done, text.to_string())), "{kind} {status}");
        }
    }

    #[test]
    fn other_kinds_are_followed_when_their_status_says_enough() {
        let rolling = json!({"replicas": 2, "strategy": {}, "template": {"spec": pod()}});
        let plain = json!({"replicas": 2, "template": {"spec": pod()}});
        let counts = |observed: Value| json!({"observedGeneration": observed, "updatedReplicas": 2, "readyReplicas": 2, "availableReplicas": 2});
        let unfollowed = Err("it has no update strategy and no count of updated pods".to_string());
        let undated = Err("its status does not say which generation is rolled out".to_string());
        let done = Ok((true, "2/2 updated, 2 ready, 2 available".to_string()));
        let cases = [
            ("example.com/v1", "Worker", &rolling, counts(json!(2)), &done),
            ("example.com/v1", "Worker", &plain, counts(json!("2")), &done),
            ("example.com/v1", "Worker", &rolling, json!({"observedGeneration": 2}), &Ok((false, "0/2 updated, 0 ready, 0 available".to_string()))),
            ("example.com/v1", "Worker", &rolling, json!({}), &undated),
            ("example.com/v1", "Worker", &plain, counts(json!("7c4b5d6f9")), &undated),
            ("example.com/v1", "Deployment", &plain, json!({"observedGeneration": 2}), &unfollowed),
            ("apps/v1", "ReplicaSet", &plain, json!({"observedGeneration": 2, "readyReplicas": 2, "availableReplicas": 2}), &unfollowed),
        ];
        for (api_version, kind, spec, status, expected) in cases {
            assert_eq!(&verdict(&object(api_version, kind, spec.clone(), status.clone())), expected, "{api_version} {kind} {status}");
        }
    }

    #[test]
    fn a_schedule_needs_a_job_template() {
        let template = json!({"spec": {"parallelism": 3, "template": {"spec": pod()}}});
        let (run, success) = ("2026-12-13T00:00:00Z", "2026-12-13T00:00:07Z");
        let schedule = |spec: Value| {
            let object = object("batch/v1", "CronJob", spec, json!({"lastScheduleTime": run, "lastSuccessfulTime": success}));
            View::of(&object).map(|view| (view.schedule(), view.replicas())).unwrap()
        };
        let nightly = |suspended: bool| Some(Schedule { schedule: "@daily".into(), suspended, uid: "c0ffee".into(), last_run: run.into(), last_success: success.into() });
        assert_eq!(schedule(json!({"schedule": "@daily", "jobTemplate": template})), (nightly(false), 3));
        assert_eq!(schedule(json!({"schedule": "@daily", "suspend": true, "jobTemplate": {"spec": {"template": {"spec": pod()}}}})), (nightly(true), 1));
        assert_eq!(schedule(json!({"schedule": "@daily", "template": {"spec": pod()}})), (None, 1));
    }

    #[test]
    fn plain_selectors_select_by_label() {
        let selector = |spec: Value| {
            let object = object("v1", "ReplicationController", spec, Value::Null);
            View::of(&object).map(|view| view.selector()).unwrap()
        };
        let template = json!({"spec": pod()});
        let labels = LabelSelector { match_labels: Some(BTreeMap::from([("app".to_string(), "web".to_string())])), ..LabelSelector::default() };
        assert_eq!(selector(json!({"selector": {"app": "web"}, "template": template})), labels);
        assert_eq!(selector(json!({"selector": {"matchLabels": {"app": "web"}}, "template": template})), labels);
        assert_eq!(selector(json!({"template": template})).match_labels, Some(BTreeMap::new()));
    }

    #[test]
    fn the_table_matches_the_types_of_the_api() {
        let typed = [
            ApiResource::erase::<Deployment>(&()),
            ApiResource::erase::<StatefulSet>(&()),
            ApiResource::erase::<DaemonSet>(&()),
            ApiResource::erase::<ReplicaSet>(&()),
            ApiResource::erase::<Job>(&()),
            ApiResource::erase::<CronJob>(&()),
            ApiResource::erase::<Pod>(&()),
            ApiResource::erase::<ReplicationController>(&()),
        ];
        let table = BUILTIN.iter().map(|known| {
            let version = known.api_version.rsplit('/').next().unwrap_or_default();
            ApiResource::from_gvk(&GroupVersion::gv(known.group(), version).with_kind(known.kind))
        });
        assert_eq!(table.collect::<Vec<_>>(), typed);
    }

    #[tokio::test]
    async fn live_objects_are_read_as_the_cluster_serves_them() {
        let served = |name: &str, kind: &str, namespaced: bool| json!({"name": name, "singularName": "", "namespaced": namespaced, "kind": kind, "verbs": ["get", "list"]});
        let resources = [served("workerpool", "Worker", true), served("workerpool/status", "Worker", true), served("stores", "Store", true), served("regions", "Region", false)];
        let worker = json!({"apiVersion": "example.com/v1", "kind": "Worker", "metadata": {"name": "web", "namespace": "shop"}, "spec": {"template": {"spec": pod()}}});
        let deployment = json!({"metadata": {"name": "web", "namespace": "shop"}, "spec": {"template": {"spec": pod()}}});
        let objects = || {
            let list = json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "example.com/v1", "resources": resources});
            [
                (GROUP.to_string(), StatusCode::OK, list),
                (format!("{GROUP}/namespaces/shop/workerpool/web"), StatusCode::OK, worker.clone()),
                (format!("{GROUP}/namespaces/shop/stores/web"), StatusCode::FORBIDDEN, refused(403, "Forbidden")),
                ("/apis/apps/v1/namespaces/shop/deployments/web".to_string(), StatusCode::OK, deployment.clone()),
                ("/apis/apps/v1/namespaces/shop/daemonsets/web".to_string(), StatusCode::FORBIDDEN, refused(403, "Forbidden")),
                ("/apis/locked.example.com/v1".to_string(), StatusCode::FORBIDDEN, refused(403, "Forbidden")),
                ("/apis/broken.example.com/v1".to_string(), StatusCode::INTERNAL_SERVER_ERROR, refused(500, "InternalError")),
            ]
        };
        let read = async |api_version: &str, kind: &str, name: &str| {
            let stored = objects();
            let (client, requests) = storage(stored.iter().map(|(path, status, body)| (path.as_str(), *status, body.clone())).collect()).await;
            let reference = WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "shop".into(), name: name.into(), container: None };
            let found = live(&client, &reference).await.map_err(|error| format!("{error:#}"));
            (found, requests.lock().unwrap().len())
        };
        let absent = |kind: &str, api_version: &str| Ok(Live::Unreadable(format!("the cluster offers the operator no namespaced {kind} in API version {api_version:?}")));
        assert_eq!(read("example.com/v1", "worker", "web").await, (Ok(Live::Found(worker.clone())), 2));
        assert_eq!(read("example.com/v1", "Worker", "api").await, (Ok(Live::Missing), 2));
        assert_eq!(read("example.com/v1", "Store", "web").await, (Ok(Live::Unreadable("the operator may not get stores.example.com".into())), 2));
        for (api_version, kind) in [("example.com/v1", "Region"), ("example.com/v1", "Database"), ("other.example.com/v1", "Worker"), ("locked.example.com/v1", "Worker")] {
            assert_eq!(read(api_version, kind, "web").await, (absent(kind, api_version), 1));
        }
        assert_eq!(read("", "Worker", "web").await, (absent("Worker", ""), 0));
        for api_version in ["apps/v1", ""] {
            let (found, requests) = read(api_version, "Deployment", "web").await;
            let Ok(Live::Found(object)) = found else { panic!("{found:?}") };
            assert_eq!((&object["apiVersion"], &object["kind"], requests), (&json!("apps/v1"), &json!("Deployment"), 1));
        }
        assert_eq!(read("apps/v1", "Deployment", "api").await, (Ok(Live::Missing), 1));
        assert_eq!(read("apps/v1", "DaemonSet", "web").await.0, Ok(Live::Unreadable("the operator may not get daemonsets.apps".into())));
        let (broken, _) = read("broken.example.com/v1", "Worker", "web").await;
        assert!(broken.as_ref().is_err_and(|error| error.starts_with("reading Worker shop/web: ")), "{broken:?}");
    }
}
