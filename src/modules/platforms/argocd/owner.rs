use anyhow::Result;
use serde_json::Value;
use tracing::warn;

use super::api::{APPLICATION, APPLICATION_API, PLATFORM, reference};
use super::manifest::Parent;
use crate::api::{RepositorySpec, WorkloadRef};
use crate::base::Cluster;
use crate::modules::platforms::release::{group_of, text};
use crate::modules::platforms::shared::{Key, annotations_of, labels_of, live_workload, unique};
use crate::modules::platforms::{Rollout, owned_elsewhere};

const TRACKING_ANNOTATION: &str = "argocd.argoproj.io/tracking-id";
const INSTANCE_LABEL: &str = "app.kubernetes.io/instance";
const CONTROLLER: &str = "argocd-controller";

#[derive(Debug, PartialEq)]
pub(super) enum Owner<'a> {
    Nobody,
    Application(&'a Value),
    Unclear(String),
}

fn controller_namespace(application: &Value) -> Option<&str> {
    text(application, "/status/controllerNamespace").filter(|namespace| !namespace.is_empty())
}

fn metadata(application: &Value) -> (&str, &str) {
    (text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default())
}

pub(super) fn instance(application: &Value) -> Option<String> {
    let (namespace, name) = metadata(application);
    let controller = controller_namespace(application)?;
    Some(if controller == namespace { name.to_string() } else { format!("{namespace}_{name}") })
}

fn answers(application: &Value, instance: &str) -> bool {
    let (namespace, name) = metadata(application);
    let qualified = instance.split_once('_') == Some((namespace, name));
    match controller_namespace(application) {
        Some(controller) if controller == namespace => instance == name,
        Some(_) => qualified,
        None => qualified || instance == name,
    }
}

struct Resource<'a> {
    group: Option<&'a str>,
    kind: &'a str,
    namespace: &'a str,
    name: &'a str,
}

fn lists(application: &Value, wanted: &Resource) -> bool {
    let mut resources = application.pointer("/status/resources").and_then(Value::as_array).into_iter().flatten();
    resources.any(|resource| {
        let field = |name: &str| resource.get(name).and_then(Value::as_str).unwrap_or_default();
        let named = field("kind").eq_ignore_ascii_case(wanted.kind) && field("name") == wanted.name && [wanted.namespace, ""].contains(&field("namespace"));
        named && wanted.group.is_none_or(|group| field("group") == group)
    })
}

pub(super) fn annotated(object: &Value) -> Option<String> {
    let tracking = annotations_of(object).remove(TRACKING_ANNOTATION)?;
    tracking.split(':').next().map(|instance| instance.trim().to_string()).filter(|instance| !instance.is_empty())
}

fn labelled(object: &Value) -> Option<String> {
    labels_of(object).remove(INSTANCE_LABEL).filter(|instance| !instance.is_empty() && !owned_elsewhere(PLATFORM, object))
}

fn manages(application: &Value, workload: &Resource, live: &Value) -> bool {
    let owners = live.pointer("/metadata/ownerReferences").and_then(Value::as_array).into_iter().flatten();
    let parents = owners.filter_map(|owner| Some(Resource { group: Some(group_of(text(owner, "/apiVersion")?)), kind: text(owner, "/kind")?, namespace: workload.namespace, name: text(owner, "/name")? }));
    lists(application, workload) || parents.into_iter().any(|parent| lists(application, &parent))
}

fn only<'a>(mut found: Vec<&'a Value>, label: &str, claim: &str) -> Owner<'a> {
    match found.len() {
        0 => Owner::Nobody,
        1 => Owner::Application(found.remove(0)),
        _ => {
            let names: Vec<String> = found.iter().map(|application| metadata(application)).map(|(namespace, name)| format!("{namespace}/{name}")).collect();
            Owner::Unclear(format!("{label} {claim} {} {APPLICATION}s ({})", names.len(), names.join(", ")))
        }
    }
}

pub(super) fn owner<'a>(applications: &'a [Value], workload: &WorkloadRef, live: Option<&Value>) -> Owner<'a> {
    let label = format!("{} {}/{}", workload.kind, workload.namespace, workload.name);
    let group = Some(workload.api_version.as_str()).filter(|version| !version.is_empty()).map(group_of);
    let resource = Resource { group, kind: &workload.kind, namespace: &workload.namespace, name: &workload.name };
    let Some(live) = live else {
        return only(applications.iter().filter(|application| lists(application, &resource)).collect(), &label, "is listed by");
    };
    if let Some(instance) = annotated(live) {
        let named: Vec<&Value> = applications.iter().filter(|application| answers(application, &instance)).collect();
        let managing: Vec<&Value> = named.iter().copied().filter(|application| manages(application, &resource, live)).collect();
        return match (named.len(), managing.len()) {
            (_, 1..) => only(managing, &label, "is tracked by"),
            _ if owned_elsewhere(PLATFORM, live) => Owner::Nobody,
            (0, _) => Owner::Unclear(format!("{label} is tracked by {APPLICATION} {instance}, which was not found")),
            _ => only(named, &label, "is tracked by"),
        };
    }
    match labelled(live) {
        Some(instance) => only(applications.iter().filter(|application| answers(application, &instance) && manages(application, &resource, live)).collect(), &label, "is tracked by"),
        None => Owner::Nobody,
    }
}

pub(super) fn parent_key(application: &Value) -> Option<Key> {
    let instance = annotated(application).or_else(|| labelled(application))?;
    Some(match instance.split_once('_') {
        Some((namespace, name)) => Key::new(namespace, name),
        None => Key::new(controller_namespace(application).unwrap_or_else(|| metadata(application).0), &instance),
    })
}

pub(super) fn applies(parent: &Value, application: &Value) -> bool {
    let (namespace, name) = metadata(application);
    lists(parent, &Resource { group: Some(group_of(APPLICATION_API)), kind: APPLICATION, namespace, name })
}

pub(super) fn tracked_by(application: &Value, live: &Value) -> bool {
    match annotated(live) {
        Some(found) => answers(application, &found),
        None => labelled(live).is_some_and(|found| answers(application, &found)) && managers(live).any(|manager| manager == CONTROLLER),
    }
}

fn managers(object: &Value) -> impl Iterator<Item = &str> {
    object.pointer("/metadata/managedFields").and_then(Value::as_array).into_iter().flatten().filter_map(|entry| text(entry, "/manager"))
}

pub(super) async fn managing<'a>(cluster: &Cluster, applications: &'a [Value], workloads: &[WorkloadRef]) -> Result<(Vec<&'a Value>, Vec<Rollout>)> {
    let (mut managed, mut unclear): (Vec<&Value>, _) = (Vec::new(), Vec::new());
    for workload in unique(workloads).into_iter().filter(|_| !applications.is_empty()) {
        let live = live_workload(cluster, workload).await?;
        match owner(applications, workload, live.as_ref()) {
            Owner::Application(application) if !managed.iter().any(|known| std::ptr::eq(*known, application)) => managed.push(application),
            Owner::Application(_) | Owner::Nobody => {}
            Owner::Unclear(reason) => unclear.push(Rollout::Pending(reason)),
        }
    }
    Ok((managed, unclear))
}

pub(super) fn application_of<'a>(applications: &'a [Value], workload: &WorkloadRef, live: &Value) -> Option<&'a Value> {
    match owner(applications, workload, Some(live)) {
        Owner::Application(application) => Some(application),
        Owner::Nobody => None,
        Owner::Unclear(reason) => {
            warn!(workload = %workload.name, namespace = %workload.namespace, reason = %reason, "the application of a workload is not known");
            None
        }
    }
}

pub(super) fn parent_of(application: &Value, applications: &[Value], repository: &RepositorySpec) -> Option<Parent> {
    let key = parent_key(application)?;
    let parent = applications.iter().find(|parent| reference(parent) == key.reference(APPLICATION_API, APPLICATION)).filter(|parent| applies(parent, application))?;
    Some(Parent::of(parent, repository))
}
