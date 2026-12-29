use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::PodSpec;
use serde_json::Value;

use super::pod::containers;
use crate::tools::posture::{DEFAULT_CAPABILITIES, normalize_capability};
use crate::tools::schema;

const NATIVE_RESOURCES: [&str; 3] = ["cpu", "memory", "ephemeral-storage"];

pub fn untrialable(spec: &PodSpec) -> Option<String> {
    let namespaces = [(spec.host_network, "the host network"), (spec.host_pid, "the host process namespace"), (spec.host_ipc, "the host IPC namespace")];
    if let Some((_, namespace)) = namespaces.iter().find(|(flag, _)| *flag == Some(true)) {
        return Some(format!("the pod uses {namespace}"));
    }
    if let Some(volume) = spec.volumes.iter().flatten().find(|volume| volume.host_path.is_some()) {
        return Some(format!("the pod mounts the host path volume {}", volume.name));
    }
    if spec.resource_claims.as_ref().is_some_and(|claims| !claims.is_empty()) {
        return Some("the pod claims dynamic resources".into());
    }
    for container in containers(spec) {
        let context = container.security_context.as_ref();
        if context.and_then(|context| context.privileged) == Some(true) {
            return Some(format!("{} runs privileged", container.name));
        }
        let added = context.and_then(|context| context.capabilities.as_ref()).and_then(|capabilities| capabilities.add.as_ref());
        if let Some(extra) = added.into_iter().flatten().map(|capability| normalize_capability(capability)).find(|capability| !DEFAULT_CAPABILITIES.contains(&capability.as_str())) {
            return Some(format!("{} adds the capability {extra}", container.name));
        }
        let resources = container.resources.as_ref();
        let names = resources.into_iter().flat_map(|resources| resources.limits.iter().chain(resources.requests.iter()).flat_map(BTreeMap::keys));
        if let Some(name) = names.into_iter().find(|name| extended(name)) {
            return Some(format!("{} requests the extended resource {name}", container.name));
        }
        if container.volume_devices.as_ref().is_some_and(|devices| !devices.is_empty()) {
            return Some(format!("{} uses a raw block device", container.name));
        }
    }
    None
}

fn extended(resource: &str) -> bool {
    !NATIVE_RESOURCES.contains(&resource) && !resource.starts_with("hugepages-")
}

pub fn added_problems(control: &Value, candidate: &Value) -> Option<String> {
    let known = schema::strict::<PodSpec>(control).err().unwrap_or_default();
    let added: Vec<String> = schema::strict::<PodSpec>(candidate).err().unwrap_or_default().into_iter().filter(|problem| !known.contains(problem)).collect();
    (!added.is_empty()).then(|| format!("the pod template is not a valid pod spec: {}", added.join("; ")))
}
