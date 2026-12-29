use super::yaml::Node;
use crate::api::{Location, ValueChange, WorkloadRef};
use crate::tools::workload;

pub struct Site<'a> {
    pub file: &'a str,
    document: String,
    root: &'a Node,
    pub pod: String,
}

impl<'a> Site<'a> {
    pub fn new(location: &'a Location, documents: &'a [Node], workload: &WorkloadRef) -> Option<Site<'a>> {
        let root = documents.iter().find(|document| {
            document.at("kind").and_then(Node::text) == Some(workload.kind.as_str())
                && document.at("metadata.name").and_then(Node::text) == Some(workload.name.as_str())
        })?;
        let (pod, _) = workload::split_pod_key(location.values_path.as_deref()?)?;
        Some(Site { file: &location.path, document: format!("{}/{}", workload.kind, workload.name), root, pod: pod.to_string() })
    }

    pub fn guidance(&self) -> String {
        format!("Edit {} in document {}; the pod spec is {}", self.file, self.document, self.pod)
    }

    pub fn get(&self, key: &str) -> Option<&'a Node> {
        self.root.at(key)
    }

    pub fn change(&self, key: String, value: &str, reason: &str) -> ValueChange {
        ValueChange { file: self.file.to_string(), document: Some(self.document.clone()), key, value: value.to_string(), reason: reason.to_string() }
    }

    pub fn container(&self, name: &str) -> Option<String> {
        ["containers", "initContainers"].into_iter().find_map(|list| {
            let key = format!("{}.{list}", self.pod);
            let found = self.get(&key)?.items().iter().any(|item| item.get("name").and_then(Node::text) == Some(name));
            found.then(|| format!("{key}[name={name}]"))
        })
    }

    pub fn only_container(&self, list: &str) -> Option<String> {
        let names: Vec<&str> = self.get(&format!("{}.{list}", self.pod))?.items().iter().filter_map(|item| item.get("name").and_then(Node::text)).collect();
        match names.as_slice() {
            [name] => Some(name.to_string()),
            _ => None,
        }
    }

    pub fn mounts(&self, container_key: &str) -> Vec<String> {
        let mounts = self.get(&format!("{container_key}.volumeMounts")).map(Node::items).unwrap_or_default();
        mounts.iter().filter_map(|mount| mount.get("mountPath").and_then(Node::text)).map(str::to_string).collect()
    }

    pub fn pod_seccomp(&self) -> Option<&'a str> {
        self.get(&format!("{}.securityContext.seccompProfile.type", self.pod)).and_then(Node::text).filter(|text| !text.is_empty())
    }
}

pub struct ContainerSite {
    pub name: String,
    pub key: String,
}

impl ContainerSite {
    pub fn field(&self, path: &str) -> String {
        format!("{}.securityContext.{path}", self.key)
    }
}

pub fn flag(node: Option<&Node>) -> Option<bool> {
    match node?.text()?.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn texts(node: Option<&Node>) -> Vec<String> {
    node.map(|node| node.items().iter().filter_map(Node::text).map(str::to_string).collect()).unwrap_or_default()
}
