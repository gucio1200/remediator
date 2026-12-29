use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::audit;
use super::controls::{Control, Fix, Setting};
use super::observed::{SYSTEM_PATHS, setuid_tool, under};
use super::site::{ContainerSite, Site, flag, texts};
use super::text::short_key;
use super::yaml::Node;
use crate::api::{FailedControl, FixPath, RuntimeFacts, ValueChange};
use crate::tools::posture::{ContainerEvidence, DEFAULT_CAPABILITIES, RUNTIME_DEFAULT, normalize_capability};

pub const EVIDENCE_LIMIT: usize = 30;

#[derive(Debug)]
pub struct Review {
    pub source: String,
    pub id: String,
    pub name: String,
    pub fixes: Vec<FixPath>,
    pub changes: Vec<ValueChange>,
    pub concerns: Vec<String>,
}

impl Review {
    pub fn new(entry: &Control) -> Review {
        let FailedControl { id, name, fixes, .. } = entry.control;
        Review { source: entry.source.to_string(), id: id.clone(), name: name.clone(), fixes: fixes.clone(), changes: Vec::new(), concerns: Vec::new() }
    }

    pub fn label(&self) -> String {
        format!("{} {}", self.id, self.name)
    }

    pub fn deterministic(&self) -> bool {
        self.concerns.is_empty() && !self.changes.is_empty()
    }

    fn concern(&mut self, concern: String) {
        if !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

enum Outcome {
    Changes(Vec<ValueChange>),
    Done,
    Analyst(String),
}

pub struct Reviewer<'a> {
    pub site: Site<'a>,
    pub runtime: Option<&'a RuntimeFacts>,
    pub privileged: bool,
    pub live: Option<&'a Value>,
    pub containers: &'a audit::RuntimeEvidence,
}

impl Reviewer<'_> {
    pub fn review(&self, entry: &Control) -> Review {
        let mut review = Review::new(entry);
        let reason = format!("{} {} {}", entry.source, entry.control.id, entry.control.name);
        for fix in &entry.fixes {
            match self.outcome(entry, fix, &reason) {
                Outcome::Changes(changes) => {
                    if fix.placeholder {
                        review.concern(format!("{} gives no value, so {} is only a suggestion", entry.source, suggestion(&changes)));
                    }
                    review.changes.extend(changes);
                }
                Outcome::Done => {}
                Outcome::Analyst(concern) => review.concern(concern),
            }
        }
        review
    }

    fn outcome(&self, entry: &Control, fix: &Fix, reason: &str) -> Outcome {
        match (&fix.container, &fix.setting) {
            (_, Setting::Review(concern)) => Outcome::Analyst(concern.clone()),
            (Some(path), setting) => self.container_outcome(entry.control, path, setting, reason),
            (None, Setting::SeccompRuntimeDefault) => self.seccomp(None, reason),
            (None, Setting::NoServiceAccountToken) => self.service_account_token(reason),
            (None, _) => Outcome::Analyst(format!("{} named no container for a container setting", entry.source)),
        }
    }

    fn container_outcome(&self, control: &FailedControl, path: &str, setting: &Setting, reason: &str) -> Outcome {
        let Some(name) = self.container_name(control, path) else {
            return Outcome::Analyst(format!("the container at {path} is unknown"));
        };
        let Some(key) = self.site.container(&name) else {
            return Outcome::Analyst(format!("container {name} is not in {}", self.site.file));
        };
        let container = ContainerSite { name, key };
        if self.privileged || flag(self.site.get(&container.field("privileged"))) == Some(true) {
            return Outcome::Analyst(format!("{} runs privileged", container.name));
        }
        match setting {
            Setting::NoPrivilegeEscalation => self.no_privilege_escalation(&container, reason),
            Setting::ReadOnlyRootFilesystem => self.read_only_root(&container, reason),
            Setting::DropCapabilities(suggested) => self.drop_capabilities(&container, suggested, reason),
            Setting::SeccompRuntimeDefault => self.seccomp(Some(&container), reason),
            Setting::NoServiceAccountToken => self.service_account_token(reason),
            Setting::Review(concern) => Outcome::Analyst(concern.clone()),
        }
    }

    fn container_name(&self, control: &FailedControl, path: &str) -> Option<String> {
        control
            .container
            .clone()
            .or_else(|| self.live.and_then(|live| live_container_name(live, path)))
            .or_else(|| self.site.only_container(path.rsplit('.').next()?.split('[').next()?))
    }

    fn capabilities(&self, container: &ContainerSite, list: &str) -> Vec<String> {
        texts(self.site.get(&container.field(&format!("capabilities.{list}")))).iter().map(|value| normalize_capability(value)).collect()
    }

    fn no_privilege_escalation(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("allowPrivilegeEscalation");
        match flag(self.site.get(&key)) {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst(format!("{} sets allowPrivilegeEscalation to true", container.name)),
            None => {}
        }
        if self.capabilities(container, "add").iter().any(|capability| capability == "SYS_ADMIN") {
            return Outcome::Analyst(format!("{} adds SYS_ADMIN, which needs privilege escalation", container.name));
        }
        let recorded = self.containers.values().filter_map(|found| found.get(&container.name)).flat_map(|found| &found.execs);
        if let Some(tool) = setuid_tool(self.runtime.iter().flat_map(|runtime| &runtime.execs).chain(recorded)) {
            return Outcome::Analyst(format!("{} runs {tool}, which needs privilege escalation", container.name));
        }
        Outcome::Changes(vec![self.site.change(key, "false", reason)])
    }

    fn read_only_root(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("readOnlyRootFilesystem");
        match flag(self.site.get(&key)) {
            Some(true) => return Outcome::Done,
            Some(false) => return Outcome::Analyst(format!("{} sets readOnlyRootFilesystem to false", container.name)),
            None => {}
        }
        let Some(runtime) = self.runtime.filter(|runtime| runtime.writes.len() < EVIDENCE_LIMIT) else {
            return Outcome::Analyst(format!("no complete list of runtime writes shows where {} writes", container.name));
        };
        let mounts = self.site.mounts(&container.key);
        let unmounted: Vec<&str> = runtime
            .writes
            .iter()
            .map(String::as_str)
            .filter(|path| !SYSTEM_PATHS.iter().copied().chain(mounts.iter().map(String::as_str)).any(|directory| under(path, directory)))
            .collect();
        if let Some(path) = unmounted.iter().find(|path| !under(path, "/tmp")) {
            return Outcome::Analyst(format!("{} writes to {path}, which is not on a volume", container.name));
        }
        if !unmounted.is_empty() {
            return Outcome::Analyst(format!("{} writes to /tmp, which needs an emptyDir volume in the manifest", container.name));
        }
        Outcome::Changes(vec![self.site.change(key, "true", reason)])
    }

    fn drop_capabilities(&self, container: &ContainerSite, suggested: &[String], reason: &str) -> Outcome {
        let dropped = self.capabilities(container, "drop");
        if dropped.iter().any(|capability| capability == "ALL") {
            return Outcome::Done;
        }
        let drop_key = container.field("capabilities.drop");
        if let Some(runtime) = self.runtime.filter(|runtime| runtime.capabilities.len() < EVIDENCE_LIMIT) {
            let added = self.capabilities(container, "add");
            let mut changes = vec![self.site.change(drop_key, "[ALL]", reason)];
            let needed = add_back(runtime, &added, &dropped);
            if needed.len() > added.len() {
                changes.push(self.site.change(container.field("capabilities.add"), &flow(&needed), reason));
            }
            return Outcome::Changes(changes);
        }
        if suggested.is_empty() {
            return Outcome::Analyst(format!("no complete runtime profile shows which capabilities {} needs", container.name));
        }
        if suggested.iter().any(|capability| capability == "ALL") {
            return Outcome::Changes(vec![self.site.change(drop_key, "[ALL]", reason)]);
        }
        let mut merged = dropped.clone();
        merged.extend(suggested.iter().filter(|capability| !dropped.contains(capability)).cloned());
        if merged.len() > dropped.len() { Outcome::Changes(vec![self.site.change(drop_key, &flow(&merged), reason)]) } else { Outcome::Done }
    }

    fn seccomp(&self, container: Option<&ContainerSite>, reason: &str) -> Outcome {
        let own = container.and_then(|container| self.site.get(&container.field("seccompProfile.type"))).and_then(Node::text).filter(|text| !text.is_empty());
        let pod = self.site.pod_seccomp();
        if let Some(other) = [own, pod].into_iter().flatten().find(|kind| *kind != RUNTIME_DEFAULT) {
            return Outcome::Analyst(format!("seccompProfile is set to {other}"));
        }
        if own.is_some() || pod.is_some() {
            return Outcome::Done;
        }
        let owner = container.map_or(&self.site.pod, |container| &container.key);
        Outcome::Changes(vec![self.site.change(format!("{owner}.securityContext.seccompProfile.type"), RUNTIME_DEFAULT, reason)])
    }

    fn service_account_token(&self, reason: &str) -> Outcome {
        let key = format!("{}.automountServiceAccountToken", self.site.pod);
        match flag(self.site.get(&key)) {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst("automountServiceAccountToken is set to true".into()),
            None => {}
        }
        let containers: Vec<&ContainerEvidence> = self.containers.values().flat_map(BTreeMap::values).collect();
        let any = |wanted: fn(&ContainerEvidence) -> bool| containers.iter().any(|found| wanted(found));
        if containers.is_empty() || any(|found| !found.complete) {
            Outcome::Analyst("no complete list of runtime connections shows whether the workload calls the Kubernetes API".into())
        } else if any(|found| found.calls_api.is_none()) {
            Outcome::Analyst("the Kubernetes API addresses could not be read".into())
        } else if any(|found| found.calls_api == Some(true)) {
            Outcome::Analyst("the workload talks to the Kubernetes API".into())
        } else if any(|found| found.token) {
            Outcome::Analyst("the workload reads its service account token".into())
        } else {
            Outcome::Changes(vec![self.site.change(key, "false", reason)])
        }
    }
}

fn suggestion(changes: &[ValueChange]) -> String {
    changes.iter().map(|change| format!("{} = {}", short_key(&change.key), change.value)).collect::<Vec<_>>().join(", ")
}

fn add_back(runtime: &RuntimeFacts, added: &[String], dropped: &[String]) -> Vec<String> {
    let used: BTreeSet<String> = runtime
        .capabilities
        .iter()
        .map(|capability| normalize_capability(capability))
        .filter(|capability| DEFAULT_CAPABILITIES.contains(&capability.as_str()) && !dropped.contains(capability) && !added.contains(capability))
        .collect();
    added.iter().cloned().chain(used).collect()
}

fn flow(items: &[String]) -> String {
    format!("[{}]", items.join(", "))
}

fn live_container_name(live: &Value, container_path: &str) -> Option<String> {
    let container = container_path.split('.').try_fold(live, |node, segment| match segment.split_once('[') {
        Some((key, index)) => node.get(key)?.get(index.strip_suffix(']')?.parse::<usize>().ok()?),
        None => node.get(segment),
    })?;
    container.get("name")?.as_str().map(str::to_string)
}
