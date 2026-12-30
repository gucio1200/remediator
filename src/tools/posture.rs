use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::tools::paths::{TMP, on_volume};
use crate::tools::workload::{Builtin, PodPath, View};
use crate::tools::yamledit;

pub const RUNTIME_DEFAULT: &str = "RuntimeDefault";
const CONTAINER_LISTS: [&str; 2] = ["initContainers", "containers"];
const HOST_NAMESPACES: [&str; 3] = ["hostNetwork", "hostPID", "hostIPC"];
const ALLOWED_ADDITION: &str = "NET_BIND_SERVICE";
pub const DEFAULT_CAPABILITIES: [&str; 14] = [
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerEvidence {
    pub complete: bool,
    pub capabilities: BTreeSet<String>,
    pub execs: BTreeSet<String>,
    pub files: bool,
    pub writes: BTreeSet<String>,
    pub syscalls: BTreeSet<String>,
    pub calls_api: Option<bool>,
    pub token: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Workload {
    pub api_version: String,
    pub kind: String,
    pub name: String,
    pub path: PodPath,
    pub pod: Value,
}

pub struct Container<'a> {
    pub name: String,
    pub list: &'static str,
    pub index: usize,
    pub spec: &'a Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    Seccomp,
    RunAsNonRoot,
    RootUser,
    RootGroup,
    PrivilegeEscalation,
    Privileged,
    Capabilities,
    AddedCapabilities,
    ReadOnlyRoot,
    ServiceAccountToken,
    HostNamespaces,
    HostPath,
    HostPort,
    Resources,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub check: Check,
    pub container: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Posture {
    pub seccomp: Option<String>,
    pub run_as_non_root: Option<bool>,
    pub run_as_user: Option<i64>,
    pub run_as_group: Option<i64>,
    pub allow_privilege_escalation: Option<bool>,
    pub privileged: bool,
    pub read_only_root: Option<bool>,
    pub dropped: Vec<String>,
    pub added: Vec<String>,
    pub mounts: Vec<String>,
    pub host_ports: Vec<i64>,
    pub missing_resources: Vec<&'static str>,
}

impl Check {
    pub fn id(self) -> &'static str {
        match self {
            Check::Seccomp => "seccomp",
            Check::RunAsNonRoot => "run-as-non-root",
            Check::RootUser => "root-user",
            Check::RootGroup => "root-group",
            Check::PrivilegeEscalation => "privilege-escalation",
            Check::Privileged => "privileged",
            Check::Capabilities => "drop-capabilities",
            Check::AddedCapabilities => "added-capabilities",
            Check::ReadOnlyRoot => "read-only-root",
            Check::ServiceAccountToken => "service-account-token",
            Check::HostNamespaces => "host-namespaces",
            Check::HostPath => "host-path",
            Check::HostPort => "host-port",
            Check::Resources => "resources",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Check::Seccomp => "Seccomp profile is not RuntimeDefault",
            Check::RunAsNonRoot => "runAsNonRoot is not set",
            Check::RootUser => "Runs as user 0",
            Check::RootGroup => "Runs without a non-zero group",
            Check::PrivilegeEscalation => "allowPrivilegeEscalation is not false",
            Check::Privileged => "Runs privileged",
            Check::Capabilities => "Capabilities are not dropped",
            Check::AddedCapabilities => "Adds capabilities",
            Check::ReadOnlyRoot => "Root filesystem is writable",
            Check::ServiceAccountToken => "Service account token is mounted",
            Check::HostNamespaces => "Shares host namespaces",
            Check::HostPath => "Mounts host paths",
            Check::HostPort => "Binds host ports",
            Check::Resources => "Resource requests or memory limit are missing",
        }
    }

    pub fn automatic(self) -> bool {
        matches!(self, Check::Seccomp | Check::RunAsNonRoot | Check::PrivilegeEscalation | Check::Capabilities | Check::ReadOnlyRoot | Check::ServiceAccountToken)
    }

    pub fn field(self) -> Option<&'static str> {
        Some(match self {
            Check::Seccomp => "seccompProfile.type",
            Check::RunAsNonRoot => "runAsNonRoot",
            Check::PrivilegeEscalation => "allowPrivilegeEscalation",
            Check::Capabilities => "capabilities.drop",
            Check::ReadOnlyRoot => "readOnlyRootFilesystem",
            Check::ServiceAccountToken => "automountServiceAccountToken",
            _ => return None,
        })
    }

    pub fn wanted(self) -> Option<&'static str> {
        Some(match self {
            Check::Seccomp => RUNTIME_DEFAULT,
            Check::RunAsNonRoot | Check::ReadOnlyRoot => "true",
            Check::PrivilegeEscalation | Check::ServiceAccountToken => "false",
            Check::Capabilities => "[ALL]",
            _ => return None,
        })
    }

    pub fn pod_capable(self) -> bool {
        matches!(self, Check::Seccomp | Check::RunAsNonRoot | Check::RootUser | Check::RootGroup)
    }
}

pub fn documents(manifests: &str) -> Vec<Value> {
    let parsed = serde_saphyr::from_multiple::<Value>(manifests)
        .unwrap_or_else(|_| yamledit::documents(manifests).into_iter().filter_map(|document| serde_saphyr::from_str(document).ok()).collect());
    parsed.into_iter().filter(Value::is_object).collect()
}

pub fn workloads(documents: &[Value]) -> Vec<Workload> {
    documents.iter().filter_map(Workload::from_document).collect()
}

pub fn service_accounts(documents: &[Value]) -> BTreeMap<String, bool> {
    documents
        .iter()
        .filter(|document| document.get("kind").and_then(Value::as_str) == Some("ServiceAccount"))
        .filter_map(|document| {
            let name = document.pointer("/metadata/name")?.as_str()?;
            let automount = document.get("automountServiceAccountToken")?.as_bool()?;
            Some((name.to_string(), automount))
        })
        .collect()
}

impl Workload {
    pub fn from_document(document: &Value) -> Option<Workload> {
        let view = View::of(document)?;
        let kind = document.get("kind")?.as_str()?;
        let name = document.pointer("/metadata/name")?.as_str()?;
        let api_version = document.get("apiVersion").and_then(Value::as_str).or_else(|| Some(Builtin::named(kind)?.api_version))?;
        Some(Workload { api_version: api_version.to_string(), kind: kind.to_string(), name: name.to_string(), path: view.path, pod: view.pod.clone() })
    }

    pub fn key(&self) -> String {
        format!("{}/{}", self.kind, self.name)
    }

    pub fn pod_key(&self) -> String {
        self.path.join(".")
    }

    pub fn containers(&self) -> Vec<Container<'_>> {
        let mut found = Vec::new();
        for list in CONTAINER_LISTS {
            for (index, spec) in self.pod.get(list).and_then(Value::as_array).into_iter().flatten().enumerate() {
                if let Some(name) = spec.get("name").and_then(Value::as_str) {
                    found.push(Container { name: name.to_string(), list, index, spec });
                }
            }
        }
        found
    }

    pub fn service_account(&self) -> &str {
        ["serviceAccountName", "serviceAccount"]
            .iter()
            .find_map(|field| self.pod.get(field).and_then(Value::as_str).filter(|name| !name.is_empty()))
            .unwrap_or("default")
    }

    pub fn automount(&self, accounts: &BTreeMap<String, bool>) -> bool {
        self.pod.get("automountServiceAccountToken").and_then(Value::as_bool).or_else(|| accounts.get(self.service_account()).copied()).unwrap_or(true)
    }

    pub fn posture(&self, container: &str) -> Option<Posture> {
        let container = self.containers().into_iter().find(|found| found.name == container)?;
        Some(posture(&self.pod, container.spec))
    }

    pub fn container_path(&self, container: &str) -> Option<String> {
        let found = self.containers().into_iter().find(|found| found.name == container)?;
        Some(format!("{}.{}[{}]", self.pod_key(), found.list, found.index))
    }

    pub fn gaps(&self, accounts: &BTreeMap<String, bool>) -> Vec<Gap> {
        let mut gaps = Vec::new();
        let pod_gap = |check: Check, detail: String| Gap { check, container: None, detail };
        if self.automount(accounts) {
            gaps.push(pod_gap(Check::ServiceAccountToken, format!("{} mounts a service account token", self.name)));
        }
        let shared: Vec<&str> = HOST_NAMESPACES.into_iter().filter(|field| self.pod.get(field).and_then(Value::as_bool) == Some(true)).collect();
        if !shared.is_empty() {
            gaps.push(pod_gap(Check::HostNamespaces, format!("{} sets {} to true", self.name, shared.join(", "))));
        }
        let host_paths: Vec<&str> = self
            .pod
            .get("volumes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|volume| volume.get("hostPath").is_some())
            .filter_map(|volume| volume.get("name").and_then(Value::as_str))
            .collect();
        if !host_paths.is_empty() {
            gaps.push(pod_gap(Check::HostPath, format!("{} mounts host path volumes {}", self.name, host_paths.join(", "))));
        }
        for container in self.containers() {
            gaps.extend(container_gaps(&container.name, &posture(&self.pod, container.spec)));
        }
        gaps
    }

    pub fn signature(&self, accounts: &BTreeMap<String, bool>) -> BTreeMap<String, String> {
        let mut leaves = BTreeMap::new();
        flatten("pod.securityContext", self.pod.get("securityContext"), &mut leaves);
        leaves.insert("pod.automountServiceAccountToken".into(), self.automount(accounts).to_string());
        for field in HOST_NAMESPACES {
            leaves.insert(format!("pod.{field}"), (self.pod.get(field).and_then(Value::as_bool) == Some(true)).to_string());
        }
        for volume in self.pod.get("volumes").and_then(Value::as_array).into_iter().flatten() {
            if let Some(name) = volume.get("name").and_then(Value::as_str) {
                let source = volume.as_object().and_then(|map| map.keys().find(|key| *key != "name").cloned()).unwrap_or_default();
                leaves.insert(format!("pod.volumes.{name}"), source);
            }
        }
        for container in self.containers() {
            let prefix = format!("container.{}", container.name);
            flatten(&format!("{prefix}.securityContext"), container.spec.get("securityContext"), &mut leaves);
            for mount in container.spec.get("volumeMounts").and_then(Value::as_array).into_iter().flatten() {
                if let Some(path) = mount.get("mountPath").and_then(Value::as_str) {
                    let volume = mount.get("name").and_then(Value::as_str).unwrap_or_default();
                    leaves.insert(format!("{prefix}.mounts.{path}"), volume.to_string());
                }
            }
        }
        leaves
    }
}

fn flatten(prefix: &str, value: Option<&Value>, leaves: &mut BTreeMap<String, String>) {
    match value {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (key, child) in map {
                flatten(&format!("{prefix}.{key}"), Some(child), leaves);
            }
        }
        Some(Value::String(text)) => {
            leaves.insert(prefix.to_string(), text.clone());
        }
        Some(other) => {
            leaves.insert(prefix.to_string(), other.to_string());
        }
    }
}

pub fn posture(pod: &Value, container: &Value) -> Posture {
    let own = container.get("securityContext");
    let shared = pod.get("securityContext");
    let read = |pointer: &str| own.and_then(|context| context.pointer(pointer)).filter(|value| !value.is_null()).or_else(|| shared.and_then(|context| context.pointer(pointer)).filter(|value| !value.is_null()));
    let local = |pointer: &str| own.and_then(|context| context.pointer(pointer)).filter(|value| !value.is_null());
    let capabilities = |list: &str| -> Vec<String> {
        local(&format!("/capabilities/{list}")).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(normalize_capability).collect()
    };
    let resource = |pointer: &str| container.pointer(pointer).is_some_and(|value| !value.is_null());
    let mut missing = Vec::new();
    for (pointer, label) in [("/resources/requests/cpu", "CPU request"), ("/resources/requests/memory", "memory request"), ("/resources/limits/memory", "memory limit")] {
        if !resource(pointer) {
            missing.push(label);
        }
    }
    Posture {
        seccomp: read("/seccompProfile/type").and_then(Value::as_str).map(str::to_string),
        run_as_non_root: read("/runAsNonRoot").and_then(Value::as_bool),
        run_as_user: read("/runAsUser").and_then(Value::as_i64),
        run_as_group: read("/runAsGroup").and_then(Value::as_i64),
        allow_privilege_escalation: local("/allowPrivilegeEscalation").and_then(Value::as_bool),
        privileged: local("/privileged").and_then(Value::as_bool) == Some(true),
        read_only_root: local("/readOnlyRootFilesystem").and_then(Value::as_bool),
        dropped: capabilities("drop"),
        added: capabilities("add"),
        mounts: container
            .get("volumeMounts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|mount| mount.get("mountPath").and_then(Value::as_str))
            .map(str::to_string)
            .collect(),
        host_ports: container
            .get("ports")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|port| port.get("hostPort").and_then(Value::as_i64))
            .filter(|port| *port > 0)
            .collect(),
        missing_resources: missing,
    }
}

pub fn normalize_capability(value: &str) -> String {
    let upper = value.trim().to_ascii_uppercase();
    upper.strip_prefix("CAP_").unwrap_or(&upper).to_string()
}

impl Posture {
    pub fn lacks_temporary(&self) -> bool {
        self.read_only_root == Some(true) && !on_volume(TMP, &self.mounts)
    }

    pub fn compliant(&self, check: Check) -> bool {
        match check {
            Check::Seccomp => matches!(self.seccomp.as_deref(), Some(RUNTIME_DEFAULT | "Localhost")),
            Check::RunAsNonRoot => self.run_as_non_root == Some(true),
            Check::RootUser => self.run_as_user != Some(0),
            Check::RootGroup => self.run_as_group.is_some_and(|group| group != 0),
            Check::PrivilegeEscalation => self.allow_privilege_escalation == Some(false),
            Check::Privileged => !self.privileged,
            Check::Capabilities => self.dropped.iter().any(|capability| capability == "ALL"),
            Check::AddedCapabilities => self.added.iter().all(|capability| capability == ALLOWED_ADDITION),
            Check::ReadOnlyRoot => self.read_only_root == Some(true),
            Check::HostPort => self.host_ports.is_empty(),
            Check::Resources => self.missing_resources.is_empty(),
            Check::ServiceAccountToken | Check::HostNamespaces | Check::HostPath => true,
        }
    }
}

fn container_gaps(name: &str, posture: &Posture) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut gap = |check: Check, detail: String| {
        if !posture.compliant(check) {
            gaps.push(Gap { check, container: Some(name.to_string()), detail });
        }
    };
    let seccomp = match posture.seccomp.as_deref() {
        Some(kind) => format!("{name} uses the seccomp profile {kind}"),
        None => format!("{name} sets no seccomp profile"),
    };
    gap(Check::Seccomp, seccomp);
    gap(Check::RunAsNonRoot, format!("{name} does not set runAsNonRoot"));
    gap(Check::RootUser, format!("{name} runs as user 0"));
    let group = match posture.run_as_group {
        Some(_) => format!("{name} runs with group 0"),
        None => format!("{name} sets no runAsGroup, so the image group applies"),
    };
    gap(Check::RootGroup, group);
    gap(Check::PrivilegeEscalation, format!("{name} does not set allowPrivilegeEscalation to false"));
    gap(Check::Privileged, format!("{name} runs privileged"));
    gap(Check::Capabilities, format!("{name} does not drop ALL capabilities"));
    gap(Check::AddedCapabilities, format!("{name} adds the capabilities {}", posture.added.join(", ")));
    gap(Check::ReadOnlyRoot, format!("{name} has a writable root filesystem"));
    let ports: Vec<String> = posture.host_ports.iter().map(ToString::to_string).collect();
    gap(Check::HostPort, format!("{name} binds the host ports {}", ports.join(", ")));
    let resources = match posture.missing_resources.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => posture.missing_resources.join(""),
    };
    gap(Check::Resources, format!("{name} sets no {resources}"));
    gaps
}

pub fn fix_path(workload: &Workload, gap: &Gap) -> String {
    let pod = workload.pod_key();
    match (&gap.container, gap.check) {
        (_, Check::ServiceAccountToken) => format!("{pod}.automountServiceAccountToken"),
        (_, Check::HostNamespaces) => format!("{pod}.hostNetwork"),
        (_, Check::HostPath) => format!("{pod}.volumes"),
        (Some(container), check) => {
            let base = workload.container_path(container).unwrap_or_else(|| format!("{pod}.containers"));
            match check {
                Check::RootUser => format!("{base}.securityContext.runAsUser"),
                Check::RootGroup => format!("{base}.securityContext.runAsGroup"),
                Check::Privileged => format!("{base}.securityContext.privileged"),
                Check::AddedCapabilities => format!("{base}.securityContext.capabilities.add"),
                Check::HostPort => format!("{base}.ports"),
                Check::Resources => format!("{base}.resources"),
                other => format!("{base}.securityContext.{}", other.field().unwrap_or_default()),
            }
        }
        (None, _) => pod,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const RENDERED: &str = r#"---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: quiet
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      serviceAccountName: quiet
      securityContext:
        runAsUser: 1000
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: example/web
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 10m, memory: 64Mi}
            limits: {memory: 128Mi}
          volumeMounts:
            - name: data
              mountPath: /data
        - name: helper
          image: example/helper
          securityContext:
            runAsUser: 0
            privileged: true
            capabilities:
              add: [CAP_NET_ADMIN, NET_BIND_SERVICE]
          ports:
            - containerPort: 53
              hostPort: 53
      volumes:
        - name: data
          emptyDir: {}
        - name: logs
          hostPath:
            path: /var/log
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  jobTemplate:
    spec:
      template:
        spec:
          hostNetwork: true
          initContainers:
            - name: prepare
              image: example/prepare
          containers:
            - name: run
              image: example/run
"#;

    fn parsed() -> (Vec<Workload>, BTreeMap<String, bool>) {
        let documents = documents(RENDERED);
        (workloads(&documents), service_accounts(&documents))
    }

    fn checks(gaps: &[Gap], container: Option<&str>) -> Vec<Check> {
        gaps.iter().filter(|gap| gap.container.as_deref() == container).map(|gap| gap.check).collect()
    }

    #[test]
    fn reads_rendered_workloads_and_service_accounts() {
        let (workloads, accounts) = parsed();
        let keys: Vec<String> = workloads.iter().map(Workload::key).collect();
        assert_eq!(keys, vec!["Deployment/web", "CronJob/nightly"]);
        assert_eq!(workloads[1].pod_key(), "spec.jobTemplate.spec.template.spec");
        assert_eq!(accounts.get("quiet"), Some(&false));
        assert!(!workloads[0].automount(&accounts));
        assert!(workloads[1].automount(&accounts));
        let names: Vec<String> = workloads[1].containers().into_iter().map(|container| format!("{}:{}", container.list, container.name)).collect();
        assert_eq!(names, vec!["initContainers:prepare", "containers:run"]);
        assert_eq!(workloads[1].container_path("run").unwrap(), "spec.jobTemplate.spec.template.spec.containers[0]");
    }

    #[test]
    fn rendered_documents_are_workloads_by_their_structure() {
        let pod = json!({"containers": [{"name": "app", "image": "example/app:1"}]});
        let template = json!({"template": {"spec": pod}});
        let document = |api_version: Option<&str>, kind: &str, spec: &Value| {
            let mut document = json!({"kind": kind, "metadata": {"name": "web"}, "spec": spec});
            document.as_object_mut().unwrap().extend(api_version.map(|version| ("apiVersion".to_string(), json!(version))));
            document
        };
        let cases = [
            (Some("example.com/v1"), "Worker", &template, Some(("example.com/v1", "spec.template.spec"))),
            (Some("example.com/v1"), "Database", &pod, None),
            (Some("example.com/v1"), "Pod", &pod, None),
            (Some("v1"), "Pod", &pod, Some(("v1", "spec"))),
            (None, "Deployment", &template, Some(("apps/v1", "spec.template.spec"))),
            (None, "Worker", &template, None),
        ];
        for (api_version, kind, spec, expected) in cases {
            let found = Workload::from_document(&document(api_version, kind, spec));
            let found = found.map(|workload| (workload.api_version.clone(), workload.key(), workload.pod_key(), workload.container_path("app")));
            let expected = expected.map(|(version, path)| (version.to_string(), format!("{kind}/web"), path.to_string(), Some(format!("{path}.containers[0]"))));
            assert_eq!(found, expected, "{api_version:?} {kind}");
        }
    }

    #[test]
    fn pod_settings_apply_unless_the_container_overrides_them() {
        let (workloads, _) = parsed();
        let app = workloads[0].posture("app").unwrap();
        assert_eq!(app.seccomp.as_deref(), Some(RUNTIME_DEFAULT));
        assert_eq!(app.run_as_user, Some(1000));
        assert_eq!(app.mounts, vec!["/data"]);
        assert!(app.missing_resources.is_empty());
        let helper = workloads[0].posture("helper").unwrap();
        assert_eq!(helper.run_as_user, Some(0));
        assert_eq!(helper.added, vec!["NET_ADMIN", "NET_BIND_SERVICE"]);
        assert!(helper.privileged);
        assert_eq!(helper.host_ports, vec![53]);
    }

    #[test]
    fn finds_gaps_per_container_and_pod() {
        let (workloads, accounts) = parsed();
        let gaps = workloads[0].gaps(&accounts);
        assert_eq!(checks(&gaps, Some("app")), vec![Check::RootGroup]);
        assert_eq!(
            checks(&gaps, Some("helper")),
            vec![
                Check::RootUser,
                Check::RootGroup,
                Check::PrivilegeEscalation,
                Check::Privileged,
                Check::Capabilities,
                Check::AddedCapabilities,
                Check::ReadOnlyRoot,
                Check::HostPort,
                Check::Resources
            ]
        );
        assert_eq!(checks(&gaps, None), vec![Check::HostPath]);
        let resources = gaps.iter().find(|gap| gap.check == Check::Resources).unwrap();
        assert_eq!(resources.detail, "helper sets no CPU request, memory request or memory limit");
        let cron = workloads[1].gaps(&accounts);
        assert_eq!(checks(&cron, None), vec![Check::ServiceAccountToken, Check::HostNamespaces]);
        assert!(checks(&cron, Some("prepare")).contains(&Check::Seccomp));
        let detail = cron.iter().find(|gap| gap.check == Check::Seccomp).unwrap();
        assert_eq!(detail.detail, "prepare sets no seccomp profile");
        assert_eq!(fix_path(&workloads[1], detail), "spec.jobTemplate.spec.template.spec.initContainers[0].securityContext.seccompProfile.type");
        assert_eq!(fix_path(&workloads[1], &cron[0]), "spec.jobTemplate.spec.template.spec.automountServiceAccountToken");
    }

    #[test]
    fn signatures_name_every_security_leaf() {
        let (workloads, accounts) = parsed();
        let leaves = workloads[0].signature(&accounts);
        assert_eq!(leaves.get("pod.securityContext.seccompProfile.type").map(String::as_str), Some(RUNTIME_DEFAULT));
        assert_eq!(leaves.get("container.app.securityContext.capabilities.drop").map(String::as_str), Some("[\"ALL\"]"));
        assert_eq!(leaves.get("container.app.mounts./data").map(String::as_str), Some("data"));
        assert_eq!(leaves.get("pod.volumes.logs").map(String::as_str), Some("hostPath"));
        assert_eq!(leaves.get("pod.automountServiceAccountToken").map(String::as_str), Some("false"));
        let mut changed = workloads[0].clone();
        changed.pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = json!(false);
        let other = changed.signature(&accounts);
        let differing: Vec<&String> = leaves.keys().filter(|key| leaves.get(*key) != other.get(*key)).collect();
        assert_eq!(differing, vec!["container.app.securityContext.readOnlyRootFilesystem"]);
    }

    #[test]
    fn checks_know_their_fix() {
        assert_eq!(Check::Seccomp.field(), Some("seccompProfile.type"));
        assert_eq!(Check::Capabilities.wanted(), Some("[ALL]"));
        assert!(Check::Seccomp.pod_capable() && !Check::ReadOnlyRoot.pod_capable());
        assert!(Check::ReadOnlyRoot.automatic() && !Check::HostPath.automatic());
        assert_eq!(Check::ServiceAccountToken.id(), "service-account-token");
        assert_eq!(normalize_capability(" cap_net_raw "), "NET_RAW");
    }
}
