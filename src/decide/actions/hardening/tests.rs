use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use super::*;
use super::audit::Correction;
use super::controls::{PLACEHOLDER, Setting, classify, needs_containers, relevant_controls};
use super::observed::setuid_tool;
use super::release::option_ids;
use super::review::EVIDENCE_LIMIT;
use super::site::flag;
use super::text::{preview, short_key};
use super::yaml::{Node, Segment, parse_documents, segments};
use crate::api::{Evidence, FailedControl, Finding, FindingType, FixPath, ObjectRef, RuntimeFacts, WorkloadFacts, WorkloadRef};
use crate::tools::posture::{Check, ContainerEvidence, RUNTIME_DEFAULT};
use crate::tools::sanitize::{self, Hosts};
use crate::tools::yamledit;

fn rendered(workload: &str, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
    super::text::rendered(workload, option, decision, &Hosts::default())
}

const RELEASE_PATH: &str = "k8s/apps/default/web/app/helmrelease.yaml";
const MANIFEST_PATH: &str = "k8s/apps/default/web/app/deployment.yaml";
const WEB: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      securityContext:
        runAsUser: 568
      containers:
        - name: app
          image: registry.example/web:1.0.0
          volumeMounts:
            - name: config
              mountPath: /config
            - name: cache
              mountPath: /cache
        - name: helper
          image: registry.example/helper:1.0.0
          securityContext:
            allowPrivilegeEscalation: true
"#;
const SHARED: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - &container
          name: app
          image: registry.example/web:1.0.0
        - <<: *container
          name: worker
          args: [run]
"#;
const MANIFEST: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/example/web:1.0.0
        - name: sidecar
          image: ghcr.io/example/helper:1.0.0
          volumeMounts:
            - name: data
              mountPath: /data
"#;

fn workload() -> WorkloadRef {
    WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None }
}

fn release_location(platform: &str, form: LocationForm) -> Location {
    Location { platform: platform.into(), form, path: RELEASE_PATH.into(), owner: Some(ObjectRef { name: "web".into(), ..ObjectRef::default() }), ..Location::default() }
}

fn manifest_location() -> Location {
    Location { platform: "flux".into(), form: LocationForm::Manifest, path: MANIFEST_PATH.into(), values_path: Some("spec.template.spec".into()), ..Location::default() }
}

fn fix(path: &str, value: &str) -> FixPath {
    FixPath { path: format!("spec.template.spec.{path}"), value: value.into() }
}

fn control(id: &str, container: Option<&str>, fixes: Vec<FixPath>) -> FailedControl {
    FailedControl { id: id.into(), name: format!("Control {id}"), severity: "High".into(), container: container.map(Into::into), fixes }
}

fn escalation(container: &str, index: usize) -> FailedControl {
    let fixes = vec![
        fix(&format!("containers[{index}].securityContext.allowPrivilegeEscalation"), "false"),
        fix(&format!("containers[{index}].securityContext.privileged"), "false"),
    ];
    control("C-0016", Some(container), fixes)
}

fn immutable(container: &str, index: usize) -> FailedControl {
    control("C-0017", Some(container), vec![fix(&format!("containers[{index}].securityContext.readOnlyRootFilesystem"), "true")])
}

fn seccomp_control() -> FailedControl {
    control("C-0210", Some("app"), vec![fix("containers[0].securityContext.seccompProfile.type", RUNTIME_DEFAULT)])
}

fn linux_hardening() -> FailedControl {
    control("C-0055", Some("app"), vec![fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)])
}

fn net_raw(value: &str) -> FailedControl {
    control("C-0211", Some("app"), vec![fix("containers[0].securityContext.capabilities.drop[0]", value)])
}

fn non_root_control() -> FailedControl {
    control("C-0013", Some("app"), vec![fix("containers[0].securityContext.runAsNonRoot", "true")])
}

fn token() -> FailedControl {
    control("C-0034", None, vec![fix("automountServiceAccountToken", "false")])
}

fn runtime(writes: &[&str], capabilities: &[&str], egress: &[&str]) -> Evidence {
    let strings = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
    Evidence {
        runtime: Some(RuntimeFacts {
            profile_complete: true,
            writes: strings(writes),
            capabilities: strings(capabilities),
            egress: strings(egress),
            ..RuntimeFacts::default()
        }),
        ..Evidence::default()
    }
}

fn findings(controls: Vec<FailedControl>) -> Vec<Finding> {
    vec![Finding { name: "posture".into(), source: "kubescape".into(), kind: FindingType::Posture, controls, ..Finding::default() }]
}

struct Case {
    files: Files,
    locations: Vec<Location>,
    evidence: Evidence,
    live: Option<Value>,
    containers: audit::RuntimeEvidence,
    provable: Option<BTreeSet<String>>,
}

impl Case {
    fn manifest(text: &str, evidence: Evidence) -> Case {
        Case {
            files: Files::from([(MANIFEST_PATH.to_string(), text.to_string())]),
            locations: vec![manifest_location()],
            evidence,
            live: None,
            containers: audit::RuntimeEvidence::new(),
            provable: Some(BTreeSet::new()),
        }
    }

    fn options(&self, controls: Vec<FailedControl>) -> Vec<RemediationOption> {
        self.planned(&findings(controls))
    }

    fn planned(&self, findings: &[Finding]) -> Vec<RemediationOption> {
        let workload = workload();
        let facts = Facts {
            workload: &workload,
            locations: &self.locations,
            files: &self.files,
            evidence: &self.evidence,
            live: self.live.as_ref(),
            containers: &self.containers,
            provable: self.provable.clone(),
        };
        plan(&relevant_controls(findings), &facts)
    }
}

fn values(option: &RemediationOption) -> BTreeMap<String, String> {
    option.changes.iter().map(|change| (change.key.clone(), change.value.clone())).collect()
}

fn container_key(container: &str, field: &str) -> String {
    format!("spec.template.spec.containers[name={container}].securityContext.{field}")
}

#[test]
fn classifies_kubescape_paths() {
    let setting = |path: &str, value: &str| classify(&fix(path, value)).map(|fix| fix.setting);
    let review = |path: &str, value: &str| matches!(setting(path, value), Some(Setting::Review(_)));
    assert_eq!(setting("containers[0].securityContext.allowPrivilegeEscalation", "false"), Some(Setting::NoPrivilegeEscalation));
    assert_eq!(setting("containers[0].securityContext.privileged", "false"), None);
    assert!(review("containers[1].securityContext.privileged", ""));
    assert_eq!(setting("containers[0].securityContext.readOnlyRootFilesystem", "true"), Some(Setting::ReadOnlyRootFilesystem));
    assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", "NET_RAW"), Some(Setting::DropCapabilities(vec!["NET_RAW".into()])));
    assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", PLACEHOLDER), Some(Setting::DropCapabilities(Vec::new())));
    assert!(review("containers[0].securityContext.capabilities.add[0]", ""));
    assert_eq!(setting("containers[0].securityContext.seccompProfile", PLACEHOLDER), Some(Setting::SeccompRuntimeDefault));
    assert_eq!(setting("securityContext.seccompProfile.type", RUNTIME_DEFAULT), Some(Setting::SeccompRuntimeDefault));
    assert!(review("containers[0].securityContext.runAsNonRoot", "true"));
    assert!(review("containers[0].securityContext.seLinuxOptions", PLACEHOLDER));
    assert!(review("securityContext.fsGroup", PLACEHOLDER));
    assert_eq!(setting("automountServiceAccountToken", "false"), Some(Setting::NoServiceAccountToken));
    assert!(review("hostNetwork", ""));
    assert!(review("volumes[0].hostPath.path", ""));
    assert!(review("containers[0].ports[0].hostPort", ""));
    assert_eq!(setting("containers[0].resources.limits.cpu", PLACEHOLDER), None);
    assert_eq!(setting("containers[0].env[0].value", ""), None);
    assert!(classify(&fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)).is_some_and(|fix| fix.placeholder));
    assert!(classify(&fix("containers[0].securityContext.readOnlyRootFilesystem", "true")).is_some_and(|fix| !fix.placeholder));
    let cron = classify(&FixPath { path: "spec.jobTemplate.spec.template.spec.initContainers[0].securityContext.readOnlyRootFilesystem".into(), value: "true".into() });
    assert_eq!(cron.and_then(|fix| fix.container).as_deref(), Some("spec.jobTemplate.spec.template.spec.initContainers[0]"));
}

#[test]
fn maps_controls_to_the_manifest_of_the_workload() {
    let evidence = runtime(&["/config/web.db", "/cache/x", "/proc/self/oom_score_adj"], &["CHOWN", "NET_ADMIN", "CAP_SETUID"], &[]);
    let options = Case::manifest(WEB, evidence).options(vec![escalation("app", 0), immutable("app", 0), seccomp_control(), net_raw("NET_RAW")]);
    assert_eq!(options.len(), 1);
    let option = &options[0];
    assert_eq!(option.id, "harden:C-0016+C-0017+C-0210+C-0211");
    assert_eq!(option.action, ActionKind::Hardening);
    assert!(!option.requires_analyst);
    assert!(option.changes.iter().all(|change| change.file == MANIFEST_PATH && change.document.as_deref() == Some("Deployment/web")));
    let expected = BTreeMap::from([
        (container_key("app", "allowPrivilegeEscalation"), "false".to_string()),
        (container_key("app", "readOnlyRootFilesystem"), "true".to_string()),
        (container_key("app", "seccompProfile.type"), RUNTIME_DEFAULT.to_string()),
        (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
        (container_key("app", "capabilities.add"), "[CHOWN, SETUID]".to_string()),
    ]);
    assert_eq!(values(option), expected);
}

#[test]
fn workloads_of_a_chart_are_left_to_its_render() {
    for platform in ["flux", "argocd"] {
        for form in [LocationForm::HelmValues, LocationForm::ChartDefault] {
            let rendered = release_location(platform, form);
            assert_eq!(helm_owner(&[Location::default(), rendered.clone()]).map(|owner| owner.name.as_str()), Some("web"), "{platform} {form:?}");
            assert_eq!(helm_owner(&[rendered.clone(), manifest_location()]), None, "{platform} {form:?}");
            let case = Case { locations: vec![rendered], ..Case::manifest(WEB, Evidence::default()) };
            assert!(case.options(vec![escalation("app", 0)]).is_empty(), "{platform} {form:?}");
        }
    }
    assert_eq!(helm_owner(&[Location { form: LocationForm::ImageSplit, ..release_location("repository", LocationForm::ImageSplit) }]), None);
    assert_eq!(helm_owner(&[]), None);
}

#[tokio::test]
async fn a_release_without_a_render_gets_the_reason_instead_of_an_option() {
    let root = tempfile::tempdir().unwrap();
    let application = |name: &str, values: &str| json!({"apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": {"name": name, "namespace": "shop"}, "spec": {"destination": {"server": "https://kubernetes.default.svc"}, "source": {"repoURL": "s3://charts", "chart": "generic", "helm": {"values": values}}}});
    let release = |name: &str| json!({"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": name, "namespace": "shop"}});
    let files = Files::from([
        ("web.yaml".to_string(), "kind: HelmRelease\nmetadata:\n  name: web\n".to_string()),
        ("api.yaml".to_string(), application("api", "").to_string()),
        ("data.yaml".to_string(), application("data", "port: 1\n").to_string()),
    ]);
    let served = vec![
        ("/apis/argoproj.io/v1alpha1/namespaces/shop/applications/api", axum::http::StatusCode::OK, application("api", "")),
        ("/apis/argoproj.io/v1alpha1/namespaces/shop/applications/data", axum::http::StatusCode::OK, application("data", "port: 1\n")),
        ("/apis/helm.toolkit.fluxcd.io/v2/namespaces/shop/helmreleases/web", axum::http::StatusCode::OK, release("web")),
        ("/apis/helm.toolkit.fluxcd.io/v2/namespaces/shop/helmreleases/worker", axum::http::StatusCode::OK, release("worker")),
    ];
    let mut ctx = crate::context::tests::context(root.path(), "exit 0");
    ctx.client = crate::modules::sources::kubescape::tests::storage(served).await.0;
    let snapshot = crate::tools::repo::Snapshot { sha: "abc".into(), files };
    let (evidence, open, clean) = (Evidence::default(), findings(vec![seccomp_control()]), findings(Vec::new()));
    let cases = [
        ("HelmRelease", "web", "the chart of HelmRelease web is not known"),
        ("HelmRelease", "worker", "HelmRelease worker is not in the repository"),
        ("HelmRelease", "gone", "HelmRelease gone is not in the repository"),
        ("Application", "api", "chart generic has no oci:// or https:// repository"),
        ("Application", "data", "Application data keeps its values as text, so no key of them can be changed"),
    ];
    for (kind, name, reason) in cases {
        let api_version = if kind == "Application" { "argoproj.io/v1alpha1" } else { "helm.toolkit.fluxcd.io/v2" };
        let owner = ObjectRef { api_version: api_version.into(), kind: kind.into(), namespace: Some("shop".into()), name: name.into() };
        let locations = [Location { owner: Some(owner.clone()), ..release_location("gitops", LocationForm::HelmValues) }];
        let (whole, one) = (crate::api::Target::release(owner), crate::api::Target::workload(workload()));
        for (target, audited, controls, expected) in [(&whole, true, &open, Some(reason)), (&one, false, &open, Some(reason)), (&one, true, &open, None), (&whole, true, &clean, None)] {
            let mut policy = crate::api::RemediationPolicy::new("default", Default::default());
            policy.spec.sources.values_audit.enabled = audited;
            let input = Input { ctx: &ctx, policy: &policy, name, target, findings: controls, snapshot: &snapshot, locations: &locations, evidence: &evidence, rejected: &[] };
            let (found, logs) = crate::base::log::tests::captured(Hardening.options(&input)).await;
            let said = found.as_ref().err().map(|error| format!("{error:#}"));
            let lines: Vec<&str> = logs.iter().filter_map(|line| line["fields"]["message"].as_str()?.strip_prefix("no hardening option: ")).collect();
            assert_eq!(said.as_deref(), expected, "{kind} {name}, values audit {audited}");
            assert_eq!(lines, Vec::from_iter(expected), "{kind} {name}, values audit {audited}");
            assert!(found.is_err() || found.is_ok_and(|options| options.is_empty()), "{kind} {name}, values audit {audited}");
        }
    }
}

#[test]
fn placeholder_values_need_an_analyst() {
    let options = Case::manifest(WEB, Evidence::default()).options(vec![linux_hardening()]);
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].id, "harden:C-0055");
    assert!(options[0].requires_analyst);
    assert_eq!(values(&options[0]), BTreeMap::from([(container_key("app", "seccompProfile.type"), RUNTIME_DEFAULT.to_string())]));
    assert!(options[0].notes.iter().any(|note| note.contains("Kubescape gives no value")));
    assert!(options[0].notes.iter().any(|note| note.contains("needs a value")));
    let complete = runtime(&[], &["CHOWN"], &[]);
    let drops = Case::manifest(WEB, complete).options(vec![net_raw(PLACEHOLDER)]);
    assert!(drops.iter().all(|option| option.requires_analyst));
    assert_eq!(values(&drops[0]).get(&container_key("app", "capabilities.drop")).map(String::as_str), Some("[ALL]"));
}

#[test]
fn texts_name_the_source_that_reported_a_control() {
    for (source, title) in [("kubescape", "Kubescape"), ("scanner", "scanner")] {
        let mut findings = findings(vec![linux_hardening()]);
        findings[0].source = source.into();
        let options = Case::manifest(WEB, Evidence::default()).planned(&findings);
        assert_eq!(options[0].changes[0].reason, format!("{title} C-0055 Control C-0055"));
        let value = format!("C-0055 Control C-0055: {title} gives no value, so seccompProfile.type = RuntimeDefault is only a suggestion");
        let paths = format!("C-0055 {title} paths: spec.template.spec.containers[0].securityContext.seccompProfile needs a value");
        assert_eq!(options[0].notes[1..], [value, paths.clone()]);
        let lost = Case::manifest(MANIFEST.replace("name: web", "name: api").as_str(), Evidence::default()).planned(&findings);
        assert_eq!(lost[0].notes[1..], [paths]);
    }
}

#[test]
fn a_seccomp_profile_of_the_pod_covers_its_containers() {
    let unconfined = WEB.replace("runAsUser: 568", "seccompProfile:\n          type: Unconfined");
    let options = Case::manifest(&unconfined, Evidence::default()).options(vec![seccomp_control()]);
    assert_eq!(options.len(), 1);
    assert!(options[0].requires_analyst);
    assert!(options[0].notes.iter().any(|note| note.contains("Unconfined")));
    let already = WEB.replace("runAsUser: 568", "seccompProfile:\n          type: RuntimeDefault");
    assert!(Case::manifest(&already, Evidence::default()).options(vec![seccomp_control()]).is_empty());
}

#[test]
fn analyst_controls_get_their_own_option() {
    let options = Case::manifest(WEB, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
    assert_eq!(options.len(), 2);
    assert_eq!(options[0].id, "harden:C-0016");
    assert!(!options[0].requires_analyst);
    assert_eq!(options[1].id, "harden:C-0013+C-0016");
    assert!(options[1].requires_analyst);
    assert_eq!(options[1].changes, options[0].changes);
    assert!(options[1].notes.iter().any(|note| note.contains("non-root")));
    assert!(options[1].notes.iter().any(|note| note.contains("runAsNonRoot = true")));
    assert!(options[1].notes[0].contains("Deployment/web"));
}

#[test]
fn read_only_root_filesystem_needs_writes_on_volumes() {
    let refused = |evidence: Evidence| Case::manifest(WEB, evidence).options(vec![immutable("app", 0)]).is_empty();
    assert!(refused(runtime(&["/config/web.db", "/app/data/state"], &[], &[])));
    assert!(refused(Evidence::default()));
    let options = Case::manifest(WEB, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)]);
    assert_eq!(values(&options[0]), BTreeMap::from([(container_key("app", "readOnlyRootFilesystem"), "true".to_string())]));
    let many: Vec<String> = (0..EVIDENCE_LIMIT).map(|index| format!("/config/{index}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(refused(runtime(&many, &[], &[])));
}

#[test]
fn a_manifest_keeps_its_writable_root_when_no_trial_looks_into_the_app() {
    let blind = Case { provable: None, ..Case::manifest(WEB, runtime(&["/tmp/upload"], &[], &[])) };
    assert!(blind.options(vec![immutable("app", 0)]).is_empty());
}

#[test]
fn a_page_a_trial_can_open_replaces_the_recorded_writes_of_a_manifest() {
    for (container, offered) in [("app", true), ("other", false)] {
        for evidence in [Evidence::default(), runtime(&["/app/data/state"], &[], &[])] {
            let case = Case { provable: Some([container.to_string()].into()), ..Case::manifest(WEB, evidence) };
            let options = case.options(vec![immutable("app", 0)]);
            assert_eq!(options.iter().map(values).collect::<Vec<_>>(), if offered { vec![BTreeMap::from([(container_key("app", "readOnlyRootFilesystem"), "true".to_string())])] } else { Vec::new() });
        }
    }
}

#[test]
fn capability_drops_keep_existing_entries() {
    let image = "          image: registry.example/web:1.0.0\n";
    let dropped = WEB.replace(image, &format!("{image}          securityContext:\n            capabilities:\n              drop: [MKNOD]\n"));
    let union = Case::manifest(&dropped, Evidence::default()).options(vec![net_raw("NET_RAW")]);
    assert_eq!(values(&union[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[MKNOD, NET_RAW]".to_string())]));
    let all = Case::manifest(&dropped, runtime(&[], &["NET_BIND_SERVICE", "MKNOD"], &[])).options(vec![net_raw("NET_RAW")]);
    assert_eq!(
        values(&all[0]),
        BTreeMap::from([
            (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
            (container_key("app", "capabilities.add"), "[NET_BIND_SERVICE]".to_string()),
        ])
    );
    let suggested_all = Case::manifest(&dropped, Evidence::default()).options(vec![net_raw("ALL")]);
    assert_eq!(values(&suggested_all[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[ALL]".to_string())]));
    assert!(Case::manifest(&dropped.replace("[MKNOD]", "[ALL]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
    assert!(Case::manifest(&dropped.replace("[MKNOD]", "[NET_RAW]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
}

#[test]
fn shared_yaml_values_get_local_overrides() {
    for (index, container) in ["app", "worker"].into_iter().enumerate() {
        let options = Case::manifest(SHARED, Evidence::default()).options(vec![escalation(container, index)]);
        let option = options.iter().find(|option| !option.requires_analyst).unwrap_or_else(|| panic!("{container}: {options:?}"));
        let mut content = SHARED.to_string();
        for change in &option.changes {
            content = yamledit::set(&content, change.document.as_deref(), &change.key, &change.value).unwrap_or_else(|error| panic!("{container}: {error:#}"));
            assert_eq!(yamledit::get(&content, change.document.as_deref(), &change.key).as_deref(), Some(change.value.as_str()), "{container}: {content}");
        }
        let before: Value = serde_saphyr::from_str(SHARED).unwrap();
        let after: Value = serde_saphyr::from_str(&content).unwrap_or_else(|error| panic!("{container}: {error}\n{content}"));
        let path = |index: usize| format!("/spec/template/spec/containers/{index}");
        assert_eq!(after.pointer(&format!("{}/securityContext/allowPrivilegeEscalation", path(index))), Some(&Value::Bool(false)), "{container}: {content}");
        assert_eq!(after.pointer(&path(1 - index)), before.pointer(&path(1 - index)), "{container} changed the other container: {content}");
    }
}

#[test]
fn explicit_and_privileged_settings_need_an_analyst() {
    let explicit = Case::manifest(WEB, Evidence::default()).options(vec![escalation("helper", 1)]);
    assert!(explicit[0].requires_analyst);
    assert!(explicit[0].notes.iter().any(|note| note.contains("helper sets allowPrivilegeEscalation to true")));
    let mut privileged = runtime(&[], &[], &[]);
    privileged.workload = Some(WorkloadFacts { kind: "Deployment".into(), privileged: true, ..WorkloadFacts::default() });
    assert!(Case::manifest(WEB, privileged).options(vec![escalation("app", 0)])[0].requires_analyst);
    let setuid = Evidence { runtime: Some(RuntimeFacts { profile_complete: true, execs: vec!["/usr/bin/sudo".into()], ..RuntimeFacts::default() }), ..Evidence::default() };
    assert!(Case::manifest(WEB, setuid).options(vec![escalation("app", 0)])[0].requires_analyst);
    let privileged_mode = control("C-0057", Some("helper"), vec![fix("containers[1].securityContext.privileged", "")]);
    assert!(Case::manifest(WEB, Evidence::default()).options(vec![privileged_mode])[0].requires_analyst);
}

#[test]
fn programs_that_gain_privileges_are_known_by_their_file_name() {
    let cases = [
        ("/usr/bin/sudo", Some("sudo")),
        ("/bin/bbsuid", Some("bbsuid")),
        ("/usr/sbin/unix_chkpwd", Some("unix_chkpwd")),
        ("/usr/bin/newuidmap 15 0 1000 1", Some("newuidmap")),
        ("passwd", Some("passwd")),
        ("/bin/ping -c 1 192.0.2.1", Some("ping")),
        ("/usr/bin/mount", None),
        ("/usr/bin/umount", None),
        ("/usr/bin/sum", None),
        ("/opt/sudo/run", None),
        ("", None),
    ];
    for (exec, expected) in cases {
        assert_eq!(setuid_tool(&["/bin/sh".to_string(), exec.to_string()]), expected, "{exec:?}");
    }
}

#[test]
fn privilege_escalation_stays_where_the_full_record_of_the_container_shows_such_a_program() {
    let recorded = |container: &str, program: &str| {
        let execs = (0..EVIDENCE_LIMIT).map(|index| format!("/usr/bin/a{index:02}")).chain([program.to_string()]).collect();
        let found = BTreeMap::from([(container.to_string(), ContainerEvidence { execs, ..ContainerEvidence::default() })]);
        Case { containers: audit::RuntimeEvidence::from([("Deployment/web".to_string(), found)]), ..Case::manifest(MANIFEST, Evidence::default()) }
    };
    let kept = recorded("web", "/usr/bin/su").options(vec![escalation("web", 0)]);
    assert!(kept[0].requires_analyst && kept[0].notes.iter().any(|note| note.contains("web runs su, which needs privilege escalation")), "{:?}", kept[0].notes);
    for harmless in [recorded("web", "/usr/bin/sum"), recorded("sidecar", "/usr/bin/su")] {
        assert!(!harmless.options(vec![escalation("web", 0)])[0].requires_analyst);
    }
    let wanted = |fix| needs_containers(&relevant_controls(&findings(vec![fix])));
    assert!(wanted(escalation("web", 0)) && wanted(token()) && !wanted(immutable("web", 0)));
}

#[test]
fn service_account_token_follows_the_recorded_api_use() {
    let quiet = ContainerEvidence { complete: true, files: true, calls_api: Some(false), ..ContainerEvidence::default() };
    let observed = |second: &ContainerEvidence| {
        let containers = BTreeMap::from([("app".to_string(), quiet.clone()), ("sidecar".to_string(), second.clone())]);
        audit::RuntimeEvidence::from([("Deployment/web".to_string(), containers)])
    };
    let cases = [
        (audit::RuntimeEvidence::new(), "no complete list of runtime connections shows whether the workload calls the Kubernetes API"),
        (observed(&ContainerEvidence { complete: false, ..quiet.clone() }), "no complete list of runtime connections shows whether the workload calls the Kubernetes API"),
        (observed(&ContainerEvidence { calls_api: None, ..quiet.clone() }), "the Kubernetes API addresses could not be read"),
        (observed(&ContainerEvidence { calls_api: Some(true), token: true, ..quiet.clone() }), "the workload talks to the Kubernetes API"),
        (observed(&ContainerEvidence { token: true, ..quiet.clone() }), "the workload reads its service account token"),
        (observed(&ContainerEvidence { files: false, ..quiet.clone() }), "no recorded files show whether the workload reads its service account token"),
    ];
    for (containers, concern) in cases {
        let case = Case { containers, ..Case::manifest(MANIFEST, Evidence::default()) };
        let options = case.options(vec![token()]);
        assert!(options[0].requires_analyst && options[0].notes.iter().any(|note| note.contains(concern)), "{concern}: {:?}", options[0].notes);
    }
    let options = Case { containers: observed(&quiet), ..Case::manifest(MANIFEST, Evidence::default()) }.options(vec![token()]);
    assert!(!options[0].requires_analyst);
    assert_eq!(options[0].changes[0].key, "spec.template.spec.automountServiceAccountToken");
    assert_eq!(options[0].changes[0].value, "false");
    assert_eq!(options[0].changes[0].document.as_deref(), Some("Deployment/web"));
    let explicit = MANIFEST.replacen("    spec:\n", "    spec:\n      automountServiceAccountToken: true\n", 1);
    assert!(Case { containers: observed(&quiet), ..Case::manifest(&explicit, Evidence::default()) }.options(vec![token()])[0].requires_analyst);
}

#[test]
fn manifests_use_container_names_in_keys() {
    let unnamed = control("C-0210", None, vec![fix("containers[1].securityContext.seccompProfile.type", RUNTIME_DEFAULT)]);
    let mut case = Case::manifest(MANIFEST, Evidence::default());
    assert!(case.options(vec![unnamed.clone()])[0].requires_analyst);
    case.live = Some(json!({"spec": {"template": {"spec": {"containers": [{"name": "web"}, {"name": "sidecar"}]}}}}));
    let options = case.options(vec![unnamed]);
    assert!(!options[0].requires_analyst);
    let seccomp = "spec.template.spec.containers[name=sidecar].securityContext.seccompProfile.type".to_string();
    assert_eq!(values(&options[0]), BTreeMap::from([(seccomp, RUNTIME_DEFAULT.to_string())]));
    let mounted = Case::manifest(MANIFEST, runtime(&["/data/cache"], &[], &[])).options(vec![immutable("sidecar", 1)]);
    let read_only = "spec.template.spec.containers[name=sidecar].securityContext.readOnlyRootFilesystem".to_string();
    assert_eq!(values(&mounted[0]), BTreeMap::from([(read_only, "true".to_string())]));
    assert!(Case::manifest(MANIFEST, runtime(&["/srv/x"], &[], &[])).options(vec![immutable("sidecar", 1)]).is_empty());
}

#[test]
fn manifests_are_edited_where_the_pod_of_their_kind_is() {
    for (api_version, kind, pod) in [("batch/v1", "CronJob", "spec.jobTemplate.spec.template.spec"), ("example.com/v1", "Worker", "spec.template.spec"), ("v1", "Pod", "spec")] {
        let parents: String = pod.split('.').enumerate().map(|(depth, step)| format!("{}{step}:\n", "  ".repeat(depth))).collect();
        let indent = "  ".repeat(pod.split('.').count());
        let text = format!("apiVersion: {api_version}\nkind: {kind}\nmetadata:\n  name: web\n{parents}{indent}containers:\n{indent}  - name: app\n{indent}    image: example/app:1\n");
        let findings = findings(vec![control("C-0210", Some("app"), vec![FixPath { path: format!("{pod}.containers[0].securityContext.seccompProfile.type"), value: RUNTIME_DEFAULT.into() }])]);
        let facts = Facts {
            workload: &WorkloadRef { api_version: api_version.into(), kind: kind.into(), ..workload() },
            locations: &[Location { values_path: Some(pod.into()), ..manifest_location() }],
            files: &Files::from([(MANIFEST_PATH.to_string(), text)]),
            evidence: &Evidence::default(),
            live: None,
            containers: &audit::RuntimeEvidence::new(),
            provable: Some(BTreeSet::new()),
        };
        let options = plan(&relevant_controls(&findings), &facts);
        let changes: Vec<_> = options.iter().map(values).collect();
        assert_eq!(changes, vec![BTreeMap::from([(format!("{pod}.containers[name=app].securityContext.seccompProfile.type"), RUNTIME_DEFAULT.to_string())])], "{kind}");
    }
}

#[test]
fn nothing_to_fix_gives_no_option() {
    let case = Case::manifest(WEB, Evidence::default());
    assert!(case.options(Vec::new()).is_empty());
    assert!(case.options(vec![control("C-0270", Some("app"), vec![fix("containers[0].resources.limits.cpu", PLACEHOLDER)])]).is_empty());
    let renamed = Case::manifest(&WEB.replace("  name: web\n", "  name: other\n"), Evidence::default());
    let options = renamed.options(vec![immutable("app", 0)]);
    assert!(options[0].requires_analyst && options[0].changes.is_empty());
    assert_eq!(options[0].notes[0], format!("The settings of web were not found in {MANIFEST_PATH}"));
    let mut absent = Case::manifest(WEB, Evidence::default());
    absent.files.clear();
    assert!(absent.options(vec![immutable("app", 0)]).is_empty());
}

#[test]
fn renders_options_and_decisions() {
    let options = Case::manifest(WEB, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
    let output = rendered("web", &options[0], None).unwrap();
    assert_eq!(output.title, "Set the security context of web");
    assert_eq!(output.body, "Issue:\n- web has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false`");
    assert_eq!(output.changes, options[0].changes);
    assert!(rendered("web", &options[1], None).is_err());
    let mut decision = Decision { option: options[1].id.clone(), action: ActionKind::Hardening, ..Decision::default() };
    assert!(rendered("web", &options[1], Some(&decision)).is_err());
    decision.changes = options[1].changes.clone();
    assert!(rendered("web", &options[1], Some(&decision)).unwrap().body.ends_with("Solution:\n- Set `allowPrivilegeEscalation` to `false`"));
    decision.changes.push(ValueChange { key: container_key("app", "runAsNonRoot"), value: "true".into(), ..options[1].changes[0].clone() });
    assert!(rendered("web", &options[1], Some(&decision)).is_err());
    let free = RemediationOption { changes: Vec::new(), ..options[1].clone() };
    let analysed = rendered("web", &free, Some(&decision)).unwrap();
    assert!(analysed.body.ends_with("Solution:\n- Set `allowPrivilegeEscalation` to `false`\n- Set `runAsNonRoot` to `true`"), "{}", analysed.body);
    for value in [PLACEHOLDER, "0", "true @octocat"] {
        decision.changes[1].value = value.into();
        assert!(rendered("web", &free, Some(&decision)).is_err(), "{value}");
    }
    let invented = ValueChange { key: container_key("app", "runAsUser"), value: "568".into(), ..options[1].changes[0].clone() };
    let error = rendered("web", &free, Some(&Decision { changes: vec![decision.changes[0].clone(), invented], ..decision.clone() })).unwrap_err();
    assert!(format!("{error:#}").contains("the evidence gives none"), "{error:#}");
    decision.changes[1].value = "true".into();
    assert!(rendered("Web <b>", &free, Some(&decision)).is_err());
    decision.changes[0].value = "true".into();
    assert!(rendered("web", &options[1], Some(&decision)).is_err());
}

#[test]
fn pull_request_text_stays_short_and_neutral() {
    let change = |key: &str, value: &str| ValueChange { file: "k8s/app/helmrelease.yaml".into(), key: key.into(), value: value.into(), ..ValueChange::default() };
    let changes = vec![
        change(&container_key("app", "allowPrivilegeEscalation"), "false"),
        change(&container_key("app", "readOnlyRootFilesystem"), "true"),
        change(&container_key("app", "capabilities.drop[+]"), "NET_RAW"),
        change(&container_key("app", "runAsUser"), "568"),
        change("spec.template.spec.automountServiceAccountToken", "false"),
        change(&container_key("init", "allowPrivilegeEscalation"), "false"),
    ];
    let text = body("web", &changes).unwrap();
    assert_eq!(
        text,
        "Issue:\n- web has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false` and set `readOnlyRootFilesystem` to `true`\n- Add `NET_RAW` to `capabilities.drop` and set `runAsUser` to `568`\n- Set `automountServiceAccountToken` to `false`"
    );
    assert_eq!(sanitize::public_text(&text, &Hosts::default()), Vec::<String>::new());
    assert!(body("web", &[change(&container_key("app", "runAsUser"), "1`2")]).is_err());
}

#[test]
fn corrections_are_labelled_only_when_the_option_offers_them() {
    let change = |key: &str, value: &str, reason: &str| ValueChange { file: RELEASE_PATH.into(), key: format!("spec.values.{key}"), value: value.into(), reason: reason.into(), ..ValueChange::default() };
    let webhook = change("webhook.containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
    let cainjector = change("cainjector.containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
    let tighten = change("webhook.containerSecurityContext.readOnlyRootFilesystem", "true", "");
    let offered = vec![webhook.clone(), cainjector.clone(), tighten.clone()];
    let issue = "Issue:\n- PR #5077 set run-as ids for issuer that differ from the ids its evidence gives\n\nSolution:\n";
    assert_eq!(
        release_body("issuer", &[webhook.clone(), cainjector.clone()], &offered).unwrap(),
        format!("{issue}- Set `webhook.containerSecurityContext.runAsGroup` and `cainjector.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077")
    );
    assert_eq!(
        release_body("issuer", &[tighten.clone(), webhook.clone()], &offered).unwrap(),
        "Issue:\n- issuer leaves pod and container settings unset that its chart can tighten\n- PR #5077 set run-as ids for issuer that differ from the ids its evidence gives\n\nSolution:\n- Set `webhook.containerSecurityContext.readOnlyRootFilesystem` to `true`\n- Set `webhook.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077"
    );
    let copied = ValueChange { reason: "the analyst kept it".into(), ..webhook.clone() };
    assert_eq!(release_body("issuer", &[copied], &offered).unwrap(), format!("{issue}- Set `webhook.containerSecurityContext.runAsGroup` to `65532` as a correction of PR #5077"));
    let forged = change("containerSecurityContext.runAsGroup", "65532", "correction of PR #5077");
    let moved = ValueChange { value: "1000".into(), ..webhook.clone() };
    assert_eq!(
        release_body("issuer", &[forged, moved], &offered).unwrap(),
        "Issue:\n- issuer leaves pod and container settings unset that its chart can tighten\n\nSolution:\n- Set `containerSecurityContext.runAsGroup` to `65532`\n- Set `webhook.containerSecurityContext.runAsGroup` to `1000`"
    );
    let option = RemediationOption { id: "harden:corrected-ids".into(), action: ActionKind::Hardening, changes: vec![webhook.clone(), cainjector.clone()], ..RemediationOption::default() };
    let (title, _) = preview("issuer", &option, &Hosts::default()).unwrap();
    assert_eq!(title, "Correct the run-as ids of issuer");
    let option = RemediationOption { changes: offered, ..option };
    let (title, _) = preview("issuer", &option, &Hosts::default()).unwrap();
    assert_eq!(title, "Harden the Helm values of issuer");
    let id = Correction::Id { pull: 5077, file: RELEASE_PATH.into(), key: "spec.values.runAsGroup".into(), from: "1000".into(), to: 65532 };
    let temporary = Correction::Temporary { pull: 5101, workload: "Deployment/web".into(), containers: vec!["app".into()] };
    assert_eq!(option_ids([Check::ReadOnlyRoot], std::slice::from_ref(&id)), "read-only-root+corrected-ids");
    assert_eq!(option_ids([], std::slice::from_ref(&id)), "corrected-ids");
    assert_eq!(option_ids([], std::slice::from_ref(&temporary)), "writable-tmp");
    assert_eq!(option_ids([Check::Seccomp], &[temporary, id]), "seccomp+corrected-ids+writable-tmp");
    assert_eq!(option_ids([Check::ReadOnlyRoot], &[]), "read-only-root");
}

#[test]
fn short_keys_name_the_setting() {
    assert_eq!(short_key(&container_key("app", "capabilities.drop")), "capabilities.drop");
    assert_eq!(short_key("spec.template.spec.automountServiceAccountToken"), "automountServiceAccountToken");
}

#[test]
fn reads_yaml_with_shared_nodes() {
    let text = "---\na: &base\n  b: 1\n  c: [x, y]\nd:\n  <<: *base\n  e: 2 # note\nf: *base\nlist:\n  - name: one\n    v: 1\n  - name: two\n    v: 2\n---\nsecond: true\n";
    let documents = parse_documents(text).unwrap();
    assert_eq!(documents.len(), 2);
    let root = &documents[0];
    assert!(root.shared_along("a.b"));
    assert!(root.shared_along("d.e"));
    assert!(root.shared_along("f"));
    assert!(!root.shared_along("list[0].v"));
    assert_eq!(root.at("a.c[1]").and_then(Node::text), Some("y"));
    assert_eq!(root.at("list[name=two].v").and_then(Node::text), Some("2"));
    assert_eq!(root.at("d.e").and_then(Node::text), Some("2"));
    assert!(root.at("list[name=three]").is_none());
    assert_eq!(flag(documents[1].get("second")), Some(true));
    assert!(parse_documents("a: [unclosed").is_err());
    let expected = vec![Segment::Key("a".into()), Segment::Index(0), Segment::Key("b".into()), Segment::Match("name".into(), "x".into()), Segment::Append];
    assert_eq!(segments("a[0].b[name=x][+]"), expected);
}
