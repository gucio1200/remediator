use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, Uri, header};
use kube::Resource;
use kube::api::{ApiResource, DynamicObject, GroupVersionKind};
use serde_json::{Value, json};

use super::*;
use super::container::{container_at, container_of, names_containers};
use super::labels::{API_GROUP, API_VERSION, CONTAINER, KIND, NAME, NAMESPACE, workload_of};
use super::level::Level;
use super::posture::{COMPLETE_SCAN, node_defaults, posture_finding, scan_of};
use super::storage::{GROUP, VERSION, full_spec, page_params, storage_error};
use super::vulnerabilities::image_finding_name;
use crate::api::{FailedControl, Finding, FindingType, FixPath, ImageTarget, ObjectRef, Severities, Target, WorkloadRef, slug};
use crate::modules::sources::Observed;

const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
const OTHER: &str = "sha256:229b0685768aec0adf7f0d9536890c93bcffc06b17336e1c1fdd4372c4c27dca";
const PREFIX: &str = "ghcr.io/gucio1200/patched";
const CATALOG: &str = "ghcr.io/example/catalog";

fn object(value: Value) -> DynamicObject {
    serde_json::from_value(value).unwrap()
}

fn summary(namespace: &str, workload: &str, container: &str, image_tag: &str, image_id: &str, critical: u32, high: u32) -> DynamicObject {
    object(json!({
        "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
        "kind": "VulnerabilityManifestSummary",
        "metadata": {
            "name": format!("deployment-{workload}-{container}"),
            "namespace": namespace,
            "labels": {
                "kubescape.io/context": "filtered",
                "kubescape.io/image-id": "ghcr-io-example-catalog-sha256-0f9552bb28711333d",
                "kubescape.io/workload-api-group": "apps",
                "kubescape.io/workload-api-version": "v1",
                "kubescape.io/workload-container-name": container,
                "kubescape.io/workload-kind": "deployment",
                "kubescape.io/workload-name": workload,
                "kubescape.io/workload-namespace": namespace
            },
            "annotations": {
                "kubescape.io/image-id": image_id,
                "kubescape.io/image-tag": image_tag,
                "kubescape.io/wlid": format!("wlid://cluster-home/namespace-{namespace}/deployment-{workload}"),
                "kubescape.io/workload-container-name": container
            }
        },
        "spec": {
            "severities": {
                "critical": {"all": critical, "relevant": critical.min(1)},
                "high": {"all": high},
                "medium": {"all": 4},
                "low": {"all": 2},
                "negligible": {"all": 9},
                "unknown": {}
            },
            "vulnerabilitiesRef": {
                "all": {"kind": "vulnerabilitymanifests", "name": "ghcr.io-example-catalog-3.1.0.5799-6346dd", "namespace": "kubescape"},
                "relevant": {"kind": "vulnerabilitymanifests", "name": format!("deployment-{workload}-{container}-5c4f-8d2e"), "namespace": "kubescape"}
            }
        },
        "status": {}
    }))
}

fn fix_path(path: &str, value: &str) -> Value {
    json!({"failedPath": "", "fixPath": path, "fixPathValue": value, "fixCommand": ""})
}

fn control(id: &str, name: &str, severity: &str, score: f64, status: &str, paths: Value) -> Value {
    json!({
        "controlID": id,
        "name": name,
        "severity": {"severity": severity, "scoreFactor": score},
        "status": {"status": status, "subStatus": "", "info": ""},
        "rules": [{
            "name": "rule",
            "status": {"status": status, "subStatus": ""},
            "controlConfigurations": null,
            "paths": paths,
            "appliedIgnoreRules": null,
            "relatedResourcesIDs": null
        }]
    })
}

fn scan(kind: &str, name: &str, mut controls: Value) -> DynamicObject {
    for index in 0..COMPLETE_SCAN {
        let id = format!("C-9{index:03}");
        controls[id.as_str()] = control(&id, "Passing control", "Low", 1.0, "passed", Value::Null);
    }
    written(kind, name, controls)
}

fn written(kind: &str, name: &str, controls: Value) -> DynamicObject {
    let lower = kind.to_ascii_lowercase();
    let group = if kind == "ServiceAccount" { "" } else { "apps" };
    object(json!({
        "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
        "kind": "WorkloadConfigurationScan",
        "metadata": {
            "name": format!("{lower}-{name}"),
            "namespace": "default",
            "labels": {
                "kubescape.io/workload-api-group": group,
                "kubescape.io/workload-api-version": "v1",
                "kubescape.io/workload-kind": kind,
                "kubescape.io/workload-name": name,
                "kubescape.io/workload-namespace": "default"
            },
            "annotations": {"kubescape.io/wlid": format!("wlid://cluster-home/namespace-default/{lower}-{name}")}
        },
        "spec": {"controls": controls, "relatedObjects": null}
    }))
}

#[test]
fn node_seccomp_default_ignores_seccomp_only_controls() {
    let controls = json!({
        "C-0210": control("C-0210", "Set seccomp profile RuntimeDefault", "Medium", 4.0, "failed", json!([
            fix_path("spec.template.spec.containers[0].securityContext.seccompProfile.type", "RuntimeDefault")
        ])),
        "C-0055": control("C-0055", "Linux hardening", "Medium", 4.0, "failed", json!([
            fix_path("spec.template.spec.containers[0].securityContext.seccompProfile.type", "RuntimeDefault"),
            fix_path("spec.template.spec.containers[0].securityContext.capabilities.drop[0]", "ALL")
        ]))
    });
    let found = |controls: &Value| scan_of(&scan("Deployment", "web", controls.clone()), Level::Low).unwrap();
    assert_eq!(ids(&node_defaults(found(&controls), false).unwrap().controls), ["C-0055", "C-0210"]);
    assert_eq!(ids(&node_defaults(found(&controls), true).unwrap().controls), ["C-0055"]);
    let seccomp = json!({"C-0210": controls["C-0210"].clone()});
    assert!(node_defaults(found(&seccomp), true).is_none());
    assert!(node_defaults(found(&seccomp), false).is_some());
}

#[test]
fn scans_still_being_written_are_skipped() {
    let ssh = || json!({"C-0042": control("C-0042", "SSH server running inside container", "Medium", 5.0, "failed", Value::Null)});
    assert!(scan_of(&written("Deployment", "ssh", ssh()), Level::Low).is_none());
    assert_eq!(ids(&scan_of(&scan("Deployment", "ssh", ssh()), Level::Low).unwrap().controls), ["C-0042"]);
}

fn web() -> DynamicObject {
    scan(
        "Deployment",
        "web",
        json!({
            "C-0012": control("C-0012", "Applications credentials in configuration files", "High", 8.0, "passed", Value::Null),
            "C-0013": control("C-0013", "Non-root containers", "Medium", 6.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].securityContext.runAsNonRoot", "true"),
                fix_path("spec.template.spec.containers[0].securityContext.runAsGroup", "1000")
            ])),
            "C-0017": control("C-0017", "Immutable container filesystem", "Low", 3.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", "true")
            ])),
            "C-0030": control("C-0030", "Ingress and Egress blocked", "Medium", 6.0, "failed", Value::Null),
            "C-0034": control("C-0034", "Automatic mapping of service account", "Medium", 6.0, "failed", json!([
                fix_path("spec.template.spec.automountServiceAccountToken", "false")
            ])),
            "C-0057": control("C-0057", "Privileged container", "", 8.0, "failed", json!([
                {"failedPath": "spec.template.spec.containers[1].securityContext.privileged", "fixPath": "", "fixPathValue": "", "fixCommand": ""}
            ])),
            "C-0270": control("C-0270", "Ensure CPU limits are set", "High", 8.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].resources.limits.cpu", "YOUR_VALUE")
            ])),
            "C-0271": control("C-0271", "Ensure memory limits are set", "High", 8.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].resources.limits.memory", "YOUR_VALUE")
            ])),
            "C-0999": control("C-0999", "Ensure ephemeral storage requests are set", "Medium", 5.0, "failed", json!([
                fix_path("spec.template.spec.containers[1].resources.requests.ephemeral-storage", "YOUR_VALUE")
            ]))
        }),
    )
}

fn ids(controls: &[FailedControl]) -> Vec<&str> {
    controls.iter().map(|control| control.id.as_str()).collect()
}

#[test]
fn summaries_without_relevancy_leave_it_unknown() {
    let tag = format!("{CATALOG}:3.1.0.5799");
    let id = format!("{CATALOG}@{DIGEST}");
    let mut unfiltered = summary("store", "catalog", "init", &tag, &id, 1, 5);
    unfiltered.data["spec"]["vulnerabilitiesRef"].as_object_mut().unwrap().remove("relevant");
    let alone = vulnerabilities(std::slice::from_ref(&unfiltered), None);
    assert_eq!((alone[0].finding.severities.relevant_critical, alone[0].finding.severities.relevant_high), (None, None));
    let mixed = vulnerabilities(&[summary("store", "catalog", "app", &tag, &id, 2, 5), unfiltered], None);
    assert_eq!(mixed.len(), 1);
    assert_eq!((mixed[0].finding.severities.critical, mixed[0].finding.severities.relevant_critical), (2, None));
    let filtered = vulnerabilities(&[summary("store", "catalog", "app", &tag, &id, 0, 5)], None);
    assert_eq!((filtered[0].finding.severities.relevant_critical, filtered[0].finding.severities.relevant_high), (Some(0), Some(0)));
}

#[test]
fn same_image_in_two_workloads_is_one_finding() {
    let tag = format!("{CATALOG}:3.1.0.5799");
    let id = format!("{CATALOG}@{DIGEST}");
    let objects = vec![
        summary("store", "catalog", "app", &tag, &id, 2, 5),
        summary("depot", "catalog", "app", &tag, &id, 2, 5),
        summary("store", "catalog", "init", &format!("{tag}@{DIGEST}"), &id, 1, 5),
    ];
    let found = vulnerabilities(&objects, Some(PREFIX));
    assert_eq!(found.len(), 1);
    let Observed { target, finding } = &found[0];
    assert_eq!(finding.image, Some(ImageTarget { name: CATALOG.into(), tag: Some("3.1.0.5799".into()), digest: Some(DIGEST.into()) }));
    assert_eq!(target, &Target::image(CATALOG));
    assert_eq!(finding.source, "kubescape");
    assert_eq!(finding.kind, FindingType::Vulnerability);
    let workloads: Vec<String> = finding
        .workloads
        .iter()
        .map(|workload| format!("{} {} {}/{} {}", workload.api_version, workload.kind, workload.namespace, workload.name, workload.container.as_deref().unwrap_or("-")))
        .collect();
    assert_eq!(workloads, ["apps/v1 Deployment depot/catalog app", "apps/v1 Deployment store/catalog app", "apps/v1 Deployment store/catalog init"]);
    assert_eq!(finding.severities, Severities { critical: 2, high: 5, medium: 4, low: 2, relevant_critical: Some(1), relevant_high: Some(0) });
    assert_eq!(finding.source_refs.len(), 3);
    assert_eq!(
        finding.source_refs[0],
        ObjectRef {
            api_version: "spdx.softwarecomposition.kubescape.io/v1beta1".into(),
            kind: "VulnerabilityManifestSummary".into(),
            namespace: Some("depot".into()),
            name: "deployment-catalog-app".into(),
        }
    );
    assert!(finding.controls.is_empty());
}

#[test]
fn different_digests_of_one_repository_share_the_target() {
    let tag = format!("{CATALOG}:3.1.0.5799");
    let objects = vec![
        summary("store", "catalog", "app", &tag, &format!("{CATALOG}@{DIGEST}"), 1, 0),
        summary("store", "catalog-canary", "app", &tag, &format!("{CATALOG}@{OTHER}"), 1, 0),
    ];
    let found = vulnerabilities(&objects, None);
    assert_eq!(found.len(), 2);
    assert_ne!(found[0].finding.name, found[1].finding.name);
    assert_eq!(found[0].target.slug(), found[1].target.slug());
}

#[test]
fn patched_image_follows_its_upstream_target() {
    let patched = format!("{PREFIX}/{CATALOG}");
    let objects = vec![summary("store", "catalog", "app", &format!("{patched}:3.1.0.5799-patched@{OTHER}"), &format!("{patched}@{OTHER}"), 0, 1)];
    let found = vulnerabilities(&objects, Some(&format!("{PREFIX}/")));
    assert_eq!(found[0].target, Target::image(CATALOG));
    assert_eq!(found[0].target.slug(), Target::image(CATALOG).slug());
    assert_eq!(found[0].finding.image, Some(ImageTarget { name: patched.clone(), tag: Some("3.1.0.5799-patched".into()), digest: Some(OTHER.into()) }));
    assert_eq!(vulnerabilities(&objects, None)[0].target, Target::image(&patched));
    let untagged = vulnerabilities(&[summary("store", "catalog", "app", &format!("{patched}@{OTHER}"), &format!("{patched}@{OTHER}"), 0, 1)], Some(PREFIX));
    assert_eq!(untagged[0].target, Target::image(CATALOG));
    assert_eq!(untagged[0].finding.image, Some(ImageTarget { name: patched.clone(), tag: None, digest: Some(OTHER.into()) }));
    let unpatched_tag = vec![summary("store", "catalog", "app", &format!("{patched}:3.1.0.5799"), &format!("{patched}@{OTHER}"), 0, 1)];
    assert_eq!(vulnerabilities(&unpatched_tag, Some(PREFIX))[0].target, Target::image(&patched));
    let hub = format!("{PREFIX}/docker.io/library/python");
    let python = vec![summary("tools", "python", "app", &format!("{hub}:3.15-alpine-patched"), &format!("{hub}@{DIGEST}"), 3, 0)];
    assert_eq!(vulnerabilities(&python, Some(PREFIX))[0].target, Target::image("docker.io/library/python"));
}

#[test]
fn images_without_serious_vulnerabilities_are_skipped() {
    let tag = "python:3.15-alpine";
    let id = format!("docker.io/library/python@{DIGEST}");
    let mut stub = summary("tools", "stub", "app", tag, &id, 4, 4);
    stub.metadata.annotations = Some([("kubescape.io/status".to_string(), "too-large".to_string())].into());
    let mut registry_scan = summary("kubescape", "registry", "app", tag, &id, 4, 4);
    registry_scan.metadata.labels = Some(BTreeMap::new());
    let objects = vec![summary("tools", "python", "app", tag, &id, 0, 0), stub, registry_scan];
    assert!(vulnerabilities(&objects, None).is_empty());
    let serious = vulnerabilities(&[summary("tools", "python", "app", tag, &id, 0, 1)], None);
    assert_eq!(serious[0].finding.image.as_ref().map(|image| image.name.as_str()), Some("docker.io/library/python"));
    let patched = format!("{PREFIX}/docker.io/library/python");
    for tag in [format!("{patched}:3.15-alpine-patched"), format!("{patched}@{DIGEST}")] {
        let clean_patched = vec![summary("tools", "python", "app", &tag, &format!("{patched}@{DIGEST}"), 0, 0)];
        assert!(vulnerabilities(&clean_patched, None).is_empty());
        let kept = vulnerabilities(&clean_patched, Some(PREFIX));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].target, Target::image("docker.io/library/python"));
    }
}

#[test]
fn workload_labels_are_normalized() {
    let labels: BTreeMap<String, String> = [(KIND, "cronjob"), (NAME, "backup"), (NAMESPACE, "database"), (CONTAINER, "dump")]
        .into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    let workload = workload_of(&labels).unwrap();
    assert_eq!(
        workload,
        WorkloadRef { api_version: "batch/v1".into(), kind: "CronJob".into(), namespace: "database".into(), name: "backup".into(), container: Some("dump".into()) }
    );
    let mut custom = labels.clone();
    custom.insert(KIND.into(), "rollout".into());
    custom.insert(API_GROUP.into(), "argoproj.io".into());
    custom.insert(API_VERSION.into(), "v1alpha1".into());
    let workload = workload_of(&custom).unwrap();
    assert_eq!((workload.api_version.as_str(), workload.kind.as_str()), ("argoproj.io/v1alpha1", "rollout"));
    custom.remove(NAME);
    assert!(workload_of(&custom).is_none());
}

#[test]
fn posture_keeps_failed_controls_at_or_above_the_minimum() {
    let account = scan("ServiceAccount", "default", json!({"C-0034": control("C-0034", "Automatic mapping of service account", "Medium", 6.0, "failed", Value::Null)}));
    let clean = scan("Deployment", "clean", json!({"C-0012": control("C-0012", "Applications credentials in configuration files", "High", 8.0, "passed", Value::Null)}));
    let empty = object(json!({
        "metadata": {"name": "deployment-empty", "namespace": "default", "labels": {KIND: "Deployment", NAME: "empty", NAMESPACE: "default"}},
        "spec": {"controls": null, "relatedObjects": null}
    }));
    let objects = [web(), account, clean, empty];
    let found: Vec<Observed> = objects.iter().filter_map(|object| scan_of(object, Level::Medium)).map(|scan| posture_finding(scan, None)).collect();
    assert_eq!(found.len(), 1);
    let Observed { target, finding } = &found[0];
    assert_eq!(ids(&finding.controls), ["C-0013", "C-0030", "C-0034", "C-0057"]);
    assert_eq!(finding.controls[3].severity, "High");
    assert_eq!(finding.controls[0].severity, "Medium");
    assert_eq!(finding.controls[0].name, "Non-root containers");
    assert_eq!(finding.kind, FindingType::Posture);
    assert_eq!(finding.image, None);
    assert_eq!(finding.severities, Severities::default());
    let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None };
    assert_eq!(finding.workloads, vec![workload.clone()]);
    assert_eq!(target, &Target::workload(workload));
    assert_eq!(finding.source_refs[0].kind, "WorkloadConfigurationScan");
    assert_eq!(finding.source_refs[0].name, "deployment-web");
    assert_eq!(ids(&scan_of(&web(), Level::Low).unwrap().controls), ["C-0013", "C-0017", "C-0030", "C-0034", "C-0057"]);
    assert_eq!(ids(&scan_of(&web(), Level::High).unwrap().controls), ["C-0057"]);
    assert!(scan_of(&web(), Level::Critical).is_none());
}

#[test]
fn fix_paths_and_containers_come_from_rule_paths() {
    let live = json!({"spec": {"template": {"spec": {"initContainers": [{"name": "init"}], "containers": [{"name": "app"}, {"name": "sidecar"}]}}}});
    let Observed { finding, .. } = posture_finding(scan_of(&web(), Level::Medium).unwrap(), Some(&live));
    let control = |id: &str| finding.controls.iter().find(|control| control.id == id).unwrap();
    assert_eq!(
        control("C-0013").fixes,
        vec![
            FixPath { path: "spec.template.spec.containers[0].securityContext.runAsGroup".into(), value: "1000".into() },
            FixPath { path: "spec.template.spec.containers[0].securityContext.runAsNonRoot".into(), value: "true".into() },
        ]
    );
    assert_eq!(control("C-0013").container.as_deref(), Some("app"));
    assert_eq!(control("C-0057").fixes, vec![FixPath { path: "spec.template.spec.containers[1].securityContext.privileged".into(), value: String::new() }]);
    assert_eq!(control("C-0057").container.as_deref(), Some("sidecar"));
    assert_eq!(control("C-0034").fixes, vec![FixPath { path: "spec.template.spec.automountServiceAccountToken".into(), value: "false".into() }]);
    assert_eq!(control("C-0034").container, None);
    assert!(control("C-0030").fixes.is_empty());
    assert_eq!(control("C-0030").container, None);
    let unresolved = posture_finding(scan_of(&web(), Level::Medium).unwrap(), None);
    assert!(unresolved.finding.controls.iter().all(|control| control.container.is_none()));
    let both = [
        FixPath { path: "spec.template.spec.containers[0].securityContext.privileged".into(), value: "false".into() },
        FixPath { path: "spec.template.spec.containers[1].securityContext.privileged".into(), value: "false".into() },
    ];
    assert_eq!(container_of(&both, &live), None);
    assert_eq!(container_at("spec.template.spec.initContainers[0].securityContext.runAsNonRoot", &live).as_deref(), Some("init"));
    assert_eq!(container_at("spec.template.spec.containers[5].securityContext.runAsNonRoot", &live), None);
    let cronjob = json!({"spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "backup"}]}}}}}});
    assert_eq!(container_at("spec.jobTemplate.spec.template.spec.containers[0].securityContext.runAsNonRoot", &cronjob).as_deref(), Some("backup"));
    assert!(names_containers(&finding.controls));
}

#[test]
fn finding_names_are_stable() {
    let image = ImageTarget { name: CATALOG.into(), tag: Some("3.1.0.5799".into()), digest: Some(DIGEST.into()) };
    assert_eq!(image_finding_name(&image), "kubescape-catalog-3-1-0-5799-7f30d9bc16");
    assert_eq!(image_finding_name(&image), format!("kubescape-{}", slug("catalog:3.1.0.5799", &format!("{CATALOG}:3.1.0.5799@{DIGEST}"))));
    assert_ne!(image_finding_name(&image), image_finding_name(&ImageTarget { digest: Some(OTHER.into()), ..image.clone() }));
    assert!(image_finding_name(&ImageTarget { tag: None, ..image.clone() }).starts_with("kubescape-catalog-"));
    let Observed { target, finding } = posture_finding(scan_of(&web(), Level::Medium).unwrap(), None);
    assert_eq!(finding.name, "kubescape-posture-default-web-a16d562268");
    assert_eq!(finding.name, format!("kubescape-posture-{}", slug("default-web", "apps/v1/Deployment/default/web")));
    assert_eq!(finding.name, format!("kubescape-posture-{}", target.slug()));
}

#[test]
fn severity_levels_follow_kubescape() {
    assert_eq!(Level::parse("high"), Some(Level::High));
    assert_eq!(Level::parse(" Critical "), Some(Level::Critical));
    assert_eq!(Level::parse("Negligible"), None);
    assert_eq!(Level::from_score(9.0), Some(Level::Critical));
    assert_eq!(Level::from_score(8.9), Some(Level::High));
    assert_eq!(Level::from_score(4.0), Some(Level::Medium));
    assert_eq!(Level::from_score(1.0), Some(Level::Low));
    assert_eq!(Level::from_score(0.5), None);
    assert!(Level::Low < Level::Medium && Level::Medium < Level::High && Level::High < Level::Critical);
    assert_eq!(minimum_severity("medium").unwrap(), Level::Medium);
    assert_eq!(minimum_severity("Mediun").unwrap_err().to_string(), "postureMinimumSeverity \"Mediun\" is not Low, Medium, High or Critical");
    assert_eq!(workload_selector(), "kubescape.io/workload-kind in (Deployment,StatefulSet,DaemonSet,ReplicaSet,Job,CronJob,Pod,ReplicationController)");
    let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, SCAN_KIND), "workloadconfigurationscans");
    let first = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(Some("a=b"), None)).unwrap();
    let uri = full_spec(&first.uri().to_string());
    assert!(uri.starts_with("/apis/spdx.softwarecomposition.kubescape.io/v1beta1/workloadconfigurationscans?"), "{uri}");
    assert!(uri.contains("labelSelector=a%3Db") && uri.contains("limit=100") && uri.ends_with("&resourceVersion=fullSpec"), "{uri}");
    let next = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(None, Some("42"))).unwrap();
    let uri = full_spec(&next.uri().to_string());
    assert!(uri.contains("limit=100") && uri.contains("continue=42") && uri.ends_with("&resourceVersion=fullSpec"), "{uri}");
}

pub(crate) const NGINX: &str = "ghcr.io/nginxinc/nginx-unprivileged";
pub(crate) const RUNNING: &str = "sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73";
pub(crate) const REBUILT: &str = "sha256:e234d4f7e346c098f7b22245690372382aded5be988611eb2c53ae62231eece7";
pub(crate) const SUMMARY_PATH: &str = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/monitoring/vulnerabilitymanifestsummaries/deployment-logstore-gateway-nginx";
pub(crate) const MANIFEST_PATH: &str =
    "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/kubescape/vulnerabilitymanifests/ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73";

pub(crate) fn gateway_finding(digest: &str) -> Finding {
    Finding {
        name: "kubescape-nginx-unprivileged-1-27-4-alpine-473e6f496f".into(),
        source: SOURCE.into(),
        kind: FindingType::Vulnerability,
        image: Some(ImageTarget { name: NGINX.into(), tag: Some("1.27.4-alpine".into()), digest: Some(digest.into()) }),
        workloads: vec![WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "monitoring".into(), name: "logstore-gateway".into(), container: Some("nginx".into()) }],
        severities: Severities { critical: 1, high: 2, medium: 1, low: 0, relevant_critical: Some(1), relevant_high: Some(1) },
        controls: Vec::new(),
        source_refs: vec![ObjectRef {
            api_version: format!("{GROUP}/{VERSION}"),
            kind: SUMMARY_KIND.into(),
            namespace: Some("monitoring".into()),
            name: "deployment-logstore-gateway-nginx".into(),
        }],
    }
}

pub(crate) fn gateway_summary() -> Value {
    json!({
        "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
        "kind": "VulnerabilityManifestSummary",
        "metadata": {
            "name": "deployment-logstore-gateway-nginx",
            "namespace": "monitoring",
            "labels": {"kubescape.io/workload-kind": "deployment", "kubescape.io/workload-name": "logstore-gateway", "kubescape.io/workload-container-name": "nginx"},
            "annotations": {"kubescape.io/image-id": format!("{NGINX}@{RUNNING}"), "kubescape.io/image-tag": format!("{NGINX}:1.27.4-alpine"), "kubescape.io/status": "ready"}
        },
        "spec": {
            "severities": {"critical": {"all": 1, "relevant": 1}, "high": {"all": 2, "relevant": 1}, "medium": {"all": 1, "relevant": 1}, "low": {"all": 0}, "negligible": {"all": 0}, "unknown": {"all": 0}},
            "vulnerabilitiesRef": {
                "all": {"kind": "vulnerabilitymanifests", "name": "ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73", "namespace": "kubescape"},
                "relevant": {"kind": "vulnerabilitymanifests", "name": "replicaset-logstore-gateway-7655cf4f7b-nginx-0bf9-ede2", "namespace": "kubescape"}
            }
        }
    })
}

fn found(id: &str, severity: &str, package: &str, version: &str, fix: Value) -> Value {
    let related = match fix["versions"] {
        Value::Null => Value::Null,
        _ => json!([{"id": id, "dataSource": "https://nvd.nist.gov/vuln/detail", "namespace": "nvd:cpe", "severity": severity, "urls": null, "description": format!("{package} reads out of bounds"), "cvss": []}]),
    };
    json!({
        "vulnerability": {
            "id": id,
            "dataSource": format!("https://security.alpinelinux.org/vuln/{id}"),
            "namespace": "alpine:distro:alpine:3.21",
            "severity": severity,
            "urls": null,
            "cvss": [],
            "fix": fix,
            "advisories": null
        },
        "relatedVulnerabilities": related,
        "matchDetails": [{"type": "exact-indirect-match", "matcher": "apk-matcher", "searchedBy": {"distro": {"type": "alpine", "version": "3.21.2"}, "package": {"name": package, "version": version}, "namespace": "alpine:distro:alpine:3.21"}, "found": {"versionConstraint": "< 9 (apk)", "vulnerabilityID": id}}],
        "artifact": {
            "name": package,
            "version": version,
            "type": "apk",
            "locations": [{"path": "/lib/apk/db/installed", "layerID": "sha256:0d0f73"}],
            "language": "",
            "licenses": ["MIT"],
            "cpes": [],
            "purl": format!("pkg:apk/alpine/{package}@{version}?arch=x86_64&distro=alpine-3.21.2"),
            "upstreams": []
        }
    })
}

pub(crate) fn gateway_manifest(digest: &str, status: &str) -> Value {
    json!({
        "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
        "kind": "VulnerabilityManifest",
        "metadata": {
            "name": "ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73",
            "namespace": "kubescape",
            "annotations": {
                "kubescape.io/image-id": format!("{NGINX}@{digest}"),
                "kubescape.io/image-tag": format!("{NGINX}:1.27.4-alpine"),
                "kubescape.io/status": status,
                "kubescape.io/tool-version": "v1.55.0"
            }
        },
        "spec": {
            "metadata": {"withRelevancy": false, "tool": {"name": "", "version": "v0.121.0-matching-adaptive", "databaseVersion": "6"}, "report": {"createdAt": "2026-12-14T12:35:11Z"}},
            "payload": {
                "matches": [
                    found("VULN-1", "Critical", "brotli-libs", "1.1.0-r2", json!({"versions": ["1.1.1-r0"], "state": "fixed"})),
                    found("VULN-2", "High", "libxml2", "2.13.4-r3", json!({"versions": ["2.13.4-r4"], "state": "fixed"})),
                    found("VULN-3", "High", "libexpat", "2.6.4-r0", json!({"versions": null, "state": "unknown"})),
                    found("VULN-4", "Medium", "busybox", "1.37.0-r12", json!({"versions": null, "state": ""}))
                ],
                "source": {"type": "image", "target": {"userInput": format!("{NGINX}@{digest}"), "repoDigests": [format!("{NGINX}@{digest}")], "tags": [format!("{NGINX}:1.27.4-alpine")]}},
                "distro": {"name": "alpine", "version": "3.21.2", "idLike": null},
                "descriptor": {"name": "", "version": "", "db": {"built": "2026-12-11T06:24:32Z", "schemaVersion": "v6.1.10"}}
            }
        }
    })
}

pub(crate) async fn storage(objects: Vec<(&str, StatusCode, Value)>) -> (kube::Client, Arc<Mutex<Vec<String>>>) {
    serving(objects, |log, _| log.into()).await
}

pub(crate) async fn serving(objects: Vec<(&str, StatusCode, Value)>, read: impl Fn(&str, &str) -> Vec<u8> + Clone + Send + Sync + 'static) -> (kube::Client, Arc<Mutex<Vec<String>>>) {
    let objects: Arc<BTreeMap<String, (StatusCode, Value)>> = Arc::new(objects.into_iter().map(|(path, status, body)| (path.to_string(), (status, body))).collect());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let app = Router::new().fallback(move |uri: Uri| {
        let (objects, seen, read) = (objects.clone(), seen.clone(), read.clone());
        async move {
            let log = uri.path().ends_with("/log");
            seen.lock().unwrap().push(if log { uri.to_string() } else { uri.path().to_string() });
            let missing = (StatusCode::NOT_FOUND, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "NotFound", "code": 404}));
            let (status, body) = objects.get(uri.path()).cloned().unwrap_or(missing);
            let body = body.as_str().filter(|_| log).map_or_else(|| serde_json::to_vec(&body).unwrap(), |text| read(text, uri.query().unwrap_or_default()));
            (status, [(header::CONTENT_TYPE, "application/json")], body)
        }
    });
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap(), requests)
}

async fn scanned_with(objects: Vec<(&str, StatusCode, Value)>, findings: &[Finding]) -> (anyhow::Result<Option<Report>>, Vec<String>) {
    let root = tempfile::tempdir().unwrap();
    let mut ctx = crate::context::tests::context(root.path(), "exit 0");
    let (client, requests) = storage(objects).await;
    ctx.client = client;
    let running = ImageRef::parse(&format!("{NGINX}:1.27.4-alpine@{RUNNING}")).unwrap();
    let found = scanned(&ctx, &ctx.scans, &RemediationPolicy::new("default", Default::default()), findings, &running).await;
    let requests = requests.lock().unwrap().clone();
    (found, requests)
}

#[tokio::test]
async fn the_running_image_scan_comes_from_its_vulnerability_manifest() {
    let stored = || vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "ready"))];
    let (found, requests) = scanned_with(stored(), &[gateway_finding(RUNNING)]).await;
    let report = found.unwrap().unwrap();
    let serious: Vec<(String, String)> = report.serious().into_iter().collect();
    let pair = |id: &str, package: &str| (id.to_string(), package.to_string());
    assert_eq!(serious, vec![pair("VULN-1", "brotli-libs"), pair("VULN-2", "libxml2"), pair("VULN-3", "libexpat")]);
    let summary = report.summary();
    assert_eq!((summary.serious, summary.fixable, summary.os_fixable, summary.kev), (3, 2, 2, 0));
    assert_eq!(report.advisories(1)[0].summary, "brotli-libs reads out of bounds");
    assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
    let (found, requests) = scanned_with(stored(), &[gateway_finding(REBUILT)]).await;
    assert!(found.unwrap().is_none());
    assert!(requests.is_empty());
    let mut other_source = gateway_finding(RUNNING);
    other_source.source = "values-audit".into();
    assert!(scanned_with(stored(), &[other_source]).await.0.unwrap().is_none());
}

#[tokio::test]
async fn only_a_ready_scan_of_the_same_digest_is_used() {
    let summary = (SUMMARY_PATH, StatusCode::OK, gateway_summary());
    let (found, requests) = scanned_with(vec![summary.clone(), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(REBUILT, "ready"))], &[gateway_finding(RUNNING)]).await;
    assert!(found.unwrap().is_none());
    assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
    let (found, _) = scanned_with(vec![summary.clone(), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "incomplete"))], &[gateway_finding(RUNNING)]).await;
    assert!(found.unwrap().is_none());
    let (found, requests) = scanned_with(vec![summary.clone()], &[gateway_finding(RUNNING)]).await;
    assert!(found.unwrap().is_none());
    assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
    let (found, requests) = scanned_with(Vec::new(), &[gateway_finding(RUNNING)]).await;
    assert!(found.unwrap().is_none());
    assert_eq!(requests, vec![SUMMARY_PATH]);
    let forbidden = json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "message": "access denied", "code": 403});
    let (found, _) = scanned_with(vec![summary, (MANIFEST_PATH, StatusCode::FORBIDDEN, forbidden)], &[gateway_finding(RUNNING)]).await;
    let error = found.unwrap_err();
    assert!(
        format!("{error:#}").starts_with("read the Kubescape vulnerability manifest kubescape/ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73: "),
        "{error:#}"
    );
}

#[tokio::test]
async fn a_stored_report_counts_only_in_the_format_of_the_selected_scanner() {
    let findings = [gateway_finding(RUNNING)];
    let mut found = Vec::new();
    for payload in [json!(null), json!({"tool": "another scanner", "findings": []}), json!({"matches": "none"})] {
        let mut manifest = gateway_manifest(RUNNING, "ready");
        manifest["spec"]["payload"] = payload;
        found.push(scanned_with(vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, manifest)], &findings).await.0);
    }
    let broken = format!("{:#}", found.pop().unwrap().unwrap_err());
    assert!(broken.starts_with("the Kubescape vulnerability manifest ") && broken.contains(" is unreadable: invalid type: string \"none\", expected a sequence"), "{broken}");
    assert!(found.into_iter().all(|found| found.unwrap().is_none()));
}

#[test]
fn reports_tell_when_they_were_written() {
    let report = |annotations: Value| object(json!({"apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1", "kind": "VulnerabilityManifestSummary", "metadata": {"name": "web", "creationTimestamp": "2026-12-01T00:00:00Z", "annotations": annotations}}));
    let scanned = report(json!({"kubescape.io/timestamp": "1796983200"}));
    let reported = report(json!({"kubescape.io/report-created-at": "2026-12-11T10:00:05.083767625Z"}));
    let (broken, silent) = (report(json!({"kubescape.io/timestamp": "soon"})), report(json!({})));
    let at = |object: &DynamicObject| super::labels::written(object).map(|at| at.timestamp());
    assert_eq!([at(&scanned), at(&reported), at(&broken), at(&silent)], [Some(1_796_983_200), Some(1_796_983_205), None, None]);
    let counted = |objects: &[DynamicObject]| reports(FindingType::Posture, objects).map(|reports| reports.written.len());
    assert_eq!([counted(&[scanned, silent.clone()]), counted(&[silent]), counted(&[])], [Some(1), None, Some(0)]);
}

#[test]
fn missing_storage_api_is_reported() {
    let missing = kube::Error::Api(kube::core::Status::failure("the server could not find the requested resource", "NotFound").with_code(404).boxed());
    assert_eq!(
        storage_error(missing, "workloadconfigurationscans").to_string(),
        "Kubescape storage is not installed: the spdx.softwarecomposition.kubescape.io/v1beta1 API does not serve workloadconfigurationscans"
    );
    let forbidden = kube::Error::Api(kube::core::Status::failure("access denied", "Forbidden").with_code(403).boxed());
    assert!(format!("{:#}", storage_error(forbidden, "vulnerabilitymanifestsummaries")).starts_with("listing Kubescape vulnerabilitymanifestsummaries: "));
}
