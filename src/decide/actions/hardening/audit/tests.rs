use async_trait::async_trait;
use serde_json::{Value, json};

use super::*;
use super::ids::{Ids, common_id, image_ids, spec_ids};
use super::patch::PATCH_LIMIT;
use super::values::set_at;
use super::verdict::{Look, token_verdict, verdict};
use crate::api::{KeyScope, ObjectRef, RemediationOption, WritableDirectory};
use crate::decide::keys::tests as keys;
use crate::modules::forges::{Merged, MergedFile};
use crate::modules::platforms::{Patching, Place, flux};
use crate::tools::posture::{self, Posture, RUNTIME_DEFAULT, Workload};
use crate::tools::{schema, trial, yamledit};

type Template = dyn Fn(&Value) -> Result<Vec<Value>> + Send + Sync;

const RELEASE_FILE: &str = "apps/example/helmrelease.yaml";
const SCALER: [(&str, &str); 3] = [("operator", "scaler-operator"), ("metricServer", "scaler-operator-metrics-apiserver"), ("webhooks", "scaler-admission-webhooks")];

struct Fake {
    defaults: Value,
    template: Box<Template>,
}

fn joined(documents: &[Value]) -> String {
    documents.iter().map(Value::to_string).collect::<Vec<_>>().join("\n---\n")
}

#[async_trait]
impl Chart for Fake {
    async fn render(&self, values: &Value) -> Result<String> {
        let mut merged = self.defaults.clone();
        merge(&mut merged, values);
        Ok(joined(&(self.template)(&merged)?))
    }

    async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String> {
        let mut documents = posture::documents(&manifests);
        for patch in renderers.iter().filter_map(|renderer| renderer.pointer("/kustomize/patches").and_then(Value::as_array)).flatten() {
            let kind = patch.pointer("/target/kind").and_then(Value::as_str).context("the patch names no kind")?;
            let name = patch.pointer("/target/name").and_then(Value::as_str).context("the patch names no workload")?;
            let body: Value = serde_json::from_str(patch.get("patch").and_then(Value::as_str).context("the patch has no body")?)?;
            for document in documents.iter_mut().filter(|document| document["kind"] == kind && document["metadata"]["name"] == name) {
                strategic(document, &body);
            }
        }
        Ok(joined(&documents))
    }

    fn defaults(&self) -> &Value {
        &self.defaults
    }

    fn schema(&self) -> Option<&Value> {
        None
    }
}

fn strategic(base: &mut Value, patch: &Value) {
    let (Some(target), Some(source)) = (base.as_object_mut(), patch.as_object()) else {
        *base = patch.clone();
        return;
    };
    for (key, value) in source {
        let field = match key.as_str() {
            "containers" | "initContainers" | "volumes" => Some("name"),
            "volumeMounts" => Some("mountPath"),
            _ => None,
        };
        match (target.get_mut(key), value, field) {
            (Some(Value::Array(items)), Value::Array(more), Some(field)) => {
                for entry in more {
                    match items.iter_mut().find(|item| item.get(field) == entry.get(field)) {
                        Some(item) => strategic(item, entry),
                        None => items.push(entry.clone()),
                    }
                }
            }
            (Some(existing), Value::Object(_), _) if existing.is_object() => strategic(existing, value),
            _ => {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

fn workload(kind: &str, name: &str, pod: Value) -> Value {
    json!({"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name}, "spec": {"template": {"spec": pod}}})
}

fn resources() -> Value {
    json!({"requests": {"cpu": "10m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}})
}

fn picked(values: &Value, root: &str, component: &str) -> Value {
    let own = &values[root][component];
    if own.as_object().is_some_and(|map| !map.is_empty()) { own.clone() } else { values[root].clone() }
}

fn profile() -> ContainerEvidence {
    let syscalls = ["read", "write", "openat", "epoll_wait"].into_iter().map(String::from).collect();
    ContainerEvidence { complete: true, files: true, syscalls, calls_api: Some(false), ..ContainerEvidence::default() }
}

fn evidence(entries: Vec<(&str, &str, ContainerEvidence)>) -> RuntimeEvidence {
    let mut found = RuntimeEvidence::new();
    for (workload, container, profile) in entries {
        found.entry(workload.to_string()).or_default().insert(container.to_string(), profile);
    }
    found
}

fn release_file(name: &str, values: &str) -> Files {
    let content = format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: {name}\nspec:\n  interval: 30m\n  values:\n{values}");
    Files::from([(RELEASE_FILE.to_string(), content)])
}

async fn run(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching) -> Audit {
    audited(chart, files, name, evidence, patching, false).await
}

#[derive(Default)]
struct Users {
    known: BTreeMap<String, String>,
    asked: std::sync::Mutex<Vec<String>>,
}

impl Users {
    fn of(entries: &[(&str, &str)]) -> Users {
        Users { known: entries.iter().map(|(image, user)| (image.to_string(), user.to_string())).collect(), ..Users::default() }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("the lookups are recorded").clone()
    }
}

#[async_trait]
impl Images for Users {
    async fn user(&self, image: &str) -> Result<String> {
        self.asked.lock().expect("the lookups are recorded").push(image.to_string());
        self.known.get(image).cloned().ok_or_else(|| anyhow::anyhow!("{image} is not in this test registry"))
    }
}

async fn audited(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching, seccomp_default: bool) -> Audit {
    examined(chart, files, name, evidence, patching, seccomp_default, &Users::default()).await
}

async fn examined(chart: &Fake, files: &Files, name: &str, evidence: &RuntimeEvidence, patching: Patching, seccomp_default: bool, images: &dyn Images) -> Audit {
    set_up(chart, files, name, Setup { evidence, provable: Some(BTreeSet::new()), patching, seccomp_default, images, owned: &[] }).await
}

struct Setup<'s> {
    evidence: &'s RuntimeEvidence,
    provable: Option<BTreeSet<Slot>>,
    patching: Patching,
    seccomp_default: bool,
    images: &'s dyn Images,
    owned: &'s [Owned],
}

fn live(name: &str) -> Value {
    json!({"metadata": {"name": name, "namespace": "apps"}})
}

async fn set_up(chart: &Fake, files: &Files, name: &str, setup: Setup<'_>) -> Audit {
    let mut deployed = flux::deployed(files, None, live(name)).expect("the release resolves");
    deployed.patching = setup.patching.clone();
    examine(chart, files, &deployed, setup).await
}

async fn examine(chart: &Fake, files: &Files, deployed: &Deployed, setup: Setup<'_>) -> Audit {
    let subject = Subject {
        files,
        deployed,
        evidence: setup.evidence,
        provable: setup.provable.as_ref(),
        scope: None,
        seccomp_default: setup.seccomp_default,
        trial: true,
        images: setup.images,
        owned: setup.owned,
    };
    audit(chart, &subject).await.expect("the audit runs")
}

fn changes(found: &Audit) -> BTreeSet<(String, String)> {
    found.changes.iter().map(|change| (change.key.clone(), change.value.clone())).collect()
}

fn allowed(found: &Audit) -> Vec<(String, KeyScope)> {
    found.allowed.iter().map(|allowed| (allowed.key.clone(), allowed.scope)).collect()
}

fn analyst(name: &str, found: &Audit) -> RemediationOption {
    super::super::release::audit_options(name, found).into_iter().find(|option| option.requires_analyst).expect("an analyst option")
}

fn proposed(key: &str, value: &str) -> ValueChange {
    ValueChange { file: RELEASE_FILE.into(), document: None, key: key.into(), value: value.into(), reason: "analyst".into() }
}

fn scaler() -> Fake {
    let hardened = json!({"capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": "RuntimeDefault"}});
    let defaults = json!({
        "securityContext": {"operator": hardened, "metricServer": hardened, "webhooks": hardened},
        "podSecurityContext": {"operator": {"runAsNonRoot": true}, "metricServer": {"runAsNonRoot": true}, "webhooks": {"runAsNonRoot": true}},
        "serviceAccount": {"automountServiceAccountToken": true},
    });
    let template = |values: &Value| -> Result<Vec<Value>> {
        Ok(SCALER
            .iter()
            .map(|(component, name)| {
                let pod = json!({
                    "automountServiceAccountToken": values["serviceAccount"]["automountServiceAccountToken"],
                    "securityContext": picked(values, "podSecurityContext", component),
                    "containers": [{"name": name, "image": "scaler", "securityContext": picked(values, "securityContext", component), "resources": resources()}],
                });
                workload("Deployment", name, pod)
            })
            .collect())
    };
    Fake { defaults, template: Box::new(template) }
}

fn logstore() -> Fake {
    let pod = |id: u32| json!({"runAsUser": id, "runAsGroup": id, "runAsNonRoot": true, "fsGroup": id});
    let container = json!({"readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false});
    let defaults = json!({
        "logstore": {"podSecurityContext": pod(10001), "containerSecurityContext": container},
        "gateway": {"podSecurityContext": pod(101), "containerSecurityContext": container},
        "serviceAccount": {"automountServiceAccountToken": true},
    });
    let template = |values: &Value| -> Result<Vec<Value>> {
        let spec = |component: &str, name: &str| {
            json!({
                "automountServiceAccountToken": values["serviceAccount"]["automountServiceAccountToken"],
                "securityContext": values[component]["podSecurityContext"],
                "containers": [{"name": name, "image": "logstore", "securityContext": values[component]["containerSecurityContext"], "resources": resources()}],
            })
        };
        Ok(vec![
            workload("Deployment", "logstore-read", spec("logstore", "logstore")),
            workload("StatefulSet", "logstore-backend", spec("logstore", "logstore")),
            workload("Deployment", "logstore-gateway", spec("gateway", "nginx")),
        ])
    };
    Fake { defaults, template: Box::new(template) }
}

fn collector() -> Fake {
    let defaults = json!({
        "podSecurityContext": {"runAsUser": 0, "runAsGroup": 0},
        "containerSecurityContext": {"readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}, "allowPrivilegeEscalation": false},
    });
    let template = |values: &Value| -> Result<Vec<Value>> {
        let pod = json!({
            "securityContext": values["podSecurityContext"],
            "containers": [{"name": "collector", "image": "collector", "securityContext": values["containerSecurityContext"], "resources": resources()}],
        });
        Ok(vec![workload("DaemonSet", "collector", pod)])
    };
    Fake { defaults, template: Box::new(template) }
}

fn common_chart() -> Fake {
    let defaults = json!({"defaultPodOptions": {"securityContext": {}}, "controllers": {}});
    let template = |values: &Value| -> Result<Vec<Value>> {
        let mut documents = Vec::new();
        for (controller, spec) in values["controllers"].as_object().into_iter().flatten() {
            let mut context = values["defaultPodOptions"]["securityContext"].clone();
            if spec["pod"]["securityContext"].is_object() {
                merge(&mut context, &spec["pod"]["securityContext"]);
            }
            if let Some(field) = ["allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities"].into_iter().find(|field| context.get(field).is_some()) {
                anyhow::bail!("the schema rejects {field} in a pod security context");
            }
            let containers: Vec<Value> = spec["containers"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, container)| {
                    let image = format!("{}:{}", container["image"]["repository"].as_str().unwrap_or_default(), container["image"]["tag"].as_str().unwrap_or_default());
                    json!({"name": name, "image": image, "securityContext": container["securityContext"], "resources": resources()})
                })
                .collect();
            documents.push(workload("Deployment", &format!("janitor-{controller}"), json!({"securityContext": context, "containers": containers})));
        }
        Ok(documents)
    };
    Fake { defaults, template: Box::new(template) }
}

fn single(context: Value) -> Fake {
    let defaults = json!({"securityContext": context});
    let template = |values: &Value| -> Result<Vec<Value>> {
        let container = json!({"name": "app", "image": "example:1", "securityContext": values["securityContext"], "resources": resources()});
        Ok(vec![workload("Deployment", "single", json!({"automountServiceAccountToken": false, "containers": [container]}))])
    };
    Fake { defaults, template: Box::new(template) }
}

struct Part {
    kind: &'static str,
    name: &'static str,
    pod: &'static str,
    containers: Vec<(&'static str, &'static str, &'static str, &'static str)>,
}

fn at<'v>(values: &'v Value, path: &str) -> &'v Value {
    path.split('.').fold(values, |node, step| &node[step])
}

fn charted(defaults: Value, parts: Vec<Part>) -> Fake {
    let template = move |values: &Value| -> Result<Vec<Value>> {
        Ok(parts
            .iter()
            .map(|part| {
                let mut pod = json!({"automountServiceAccountToken": false, "securityContext": at(values, part.pod)});
                for (list, name, image, context) in &part.containers {
                    let container = json!({"name": name, "image": image, "securityContext": at(values, context), "resources": resources()});
                    match pod[*list].as_array_mut() {
                        Some(items) => items.push(container),
                        None => pod[*list] = json!([container]),
                    }
                }
                workload(part.kind, part.name, pod)
            })
            .collect())
    };
    Fake { defaults, template: Box::new(template) }
}

fn issuer() -> Fake {
    let pod = json!({"runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
    let container = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true});
    let mut defaults = json!({"securityContext": pod, "containerSecurityContext": container});
    for component in ["webhook", "cainjector", "startupapicheck"] {
        defaults[component] = json!({"securityContext": pod, "containerSecurityContext": container});
    }
    let part = |kind: &'static str, name: &'static str, root: &'static str, container: &'static str, image: &'static str| {
        let (pod, context) = match root {
            "" => ("securityContext", "containerSecurityContext"),
            "webhook" => ("webhook.securityContext", "webhook.containerSecurityContext"),
            "cainjector" => ("cainjector.securityContext", "cainjector.containerSecurityContext"),
            _ => ("startupapicheck.securityContext", "startupapicheck.containerSecurityContext"),
        };
        Part { kind, name, pod, containers: vec![("containers", container, image, context)] }
    };
    charted(
        defaults,
        vec![
            part("Deployment", "issuer", "", "issuer-controller", "quay.io/example/issuer-controller:v1.21.3"),
            part("Deployment", "issuer-webhook", "webhook", "issuer-webhook", "quay.io/example/issuer-webhook:v1.21.3"),
            part("Deployment", "issuer-cainjector", "cainjector", "issuer-cainjector", "quay.io/example/issuer-cainjector:v1.21.3"),
            part("Job", "issuer-startupapicheck", "startupapicheck", "issuer-startupapicheck", "quay.io/example/issuer-startupapicheck:v1.21.3"),
        ],
    )
}

const SENSOR_IMAGE: &str = "quay.io/prometheus/sensor:v0.29.0";
const SENSOR_HARDENING: [(&str, &str); 8] = [
    ("allowPrivilegeEscalation", "false"),
    ("privileged", "false"),
    ("capabilities.drop", "[ALL]"),
    ("readOnlyRootFilesystem", "true"),
    ("runAsNonRoot", "true"),
    ("runAsUser", "1000"),
    ("runAsGroup", "1000"),
    ("seccompProfile.type", "RuntimeDefault"),
];
const CONTAINER_ONLY: [&str; 4] = ["allowPrivilegeEscalation", "privileged", "capabilities", "readOnlyRootFilesystem"];

fn sensor() -> Fake {
    let defaults = json!({"securityContext": {}, "containerSecurityContext": {"runAsNonRoot": true, "runAsUser": 1000, "readOnlyRootFilesystem": true}});
    let filled = |value: &Value| value.as_object().is_some_and(|map| !map.is_empty());
    let template = move |values: &Value| -> Result<Vec<Value>> {
        let mut container = json!({"name": "sensor", "image": SENSOR_IMAGE, "resources": resources()});
        if filled(&values["containerSecurityContext"]) {
            container["securityContext"] = values["containerSecurityContext"].clone();
        }
        let mut pod = json!({"automountServiceAccountToken": false, "containers": [container]});
        if filled(&values["securityContext"]) {
            pod["securityContext"] = values["securityContext"].clone();
        }
        let labels = json!({"app.kubernetes.io/name": "fleet-sensor"});
        Ok(vec![json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "sensor"}, "spec": {"selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels}, "spec": pod}}})])
    };
    Fake { defaults, template: Box::new(template) }
}

#[tokio::test]
async fn container_only_fields_of_sensor_go_to_its_container_security_context() {
    let runtime = evidence(vec![("Deployment/sensor", "sensor", profile())]);
    let files = release_file("sensor", "    replicas: 1\n");
    let users = Users::of(&[(SENSOR_IMAGE, "65534")]);
    let found = examined(&sensor(), &files, "sensor", &runtime, Patching::Refused("patches are off".into()), false, &users).await;
    let keys = allowed(&found);
    assert!(keys.contains(&("spec.values.securityContext".to_string(), KeyScope::PodSecurityContext)), "{keys:?}");
    assert!(keys.contains(&("spec.values.containerSecurityContext".to_string(), KeyScope::ContainerSecurityContext)), "{keys:?}");
    let set = changes(&found);
    for (key, value) in [("spec.values.containerSecurityContext.allowPrivilegeEscalation", "false"), ("spec.values.containerSecurityContext.capabilities.drop", "[ALL]")] {
        assert!(set.contains(&(key.to_string(), value.to_string())), "{key}: {set:?}");
    }
    for (key, _) in &set {
        let field = key.strip_prefix("spec.values.securityContext.").unwrap_or_default();
        assert!(!CONTAINER_ONLY.iter().any(|only| field.starts_with(only)), "{key} is a pod key: {set:?}");
    }
    assert!(found.concerns.iter().all(|concern| !concern.contains("Kubernetes rejects")), "{:?}", found.concerns);
    let option = RemediationOption { requires_analyst: true, allowed_keys: found.allowed.clone(), ..RemediationOption::default() };
    for (field, value) in SENSOR_HARDENING {
        let pod = proposed(&format!("spec.values.securityContext.{field}"), value);
        let container = proposed(&format!("spec.values.containerSecurityContext.{field}"), value);
        let only = CONTAINER_ONLY.iter().any(|only| field.starts_with(only));
        if only {
            let error = keys::check_change(&pod, &option).expect_err(field);
            assert!(error.to_string().contains("is not a security context setting"), "{field}: {error}");
        }
        if !matches!(field, "runAsUser" | "runAsGroup") {
            assert_eq!(keys::check_change(&container, &option).is_ok(), field != "readOnlyRootFilesystem", "{field}");
        }
    }
    let mut misplaced = json!({"replicas": 1, "securityContext": {}});
    for (field, value) in SENSOR_HARDENING {
        let path: Vec<String> = field.split('.').map(String::from).collect();
        set_at(&mut misplaced["securityContext"], &path, serde_saphyr::from_str::<Value>(value).expect("a YAML value"));
    }
    let manifests = sensor().render(&misplaced).await.expect("the chart renders");
    assert_eq!(
        schema::problems(&manifests),
        vec!["Deployment/sensor: /spec/template/spec/securityContext has unknown fields allowPrivilegeEscalation, capabilities, privileged, readOnlyRootFilesystem".to_string()]
    );
    let defaults = sensor().render(&json!({"replicas": 1})).await.expect("the chart renders");
    assert!(schema::problems(&defaults).is_empty());
    let template = |manifests: &str| posture::documents(manifests)[0].pointer("/spec/template/spec").cloned().expect("a pod template");
    let pod = template(&manifests);
    assert!(trial::pod_spec(&pod).is_ok());
    assert_eq!(
        trial::added_problems(&template(&defaults), &pod).as_deref(),
        Some("the pod template is not a valid pod spec: /securityContext has unknown fields allowPrivilegeEscalation, capabilities, privileged, readOnlyRootFilesystem")
    );
}

fn plain(switching: bool) -> Fake {
    let defaults = json!({"image": {"repository": "example", "tag": "1"}, "securityContext": {}});
    let template = move |values: &Value| -> Result<Vec<Value>> {
        let mut image = format!("{}:{}", values["image"]["repository"].as_str().unwrap_or_default(), values["image"]["tag"].as_str().unwrap_or_default());
        let mut container = json!({"name": "app", "image": "", "resources": resources()});
        if switching {
            container["securityContext"] = values["securityContext"].clone();
            if values["securityContext"]["readOnlyRootFilesystem"] == true {
                image.push_str("-rootless");
            }
        }
        container["image"] = Value::String(image);
        Ok(vec![workload("Deployment", "plain", json!({"containers": [container]}))])
    };
    Fake { defaults, template: Box::new(template) }
}

#[tokio::test]
async fn per_component_security_context_maps_become_allowed_keys() {
    let entries = SCALER.iter().map(|(_, name)| (format!("Deployment/{name}"), *name)).collect::<Vec<_>>();
    let runtime = evidence(entries.iter().map(|(workload, name)| (workload.as_str(), *name, ContainerEvidence { token: true, ..profile() })).collect());
    let found = run(&scaler(), &release_file("scaler", "    enableServiceLinks: false\n"), "scaler", &runtime, Patching::Refused("no patches in this test".into())).await;
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    let keys = allowed(&found);
    for (component, _) in SCALER {
        assert!(keys.contains(&(format!("spec.values.securityContext.{component}"), KeyScope::ContainerSecurityContext)), "{keys:?}");
        assert!(keys.contains(&(format!("spec.values.podSecurityContext.{component}"), KeyScope::PodSecurityContext)), "{keys:?}");
    }
    assert!(!keys.iter().any(|(key, _)| key == "spec.values.securityContext" || key == "spec.values.podSecurityContext"), "{keys:?}");
    assert!(found.concerns.iter().any(|concern| concern.contains("scaler-operator in Deployment/scaler-operator reads its service account token")), "{:?}", found.concerns);
    let option = analyst("scaler", &found);
    for key in ["spec.values.securityContext.operator.runAsGroup", "spec.values.securityContext.metricServer.runAsGroup", "spec.values.podSecurityContext.webhooks.runAsGroup"] {
        let error = keys::check_change(&proposed(key, "1000"), &option).unwrap_err();
        assert!(error.to_string().contains("the evidence gives none for this key"), "{key}: {error}");
    }
    let users = Users::of(&[("scaler", "1000")]);
    let found = examined(&scaler(), &release_file("scaler", "    enableServiceLinks: false\n"), "scaler", &runtime, Patching::Refused("no patches in this test".into()), false, &users).await;
    let option = analyst("scaler", &found);
    for key in ["spec.values.securityContext.operator.runAsGroup", "spec.values.securityContext.metricServer.runAsGroup", "spec.values.podSecurityContext.webhooks.runAsGroup"] {
        keys::check_change(&proposed(key, "1000"), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
    }
    assert_eq!(users.asked(), vec!["scaler".to_string()]);
    let error = keys::check_change(&proposed("spec.values.securityContext.webhooks.privileged", "true"), &option).unwrap_err();
    assert!(error.to_string().contains("accepts only"), "{error}");
    let error = keys::check_change(&proposed("spec.values.securityContext.operator.runAsGroup", "0"), &option).unwrap_err();
    assert!(error.to_string().contains("accepts only"), "{error}");
    let error = keys::check_change(&proposed("spec.values.image.scaler.tag", "latest"), &option).unwrap_err();
    assert!(error.to_string().contains("is not a security context"), "{error}");
}

#[tokio::test]
async fn the_question_stays_the_same_when_the_chart_prints_its_workloads_in_another_order() {
    let runtime = evidence(SCALER.iter().map(|(_, name)| ("Deployment/scaler-operator", *name, profile())).collect());
    let mut questions = Vec::new();
    for turned in [false, true] {
        let mut chart = scaler();
        let print = std::mem::replace(&mut chart.template, Box::new(|_| Ok(Vec::new())));
        chart.template = Box::new(move |values| {
            let mut documents = print(values)?;
            if turned {
                documents.reverse();
            }
            Ok(documents)
        });
        let files = release_file("scaler", "    enableServiceLinks: false\n");
        let found = run(&chart, &files, "scaler", &runtime, Patching::Refused("no patches in this test".into())).await;
        questions.push(serde_json::to_value(super::super::release::audit_options("scaler", &found)).unwrap());
    }
    assert!(questions[0].to_string().contains("Deployment/scaler-admission-webhooks"), "{}", questions[0]);
    assert_eq!(questions[0], questions[1]);
}

fn ids_of(found: &Audit) -> Vec<(String, Option<u32>)> {
    found.allowed.iter().map(|allowed| (allowed.key.clone(), allowed.run_as_id)).collect()
}

#[tokio::test]
async fn issuer_ids_come_from_its_image_user() {
    let users = Users::of(&[
        ("quay.io/example/issuer-controller:v1.21.3", "65532"),
        ("quay.io/example/issuer-webhook:v1.21.3", "65532"),
        ("quay.io/example/issuer-cainjector:v1.21.3", "65532"),
        ("quay.io/example/issuer-startupapicheck:v1.21.3", "65532"),
    ]);
    let files = release_file("issuer", "    installCRDs: true\n    replicaCount: 1\n");
    let found = examined(&issuer(), &files, "issuer", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
    let keys = ids_of(&found);
    for key in ["securityContext", "containerSecurityContext", "webhook.containerSecurityContext", "cainjector.containerSecurityContext", "startupapicheck.containerSecurityContext"] {
        assert!(keys.contains(&(format!("spec.values.{key}"), Some(65532))), "{key}: {keys:?}");
    }
    assert!(keys.iter().all(|(_, id)| *id == Some(65532)), "{keys:?}");
    assert!(
        found.notes.contains(&"issuer-controller in Deployment/issuer: runAsUser and runAsGroup may only be 65532, the numeric USER of its image; set both together".to_string()),
        "{:?}",
        found.notes
    );
    let option = analyst("issuer", &found);
    for key in ["spec.values.containerSecurityContext.runAsGroup", "spec.values.webhook.containerSecurityContext.runAsGroup", "spec.values.cainjector.containerSecurityContext.runAsGroup", "spec.values.startupapicheck.containerSecurityContext.runAsGroup"] {
        let error = keys::check_change(&proposed(key, "1000"), &option).unwrap_err();
        assert_eq!(error.to_string(), format!("{key} accepts only 65532, the id the evidence gives for this key, not 1000"));
        keys::check_change(&proposed(key, "65532"), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
    }
    keys::check_change(&proposed("spec.values.securityContext.runAsUser", "65532"), &option).expect("runAsUser comes with the group");
    keys::check_change(&proposed("spec.values.securityContext.fsGroup", "65532"), &option).expect("fsGroup takes the same id");
    let mut asked = users.asked();
    asked.sort();
    assert_eq!(asked.len(), 4, "{asked:?}");
}

#[tokio::test]
async fn a_rendered_run_as_user_decides_the_group_of_tools_operator() {
    let defaults = json!({"operator": {
        "podSecurityContext": {"runAsNonRoot": true},
        "containerSecurityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": {"type": RUNTIME_DEFAULT}},
    }});
    let chart = charted(
        defaults,
        vec![Part {
            kind: "Deployment",
            name: "tools-operator",
            pod: "operator.podSecurityContext",
            containers: vec![("containers", "manager", "ghcr.io/example/tools/operator:v0.80.0", "operator.containerSecurityContext")],
        }],
    );
    let users = Users::of(&[("ghcr.io/example/tools/operator:v0.80.0", "65532")]);
    let files = release_file("tools-operator", "    operator:\n      replicaCount: 1\n");
    let found = examined(&chart, &files, "tools-operator", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
    assert_eq!(ids_of(&found), vec![("spec.values.operator.containerSecurityContext".to_string(), Some(1000)), ("spec.values.operator.podSecurityContext".to_string(), None)]);
    assert!(found.notes.contains(&"manager in Deployment/tools-operator: runAsGroup may only be 1000, its runAsUser; set it next to that runAsUser".to_string()), "{:?}", found.notes);
    assert!(users.asked().is_empty(), "{:?}", users.asked());
    let option = analyst("tools-operator", &found);
    let error = keys::check_change(&proposed("spec.values.operator.containerSecurityContext.runAsGroup", "65532"), &option).unwrap_err();
    assert_eq!(error.to_string(), "spec.values.operator.containerSecurityContext.runAsGroup accepts only 1000, the id the evidence gives for this key, not 65532");
    keys::check_change(&proposed("spec.values.operator.containerSecurityContext.runAsGroup", "1000"), &option).expect("the group of the rendered user");
}

#[tokio::test]
async fn a_pod_group_is_offered_only_next_to_a_pod_user() {
    let container = json!({"readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000});
    for (pod, id) in [(json!({"runAsNonRoot": true}), None), (json!({"runAsNonRoot": true, "runAsUser": 1000}), Some(1000))] {
        let chart = charted(
            json!({"securityContext": pod, "containerSecurityContext": container}),
            vec![Part { kind: "Deployment", name: "sensor", pod: "securityContext", containers: vec![("containers", "sensor", "example:1", "containerSecurityContext")] }],
        );
        let files = release_file("sensor", "    replicas: 1\n");
        let found = examined(&chart, &files, "sensor", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &Users::default()).await;
        assert_eq!(ids_of(&found), vec![("spec.values.containerSecurityContext".to_string(), Some(1000)), ("spec.values.securityContext".to_string(), id)]);
        let option = analyst("sensor", &found);
        assert_eq!(keys::check_change(&proposed("spec.values.securityContext.runAsGroup", "1000"), &option).is_ok(), id.is_some());
        keys::check_change(&proposed("spec.values.containerSecurityContext.runAsGroup", "1000"), &option).expect("the group next to its user");
    }
}

#[tokio::test]
async fn groups_that_match_the_image_user_stay_allowed() {
    let proxy = charted(
        json!({
            "podSecurityContext": {"runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}},
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true},
        }),
        vec![Part {
            kind: "Deployment",
            name: "proxy-operator",
            pod: "podSecurityContext",
            containers: vec![("containers", "manager", "ghcr.io/example/proxy-operator@sha256:64772ce7edef35bc843ea4c00140eaf37fa524b15a988a3a5320dacf77aa59be", "securityContext")],
        }],
    );
    let users = Users::of(&[("ghcr.io/example/proxy-operator@sha256:64772ce7edef35bc843ea4c00140eaf37fa524b15a988a3a5320dacf77aa59be", "65532")]);
    let found = examined(&proxy, &release_file("proxy-operator", "    webhook:\n      enabled: true\n"), "proxy-operator", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
    assert_eq!(ids_of(&found), vec![("spec.values.podSecurityContext".to_string(), Some(65532)), ("spec.values.securityContext".to_string(), Some(65532))]);
    let option = analyst("proxy-operator", &found);
    keys::check_change(&proposed("spec.values.securityContext.runAsGroup", "65532"), &option).expect("the group the process already has");

    let hardened = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
    let trust = charted(
        json!({"podSecurityContext": {}, "defaultPackage": {"securityContext": hardened}, "app": {"securityContext": hardened}}),
        vec![Part {
            kind: "Deployment",
            name: "bundles",
            pod: "podSecurityContext",
            containers: vec![
                ("initContainers", "issuer-package-debian", "quay.io/example/trust-pkg-debian-trixie:20250419-deb13u1.1", "defaultPackage.securityContext"),
                ("containers", "bundles", "quay.io/example/bundles:v0.26.0", "app.securityContext"),
            ],
        }],
    );
    let users = Users::of(&[("quay.io/example/trust-pkg-debian-trixie:20250419-deb13u1.1", "65532"), ("quay.io/example/bundles:v0.26.0", "65532")]);
    let found = examined(&trust, &release_file("bundles", "    replicaCount: 1\n"), "bundles", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
    assert_eq!(
        ids_of(&found),
        vec![
            ("spec.values.app.securityContext".to_string(), Some(65532)),
            ("spec.values.defaultPackage.securityContext".to_string(), Some(65532)),
            ("spec.values.podSecurityContext".to_string(), Some(65532)),
        ]
    );
    let option = analyst("bundles", &found);
    keys::check_change(&proposed("spec.values.app.securityContext.runAsGroup", "65532"), &option).expect("the group the process already has");
    assert!(keys::check_change(&proposed("spec.values.app.securityContext.runAsGroup", "1000"), &option).is_err());
}

#[tokio::test]
async fn named_or_missing_image_users_propose_no_ids() {
    let users = Users::of(&[("example:1", "nonroot")]);
    let found = examined(&single(json!({"allowPrivilegeEscalation": false})), &release_file("named", "    replicas: 1\n"), "named", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &users).await;
    assert_eq!(ids_of(&found), vec![("spec.values.securityContext".to_string(), None)]);
    assert_eq!(found.notes, vec!["app in Deployment/single: no runAsUser, runAsGroup or fsGroup is proposed because its image sets USER nonroot, which is not a numeric user and group".to_string()]);
    let option = analyst("named", &found);
    let error = keys::check_change(&proposed("spec.values.securityContext.runAsUser", "65532"), &option).unwrap_err();
    assert!(error.to_string().contains("the evidence gives none for this key"), "{error}");

    let found = examined(&single(json!({"allowPrivilegeEscalation": false})), &release_file("unknown", "    replicas: 1\n"), "unknown", &RuntimeEvidence::new(), Patching::Refused("patches are off".into()), false, &Users::default()).await;
    assert_eq!(ids_of(&found), vec![("spec.values.securityContext".to_string(), None)]);
    assert_eq!(found.notes, vec!["app in Deployment/single: no runAsUser, runAsGroup or fsGroup is proposed because its image config could not be read: example:1 is not in this test registry".to_string()]);
}

const ISSUER_VALUES: &str = "    installCRDs: true\n    webhook:\n      containerSecurityContext:\n        runAsGroup: 1000\n    cainjector:\n      containerSecurityContext:\n        runAsGroup: 1000\n    containerSecurityContext:\n      runAsGroup: 1000\n    startupapicheck:\n      containerSecurityContext:\n        runAsGroup: 1000\n";
const ISSUER_KEYS: [&str; 4] = ["webhook.containerSecurityContext.runAsGroup", "cainjector.containerSecurityContext.runAsGroup", "containerSecurityContext.runAsGroup", "startupapicheck.containerSecurityContext.runAsGroup"];

fn issuer_users(user: &str) -> Users {
    let images: Vec<String> = ["controller", "webhook", "cainjector", "startupapicheck"].iter().map(|part| format!("quay.io/example/issuer-{part}:v1.21.3")).collect();
    Users::of(&images.iter().map(|image| (image.as_str(), user)).collect::<Vec<_>>())
}

fn owned_by(pull: u64, keys: &[&str], value: Value) -> Vec<Owned> {
    keys.iter().map(|key| Owned { pull, file: RELEASE_FILE.into(), path: key.split('.').map(String::from).collect(), value: value.clone(), before: None }).collect()
}

async fn corrected(chart: &Fake, files: &Files, name: &str, images: &dyn Images, owned: &[Owned]) -> Audit {
    set_up(chart, files, name, Setup { evidence: &RuntimeEvidence::new(), provable: Some(BTreeSet::new()), patching: Patching::Refused("patches are off".into()), seccomp_default: false, images, owned }).await
}

#[tokio::test]
async fn own_run_as_groups_are_corrected_to_the_id_of_the_image_user() {
    let files = release_file("issuer", ISSUER_VALUES);
    let owned = owned_by(5077, &ISSUER_KEYS, json!(1000));
    let found = corrected(&issuer(), &files, "issuer", &issuer_users("65532"), &owned).await;
    let expected: Vec<Correction> = ISSUER_KEYS
        .iter()
        .map(|key| Correction::Id { pull: 5077, file: RELEASE_FILE.into(), key: format!("spec.values.{key}"), from: "1000".into(), to: 65532 })
        .collect();
    assert_eq!(found.corrections.len(), 4, "{:?} {:?} {:?}", found.corrections, found.notes, found.concerns);
    for correction in &expected {
        assert!(found.corrections.contains(correction), "{correction:?}: {:?}", found.corrections);
    }
    assert!(found.concerns.is_empty(), "{:?}", found.concerns);
    let labels: BTreeSet<(String, String, String)> = found.repairs.iter().map(|change| (change.key.clone(), change.value.clone(), change.reason.clone())).collect();
    let wanted: BTreeSet<(String, String, String)> = ISSUER_KEYS.iter().map(|key| (format!("spec.values.{key}"), "65532".to_string(), "correction of PR #5077".to_string())).collect();
    assert_eq!(labels, wanted);
    let option = super::super::release::audit_options("issuer", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
    assert_eq!(option.id, "harden:corrected-ids");
    assert!(option.notes.contains(&"Sets webhook.containerSecurityContext.runAsGroup from 1000 to 65532, the id its evidence gives, as a correction of PR #5077".to_string()), "{:?}", option.notes);
    let (title, body) = super::super::text::preview("issuer", &option, &Default::default()).expect("the correction renders");
    assert_eq!(title, "Correct the run-as ids of issuer");
    assert!(body.starts_with("Issue:\n- PR #5077 set run-as ids for issuer that differ from the ids its evidence gives\n\nSolution:\n- Set `"), "{body}");
    assert!(body.ends_with("to `65532` as a correction of PR #5077"), "{body}");
    for key in ISSUER_KEYS {
        assert!(body.contains(&format!("`{key}`")), "{key}: {body}");
    }
    let mut written = files.clone();
    for change in &found.repairs {
        let content = yamledit::set(&written[&change.file], change.document.as_deref(), &change.key, &change.value).expect("the correction is written");
        written.insert(change.file.clone(), content);
    }
    assert_eq!(written[RELEASE_FILE].matches("runAsGroup: 65532").count(), 4, "{}", written[RELEASE_FILE]);
    assert!(!written[RELEASE_FILE].contains("1000"), "{}", written[RELEASE_FILE]);
}

#[tokio::test]
async fn a_rendered_run_as_user_corrects_the_own_group_of_tools_operator() {
    let defaults = json!({"operator": {
        "podSecurityContext": {"runAsNonRoot": true},
        "containerSecurityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": {"type": RUNTIME_DEFAULT}},
    }});
    let chart = charted(
        defaults,
        vec![Part {
            kind: "Deployment",
            name: "tools-operator",
            pod: "operator.podSecurityContext",
            containers: vec![("containers", "manager", "ghcr.io/example/tools/operator:v0.80.0", "operator.containerSecurityContext")],
        }],
    );
    let before = "    operator:\n      replicaCount: 1\n";
    let after = "    operator:\n      replicaCount: 1\n      containerSecurityContext:\n        runAsGroup: 65532\n        allowPrivilegeEscalation: false\n        capabilities:\n          drop:\n            - ALL\n        seccompProfile:\n          type: RuntimeDefault\n";
    let files = release_file("tools-operator", after);
    let release = flux::deployed(&files, None, live("tools-operator")).expect("the release resolves").release;
    let merged = Merged { number: 5076, merged_at: "2026-12-15T00:34:16+00:00".into(), files: vec![MergedFile { path: RELEASE_FILE.into(), before: Some(release_file("tools-operator", before)[RELEASE_FILE].clone()), after: Some(files[RELEASE_FILE].clone()) }] };
    let owned = super::super::provenance::owned(&release, &[merged]);
    assert_eq!(owned.len(), 4, "{owned:?}");
    let users = Users::of(&[("ghcr.io/example/tools/operator:v0.80.0", "65532")]);
    let found = corrected(&chart, &files, "tools-operator", &users, &owned).await;
    assert_eq!(found.corrections, vec![Correction::Id { pull: 5076, file: RELEASE_FILE.into(), key: "spec.values.operator.containerSecurityContext.runAsGroup".into(), from: "65532".into(), to: 1000 }]);
    assert_eq!(found.repairs.iter().map(|change| (change.key.as_str(), change.value.as_str())).collect::<Vec<_>>(), [("spec.values.operator.containerSecurityContext.runAsGroup", "1000")]);
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    assert!(users.asked().is_empty(), "{:?}", users.asked());
}

#[tokio::test]
async fn ids_the_owner_set_or_changed_stay() {
    let files = release_file("issuer", ISSUER_VALUES);
    let users = issuer_users("65532");
    let found = corrected(&issuer(), &files, "issuer", &users, &[]).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert!(users.asked().is_empty(), "{:?}", users.asked());
    let changed = owned_by(5077, &ISSUER_KEYS, json!(2000));
    let found = corrected(&issuer(), &files, "issuer", &users, &changed).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    let elsewhere = owned_by(5077, &["webhook.replicaCount", "webhook.securityContext.runAsGroup"], json!(1000));
    let found = corrected(&issuer(), &files, "issuer", &users, &elsewhere).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert!(found.notes.is_empty(), "{:?}", found.notes);
    let right = owned_by(5077, &ISSUER_KEYS, json!(65532));
    let files = release_file("issuer", &ISSUER_VALUES.replace("1000", "65532"));
    let found = corrected(&issuer(), &files, "issuer", &users, &right).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert!(found.notes.is_empty(), "{:?}", found.notes);
}

fn flows() -> Fake {
    let hardened = |read_only: bool| json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": read_only, "runAsNonRoot": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
    let defaults = json!({"app": {"securityContext": hardened(false)}, "proxy": {"securityContext": hardened(true)}, "init": {"securityContext": hardened(false)}, "tmp": {"enabled": false}});
    let template = |values: &Value| -> Result<Vec<Value>> {
        let container = |name: &str, mounts: Value| json!({"name": name, "image": "example:1", "securityContext": values[name]["securityContext"], "resources": resources(), "volumeMounts": mounts});
        let open = values["tmp"]["enabled"] == true;
        let mounts = if open { json!([{"name": "data", "mountPath": "/data"}, {"name": "scratch", "mountPath": "/tmp"}]) } else { json!([{"name": "data", "mountPath": "/data"}]) };
        let volumes = if open { json!([{"name": "data", "emptyDir": {}}, {"name": "scratch", "emptyDir": {}}]) } else { json!([{"name": "data", "emptyDir": {}}, {"name": "tmp", "configMap": {"name": "templates"}}]) };
        let pod = json!({"automountServiceAccountToken": false, "volumes": volumes, "initContainers": [container("init", mounts.clone())], "containers": [container("app", mounts), container("proxy", json!([]))]});
        Ok(vec![workload("Deployment", "flows", pod)])
    };
    Fake { defaults, template: Box::new(template) }
}

const FLOWS_VALUES: &str = "    app:\n      securityContext:\n        readOnlyRootFilesystem: true\n    init:\n      securityContext:\n        readOnlyRootFilesystem: true\n";
const FLOWS_KEYS: [&str; 2] = ["app.securityContext.readOnlyRootFilesystem", "init.securityContext.readOnlyRootFilesystem"];

async fn furnished(files: &Files, patching: Patching, owned: &[Owned]) -> Audit {
    set_up(&flows(), files, "flows", Setup { evidence: &RuntimeEvidence::new(), provable: Some(BTreeSet::new()), patching, seccomp_default: false, images: &Users::default(), owned }).await
}

#[tokio::test]
async fn a_root_an_own_pull_request_made_read_only_gets_a_place_for_temporary_files() {
    let files = release_file("flows", FLOWS_VALUES);
    let patches = || Patching::Allowed(Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/flows".into()), root: "spec.postRenderers[+]".into() });
    let found = furnished(&files, patches(), &owned_by(5101, &FLOWS_KEYS, json!(true))).await;
    assert_eq!(found.corrections, [Correction::Temporary { pull: 5101, workload: "Deployment/flows".into(), containers: vec!["init".into(), "app".into()] }], "{:?} {:?}", found.notes, found.concerns);
    assert!(found.fixed.is_empty() && found.concerns.is_empty(), "{:?} {:?}", found.fixed, found.concerns);
    let [change] = found.repairs.as_slice() else { panic!("{:?}", found.repairs) };
    assert_eq!((change.key.as_str(), change.reason.as_str()), ("spec.postRenderers[+]", "writable temporary directory after PR #5101"));
    let written = yamledit::set(&files[RELEASE_FILE], change.document.as_deref(), &change.key, &change.value).expect("the correction is written");
    let pod = patched_pod(&written, "/spec/template/spec");
    let mount = |name: &str| json!([{"name": name, "mountPath": "/tmp"}]);
    assert_eq!(pod["volumes"], json!([{"name": "app-tmp", "emptyDir": {}}, {"name": "init-tmp", "emptyDir": {}}]));
    assert_eq!((&pod["initContainers"], &pod["containers"]), (&json!([{"name": "init", "volumeMounts": mount("init-tmp")}]), &json!([{"name": "app", "volumeMounts": mount("app-tmp")}])));
    let option = super::super::release::audit_options("flows", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
    assert_eq!(option.id, "harden:writable-tmp");
    assert_eq!(option.notes, ["Mounts an empty volume on /tmp for init, app in Deployment/flows, because PR #5101 made the root filesystem read-only"]);
    let (title, body) = super::super::text::preview("flows", &option, &Default::default()).expect("the correction renders");
    assert_eq!(title, "Mount a writable temporary directory in flows");
    assert_eq!(body, "Issue:\n- PR #5101 made the root filesystem of flows read-only and left no place for temporary files\n\nSolution:\n- Mount an empty volume on `/tmp` as a correction of PR #5101");
    assert_eq!(crate::tools::sanitize::public_text(&format!("{title} {body}"), &Default::default()), Vec::<String>::new());

    let found = furnished(&files, patches(), &[owned_by(5101, &FLOWS_KEYS[..1], json!(true)), owned_by(5140, &FLOWS_KEYS[1..], json!(true))].concat()).await;
    let one = |pull: u64, container: &str| Correction::Temporary { pull, workload: "Deployment/flows".into(), containers: vec![container.into()] };
    assert_eq!(found.corrections, [one(5101, "app"), one(5140, "init")]);
    assert_eq!(found.repairs.len(), 2, "{:?}", found.repairs);
    let option = super::super::release::audit_options("flows", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
    let (_, body) = super::super::text::preview("flows", &option, &Default::default()).expect("the correction renders");
    assert!(body.ends_with("- Mount an empty volume on `/tmp` as a correction of PR #5101 and PR #5140"), "{body}");
}

#[tokio::test]
async fn a_correction_comes_apart_from_the_other_settings() {
    let mut chart = flows();
    chart.defaults["proxy"]["securityContext"] = json!({"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "runAsUser": 1000, "runAsGroup": 1000, "seccompProfile": {"type": RUNTIME_DEFAULT}});
    let runtime = evidence(vec![("Deployment/flows", "proxy", profile())]);
    let patching = Patching::Allowed(Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/flows".into()), root: "spec.postRenderers[+]".into() });
    let owned = owned_by(5101, &FLOWS_KEYS, json!(true));
    let setup = Setup { evidence: &runtime, provable: Some(BTreeSet::new()), patching, seccomp_default: false, images: &Users::default(), owned: &owned };
    let found = set_up(&chart, &release_file("flows", FLOWS_VALUES), "flows", setup).await;
    let options = super::super::release::audit_options("flows", &found);
    let offered: Vec<(&str, &[u64], bool)> = options.iter().map(|option| (option.id.as_str(), option.corrects.as_slice(), option.requires_analyst)).collect();
    assert_eq!(offered, [("harden:writable-tmp", &[5101][..], false), ("harden:drop-capabilities", &[][..], false), ("harden-review:drop-capabilities+root-group", &[][..], true)]);
    assert!(options.is_sorted_by_key(|option| option.rank));
    for option in &options {
        assert!(!option.changes.is_empty() && option.changes.iter().all(|change| change.value.contains("emptyDir") != option.corrects.is_empty()), "{option:?}");
    }
}

fn patched_pod(text: &str, at: &str) -> Value {
    let renderer: Value = serde_saphyr::from_str(&yamledit::get(text, None, "spec.postRenderers[0]").expect("the renderer is there")).unwrap();
    let patch: Value = serde_json::from_str(renderer.pointer("/kustomize/patches/0/patch").and_then(Value::as_str).unwrap()).unwrap();
    patch.pointer(at).cloned().expect("the patch reaches the pod")
}

fn library(api_version: &'static str) -> Fake {
    let template = move |values: &Value| -> Result<Vec<Value>> {
        let mut documents = Vec::new();
        for (controller, body) in values["controllers"].as_object().into_iter().flatten() {
            let lists = ["initContainers", "containers"].map(|list| (list, body[list].as_object().into_iter().flatten().map(|(name, _)| name.clone()).collect::<Vec<_>>()));
            let mut mounts: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            let mut volumes = Vec::new();
            for (volume, item) in values["persistence"].as_object().into_iter().flatten() {
                let before = mounts.values().map(Vec::len).sum::<usize>();
                for name in lists.iter().flat_map(|(_, names)| names) {
                    let own = [&item["globalMounts"], &item["advancedMounts"][controller][name]].into_iter().filter_map(Value::as_array).flatten();
                    mounts.entry(name.clone()).or_default().extend(own.map(|mount| json!({"name": volume, "mountPath": mount["path"]})));
                }
                if mounts.values().map(Vec::len).sum::<usize>() > before {
                    volumes.push(if item["type"] == "emptyDir" { json!({"name": volume, "emptyDir": {}}) } else { json!({"name": volume, "persistentVolumeClaim": {"claimName": volume}}) });
                }
            }
            let mut pod = json!({"volumes": volumes});
            for (list, names) in &lists {
                pod[*list] = names.iter().map(|name| json!({"name": name, "image": "example:1", "volumeMounts": mounts.get(name)})).collect();
            }
            let mut document = workload("Deployment", controller, pod);
            document["apiVersion"] = json!(api_version);
            documents.push(document);
        }
        Ok(documents)
    };
    Fake { defaults: json!({}), template: Box::new(template) }
}

fn listing(volumes: Value) -> Fake {
    let defaults = json!({"server": {"extraVolumeMounts": [], "volumeMounts": null}, "extraVolumes": volumes, "volumes": {"size": "1Gi"}});
    let template = |values: &Value| -> Result<Vec<Value>> {
        let volumes: Vec<&Value> = values["extraVolumes"].as_array().into_iter().flatten().collect();
        Ok(vec![workload("StatefulSet", "store", json!({"volumes": volumes, "containers": [{"name": "server", "image": "example:1", "volumeMounts": values["server"]["extraVolumeMounts"]}]}))])
    };
    Fake { defaults, template: Box::new(template) }
}

async fn emptied(chart: &Fake, files: &Files, patching: Patching, workload: &str, directories: &[(&str, &str)]) -> Result<(String, Vec<ValueChange>), String> {
    let mut deployed = flux::deployed(files, None, live("shop")).expect("the release resolves");
    deployed.patching = patching;
    let directories = directories.iter().map(|(container, path)| WritableDirectory { container: container.to_string(), path: path.to_string() }).collect();
    let changes = empty_volumes(chart, files, &deployed, workload, &directories, &mut BTreeSet::new(), "a reason").await.unwrap()?;
    let written = changes.iter().fold(files[RELEASE_FILE].clone(), |text, change| yamledit::set(&text, change.document.as_deref(), &change.key, &change.value).expect("the change is written"));
    Ok((written.split_once("  values:\n").expect("the values stay").1.to_string(), changes))
}

fn shop_patches() -> Patching {
    Patching::Allowed(Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/shop".into()), root: "spec.postRenderers[+]".into() })
}

#[tokio::test]
async fn an_empty_volume_goes_through_the_values_of_the_chart() {
    let one = "    controllers:\n      web:\n        containers:\n          app:\n            image: example\n";
    let more = format!("{one}          sidecar:\n            image: example\n        initContainers:\n          setup:\n            image: example\n");
    let two = format!("{one}      jobs:\n        containers:\n          app:\n            image: example\n    persistence:\n      tmp:\n        type: emptyDir\n        advancedMounts:\n          jobs:\n            app:\n              - path: /tmp\n");
    let empty = |name: &str, mounts: &str| format!("      {name}:\n        type: emptyDir\n{mounts}");
    let global = |path: &str| format!("        globalMounts:\n          - path: {path}\n");
    let precise = |controller: &str, container: &str, path: &str| format!("        advancedMounts:\n          {controller}:\n            {container}:\n              - path: {path}\n");
    let cases = [
        (one.to_string(), vec![("app", "/tmp")], format!("{one}    persistence:\n{}", empty("tmp", &global("/tmp")))),
        (one.to_string(), vec![("app", "/tmp"), ("app", "/app/config")], format!("{one}    persistence:\n{}{}", empty("app-config", &global("/app/config")), empty("tmp", &global("/tmp")))),
        (more.clone(), vec![("sidecar", "/tmp"), ("setup", "/tmp")], format!("{more}    persistence:\n{}{}", empty("tmp", &precise("web", "setup", "/tmp")), empty("sidecar-tmp", &precise("web", "sidecar", "/tmp")))),
        (two.clone(), vec![("app", "/tmp")], format!("{two}{}", empty("app-tmp", &precise("web", "app", "/tmp")))),
    ];
    for (values, directories, expected) in cases {
        for patching in [shop_patches(), Patching::Refused("patches are off".into())] {
            let (written, changes) = emptied(&library("apps/v1"), &release_file("shop", &values), patching, "Deployment/web", &directories).await.unwrap();
            assert_eq!(written, expected);
            assert!(changes.iter().all(|change| change.key.starts_with("spec.values.persistence.") && change.reason == "a reason"), "{changes:?}");
        }
    }
    let named = "    server:\n      image: example\n";
    let (written, _) = emptied(&listing(json!([])), &release_file("shop", named), shop_patches(), "StatefulSet/store", &[("server", "/tmp")]).await.unwrap();
    let merged: Value = serde_saphyr::from_str(&written).unwrap();
    assert_eq!(merged, json!({"server": {"image": "example", "extraVolumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}, "extraVolumes": [{"name": "tmp", "emptyDir": {}}]}), "{written}");
}

#[tokio::test]
async fn an_empty_volume_the_values_cannot_give_becomes_a_patch() {
    let values = "    server:\n      image: example\n";
    let files = release_file("shop", values);
    let chart = listing(json!([{"name": "data", "configMap": {"name": "data"}}]));
    let directories = [("server", "/tmp"), ("server", "/var/Lib_x")];
    let (written, changes) = emptied(&chart, &files, shop_patches(), "StatefulSet/store", &directories).await.unwrap();
    assert_eq!(changes.iter().map(|change| change.key.as_str()).collect::<Vec<_>>(), ["spec.postRenderers[+]"]);
    assert!(written.starts_with(values), "{written}");
    let whole = yamledit::set(&files[RELEASE_FILE], None, &changes[0].key, &changes[0].value).unwrap();
    let mounts = json!([{"name": "tmp", "mountPath": "/tmp"}, {"name": "var-lib-x", "mountPath": "/var/Lib_x"}]);
    assert_eq!(patched_pod(&whole, "/spec/template/spec"), json!({"containers": [{"name": "server", "volumeMounts": mounts}], "volumes": [{"name": "tmp", "emptyDir": {}}, {"name": "var-lib-x", "emptyDir": {}}]}));

    let refused = |reason: &str| Err::<(String, Vec<ValueChange>), String>(reason.into());
    assert_eq!(emptied(&chart, &files, Patching::Refused("patches are off".into()), "StatefulSet/store", &directories).await, refused("patches are off"));
    assert_eq!(emptied(&chart, &files, shop_patches(), "Deployment/other", &directories).await, refused("the chart renders no Deployment/other"));
    let plain = release_file("shop", "    controllers:\n      web:\n        containers:\n          app: {}\n");
    let custom = |chart: Fake, container: &'static str| async move { emptied(&chart, &plain, shop_patches(), "Deployment/web", &[(container, "/tmp")]).await };
    assert_eq!(custom(library("example.com/v1"), "unknown").await, refused("a patch would replace all containers of the custom resource Deployment/web"));
}

#[test]
fn volumes_get_names_that_are_free_and_reach_containers_that_start_first() {
    let pod = json!({
        "volumes": [{"name": "tmp", "emptyDir": {}}, {"name": "app-tmp", "emptyDir": {}}],
        "containers": [{"name": "app", "image": "example/app:1"}],
        "initContainers": [{"name": "setup", "image": "example/app:1"}]
    });
    let directories = [("app", "/tmp"), ("setup", "/tmp"), ("setup", "/var/Lib_x")].map(|(container, path)| WritableDirectory { container: container.into(), path: path.into() }).into();
    let found = mounts(&trial::pod_spec(&pod).unwrap(), &directories, &["var-lib-x".to_string()].into()).unwrap();
    let named: Vec<(&str, &str, &str, &str)> = found.iter().map(|mount| (mount.list, mount.container.as_str(), mount.path.as_str(), mount.volume.as_str())).collect();
    assert_eq!(named, [("containers", "app", "/tmp", "app-tmp-2"), ("initContainers", "setup", "/tmp", "setup-tmp"), ("initContainers", "setup", "/var/Lib_x", "setup-var-lib-x")]);
}

#[tokio::test]
async fn a_read_only_root_of_the_owner_or_with_a_writable_tmp_stays_as_it_is() {
    let patches = || Patching::Allowed(Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/flows".into()), root: "spec.postRenderers[+]".into() });
    let files = release_file("flows", FLOWS_VALUES);
    let open = release_file("flows", &format!("{FLOWS_VALUES}    tmp:\n      enabled: true\n"));
    let released = release_file("flows", &FLOWS_VALUES.replace("true", "false"));
    let own = owned_by(5101, &FLOWS_KEYS, json!(true));
    for (files, owned) in [(&files, &[][..]), (&files, &owned_by(5101, &["proxy.securityContext.readOnlyRootFilesystem", "app.securityContext.runAsNonRoot"], json!(true))), (&open, &own), (&released, &own)] {
        let found = furnished(files, patches(), owned).await;
        assert!(found.corrections.is_empty() && found.notes.iter().all(|note| !note.contains("/tmp")), "{:?} {:?}", found.corrections, found.notes);
        assert!(found.repairs.is_empty() && found.changes.iter().all(|change| !change.value.contains("emptyDir")), "{:?}", found.changes);
    }
    let found = furnished(&files, Patching::Refused("patches are off".into()), &own).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert!(found.notes.contains(&"Deployment/flows keeps the read-only root filesystem without a writable /tmp, which PR #5101 set, because patches are off".to_string()), "{:?}", found.notes);
}

#[tokio::test]
async fn no_evidence_means_no_correction() {
    let files = release_file("issuer", ISSUER_VALUES);
    let owned = owned_by(5077, &ISSUER_KEYS, json!(1000));
    let found = corrected(&issuer(), &files, "issuer", &issuer_users("nonroot"), &owned).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert!(
        found.notes.contains(&"webhook.containerSecurityContext.runAsGroup keeps 1000, which PR #5077 set, because the evidence gives no id for issuer-webhook in Deployment/issuer-webhook: its image sets USER nonroot, which is not a numeric user and group".to_string()),
        "{:?}",
        found.notes
    );
    let found = corrected(&issuer(), &files, "issuer", &Users::default(), &owned).await;
    assert!(found.corrections.is_empty() && found.changes.is_empty(), "{:?}", found.changes);
    assert_eq!(found.notes.len(), 4, "{:?}", found.notes);
    assert!(found.notes.iter().all(|note| note.contains("its image config could not be read")), "{:?}", found.notes);
}

#[test]
fn ids_follow_the_rendered_spec_then_the_image_user() {
    let spec = |user: Option<i64>, group: Option<i64>| spec_ids(&Posture { run_as_user: user, run_as_group: group, ..Posture::default() });
    assert_eq!(spec(Some(1000), None), Some(Ids::Group(1000)));
    assert_eq!(spec(Some(1000), Some(2000)), Some(Ids::Nothing("it already sets runAsGroup 2000".into())));
    assert_eq!(spec(None, Some(0)), Some(Ids::Nothing("it already sets runAsGroup 0".into())));
    assert_eq!(spec(Some(0), None), Some(Ids::Nothing("it runs as user 0".into())));
    assert_eq!(spec(Some(4_294_967_294), None), Some(Ids::Nothing("it runs as user 4294967294".into())));
    assert_eq!(spec(None, None), None);
    assert_eq!(image_ids("65532"), Ids::User(65532));
    assert_eq!(image_ids(" 1000:0 "), Ids::User(1000));
    assert_eq!(image_ids("65532:65532"), Ids::Nothing("its image sets USER 65532:65532, which already names a non-zero group".into()));
    assert_eq!(image_ids("0"), Ids::Nothing("its image sets USER 0, which is not a non-root user id".into()));
    assert_eq!(image_ids("0:1000"), Ids::Nothing("its image sets USER 0:1000, which is not a non-root user id".into()));
    assert_eq!(image_ids("4294967295"), Ids::Nothing("its image sets USER 4294967295, which is not a non-root user id".into()));
    assert_eq!(image_ids(""), Ids::Nothing("its image sets no USER, so it runs as root".into()));
    assert_eq!(image_ids("nonroot"), Ids::Nothing("its image sets USER nonroot, which is not a numeric user and group".into()));
    assert_eq!(image_ids("1000:app"), Ids::Nothing("its image sets USER 1000:app, which is not a numeric user and group".into()));
    assert_eq!(image_ids("app user; run as root"), Ids::Nothing("its image sets a USER, which is not a numeric user and group".into()));
    let slot = |workload: &str, container: &str| (workload.to_string(), Some(container.to_string()));
    let ids: BTreeMap<Slot, Ids> = [
        (slot("Deployment/a", "app"), Ids::User(65532)),
        (slot("Deployment/a", "init"), Ids::Group(65532)),
        (slot("Deployment/b", "app"), Ids::Group(1000)),
        (slot("Deployment/c", "app"), Ids::Nothing("its image sets no USER, so it runs as root".into())),
    ]
    .into();
    let slots = |names: &[(&str, &str)]| names.iter().map(|(workload, container)| slot(workload, container)).collect::<BTreeSet<Slot>>();
    assert_eq!(common_id(&ids, &slots(&[("Deployment/a", "app"), ("Deployment/a", "init")])), Some(65532));
    assert_eq!(common_id(&ids, &slots(&[("Deployment/a", "app"), ("Deployment/b", "app")])), None);
    assert_eq!(common_id(&ids, &slots(&[("Deployment/c", "app")])), None);
    assert_eq!(common_id(&ids, &slots(&[("Deployment/d", "app")])), None);
    assert_eq!(common_id(&ids, &BTreeSet::new()), None);
}

#[test]
fn privilege_escalation_stays_for_a_program_that_gains_privileges() {
    let refused = |program: &str| {
        let found = ContainerEvidence { execs: ["/bin/sh".to_string(), program.to_string()].into(), ..profile() };
        verdict(Check::PrivilegeEscalation, "app", &Posture::default(), Some(&found), Look::Writes).err().map(|refusal| (refusal.waiting, refusal.reason))
    };
    assert_eq!(refused("/usr/bin/sudo"), Some((false, "app runs sudo, which needs to gain privileges".to_string())));
    assert_eq!(refused("/usr/bin/sum"), None);
}

#[test]
fn the_token_goes_only_without_any_sign_of_api_use() {
    let pod = json!({"containers": [{"name": "app"}, {"name": "sidecar"}]});
    let workload = Workload::from_document(&json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web"}, "spec": {"template": {"spec": pod}}})).unwrap();
    let cases = [
        (Some(profile()), None),
        (None, Some((true, "no runtime profile of sidecar in Deployment/web exists yet"))),
        (Some(ContainerEvidence { complete: false, ..profile() }), Some((true, "the runtime profile of sidecar in Deployment/web is not complete yet"))),
        (Some(ContainerEvidence { token: true, ..profile() }), Some((false, "sidecar in Deployment/web reads its service account token"))),
        (Some(ContainerEvidence { calls_api: Some(true), ..profile() }), Some((false, "sidecar in Deployment/web talks to the Kubernetes API"))),
        (Some(ContainerEvidence { calls_api: None, ..profile() }), Some((false, "the Kubernetes API addresses could not be read"))),
        (Some(ContainerEvidence { files: false, ..profile() }), Some((true, "the runtime profile of sidecar in Deployment/web lists no files"))),
        (Some(ContainerEvidence { files: false, calls_api: Some(true), ..profile() }), Some((false, "sidecar in Deployment/web talks to the Kubernetes API"))),
    ];
    let app = profile();
    for (sidecar, expected) in cases {
        let refused = token_verdict(&workload, &[("app".to_string(), Some(&app)), ("sidecar".to_string(), sidecar.as_ref())]).err();
        assert_eq!(refused.as_ref().map(|refusal| (refusal.waiting, refusal.reason.as_str())), expected);
    }
}

#[test]
fn a_profile_without_files_proves_nothing_about_writes() {
    let refused = |found: ContainerEvidence| verdict(Check::ReadOnlyRoot, "app", &Posture::default(), Some(&found), Look::Writes).err().map(|refusal| (refusal.waiting, refusal.reason));
    assert_eq!(refused(profile()), None);
    assert_eq!(refused(ContainerEvidence { writes: ["/tmp/upload".to_string()].into(), ..profile() }), None);
    assert_eq!(refused(ContainerEvidence { files: false, ..profile() }), Some((true, "the runtime profile of app lists no files".to_string())));
    assert_eq!(refused(ContainerEvidence { writes: ["/app/cache/state".to_string()].into(), ..profile() }), Some((false, "app writes to /app/cache/state, which is not on a volume".to_string())));
}

#[test]
fn a_page_a_trial_can_open_needs_no_profile_of_the_writes() {
    let writing = ContainerEvidence { writes: ["/app/cache/state".to_string()].into(), ..profile() };
    for evidence in [None, Some(ContainerEvidence::default()), Some(ContainerEvidence { files: false, ..profile() }), Some(writing)] {
        let refused = |posture: &Posture| verdict(Check::ReadOnlyRoot, "app", posture, evidence.as_ref(), Look::Page).err().map(|refusal| refusal.reason);
        assert_eq!(refused(&Posture::default()), None, "{evidence:?}");
        assert_eq!(refused(&Posture { read_only_root: Some(false), ..Posture::default() }).as_deref(), Some("app sets readOnlyRootFilesystem to false"));
        assert!(verdict(Check::Capabilities, "app", &Posture::default(), None, Look::Page).is_err());
    }
}

#[test]
fn no_profile_is_enough_for_a_read_only_root_when_no_trial_looks_into_the_app() {
    let refused = |evidence: Option<&ContainerEvidence>| verdict(Check::ReadOnlyRoot, "app", &Posture::default(), evidence, Look::Off).err().map(|refusal| (refusal.waiting, refusal.reason));
    for evidence in [None, Some(&profile())] {
        assert_eq!(refused(evidence), Some((false, "only a trial that looks into app shows what a read-only root breaks".to_string())));
    }
}

#[tokio::test]
async fn a_read_only_root_is_offered_without_a_profile_only_for_containers_with_a_page() {
    let files = release_file("single", "    replicas: 1\n");
    for (container, offered) in [("app", true), ("sidecar", false)] {
        let setup = Setup {
            evidence: &RuntimeEvidence::new(),
            provable: Some([("Deployment/single".to_string(), Some(container.to_string()))].into()),
            patching: Patching::Refused("patches are off".into()),
            seccomp_default: false,
            images: &Users::default(),
            owned: &[],
        };
        let found = set_up(&single(json!({})), &files, "single", setup).await;
        assert_eq!(found.checks().contains(&Check::ReadOnlyRoot), offered, "{:?}", found.concerns);
        assert_eq!(changes(&found).contains(&("spec.values.securityContext.readOnlyRootFilesystem".into(), "true".into())), offered, "{:?}", found.changes);
    }
}

#[tokio::test]
async fn an_analyst_is_never_asked_about_a_read_only_root() {
    let writing = ContainerEvidence { writes: ["/app/cache/state".to_string()].into(), ..profile() };
    let files = release_file("single", "    replicas: 1\n");
    for app in [writing, ContainerEvidence { files: false, ..profile() }] {
        let found = run(&single(json!({})), &files, "single", &evidence(vec![("Deployment/single", "app", app)]), Patching::Refused("patches are off".into())).await;
        assert!(found.gaps.iter().any(|item| item.gap.check == Check::ReadOnlyRoot) && !found.checks().contains(&Check::ReadOnlyRoot), "{:?}", found.gaps);
        let options = super::super::release::audit_options("single", &found);
        assert!(!options.is_empty() && options.iter().all(|option| !option.id.contains("read-only-root")), "{options:?}");
    }
}

#[tokio::test]
async fn component_and_top_level_layouts_prefer_pod_keys() {
    let backend = ContainerEvidence { calls_api: Some(true), ..profile() };
    let runtime = evidence(vec![("Deployment/logstore-read", "logstore", profile()), ("StatefulSet/logstore-backend", "logstore", backend), ("Deployment/logstore-gateway", "nginx", profile())]);
    let found = run(&logstore(), &release_file("logstore", "    deploymentMode: SimpleScalable\n"), "logstore", &runtime, Patching::Refused("patches are off".into())).await;
    let expected: BTreeSet<(String, String)> = ["spec.values.logstore.podSecurityContext.seccompProfile.type", "spec.values.gateway.podSecurityContext.seccompProfile.type"]
        .into_iter()
        .map(|key| (key.to_string(), RUNTIME_DEFAULT.to_string()))
        .collect();
    assert_eq!(changes(&found), expected);
    let keys = allowed(&found);
    for (key, scope) in [
        ("spec.values.logstore.containerSecurityContext", KeyScope::ContainerSecurityContext),
        ("spec.values.gateway.containerSecurityContext", KeyScope::ContainerSecurityContext),
        ("spec.values.logstore.podSecurityContext", KeyScope::PodSecurityContext),
        ("spec.values.gateway.podSecurityContext", KeyScope::PodSecurityContext),
        ("spec.values.serviceAccount.automountServiceAccountToken", KeyScope::PodField),
    ] {
        assert!(keys.contains(&(key.to_string(), scope)), "{key}: {keys:?}");
    }
    assert!(found.concerns.iter().any(|concern| concern.contains("logstore in StatefulSet/logstore-backend talks to the Kubernetes API")), "{:?}", found.concerns);
    assert!(
        found.concerns.iter().any(|concern| concern.contains("no values key of the chart sets automountServiceAccountToken for Deployment/logstore-read and patches are off")),
        "{:?}",
        found.concerns
    );
    let option = analyst("logstore", &found);
    for key in ["spec.values.logstore.containerSecurityContext.seccompProfile.type", "spec.values.gateway.containerSecurityContext.seccompProfile.type"] {
        keys::check_change(&proposed(key, RUNTIME_DEFAULT), &option).unwrap_or_else(|error| panic!("{key}: {error:#}"));
    }

    let runtime = evidence(vec![("DaemonSet/collector", "collector", ContainerEvidence { calls_api: Some(true), ..profile() })]);
    let found = run(&collector(), &release_file("collector", "    config:\n      clients: []\n"), "collector", &runtime, Patching::Refused("patches are off".into())).await;
    let expected: BTreeSet<(String, String)> = [("spec.values.podSecurityContext.seccompProfile.type".to_string(), RUNTIME_DEFAULT.to_string())].into();
    assert_eq!(changes(&found), expected);
    let keys = allowed(&found);
    assert!(keys.contains(&("spec.values.podSecurityContext".to_string(), KeyScope::PodSecurityContext)), "{keys:?}");
    assert!(keys.contains(&("spec.values.containerSecurityContext".to_string(), KeyScope::ContainerSecurityContext)), "{keys:?}");
    assert!(found.concerns.iter().any(|concern| concern.contains("collector in DaemonSet/collector runs as user 0")), "{:?}", found.concerns);
    let option = analyst("collector", &found);
    keys::check_change(&proposed("spec.values.containerSecurityContext.seccompProfile.type", RUNTIME_DEFAULT), &option).expect("the top-level container context");
    let error = keys::check_change(&proposed("spec.values.podSecurityContext.runAsUser", "0"), &option).unwrap_err();
    assert!(error.to_string().contains("accepts only"), "{error}");
}

#[tokio::test]
async fn anchored_values_get_local_overrides_and_pod_keys_come_first() {
    let values = "    defaultPodOptions:\n      securityContext:\n        runAsUser: 568\n        runAsGroup: 568\n    controllers:\n      janitor: &controller\n        containers:\n          app:\n            image:\n              repository: ghcr.io/example/janitor\n              tag: v1\n            securityContext:\n              allowPrivilegeEscalation: false\n      orphaned:\n        <<: *controller\n";
    let runtime = evidence(vec![("Deployment/janitor-janitor", "app", profile()), ("Deployment/janitor-orphaned", "app", profile())]);
    let files = release_file("janitor", values);
    let found = run(&common_chart(), &files, "janitor", &runtime, Patching::Refused("patches are off".into())).await;
    assert_eq!(found.workloads, vec!["Deployment/janitor-janitor".to_string(), "Deployment/janitor-orphaned".to_string()]);
    let changed = changes(&found);
    assert!(changed.contains(&("spec.values.defaultPodOptions.securityContext.seccompProfile.type".into(), RUNTIME_DEFAULT.into())), "{changed:?}");
    assert!(changed.contains(&("spec.values.defaultPodOptions.securityContext.runAsNonRoot".into(), "true".into())), "{changed:?}");
    assert!(!changed.iter().any(|(key, _)| key.starts_with("spec.values.controllers") && (key.contains("seccompProfile") || key.contains("runAsNonRoot"))), "{changed:?}");
    for workload in ["Deployment/janitor-janitor", "Deployment/janitor-orphaned"] {
        for check in [Check::Seccomp, Check::RunAsNonRoot, Check::Capabilities, Check::ReadOnlyRoot] {
            let fixed = Fixed { workload: workload.into(), container: Some("app".into()), check };
            assert!(found.fixed.contains(&fixed), "{workload} {check:?}: {:?} {:?}", found.fixed, found.concerns);
        }
    }
    let mut content = files[RELEASE_FILE].clone();
    for change in &found.changes {
        content = yamledit::set(&content, None, &change.key, &change.value).expect("every change is written");
    }
    assert!(content.contains("<<: *controller"), "{content}");
    assert!(allowed(&found).contains(&("spec.values.defaultPodOptions.securityContext".into(), KeyScope::PodSecurityContext)), "{:?}", found.allowed);
}

#[tokio::test]
async fn non_root_containers_without_escalation_need_no_capabilities() {
    let search = json!({"runAsUser": 977, "runAsGroup": 977, "runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": RUNTIME_DEFAULT}, "capabilities": {"drop": ["ALL"], "add": ["CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID"]}});
    let used = ContainerEvidence { capabilities: ["CHOWN", "SETGID", "SETUID"].into_iter().map(String::from).collect(), ..profile() };
    let runtime = evidence(vec![("Deployment/single", "app", used.clone())]);
    let found = run(&single(search), &release_file("search", "    replicas: 1\n"), "search", &runtime, Patching::Refused("patches are off".into())).await;
    let expected: BTreeSet<(String, String)> = [("spec.values.securityContext.capabilities.add".to_string(), "[]".to_string())].into();
    assert_eq!(changes(&found), expected, "{:?}", found.concerns);
    assert!(found.fixed.contains(&Fixed { workload: "Deployment/single".into(), container: Some("app".into()), check: Check::AddedCapabilities }));

    let valkey = json!({"runAsUser": 1000, "runAsGroup": 1000, "runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "seccompProfile": {"type": RUNTIME_DEFAULT}});
    let runtime = evidence(vec![("Deployment/single", "app", used)]);
    let found = run(&single(valkey), &release_file("ledger", "    replicas: 1\n"), "ledger", &runtime, Patching::Refused("patches are off".into())).await;
    let expected: BTreeSet<(String, String)> = [("spec.values.securityContext.capabilities.drop".to_string(), "[ALL]".to_string())].into();
    assert_eq!(changes(&found), expected, "{:?}", found.concerns);

    let root = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"], "add": ["CHOWN"]}});
    let runtime = evidence(vec![("Deployment/single", "app", profile())]);
    let found = run(&single(root), &release_file("root", "    replicas: 1\n"), "root", &runtime, Patching::Refused("patches are off".into())).await;
    assert!(!found.changes.iter().any(|change| change.key.ends_with("capabilities.add")), "{:?}", found.changes);
    assert!(found.concerns.iter().any(|concern| concern.contains("adds CHOWN and may gain them")), "{:?}", found.concerns);
}

#[tokio::test]
async fn node_seccomp_default_leaves_seccomp_alone() {
    let runtime = evidence(vec![
        ("Deployment/logstore-read", "logstore", profile()),
        ("StatefulSet/logstore-backend", "logstore", ContainerEvidence { calls_api: Some(true), ..profile() }),
        ("Deployment/logstore-gateway", "nginx", profile()),
    ]);
    let files = release_file("logstore", "    deploymentMode: SimpleScalable\n");
    let found = audited(&logstore(), &files, "logstore", &runtime, Patching::Refused("patches are off".into()), true).await;
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    assert!(!found.gaps.iter().any(|item| item.gap.check == Check::Seccomp), "{:?}", found.gaps);
    assert!(super::super::release::audit_options("logstore", &found).iter().all(|option| option.requires_analyst));
}

#[tokio::test]
async fn settings_without_a_values_key_become_one_post_renderer_patch() {
    let app = ContainerEvidence { capabilities: ["NET_BIND_SERVICE".to_string()].into(), writes: ["/tmp/cache/data".to_string()].into(), ..profile() };
    let runtime = evidence(vec![("Deployment/plain", "app", app)]);
    let files = release_file("plain", "    image:\n      tag: '2'\n");
    let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/plain".into()), root: "spec.postRenderers[+]".into() };
    let found = run(&plain(false), &files, "plain", &runtime, Patching::Allowed(renderers)).await;
    assert!(!found.changes.is_empty() && found.changes.len() <= 2, "{:?} {:?}", found.changes, found.concerns);
    let mut settings = Vec::new();
    for change in &found.changes {
        assert_eq!((change.file.as_str(), change.key.as_str()), (RELEASE_FILE, "spec.postRenderers[+]"));
        assert!(change.value.chars().count() <= PATCH_LIMIT, "{}", change.value);
        let (kind, name, described) = describe_patch(&change.value).expect("the patch is described");
        assert_eq!((kind.as_str(), name.as_str()), ("Deployment", "plain"));
        settings.extend(described);
    }
    let change = &found.changes[0];
    for setting in [
        "automountServiceAccountToken to false",
        "seccompProfile.type to RuntimeDefault for app",
        "allowPrivilegeEscalation to false for app",
        "readOnlyRootFilesystem to true for app",
        "capabilities.drop to [ALL] for app",
        "capabilities.add to [NET_BIND_SERVICE] for app",
    ] {
        assert!(settings.contains(&setting.to_string()), "{setting}: {settings:?}");
    }
    assert_eq!(found.fixed.len(), 5, "{:?}", found.fixed);
    assert!(found.concerns.iter().any(|concern| concern.contains("app in Deployment/plain sets no runAsUser")), "{:?}", found.concerns);
    let written = yamledit::set(&files[RELEASE_FILE], None, &change.key, &change.value).expect("the post-renderer is written");
    let document: Value = serde_saphyr::from_str(&written).expect("the file stays YAML");
    assert_eq!(document.pointer("/spec/values/image/tag"), Some(&json!("2")));
    let patch = document.pointer("/spec/postRenderers/0/kustomize/patches/0/patch").and_then(Value::as_str).expect("the patch is a string");
    assert!(serde_json::from_str::<Value>(patch).is_ok(), "{patch}");
    let option = super::super::release::audit_options("plain", &found).into_iter().find(|option| !option.requires_analyst).expect("a deterministic option");
    let (title, body) = super::super::text::preview("plain", &option, &Default::default()).expect("the proposal renders");
    assert_eq!(title, "Harden the Helm values of plain");
    assert!(body.contains("- Patch Deployment `plain` with a post-renderer that sets"), "{body}");
    assert!(!body.contains("postRenderers"), "{body}");
}

#[tokio::test]
async fn a_container_that_writes_to_tmp_gets_the_read_only_root_from_its_values_key() {
    let writing = ContainerEvidence { writes: ["/tmp/upload".to_string()].into(), ..profile() };
    let runtime = evidence(vec![("Deployment/single", "app", writing)]);
    let files = release_file("single", "    replicas: 1\n");
    let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/single".into()), root: "spec.postRenderers[+]".into() };
    for patching in [Patching::Allowed(renderers), Patching::Refused("patches are off".into())] {
        let found = run(&single(json!({})), &files, "single", &runtime, patching).await;
        assert!(changes(&found).contains(&("spec.values.securityContext.readOnlyRootFilesystem".into(), "true".into())), "{:?}", found.changes);
        assert!(found.changes.iter().all(|change| describe_patch(&change.value).is_none()), "{:?}", found.changes);
        assert!(found.concerns.iter().all(|concern| !concern.contains("/tmp")), "{:?}", found.concerns);
    }
}

#[tokio::test]
async fn an_application_is_hardened_in_the_values_that_win() {
    let manifest = |inline: &str| format!("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: shop\nspec:\n  sources:\n    - repoURL: registry.example.com/charts\n      chart: generic\n      targetRevision: 1.0.0\n      helm:\n        valueFiles:\n          - $values/values.yaml\n{inline}    - repoURL: https://example.com/example/gitops\n      ref: values\n");
    let inline = "        valuesObject:\n          replicas: 2\n";
    let beside = format!("kind: AppProject\nmetadata:\n  name: shop\n---\n{}", manifest(inline));
    let repository = crate::api::RepositorySpec { owner: "example".into(), name: "gitops".into(), ..crate::api::RepositorySpec::default() };
    let cases = [(manifest(""), ("values.yaml", None, "")), (manifest(inline), ("web.yaml", None, "spec.sources[0].helm.valuesObject.")), (beside, ("web.yaml", Some("Application/web"), "spec.sources[0].helm.valuesObject."))];
    for (content, (file, document, root)) in cases {
        let files = Files::from([("values.yaml".to_string(), "replicas: 1\n".to_string()), ("web.yaml".to_string(), content.clone())]);
        let deployed = crate::modules::platforms::named(None, &repository, &files, "shop", "web").await.expect("the application is read").expect("the application is in the repository");
        let runtime = evidence(vec![("Deployment/single", "app", profile()), ("Deployment/plain", "app", profile())]);
        let users = Users::default();
        let setup = || Setup { evidence: &runtime, provable: Some(BTreeSet::new()), patching: deployed.patching.clone(), seccomp_default: false, images: &users, owned: &[] };
        let found = examine(&single(json!({})), &files, &deployed, setup()).await;
        let expected = BTreeSet::from(
            [("allowPrivilegeEscalation", "false"), ("capabilities.drop", "[ALL]"), ("readOnlyRootFilesystem", "true"), ("seccompProfile.type", "RuntimeDefault")]
                .map(|(field, value)| (format!("{root}securityContext.{field}"), value.to_string())),
        );
        assert_eq!(changes(&found), expected, "{content}");
        assert!(found.changes.iter().all(|change| (change.file.as_str(), change.document.as_deref()) == (file, document)), "{content}: {:?}", found.changes);
        assert_eq!(found.fixed.len(), 4, "{content}: {:?}", found.fixed);
        let without_key = examine(&plain(false), &files, &deployed, setup()).await;
        assert!(without_key.changes.is_empty(), "{content}: {:?}", without_key.changes);
        assert!(without_key.concerns.iter().any(|concern| concern.ends_with("and Argo CD runs no post-renderers")), "{content}: {:?}", without_key.concerns);
    }
}

#[tokio::test]
async fn containers_of_custom_kinds_get_no_post_renderer_patch() {
    let chart = |escalation: Value| {
        let template = move |_: &Value| -> Result<Vec<Value>> {
            let sound = json!({
                "allowPrivilegeEscalation": escalation,
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "readOnlyRootFilesystem": true,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": RUNTIME_DEFAULT}
            });
            let pod = json!({"containers": [{"name": "app", "image": "example/app:1", "resources": resources(), "securityContext": sound}]});
            let mut worker = workload("Worker", "web", pod);
            worker["apiVersion"] = json!("example.com/v1");
            Ok(vec![worker])
        };
        Fake { defaults: json!({}), template: Box::new(template) }
    };
    let runtime = evidence(vec![("Worker/web", "app", profile())]);
    let files = release_file("web", "    replicas: 1\n");
    let renderers = Place { file: RELEASE_FILE.into(), object: Some("HelmRelease/web".into()), root: "spec.postRenderers[+]".into() };
    let found = run(&chart(json!(false)), &files, "web", &runtime, Patching::Allowed(renderers.clone())).await;
    let described: Vec<_> = found.changes.iter().filter_map(|change| describe_patch(&change.value)).collect();
    assert_eq!(described, vec![("Worker".to_string(), "web".to_string(), vec!["automountServiceAccountToken to false".to_string()])], "{:?}", found.concerns);
    let found = run(&chart(Value::Null), &files, "web", &runtime, Patching::Allowed(renderers.clone())).await;
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    assert!(found.concerns.iter().any(|concern| concern.ends_with("a post-renderer patch would replace all containers of the custom resource Worker/web")), "{:?}", found.concerns);
}

#[tokio::test]
async fn incomplete_profiles_wait_and_keys_with_side_effects_are_refused() {
    let runtime = evidence(vec![
        ("Deployment/logstore-read", "logstore", ContainerEvidence { complete: false, ..profile() }),
        ("StatefulSet/logstore-backend", "logstore", profile()),
        ("Deployment/logstore-gateway", "nginx", profile()),
    ]);
    let found = run(&logstore(), &release_file("logstore", "    deploymentMode: SimpleScalable\n"), "logstore", &runtime, Patching::Refused("patches are off".into())).await;
    assert!(found.waiting);
    assert!(found.concerns.iter().any(|concern| concern == "the runtime profile of logstore in Deployment/logstore-read is not complete yet"), "{:?}", found.concerns);
    let expected: BTreeSet<(String, String)> = [("spec.values.gateway.podSecurityContext.seccompProfile.type".to_string(), RUNTIME_DEFAULT.to_string())].into();
    assert_eq!(changes(&found), expected);
    let option = analyst("logstore", &found);
    assert!(option.notes.iter().any(|note| note.contains("waiting lets the research decide")), "{:?}", option.notes);

    let runtime = evidence(vec![("Deployment/plain", "app", profile())]);
    let found = run(&plain(true), &release_file("plain", "    image:\n      tag: '2'\n"), "plain", &runtime, Patching::Refused("patches are off".into())).await;
    assert!(found.changes.is_empty(), "{:?}", found.changes);
    assert!(!found.allowed.iter().any(|allowed| allowed.key == "spec.values.securityContext"), "{:?}", found.allowed);
    assert!(found.concerns.iter().any(|concern| concern.contains("no values key of the chart sets") && concern.contains("for app in Deployment/plain")), "{:?}", found.concerns);
}

#[tokio::test]
async fn a_values_file_that_another_release_reads_is_left_alone() {
    let chart = charted(json!({"securityContext": {}, "containerSecurityContext": {}}), vec![Part { kind: "Deployment", name: "web", pod: "securityContext", containers: vec![("containers", "web", "registry.example/web:1", "containerSecurityContext")] }]);
    let runtime = evidence(vec![("Deployment/web", "web", profile())]);
    let users = Users::default();
    let shared = "apps/shared/values.yaml";
    let release = |inline: &str| format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: web\nspec:\n  valuesFrom:\n    - kind: ConfigMap\n      name: web-values\n{inline}");
    let files = |inline: &str| {
        Files::from([
            (RELEASE_FILE.to_string(), release(inline)),
            ("apps/example/kustomization.yaml".to_string(), "configMapGenerator:\n  - name: web-values\n    files:\n      - values.yaml=../shared/values.yaml\n".to_string()),
            (shared.to_string(), "containerSecurityContext:\n  readOnlyRootFilesystem: false\n  runAsUser: 1000\n".to_string()),
        ])
    };
    let worker = ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("apps".into()), name: "worker".into() };
    let owned = [Owned { pull: 7, file: shared.into(), path: vec!["containerSecurityContext".into(), "runAsUser".into()], value: json!(1000), before: None }];
    let setup = || Setup { evidence: &runtime, provable: Some(BTreeSet::new()), patching: Patching::Refused("patches are off".into()), seccomp_default: false, images: &users, owned: &owned };
    let written = |found: &Audit| found.changes.iter().map(|change| (change.file.clone(), change.key.clone())).collect::<BTreeSet<_>>();
    for inline in ["  values:\n    replicas: 1\n", ""] {
        let files = files(inline);
        let mut deployed = flux::deployed(&files, None, live("web")).expect("the release resolves");
        let alone = examine(&chart, &files, &deployed, setup()).await;
        assert!(written(&alone).contains(&(shared.to_string(), "containerSecurityContext.allowPrivilegeEscalation".to_string())), "{:?}", alone.changes);
        assert!(!alone.notes.iter().any(|note| note.contains("apps/worker")), "{:?}", alone.notes);
        deployed.readers = vec![(Place::whole(shared), worker.clone())];
        let found = examine(&chart, &files, &deployed, setup()).await;
        assert!(written(&found).contains(&(RELEASE_FILE.to_string(), "spec.values.containerSecurityContext.allowPrivilegeEscalation".to_string())), "{:?}", found.changes);
        assert!(found.changes.iter().all(|change| change.file == RELEASE_FILE), "{:?}", found.changes);
        assert_eq!(found.fixed, alone.fixed, "{inline}");
        assert!(found.notes.contains(&"containerSecurityContext.runAsUser keeps 1000, which PR #7 set, because HelmRelease apps/worker reads apps/shared/values.yaml, too".to_string()), "{:?}", found.notes);
        if inline.is_empty() {
            deployed.release.own = None;
            let patched = examine(&chart, &files, &deployed, setup()).await;
            assert!(!patched.changes.is_empty() && patched.changes.iter().all(|change| change.file == RELEASE_FILE && change.key.starts_with("spec.postRenderers")), "{:?}", patched.changes);
            deployed.patching = Patching::Refused("patches are off".into());
            let blocked = examine(&chart, &files, &deployed, setup()).await;
            assert!(blocked.changes.iter().all(|change| change.file != shared), "{:?}", blocked.changes);
            let reason = "containerSecurityContext.allowPrivilegeEscalation can only be set in apps/shared/values.yaml, which HelmRelease apps/worker reads, too";
            assert!(blocked.concerns.iter().any(|concern| concern == reason), "{:?}", blocked.concerns);
            assert!(!blocked.fixed.iter().any(|fixed| fixed.check == Check::PrivilegeEscalation), "{:?}", blocked.fixed);
            assert!(!blocked.allowed.iter().any(|allowed| allowed.file == shared), "{:?}", blocked.allowed);
        }
    }
}
