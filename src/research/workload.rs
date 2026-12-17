use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{PodSpec, Volume};
use serde_json::Value;

use super::limited;
use crate::api::{WorkloadFacts, WorkloadRef};
use crate::context::Context;
use crate::tools::trial;
use crate::tools::workload::{self, Live, View};

pub struct Workload {
    pub facts: WorkloadFacts,
    pub pod_labels: BTreeMap<String, String>,
}

pub async fn fetch(ctx: &Context, reference: &WorkloadRef, notes: &mut Vec<String>) -> Result<Option<Workload>> {
    let reason = match workload::live(&ctx.client, reference).await? {
        Live::Found(object) => match describe(&object) {
            Ok(found) => return Ok(Some(found)),
            Err(error) => format!("{error:#}"),
        },
        Live::Missing => return Ok(None),
        Live::Unreadable(reason) => reason,
    };
    notes.push(format!("{} {}/{} is not readable: {reason}", reference.kind, reference.namespace, reference.name));
    Ok(None)
}

fn describe(object: &Value) -> Result<Workload> {
    let view = View::of(object).context("it has no pod template")?;
    let pod = trial::pod_spec(view.pod)?;
    let claims = view.claims();
    let volumes = pod.volumes.as_deref().unwrap_or_default();
    let described = volumes.iter().map(volume).chain(claims.iter().map(|name| format!("{name} (volumeClaimTemplate)")));
    Ok(Workload {
        facts: WorkloadFacts {
            kind: view.kind().into(),
            replicas: u32::try_from(view.replicas()).unwrap_or(0),
            stateful: view.ordered() || !claims.is_empty() || volumes.iter().any(|volume| volume.persistent_volume_claim.is_some()),
            volumes: limited(described),
            privileged: privileged(&pod),
            host_access: host_access(&pod),
        },
        pod_labels: view.labels(),
    })
}

fn volume(volume: &Volume) -> String {
    let source = serde_json::to_value(volume)
        .ok()
        .and_then(|value| value.as_object().and_then(|fields| fields.keys().find(|key| key.as_str() != "name").cloned()))
        .unwrap_or_else(|| "unknown".into());
    format!("{} ({source})", volume.name)
}

fn privileged(pod: &PodSpec) -> bool {
    let init = pod.init_containers.as_deref().unwrap_or_default();
    pod.containers.iter().chain(init).any(|container| container.security_context.as_ref().and_then(|context| context.privileged) == Some(true))
}

fn host_access(pod: &PodSpec) -> bool {
    let namespaces = [pod.host_network, pod.host_pid, pod.host_ipc].contains(&Some(true));
    let paths = pod.volumes.iter().flatten().any(|volume| volume.host_path.is_some());
    let init = pod.init_containers.as_deref().unwrap_or_default();
    let ports = pod
        .containers
        .iter()
        .chain(init)
        .flat_map(|container| container.ports.iter().flatten())
        .any(|port| port.host_port.is_some_and(|number| number > 0));
    namespaces || paths || ports
}

pub fn merge(facts: Vec<WorkloadFacts>) -> Option<WorkloadFacts> {
    if facts.is_empty() {
        return None;
    }
    let kinds: BTreeSet<&str> = facts.iter().map(|item| item.kind.as_str()).collect();
    Some(WorkloadFacts {
        kind: kinds.into_iter().collect::<Vec<_>>().join(", "),
        replicas: facts.iter().map(|item| item.replicas).fold(0, u32::saturating_add),
        stateful: facts.iter().any(|item| item.stateful),
        volumes: limited(facts.iter().flat_map(|item| item.volumes.iter().cloned())),
        privileged: facts.iter().any(|item| item.privileged),
        host_access: facts.iter().any(|item| item.host_access),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn deployment_facts() {
        let found = describe(&json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "sonarr", "namespace": "media"},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app.kubernetes.io/name": "sonarr"}},
                "template": {
                    "metadata": {"labels": {"app.kubernetes.io/name": "sonarr", "app.kubernetes.io/instance": "sonarr"}},
                    "spec": {
                        "containers": [{"name": "app", "image": "ghcr.io/home-operations/sonarr:4.0.0", "securityContext": {"privileged": true}}],
                        "volumes": [
                            {"name": "config", "persistentVolumeClaim": {"claimName": "sonarr"}},
                            {"name": "tmp", "emptyDir": {}},
                            {"name": "dev", "hostPath": {"path": "/dev/dri"}}
                        ]
                    }
                }
            }
        }))
        .unwrap();
        assert_eq!(found.facts.kind, "Deployment");
        assert_eq!(found.facts.replicas, 2);
        assert!(found.facts.stateful);
        assert!(found.facts.privileged);
        assert!(found.facts.host_access);
        assert_eq!(found.facts.volumes, vec!["config (persistentVolumeClaim)", "dev (hostPath)", "tmp (emptyDir)"]);
        assert_eq!(found.pod_labels.get("app.kubernetes.io/name").map(String::as_str), Some("sonarr"));
    }

    #[test]
    fn stateful_set_and_cron_job_facts() {
        let found = describe(&json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "postgres", "namespace": "database"},
            "spec": {
                "serviceName": "postgres",
                "selector": {"matchLabels": {"app": "postgres"}},
                "template": {"metadata": {"labels": {"app": "postgres"}}, "spec": {"containers": [{"name": "db", "ports": [{"containerPort": 5432}]}]}},
                "volumeClaimTemplates": [{"metadata": {"name": "data"}}]
            }
        }))
        .unwrap();
        assert_eq!(found.facts.replicas, 1);
        assert!(found.facts.stateful);
        assert!(!found.facts.privileged);
        assert!(!found.facts.host_access);
        assert_eq!(found.facts.volumes, vec!["data (volumeClaimTemplate)"]);
        let found = describe(&json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "backup", "namespace": "media"},
            "spec": {
                "schedule": "0 3 * * *",
                "jobTemplate": {"spec": {"template": {"spec": {
                    "hostNetwork": true,
                    "containers": [{"name": "backup"}],
                    "volumes": [{"name": "scratch", "emptyDir": {}}]
                }}}}
            }
        }))
        .unwrap();
        assert_eq!(found.facts.kind, "CronJob");
        assert_eq!(found.facts.replicas, 1);
        assert!(!found.facts.stateful);
        assert!(found.facts.host_access);
        assert!(found.pod_labels.is_empty());
    }

    #[test]
    fn daemon_set_host_ports() {
        let found = describe(&json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "exporter", "namespace": "observability"},
            "spec": {
                "selector": {"matchLabels": {"app": "exporter"}},
                "template": {"spec": {"containers": [{"name": "exporter", "ports": [{"containerPort": 9100, "hostPort": 9100}]}]}}
            },
            "status": {"currentNumberScheduled": 3, "desiredNumberScheduled": 3, "numberMisscheduled": 0, "numberReady": 3}
        }))
        .unwrap();
        assert_eq!(found.facts.replicas, 3);
        assert!(found.facts.host_access);
        assert!(found.facts.volumes.is_empty());
    }

    #[test]
    fn other_kinds_are_described_by_their_structure() {
        let pod = json!({"hostPID": true, "containers": [{"name": "app"}], "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "web"}}]});
        let object = |api_version: &str, kind: &str, spec: Value| json!({"apiVersion": api_version, "kind": kind, "metadata": {"name": "web", "namespace": "shop", "labels": {"own": "yes"}}, "spec": spec});
        let template = json!({"metadata": {"labels": {"app": "web"}}, "spec": pod});
        let facts = |kind: &str, replicas: u32| WorkloadFacts { kind: kind.into(), replicas, stateful: true, volumes: vec!["data (persistentVolumeClaim)".into()], privileged: false, host_access: true };
        let cases = [
            (object("example.com/v1", "Worker", json!({"replicas": 3, "template": template})), facts("Worker", 3), ("app", "web")),
            (object("batch/v1", "Job", json!({"parallelism": 2, "template": template})), facts("Job", 2), ("app", "web")),
            (object("v1", "Pod", pod.clone()), facts("Pod", 1), ("own", "yes")),
        ];
        for (object, facts, (key, value)) in cases {
            let found = describe(&object).unwrap();
            assert_eq!((found.facts, found.pod_labels), (facts, BTreeMap::from([(key.to_string(), value.to_string())])));
        }
        let refused = |object: Value| describe(&object).map(|found| found.facts).map_err(|error| error.to_string());
        assert_eq!(refused(object("example.com/v1", "Database", pod.clone())), Err("it has no pod template".to_string()));
    }

    #[test]
    fn replicas_follow_the_status_and_never_turn_negative() {
        let replicas = |kind: &str, spec: Value, status: Value| {
            let mut object = json!({"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": "web"}, "spec": {"template": {"spec": {"containers": [{"name": "app"}]}}}, "status": status});
            object["spec"].as_object_mut().unwrap().extend(spec.as_object().unwrap().clone());
            describe(&object).unwrap().facts.replicas
        };
        assert_eq!(replicas("Deployment", json!({"replicas": 0}), json!({})), 0);
        assert_eq!(replicas("Deployment", json!({}), json!({})), 1);
        assert_eq!(replicas("DaemonSet", json!({}), json!({"desiredNumberScheduled": 0})), 0);
        assert_eq!(replicas("Deployment", json!({"replicas": -1}), json!({})), 0);
    }

    #[test]
    fn merged_facts_cover_every_workload() {
        let first = WorkloadFacts { kind: "Deployment".into(), replicas: 2, volumes: vec!["tmp (emptyDir)".into()], ..WorkloadFacts::default() };
        let second = WorkloadFacts { kind: "StatefulSet".into(), replicas: 1, stateful: true, privileged: true, volumes: vec!["tmp (emptyDir)".into(), "data (volumeClaimTemplate)".into()], ..WorkloadFacts::default() };
        let merged = merge(vec![first.clone(), second]).unwrap();
        assert_eq!(merged.kind, "Deployment, StatefulSet");
        assert_eq!(merged.replicas, 3);
        assert!(merged.stateful && merged.privileged && !merged.host_access);
        assert_eq!(merged.volumes, vec!["data (volumeClaimTemplate)", "tmp (emptyDir)"]);
        assert_eq!(merge(vec![first.clone()]), Some(first));
        assert_eq!(merge(Vec::new()), None);
    }
}
