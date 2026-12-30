use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use super::trials::{Pair, Templates, describe};
use crate::api::{ObjectRef, TrialPhase, TrialResult, ValueChange, WritableDirectory};
use crate::decide::actions::hardening::audit::mounts;
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::trial::{self, root, volumes::listed};
use crate::tools::workload::split_pod_key;
use crate::tools::yamledit;

const READ_ONLY_ROOT: &str = ".securityContext.readOnlyRootFilesystem";
const PATCHED_ROOT: &str = r#""readOnlyRootFilesystem":true"#;
const NOTED_PATHS: usize = 5;

pub type Wanted = BTreeMap<String, BTreeSet<WritableDirectory>>;

#[derive(Debug, PartialEq)]
pub enum Furnished {
    Added(Vec<ValueChange>),
    Refused(String),
}

pub fn temporary(pairs: &[Pair]) -> Wanted {
    let without = |pair: &Pair| Some(root::without_tmp(&trial::pod_spec(&pair.control).ok()?, &trial::pod_spec(&pair.candidate).ok()?));
    let named = |pair: &Pair| Some((describe(&pair.workload), without(pair)?.into_iter().collect::<BTreeSet<_>>()));
    pairs.iter().filter_map(named).filter(|(_, directories)| !directories.is_empty()).collect()
}

pub fn missing(results: &[TrialResult], candidate: &str) -> Wanted {
    let failed: Vec<&TrialResult> = results.iter().filter(|result| result.candidate == candidate && result.phase == TrialPhase::Failed).collect();
    if failed.iter().any(|result| result.directories.as_ref().is_none_or(Vec::is_empty)) {
        return Wanted::new();
    }
    failed.into_iter().map(|result| (result.workload.clone(), result.directories.iter().flatten().cloned().collect())).collect()
}

pub fn unseen(changes: &[ValueChange], pairs: &[Pair]) -> Option<String> {
    let templated = |change: &ValueChange| split_pod_key(&change.key).is_some_and(|(pod, _)| pod.contains('.'));
    let locks = |change: &ValueChange| (change.key.ends_with(READ_ONLY_ROOT) && change.value.trim() == "true") || change.value.contains(PATCHED_ROOT);
    let turned = |pair: &Pair| Some(!root::turned(&trial::pod_spec(&pair.control).ok()?, &trial::pod_spec(&pair.candidate).ok()?).is_empty());
    let hidden = pairs.is_empty() && changes.iter().any(templated) || changes.iter().any(locks) && !pairs.iter().any(|pair| turned(pair) == Some(true));
    hidden.then(|| "no render of the repository shows this change in a pod, so the cluster cannot try it".into())
}

pub fn extend(wanted: &mut Wanted, more: Wanted) -> bool {
    let mut grown = false;
    for (workload, directories) in more {
        let known = wanted.entry(workload).or_default();
        let before = known.len();
        known.extend(directories);
        grown |= known.len() > before;
    }
    grown
}

pub fn note(wanted: &Wanted, hosts: &Hosts) -> Option<String> {
    let paths: BTreeSet<&str> = wanted.values().flatten().map(|directory| directory.path.as_str()).collect();
    let volumes = if paths.len() == 1 { "an empty volume" } else { "empty volumes" };
    let named = format!("mount {volumes} on {}, because the root filesystem is read-only now", listed(&paths.iter().map(|path| sanitize::code(path)).collect::<Vec<_>>()));
    let safe = paths.len() <= NOTED_PATHS && sanitize::public_text(&named, hosts).is_empty();
    match paths.len() {
        0 => None,
        _ if safe => Some(named),
        _ => Some(format!("mount {volumes} where the app writes, because the root filesystem is read-only now")),
    }
}

pub async fn furnish(templates: &dyn Templates, base: &Files, changes: &[ValueChange], pairs: &[Pair], wanted: &Wanted) -> Result<Furnished> {
    let mut added = Vec::new();
    let mut reserved: BTreeMap<&ObjectRef, BTreeSet<String>> = BTreeMap::new();
    for pair in pairs {
        let Some(directories) = wanted.get(&describe(&pair.workload)) else {
            continue;
        };
        let found = match &pair.release {
            Some(release) => templates.volumes(base, release, &format!("{}/{}", pair.workload.kind, pair.workload.name), directories, reserved.entry(release).or_default()).await?,
            None => edited(pair, directories, changes),
        };
        match found {
            Ok(changes) => added.extend(changes),
            Err(reason) => {
                let directories: Vec<WritableDirectory> = directories.iter().cloned().collect();
                return Ok(Furnished::Refused(format!("{}, and {reason}", root::wanting(&directories).unwrap_or_default())));
            }
        }
    }
    Ok(Furnished::Added(added))
}

fn edited(pair: &Pair, directories: &BTreeSet<WritableDirectory>, changes: &[ValueChange]) -> Result<Vec<ValueChange>, String> {
    let workload = &pair.workload;
    let spec = trial::pod_spec(&pair.candidate).map_err(|error| format!("its pod cannot be read: {error:#}"))?;
    let object = format!("{}/{}", workload.kind, workload.name);
    let own: Vec<(&ValueChange, &str)> = changes
        .iter()
        .filter(|change| change.document.as_ref().is_none_or(|document| *document == object))
        .filter_map(|change| Some((change, change.key.strip_suffix(READ_ONLY_ROOT)?)))
        .collect();
    let mut found = Vec::new();
    for mount in mounts(&spec, directories, &BTreeSet::new())? {
        let name = format!("[name={}]", mount.container);
        let place = own.iter().find(|(_, container)| container.ends_with(&name)).and_then(|(change, container)| Some((change, container, split_pod_key(container)?.0)));
        let (change, container, pod) = place.ok_or_else(|| format!("the place for a volume of {} in {object} is not known", mount.container))?;
        let reason = format!("{} writes there", mount.container);
        let (volume, path) = (yamledit::scalar(&mount.volume), yamledit::scalar(&mount.path));
        for (key, value) in [(format!("{pod}.volumes[+]"), format!("{{name: {volume}, emptyDir: {{}}}}")), (format!("{container}.volumeMounts[+]"), format!("{{name: {volume}, mountPath: {path}}}"))] {
            found.push(ValueChange { file: change.file.clone(), document: change.document.clone(), key, value, reason: reason.clone() });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::api::WorkloadRef;

    struct Volumes(Option<&'static str>);

    #[async_trait::async_trait]
    impl Templates for Volumes {
        async fn renderings(&self, _: &Files, _: &Files, _: &Files) -> Result<Vec<super::super::trials::Rendering>> {
            Ok(Vec::new())
        }

        async fn volumes(&self, _: &Files, _: &ObjectRef, workload: &str, directories: &BTreeSet<WritableDirectory>, reserved: &mut BTreeSet<String>) -> Result<Result<Vec<ValueChange>, String>> {
            if let Some(reason) = self.0 {
                return Ok(Err(reason.into()));
            }
            let named: Vec<String> = directories.iter().map(|directory| format!("{}:{}", directory.container, directory.path)).collect();
            let change = ValueChange { file: "web.yaml".into(), key: workload.into(), value: format!("{} of {}", reserved.len(), named.join(" ")), ..ValueChange::default() };
            reserved.insert(workload.into());
            Ok(Ok(vec![change]))
        }
    }

    const MANIFEST: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: example/app:1\n          securityContext:\n            readOnlyRootFilesystem: true\n";

    fn workload(api_version: &str, kind: &str) -> WorkloadRef {
        WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "store".into(), name: "web".into(), container: None }
    }

    fn pod(read_only: bool, more: Value) -> Value {
        let mut pod = json!({"containers": [{"name": "app", "image": "example/app:1", "securityContext": {"readOnlyRootFilesystem": read_only}}]});
        for (field, value) in more.as_object().into_iter().flatten() {
            pod[field] = value.clone();
        }
        pod
    }

    fn pair(workload: WorkloadRef, release: Option<&str>, more: Value) -> Pair {
        let release = release.map(|name| ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("store".into()), name: name.into() });
        Pair { workload, release, control: pod(false, more.clone()), candidate: pod(true, more) }
    }

    fn directories(found: &[(&str, &str)]) -> BTreeSet<WritableDirectory> {
        found.iter().map(|(container, path)| WritableDirectory { container: container.to_string(), path: path.to_string() }).collect()
    }

    fn wanted(found: &[(&str, &str)]) -> Wanted {
        [("Deployment store/web".to_string(), directories(found))].into()
    }

    async fn added(pair: Pair, changes: &[ValueChange], wanted: &Wanted) -> Vec<ValueChange> {
        match furnish(&Volumes(None), &Files::new(), changes, &[pair], wanted).await.unwrap() {
            Furnished::Added(added) => added,
            Furnished::Refused(reason) => panic!("{reason}"),
        }
    }

    #[test]
    fn a_root_that_turns_read_only_gets_a_volume_for_temporary_files() {
        let deployment = || workload("apps/v1", "Deployment");
        assert_eq!(temporary(&[pair(deployment(), None, json!({}))]), wanted(&[("app", "/tmp")]));
        let unchanged = Pair { control: pod(true, json!({})), ..pair(deployment(), None, json!({})) };
        assert!(temporary(&[unchanged]).is_empty());
        let mut mounted = pair(deployment(), None, json!({"volumes": [{"name": "tmp", "emptyDir": {}}]}));
        for pod in [&mut mounted.control, &mut mounted.candidate] {
            pod["containers"][0]["volumeMounts"] = json!([{"name": "tmp", "mountPath": "/tmp"}]);
        }
        assert!(temporary(&[mounted]).is_empty());
    }

    #[test]
    fn only_failures_that_all_name_directories_ask_for_volumes() {
        let result = |candidate: &str, phase: TrialPhase, paths: &[&str]| TrialResult {
            candidate: candidate.into(),
            workload: "Deployment store/web".into(),
            phase,
            directories: Some(paths.iter().map(|path| WritableDirectory { container: "app".into(), path: path.to_string() }).collect()),
            ..TrialResult::default()
        };
        let failed = result("strict", TrialPhase::Failed, &["/app/config"]);
        assert_eq!(missing(&[failed.clone(), result("strict", TrialPhase::Passed, &[]), result("minimal", TrialPhase::Failed, &[])], "strict"), wanted(&[("app", "/app/config")]));
        assert!(missing(&[failed.clone(), result("strict", TrialPhase::Failed, &[])], "strict").is_empty());
        assert!(missing(&[failed], "minimal").is_empty());
        let mut known = wanted(&[("app", "/tmp")]);
        assert!(extend(&mut known, wanted(&[("app", "/tmp"), ("app", "/app/config")])));
        assert_eq!(known, wanted(&[("app", "/tmp"), ("app", "/app/config")]));
        assert!(!extend(&mut known, wanted(&[("app", "/app/config")])) && !extend(&mut known, Wanted::new()));
    }

    #[tokio::test]
    async fn the_workloads_of_one_release_get_volumes_of_different_names() {
        let named = |name: &str| pair(WorkloadRef { name: name.into(), ..workload("apps/v1", "Deployment") }, Some("shop"), json!({}));
        let wanted: Wanted = ["web", "jobs"].map(|name| (format!("Deployment store/{name}"), directories(&[("app", "/tmp")]))).into();
        let Furnished::Added(found) = furnish(&Volumes(None), &Files::new(), &[], &[named("web"), named("jobs"), named("other")], &wanted).await.unwrap() else { panic!("nothing was added") };
        assert_eq!(found.iter().map(|change| (change.key.as_str(), change.value.as_str())).collect::<Vec<_>>(), [("Deployment/web", "0 of app:/tmp"), ("Deployment/jobs", "1 of app:/tmp")]);
    }

    #[tokio::test]
    async fn a_plain_manifest_gets_the_volumes_beside_its_read_only_root() {
        let change = ValueChange {
            file: "web.yaml".into(),
            document: Some("Deployment/web".into()),
            key: "spec.template.spec.containers[name=app].securityContext.readOnlyRootFilesystem".into(),
            value: "true".into(),
            reason: "a finding".into(),
        };
        let found = added(pair(workload("apps/v1", "Deployment"), None, json!({})), std::slice::from_ref(&change), &wanted(&[("app", "/tmp"), ("app", "/srv/a b")])).await;
        assert!(found.iter().all(|added| (&added.file, &added.document) == (&change.file, &change.document)));
        for manifest in [MANIFEST.to_string(), MANIFEST.replace("      containers:\n", "      volumes:\n        - name: data\n          emptyDir: {}\n      containers:\n")] {
            let written = found.iter().fold(manifest.clone(), |text, change| yamledit::set(&text, None, &change.key, &change.value).unwrap());
            let document: Value = serde_saphyr::from_str(&written).unwrap();
            let pod = &document["spec"]["template"]["spec"];
            assert_eq!(pod["containers"][0]["volumeMounts"], json!([{"name": "srv-a-b", "mountPath": "/srv/a b"}, {"name": "tmp", "mountPath": "/tmp"}]), "{written}");
            let volumes: Vec<&str> = pod["volumes"].as_array().unwrap().iter().filter_map(|volume| volume["name"].as_str()).collect();
            assert_eq!(volumes, if manifest == MANIFEST { vec!["srv-a-b", "tmp"] } else { vec!["data", "srv-a-b", "tmp"] }, "{written}");
            assert!(pod["volumes"].as_array().unwrap().iter().all(|volume| volume["emptyDir"] == json!({})), "{written}");
        }
    }

    #[tokio::test]
    async fn volumes_are_refused_where_the_operator_cannot_write_them() {
        let refused = async |pair: Pair| match furnish(&Volumes(Some("Argo CD runs no post-renderers")), &Files::new(), &[], &[pair], &wanted(&[("app", "/tmp")])).await.unwrap() {
            Furnished::Refused(reason) => reason,
            Furnished::Added(added) => panic!("{added:?}"),
        };
        let asked = "with a read-only root the app needs an empty volume on /tmp";
        assert_eq!(refused(pair(workload("apps/v1", "Deployment"), Some("web"), json!({}))).await, format!("{asked}, and Argo CD runs no post-renderers"));
        let place = "the place for a volume of app in Deployment/web is not known";
        assert_eq!(refused(pair(workload("apps/v1", "Deployment"), None, json!({}))).await, format!("{asked}, and {place}"));
    }

    #[tokio::test]
    async fn a_mount_on_the_wanted_path_is_not_replaced() {
        let mut found = pair(workload("apps/v1", "Deployment"), None, json!({"volumes": [{"name": "settings", "configMap": {"name": "settings"}}]}));
        for pod in [&mut found.control, &mut found.candidate] {
            pod["containers"][0]["volumeMounts"] = json!([{"name": "settings", "mountPath": "/tmp/"}]);
        }
        let asked = temporary(std::slice::from_ref(&found));
        assert_eq!(asked, wanted(&[("app", "/tmp")]));
        let refused = furnish(&Volumes(None), &Files::new(), &[], &[found], &asked).await.unwrap();
        assert_eq!(refused, Furnished::Refused("with a read-only root the app needs an empty volume on /tmp, and app mounts settings on /tmp already".into()));
    }

    #[tokio::test]
    async fn a_volume_named_like_a_number_stays_a_text() {
        let key = "spec.template.spec.containers[name=app].securityContext.readOnlyRootFilesystem";
        let change = ValueChange { file: "web.yaml".into(), document: Some("Deployment/web".into()), key: key.into(), value: "true".into(), reason: "a finding".into() };
        for path in ["/2024", "/on", "/null", "/1e3"] {
            let found = added(pair(workload("apps/v1", "Deployment"), None, json!({})), std::slice::from_ref(&change), &wanted(&[("app", path)])).await;
            let written = found.iter().fold(MANIFEST.to_string(), |text, change| yamledit::set(&text, None, &change.key, &change.value).unwrap());
            let document: Value = serde_saphyr::from_str(&written).unwrap();
            assert_eq!(document["spec"]["template"]["spec"]["volumes"][0]["name"], path.trim_start_matches('/'), "{written}");
        }
    }

    #[test]
    fn a_change_of_a_pod_that_no_render_shows_is_named() {
        let change = |key: &str, value: &str| ValueChange { key: key.into(), value: value.into(), ..ValueChange::default() };
        let pod = "spec.template.spec.containers[name=app].securityContext";
        let (locks, tightens) = (change(&format!("{pod}.readOnlyRootFilesystem"), "true"), change(&format!("{pod}.allowPrivilegeEscalation"), "false"));
        let shown = pair(workload("apps/v1", "Deployment"), None, json!({}));
        let other = Pair { candidate: shown.control.clone(), ..shown.clone() };
        let values = change("spec.values.securityContext.readOnlyRootFilesystem", "true");
        let patch = change("spec.postRenderers[+]", r#"{"spec":{"template":{"spec":{"containers":[{"name":"app","securityContext":{"readOnlyRootFilesystem":true}}]}}}}"#);
        for hidden in [&locks, &values, &patch] {
            assert!(unseen(std::slice::from_ref(hidden), &[]).is_some() && unseen(std::slice::from_ref(hidden), std::slice::from_ref(&other)).is_some(), "{hidden:?}");
            assert_eq!(unseen(std::slice::from_ref(hidden), &[other.clone(), shown.clone()]), None);
        }
        assert!(unseen(std::slice::from_ref(&tightens), &[]).is_some());
        assert_eq!(unseen(&[tightens], &[other]), None);
        assert_eq!(unseen(&[change("spec.values.serviceAccount.automount", "false"), change("automountServiceAccountToken", "false")], &[]), None);
    }

    #[test]
    fn the_pull_request_names_its_empty_volumes_without_leaking_names() {
        let said = |found: &[(&str, &str)], hosts: &[&str]| note(&wanted(found), &hosts.iter().collect());
        assert_eq!(said(&[], &[]), None);
        assert_eq!(said(&[("app", "/tmp"), ("sidecar", "/tmp")], &[]).as_deref(), Some("mount an empty volume on `/tmp`, because the root filesystem is read-only now"));
        assert_eq!(said(&[("app", "/tmp"), ("app", "/app/config")], &[]).as_deref(), Some("mount empty volumes on `/app/config` and `/tmp`, because the root filesystem is read-only now"));
        let hidden = Some("mount an empty volume where the app writes, because the root filesystem is read-only now");
        assert_eq!(said(&[("app", "/srv/web.shop/cache")], &["web.shop"]).as_deref(), hidden);
        let many: Vec<String> = (0..=NOTED_PATHS).map(|index| format!("/srv/{index}")).collect();
        let many: Vec<(&str, &str)> = many.iter().map(|path| ("app", path.as_str())).collect();
        assert_eq!(said(&many, &[]).as_deref(), Some("mount empty volumes where the app writes, because the root filesystem is read-only now"));
    }
}
