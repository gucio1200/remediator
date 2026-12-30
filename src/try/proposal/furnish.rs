use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use k8s_openapi::api::core::v1::PodSpec;
use serde_json::{Map, Value, json};

use super::trials::{Pair, Templates, describe};
use crate::api::{ObjectRef, TrialPhase, TrialResult, ValueChange, WorkloadRef, WritableDirectory};
use crate::decide::actions::hardening::audit;
use crate::modules::platforms::{Patching, Place};
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::trial::{self, root, volumes::listed};
use crate::tools::workload::{Builtin, split_pod_key};

const READ_ONLY_ROOT: &str = ".securityContext.readOnlyRootFilesystem";
const CONTAINERS: &str = "containers";
const INIT_CONTAINERS: &str = "initContainers";
const NAME_LIMIT: usize = 50;
const NOTED_PATHS: usize = 5;

pub type Wanted = BTreeMap<String, BTreeSet<WritableDirectory>>;

#[derive(Debug, PartialEq)]
pub enum Furnished {
    Added(Vec<ValueChange>),
    Refused(String),
}

#[derive(Debug, PartialEq)]
struct Mount {
    list: &'static str,
    container: String,
    path: String,
    volume: String,
}

pub fn temporary(pairs: &[Pair]) -> Wanted {
    let without = |pair: &Pair| Some(root::without_tmp(&trial::pod_spec(&pair.control).ok()?, &trial::pod_spec(&pair.candidate).ok()?));
    let named = |pair: &Pair| Some((describe(&pair.workload), without(pair)?.into_iter().collect::<BTreeSet<_>>()));
    pairs.iter().filter_map(named).filter(|(_, directories)| !directories.is_empty()).collect()
}

pub fn missing(results: &[TrialResult], candidate: &str) -> Wanted {
    let failed: Vec<&TrialResult> = results.iter().filter(|result| result.candidate == candidate && result.phase == TrialPhase::Failed).collect();
    if failed.iter().any(|result| result.directories.is_empty()) {
        return Wanted::new();
    }
    failed.into_iter().map(|result| (result.workload.clone(), result.directories.iter().cloned().collect())).collect()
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
    for pair in pairs {
        let Some(directories) = wanted.get(&describe(&pair.workload)) else {
            continue;
        };
        let mounts = mounts(&trial::pod_spec(&pair.candidate)?, directories);
        let found = match &pair.release {
            Some(release) => patched(&pair.workload, &mounts, templates.patching(base, release).await?, base, release),
            None => edited(&pair.workload, &mounts, changes),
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

fn mounts(spec: &PodSpec, directories: &BTreeSet<WritableDirectory>) -> Vec<Mount> {
    let containers = || spec.init_containers.iter().flatten().chain(&spec.containers);
    let mounted = containers().flat_map(|container| container.volume_mounts.iter().flatten()).map(|mount| mount.name.clone());
    let mut taken: BTreeSet<String> = spec.volumes.iter().flatten().map(|volume| volume.name.clone()).chain(mounted).collect();
    let mut found = Vec::new();
    for WritableDirectory { container, path } in directories {
        let (short, long) = (slug(path), slug(&format!("{container}-{path}")));
        let numbered = (2..).map(|number| format!("{long}-{number}"));
        let volume = [short, long.clone()].into_iter().chain(numbered).find(|name| !name.is_empty() && !taken.contains(name)).unwrap_or_default();
        let starts = spec.init_containers.iter().flatten().any(|init| init.name == *container);
        taken.insert(volume.clone());
        found.push(Mount { list: if starts { INIT_CONTAINERS } else { CONTAINERS }, container: container.clone(), path: path.clone(), volume });
    }
    found
}

fn slug(text: &str) -> String {
    let flat: String = text.to_ascii_lowercase().chars().map(|letter| if letter.is_ascii_alphanumeric() { letter } else { '-' }).collect();
    let words: Vec<&str> = flat.split('-').filter(|word| !word.is_empty()).collect();
    words.join("-").chars().take(NAME_LIMIT).collect::<String>().trim_end_matches('-').to_string()
}

fn patched(workload: &WorkloadRef, mounts: &[Mount], patching: Patching, base: &Files, release: &ObjectRef) -> Result<Vec<ValueChange>, String> {
    let place: Place = match patching {
        Patching::Allowed(place) => place,
        Patching::Refused(reason) => return Err(reason),
    };
    let Some(known) = Builtin::of(&workload.api_version, &workload.kind) else {
        return Err(format!("a patch would replace all containers of the custom resource {}/{}", workload.kind, workload.name));
    };
    let value = audit::pod_patch(&workload.api_version, &workload.kind, &workload.name, known.pod_path(), pod(mounts));
    let value = value.ok_or_else(|| format!("no patch of {} {} can name these directories", release.kind, release.name))?;
    let reason = format!("{}/{} writes there", workload.kind, workload.name);
    Ok(vec![ValueChange { file: place.file.clone(), document: place.selector(base), key: place.root, value, reason }])
}

fn pod(mounts: &[Mount]) -> Map<String, Value> {
    let mut containers: BTreeMap<(&str, &str), Vec<Value>> = BTreeMap::new();
    for mount in mounts {
        containers.entry((mount.list, &mount.container)).or_default().push(json!({"name": mount.volume, "mountPath": mount.path}));
    }
    let mut lists: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for ((list, name), mounts) in containers {
        lists.entry(list).or_default().push(json!({"name": name, "volumeMounts": mounts}));
    }
    let volumes = mounts.iter().map(|mount| json!({"name": mount.volume, "emptyDir": {}})).collect();
    lists.into_iter().map(|(list, entries)| (list.to_string(), Value::Array(entries))).chain([("volumes".to_string(), Value::Array(volumes))]).collect()
}

fn edited(workload: &WorkloadRef, mounts: &[Mount], changes: &[ValueChange]) -> Result<Vec<ValueChange>, String> {
    let object = format!("{}/{}", workload.kind, workload.name);
    let own: Vec<(&ValueChange, &str)> = changes
        .iter()
        .filter(|change| change.document.as_ref().is_none_or(|document| *document == object))
        .filter_map(|change| Some((change, change.key.strip_suffix(READ_ONLY_ROOT)?)))
        .collect();
    let mut found = Vec::new();
    for mount in mounts {
        let name = format!("[name={}]", mount.container);
        let place = own.iter().find(|(_, container)| container.ends_with(&name)).and_then(|(change, container)| Some((change, container, split_pod_key(container)?.0)));
        let (change, container, pod) = place.ok_or_else(|| format!("the place for a volume of {} in {object} is not known", mount.container))?;
        let reason = format!("{} writes there", mount.container);
        let path = if mount.path.chars().all(|letter| letter.is_ascii_alphanumeric() || "/._-".contains(letter)) { mount.path.clone() } else { Value::from(mount.path.as_str()).to_string() };
        for (key, value) in [(format!("{pod}.volumes[+]"), format!("{{name: {}, emptyDir: {{}}}}", mount.volume)), (format!("{container}.volumeMounts[+]"), format!("{{name: {}, mountPath: {path}}}", mount.volume))] {
            found.push(ValueChange { file: change.file.clone(), document: change.document.clone(), key, value, reason: reason.clone() });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::yamledit;

    struct Patched(Patching);

    #[async_trait::async_trait]
    impl Templates for Patched {
        async fn renderings(&self, _: &Files, _: &Files, _: &Files) -> Result<Vec<super::super::trials::Rendering>> {
            Ok(Vec::new())
        }

        async fn patching(&self, _: &Files, _: &ObjectRef) -> Result<Patching> {
            Ok(self.0.clone())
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

    fn place() -> Patching {
        Patching::Allowed(Place { file: "web.yaml".into(), object: Some("HelmRelease/web".into()), root: "spec.postRenderers[+]".into() })
    }

    async fn added(pair: Pair, changes: &[ValueChange], wanted: &Wanted) -> Vec<ValueChange> {
        match furnish(&Patched(place()), &Files::new(), changes, &[pair], wanted).await.unwrap() {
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
            directories: paths.iter().map(|path| WritableDirectory { container: "app".into(), path: path.to_string() }).collect(),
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
    async fn a_release_gets_the_volumes_from_one_patch_of_its_workload() {
        let found = added(pair(workload("apps/v1", "Deployment"), Some("web"), json!({})), &[], &wanted(&[("app", "/tmp"), ("app", "/app/config")])).await;
        assert_eq!(found.iter().map(|change| (change.file.as_str(), change.key.as_str())).collect::<Vec<_>>(), [("web.yaml", "spec.postRenderers[+]")]);
        let base = "kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  interval: 30m\n";
        let written = yamledit::set(base, None, &found[0].key, &found[0].value).unwrap();
        let document: Value = serde_saphyr::from_str(&written).unwrap();
        let entry = &document["spec"]["postRenderers"][0]["kustomize"]["patches"][0];
        let patch: Value = serde_json::from_str(entry["patch"].as_str().unwrap()).unwrap();
        assert_eq!((patch["kind"].as_str(), patch["metadata"]["name"].as_str()), (Some("Deployment"), Some("web")));
        let mounts = json!([{"name": "app-config", "mountPath": "/app/config"}, {"name": "tmp", "mountPath": "/tmp"}]);
        let volumes = json!([{"name": "app-config", "emptyDir": {}}, {"name": "tmp", "emptyDir": {}}]);
        assert_eq!(patch["spec"]["template"]["spec"], json!({"containers": [{"name": "app", "volumeMounts": mounts}], "volumes": volumes}));
        assert_eq!(audit::describe_patch(&found[0].value).map(|(kind, name, _)| (kind, name)), Some(("Deployment".into(), "web".into())));
    }

    #[tokio::test]
    async fn volumes_get_names_that_are_free_and_reach_containers_that_start_first() {
        let more = json!({
            "volumes": [{"name": "tmp", "emptyDir": {}}, {"name": "app-tmp", "emptyDir": {}}],
            "initContainers": [{"name": "setup", "image": "example/app:1"}]
        });
        let job = pair(workload("batch/v1", "CronJob"), Some("web"), more);
        let wanted: Wanted = [("CronJob store/web".to_string(), directories(&[("app", "/tmp"), ("setup", "/tmp"), ("setup", "/var/Lib_x")]))].into();
        let found = added(job, &[], &wanted).await;
        let written = yamledit::set("spec: {}\n", None, &found[0].key, &found[0].value).unwrap();
        let document: Value = serde_saphyr::from_str(&written).unwrap();
        let patch: Value = serde_json::from_str(document["spec"]["postRenderers"][0]["kustomize"]["patches"][0]["patch"].as_str().unwrap()).unwrap();
        let pod = &patch["spec"]["jobTemplate"]["spec"]["template"]["spec"];
        assert_eq!(pod["containers"], json!([{"name": "app", "volumeMounts": [{"name": "app-tmp-2", "mountPath": "/tmp"}]}]));
        let mounts = json!([{"name": "setup-tmp", "mountPath": "/tmp"}, {"name": "var-lib-x", "mountPath": "/var/Lib_x"}]);
        assert_eq!(pod["initContainers"], json!([{"name": "setup", "volumeMounts": mounts}]));
        assert_eq!(pod["volumes"].as_array().map(Vec::len), Some(3));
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
        let refused = async |pair: Pair, patching: Patching| match furnish(&Patched(patching), &Files::new(), &[], &[pair], &wanted(&[("app", "/tmp")])).await.unwrap() {
            Furnished::Refused(reason) => reason,
            Furnished::Added(added) => panic!("{added:?}"),
        };
        let asked = "with a read-only root the app needs an empty volume on /tmp";
        let off = Patching::Refused("Argo CD runs no post-renderers".into());
        assert_eq!(refused(pair(workload("apps/v1", "Deployment"), Some("web"), json!({})), off).await, format!("{asked}, and Argo CD runs no post-renderers"));
        let place = "the place for a volume of app in Deployment/web is not known";
        assert_eq!(refused(pair(workload("apps/v1", "Deployment"), None, json!({})), place_of_nothing()).await, format!("{asked}, and {place}"));
        let other = pair(WorkloadRef { kind: "Deployment".into(), ..workload("example.com/v1", "Deployment") }, Some("web"), json!({}));
        assert!(refused(other, self::place()).await.contains("a patch would replace all containers of the custom resource Deployment/web"));
    }

    fn place_of_nothing() -> Patching {
        Patching::Refused("not asked".into())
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
