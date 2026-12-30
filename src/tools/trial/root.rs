use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Container, PodSpec};

use super::pod::containers;
use super::volumes::listed;
use crate::api::{PodOutcome, TrialLook, TrialPod, WritableDirectory};
use crate::tools::page;
use crate::tools::paths::{TMP, on_volume};
use crate::tools::posture::ContainerEvidence;

const ALWAYS: &str = "Always";
const HARMLESS: [&str; 2] = ["/__pycache__/", "/__pycache__"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Judgement {
    pub directories: Vec<WritableDirectory>,
    pub blocked: Option<String>,
    pub unproven: Option<String>,
}

fn read_only(container: &Container) -> bool {
    container.security_context.as_ref().and_then(|context| context.read_only_root_filesystem) == Some(true)
}

pub fn turned<'a>(control: &PodSpec, candidate: &'a PodSpec) -> Vec<&'a Container> {
    let before = |name: &str| containers(control).any(|container| container.name == name && read_only(container));
    containers(candidate).filter(|container| read_only(container) && !before(&container.name)).collect()
}

fn writable(spec: &PodSpec, container: &Container) -> Vec<String> {
    let fixed = |name: &str| {
        spec.volumes.iter().flatten().any(|volume| {
            volume.name == name && (volume.config_map.is_some() || volume.secret.is_some() || volume.projected.is_some() || volume.downward_api.is_some() || volume.image.is_some())
        })
    };
    container.volume_mounts.iter().flatten().filter(|mount| mount.read_only != Some(true) && !fixed(&mount.name)).map(|mount| mount.mount_path.clone()).collect()
}

fn harmless(path: &str) -> bool {
    path.contains(HARMLESS[0]) || path.ends_with(HARMLESS[1])
}

fn look<'a>(pod: &'a TrialPod, container: &str) -> Option<&'a TrialLook> {
    pod.looks.iter().find(|look| look.container == container)
}

fn answered(look: Option<&TrialLook>) -> bool {
    look.is_some_and(|look| look.pages.iter().any(|page| !page::failing(page.status)))
}

fn cause(look: Option<&TrialLook>) -> String {
    look.and_then(|look| look.problem.as_deref()).map(|problem| format!(" ({problem})")).unwrap_or_default()
}

fn unprovable(look: &TrialLook, container: &str) -> Option<String> {
    if look.writes.as_ref().is_some_and(|writes| !writes.complete) {
        return Some(format!("the trial did not get through all files of {container}"));
    }
    (!answered(Some(look))).then(|| format!("no page of {container} answered in the trial, so it only shows where {container} writes at its start"))
}

pub fn without_tmp(before: &PodSpec, after: &PodSpec) -> Vec<WritableDirectory> {
    let open = turned(before, after).into_iter().filter(|container| !on_volume(TMP, &writable(after, container)));
    open.map(|container| WritableDirectory { container: container.name.clone(), path: TMP.to_string() }).collect()
}

pub fn judge(before: &PodSpec, after: &PodSpec, control: &TrialPod, candidate: &TrialPod, recorded: &BTreeMap<String, ContainerEvidence>) -> Judgement {
    let mut found = Judgement::default();
    let finished = control.outcome == PodOutcome::Completed && candidate.outcome == PodOutcome::Completed;
    let started = matches!(candidate.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    for container in turned(before, after) {
        let name = container.name.as_str();
        let mounts = writable(after, container);
        let (current, changed) = (look(control, name), look(candidate, name));
        let writes = current.and_then(|look| look.writes.as_ref());
        let record = recorded.get(name);
        let own = writes.iter().flat_map(|writes| &writes.directories).map(String::as_str);
        let missing: BTreeSet<&str> = own.chain([TMP]).filter(|path| !on_volume(path, &mounts)).collect();
        let covered: Vec<String> = mounts.iter().map(String::as_str).chain(missing.iter().copied()).map(String::from).collect();
        let replaced = writes.iter().flat_map(|writes| &writes.files).find(|path| !on_volume(path, &covered)).map(|path| format!("{name} changes {path}, which its image brings"));
        let noted = || record.and_then(|record| record.writes.iter().find(|path| !harmless(path) && !on_volume(path, &covered))).map(|path| format!("{name} was recorded writing to {path}"));
        let once = after.init_containers.iter().flatten().any(|init| init.name == name && init.restart_policy.as_deref() != Some(ALWAYS));
        let proven = record.is_some_and(|record| record.complete && record.files) || finished || (once && started);
        let unprovable = current.filter(|look| look.writes.is_some() && !proven).and_then(|look| unprovable(look, name));
        let unseen = match writes {
            _ if proven => None,
            None => Some(format!("nothing shows where {name} writes{}", cause(current))),
            Some(_) if !answered(changed) => Some(format!("no page of {name} answered with the change{}", cause(changed))),
            Some(_) => None,
        };
        found.blocked = found.blocked.or(replaced).or_else(noted).or(unprovable);
        found.unproven = found.unproven.or(unseen);
        found.directories.extend(missing.into_iter().map(|path| WritableDirectory { container: name.to_string(), path: path.to_string() }));
    }
    if found.blocked.is_some() {
        found.directories.clear();
    }
    found
}

pub fn wanting(directories: &[WritableDirectory]) -> Option<String> {
    let paths: BTreeSet<&str> = directories.iter().map(|directory| directory.path.as_str()).collect();
    let paths: Vec<String> = paths.into_iter().map(String::from).collect();
    (!paths.is_empty()).then(|| format!("with a read-only root the app needs an empty volume on {}", listed(&paths)))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::pod_spec;
    use super::*;
    use crate::api::{Page, TrialWrites};

    fn pod(mounts: Value, read_only: bool) -> PodSpec {
        let volumes = json!([{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}, {"name": "tmp", "emptyDir": {}}, {"name": "settings", "configMap": {"name": "settings"}}]);
        pod_spec(&json!({"volumes": volumes, "containers": [{"name": "app", "volumeMounts": mounts, "securityContext": {"readOnlyRootFilesystem": read_only}}]})).unwrap()
    }

    fn mounts(paths: &[(&str, &str)]) -> Value {
        paths.iter().map(|(name, path)| json!({"name": name, "mountPath": path})).collect()
    }

    fn seen(directories: &[&str], files: &[&str], status: Option<u16>) -> TrialPod {
        let own = |paths: &[&str]| paths.iter().map(|path| path.to_string()).collect();
        let writes = TrialWrites { directories: own(directories), files: own(files), complete: true };
        let pages = vec![Page { port: 3000, path: "/".into(), status, ..Page::default() }];
        TrialPod { outcome: PodOutcome::Healthy, looks: vec![TrialLook { container: "app".into(), pages, writes: Some(writes), problem: None }], ..TrialPod::default() }
    }

    fn recorded(writes: &[&str], files: bool) -> BTreeMap<String, ContainerEvidence> {
        let writes = writes.iter().map(|path| path.to_string()).collect();
        BTreeMap::from([("app".to_string(), ContainerEvidence { complete: true, files, writes, ..ContainerEvidence::default() })])
    }

    fn verdict(volumes: &[(&str, &str)], control: &TrialPod, records: &BTreeMap<String, ContainerEvidence>) -> (Vec<String>, Option<String>, Option<String>) {
        let found = judge(&pod(mounts(volumes), false), &pod(mounts(volumes), true), control, control, records);
        (found.directories.into_iter().map(|directory| directory.path).collect(), found.blocked, found.unproven)
    }

    const TMP_ONLY: [(&str, &str); 1] = [("tmp", "/tmp")];

    #[test]
    fn a_read_only_root_needs_a_volume_for_every_directory_the_app_writes() {
        let nothing = BTreeMap::new();
        assert_eq!(verdict(&TMP_ONLY, &seen(&["/tmp"], &[], Some(200)), &nothing), (vec![], None, None));
        assert_eq!(verdict(&TMP_ONLY, &seen(&["/app/config"], &[], Some(200)), &nothing).0, ["/app/config"]);
        assert_eq!(verdict(&[("data", "/app/config")], &seen(&["/app/config"], &["/app/config/old"], Some(200)), &nothing), (vec!["/tmp".into()], None, None));
        assert_eq!(verdict(&[("tmp", "/tmp"), ("settings", "/app/config")], &seen(&["/app/config"], &[], Some(200)), &nothing).0, ["/app/config"]);
    }

    #[test]
    fn a_changed_file_of_the_image_rules_a_read_only_root_out() {
        let found = verdict(&TMP_ONLY, &seen(&["/run"], &["/etc/passwd"], Some(200)), &BTreeMap::new());
        assert_eq!(found, (vec![], Some("app changes /etc/passwd, which its image brings".into()), None));
    }

    #[test]
    fn a_recording_blocks_but_harmless_files_do_not() {
        let quiet = seen(&[], &[], Some(200));
        assert_eq!(verdict(&TMP_ONLY, &quiet, &recorded(&["/tmp/x", "/app/__pycache__/a.pyc"], true)), (vec![], None, None));
        assert_eq!(verdict(&TMP_ONLY, &quiet, &recorded(&["/app/cache/thumb"], true)).1.as_deref(), Some("app was recorded writing to /app/cache/thumb"));
        assert_eq!(verdict(&TMP_ONLY, &seen(&["/app/cache"], &[], Some(200)), &recorded(&["/app/cache/thumb"], true)), (vec!["/app/cache".into()], None, None));
    }

    #[test]
    fn only_an_opened_page_or_a_recording_with_files_proves_a_read_only_root() {
        let blocked = |control: &TrialPod, records: &BTreeMap<String, ContainerEvidence>| verdict(&TMP_ONLY, control, records).1.unwrap_or_default();
        let nothing = BTreeMap::new();
        for status in [None, Some(500)] {
            assert!(blocked(&seen(&[], &[], status), &nothing).starts_with("no page of app answered in the trial"));
            assert_eq!(blocked(&seen(&[], &[], status), &recorded(&[], true)), "");
            assert!(!blocked(&seen(&[], &[], status), &recorded(&[], false)).is_empty());
        }
        let mut partly = seen(&[], &[], Some(200));
        partly.looks[0].writes.as_mut().unwrap().complete = false;
        assert_eq!(blocked(&partly, &nothing), "the trial did not get through all files of app");
    }

    #[test]
    fn a_look_that_did_not_work_is_no_reason_against_a_read_only_root() {
        let nothing = BTreeMap::new();
        let (before, after) = (pod(mounts(&TMP_ONLY), false), pod(mounts(&TMP_ONLY), true));
        let judged = |control: &TrialPod, candidate: &TrialPod| judge(&before, &after, control, candidate, &nothing);
        let open = |unproven: &str| Judgement { unproven: Some(unproven.into()), ..Judgement::default() };
        let failed = TrialPod { looks: vec![TrialLook { container: "app".into(), problem: Some("refused".into()), ..TrialLook::default() }], ..seen(&[], &[], None) };
        let fine = seen(&[], &[], Some(200));
        assert_eq!(judged(&failed, &fine), open("nothing shows where app writes (refused)"));
        assert_eq!(judged(&fine, &failed), open("no page of app answered with the change (refused)"));
        assert_eq!(judged(&fine, &fine), Judgement::default());
        let done = TrialPod { outcome: PodOutcome::Completed, ..TrialPod::default() };
        assert_eq!(judged(&done, &done), Judgement::default());
    }

    #[test]
    fn a_page_that_fails_for_want_of_a_directory_still_names_the_directory() {
        let (before, after) = (pod(mounts(&TMP_ONLY), false), pod(mounts(&TMP_ONLY), true));
        let found = judge(&before, &after, &seen(&["/app/config"], &[], Some(200)), &seen(&[], &[], Some(500)), &BTreeMap::new());
        assert_eq!((found.directories.len(), found.blocked), (1, None));
    }

    #[test]
    fn a_read_only_root_without_a_writable_tmp_is_named_before_any_trial() {
        let open = |before: bool, volumes: &[(&str, &str)]| without_tmp(&pod(mounts(volumes), before), &pod(mounts(volumes), true)).into_iter().map(|directory| (directory.container, directory.path)).collect::<Vec<_>>();
        assert_eq!(open(false, &[("data", "/data")]), [("app".to_string(), "/tmp".to_string())]);
        assert_eq!(open(false, &[("settings", "/tmp")]), [("app".to_string(), "/tmp".to_string())]);
        assert!(open(false, &TMP_ONLY).is_empty() && open(true, &[("data", "/data")]).is_empty());
    }

    #[test]
    fn only_a_root_that_becomes_read_only_is_judged() {
        let nothing = BTreeMap::new();
        let silent = TrialPod { outcome: PodOutcome::Healthy, ..TrialPod::default() };
        for (before, after) in [(true, true), (true, false), (false, false)] {
            assert_eq!(judge(&pod(json!([]), before), &pod(json!([]), after), &silent, &silent, &nothing), Judgement::default(), "{before} {after}");
        }
        let setup = |read_only: bool| pod_spec(&json!({"volumes": [{"name": "tmp", "emptyDir": {}}], "initContainers": [{"name": "setup", "volumeMounts": mounts(&TMP_ONLY), "securityContext": {"readOnlyRootFilesystem": read_only}}], "containers": [{"name": "app"}]})).unwrap();
        assert_eq!(judge(&setup(false), &setup(true), &silent, &silent, &nothing), Judgement::default());
        assert!(judge(&setup(false), &setup(true), &silent, &TrialPod::default(), &nothing).unproven.is_some());
    }

    #[test]
    fn the_missing_volumes_are_named_once() {
        let directory = |container: &str, path: &str| WritableDirectory { container: container.into(), path: path.into() };
        assert_eq!(wanting(&[]), None);
        assert_eq!(wanting(&[directory("app", "/tmp"), directory("job", "/tmp"), directory("app", "/run")]).unwrap(), "with a read-only root the app needs an empty volume on /run and /tmp");
    }
}
