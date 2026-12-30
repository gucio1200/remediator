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

fn doubt(control: &TrialPod, candidate: &TrialPod, container: &str) -> Option<String> {
    let seen = look(control, container);
    match seen.and_then(|look| look.writes.as_ref()) {
        None => {
            let problem = seen.and_then(|look| look.problem.as_deref()).map(|problem| format!(" ({problem})")).unwrap_or_default();
            Some(format!("nothing shows where {container} writes{problem}"))
        }
        Some(writes) if !writes.complete => Some(format!("the trial did not get through all files of {container}")),
        Some(_) if !answered(seen) || !answered(look(candidate, container)) => Some(format!("no page of {container} answered in the trial, so it only shows where {container} writes at its start")),
        Some(_) => None,
    }
}

pub fn judge(before: &PodSpec, after: &PodSpec, control: &TrialPod, candidate: &TrialPod, recorded: &BTreeMap<String, ContainerEvidence>) -> Judgement {
    let mut found = Judgement::default();
    let finished = control.outcome == PodOutcome::Completed && candidate.outcome == PodOutcome::Completed;
    let started = matches!(candidate.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    for container in turned(before, after) {
        let name = container.name.as_str();
        let mounts = writable(after, container);
        let writes = look(control, name).and_then(|look| look.writes.as_ref());
        let record = recorded.get(name).filter(|record| record.complete && record.files);
        let own = writes.iter().flat_map(|writes| &writes.directories).map(String::as_str);
        let missing: BTreeSet<&str> = own.chain([TMP]).filter(|path| !on_volume(path, &mounts)).collect();
        let covered: Vec<String> = mounts.iter().map(String::as_str).chain(missing.iter().copied()).map(String::from).collect();
        let changed = writes.iter().flat_map(|writes| &writes.files).find(|path| !on_volume(path, &covered)).map(|path| format!("{name} changes {path}, which its image brings"));
        let noted = || record.and_then(|record| record.writes.iter().find(|path| !harmless(path) && !on_volume(path, &covered))).map(|path| format!("{name} was recorded writing to {path}"));
        if found.blocked.is_none() {
            found.blocked = changed.or_else(noted);
        }
        found.directories.extend(missing.into_iter().map(|path| WritableDirectory { container: name.to_string(), path: path.to_string() }));
        let once = after.init_containers.iter().flatten().any(|init| init.name == name && init.restart_policy.as_deref() != Some(ALWAYS));
        if found.unproven.is_none() && record.is_none() && !finished && !(once && started) {
            found.unproven = doubt(control, candidate, name);
        }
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
        let doubt = |control: &TrialPod, records: &BTreeMap<String, ContainerEvidence>| verdict(&TMP_ONLY, control, records).2.unwrap_or_default();
        let nothing = BTreeMap::new();
        for status in [None, Some(500)] {
            assert!(doubt(&seen(&[], &[], status), &nothing).starts_with("no page of app answered in the trial"));
            assert_eq!(doubt(&seen(&[], &[], status), &recorded(&[], true)), "");
            assert!(!doubt(&seen(&[], &[], status), &recorded(&[], false)).is_empty());
        }
        let mut partly = seen(&[], &[], Some(200));
        partly.looks[0].writes.as_mut().unwrap().complete = false;
        assert_eq!(doubt(&partly, &nothing), "the trial did not get through all files of app");
        partly.looks[0] = TrialLook { container: "app".into(), problem: Some("refused".into()), ..TrialLook::default() };
        assert_eq!(doubt(&partly, &nothing), "nothing shows where app writes (refused)");
        assert_eq!(doubt(&TrialPod { outcome: PodOutcome::Completed, ..TrialPod::default() }, &nothing), "");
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
