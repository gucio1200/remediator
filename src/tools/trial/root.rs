use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Container, PodSpec, Volume};

use super::pod::{containers, containers_mut};
use super::volumes::listed;
use crate::api::{PageKind, PodOutcome, TrialLook, TrialPod, WritableDirectory};
use crate::tools::page;
use crate::tools::paths::{TMP, on_volume};
use crate::tools::posture::ContainerEvidence;

const ALWAYS: &str = "Always";
const HARMLESS: [&str; 2] = ["/__pycache__/", "/__pycache__"];
const FOLLOWED: usize = 100;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Judgement {
    pub directories: Vec<WritableDirectory>,
    pub blocked: Option<String>,
    pub unproven: Option<String>,
}

impl Judgement {
    pub fn and(self, other: Judgement) -> Judgement {
        let blocked = self.blocked.or(other.blocked);
        let directories = if blocked.is_some() { Vec::new() } else { self.directories.into_iter().chain(other.directories).collect() };
        Judgement { directories, blocked, unproven: self.unproven.or(other.unproven) }
    }
}

fn read_only(container: &Container) -> bool {
    container.security_context.as_ref().and_then(|context| context.read_only_root_filesystem) == Some(true)
}

pub fn turned<'a>(control: &PodSpec, candidate: &'a PodSpec) -> Vec<&'a Container> {
    let before = |name: &str| containers(control).any(|container| container.name == name && read_only(container));
    containers(candidate).filter(|container| read_only(container) && !before(&container.name)).collect()
}

pub fn only_adds_room(control: &PodSpec, candidate: &PodSpec) -> bool {
    let known: BTreeSet<&str> = control.volumes.iter().flatten().map(|volume| volume.name.as_str()).collect();
    let (kept, added): (Vec<&Volume>, Vec<&Volume>) = candidate.volumes.iter().flatten().partition(|volume| known.contains(volume.name.as_str()));
    if added.is_empty() || added.iter().any(|volume| volume.empty_dir.is_none()) {
        return false;
    }
    let added: BTreeSet<&str> = added.iter().map(|volume| volume.name.as_str()).collect();
    let mut rest = PodSpec { volumes: Some(kept.into_iter().cloned().collect()), ..candidate.clone() };
    for mounts in containers_mut(&mut rest).filter(|container| read_only(container)).filter_map(|container| container.volume_mounts.as_mut()) {
        mounts.retain(|mount| !added.contains(mount.name.as_str()));
    }
    without_empty_lists(rest) == without_empty_lists(control.clone())
}

fn without_empty_lists(mut spec: PodSpec) -> PodSpec {
    spec.volumes = spec.volumes.filter(|volumes| !volumes.is_empty());
    for container in containers_mut(&mut spec) {
        container.volume_mounts = container.volume_mounts.take().filter(|mounts| !mounts.is_empty());
    }
    spec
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

fn answered(pod: &TrialPod, container: &str) -> bool {
    let pages = look(pod, container).map(|look| look.pages.as_slice()).unwrap_or_default();
    let served = pages.iter().any(|page| page.kind != PageKind::Probe && page::opened(page.status));
    let broken = pages.iter().any(|page| page::failing(page.status) && (page.kind != PageKind::Port || page.status.is_some()));
    pod.outcome == PodOutcome::Healthy && served && !broken
}

fn cause(look: Option<&TrialLook>) -> String {
    look.and_then(|look| look.problem.as_deref()).map(|problem| format!(" ({problem})")).unwrap_or_default()
}

pub fn without_tmp(before: &PodSpec, after: &PodSpec) -> Vec<WritableDirectory> {
    let open = turned(before, after).into_iter().filter(|container| !on_volume(TMP, &writable(after, container)));
    open.map(|container| WritableDirectory { container: container.name.clone(), path: TMP.to_string() }).collect()
}

pub fn uncovered(before: &PodSpec, after: &PodSpec, records: &BTreeMap<String, ContainerEvidence>) -> BTreeMap<String, Vec<String>> {
    let open = |container: &Container| {
        let covered: Vec<String> = writable(after, container).into_iter().chain([TMP.to_string()]).collect();
        let writes = records.get(&container.name).into_iter().flat_map(|record| &record.writes);
        writes.filter(|path| !harmless(path) && !on_volume(path, &covered)).take(FOLLOWED).cloned().collect()
    };
    turned(before, after).into_iter().map(|container| (container.name.clone(), open(container))).collect()
}

pub fn judge(before: &PodSpec, after: &PodSpec, control: &TrialPod, candidate: &TrialPod, recorded: &BTreeMap<String, ContainerEvidence>, ends: bool) -> Judgement {
    let mut found = Judgement::default();
    let finished = ends && control.outcome == PodOutcome::Completed && candidate.outcome == PodOutcome::Completed;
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
        let followed = |path: &String| writes.is_some_and(|writes| writes.followed.contains(path));
        let noted = || record.and_then(|record| record.writes.iter().find(|path| !harmless(path) && !on_volume(path, &covered) && !followed(path))).map(|path| format!("{name} was recorded writing to {path}"));
        let once = after.init_containers.iter().flatten().any(|init| init.name == name && init.restart_policy.as_deref() != Some(ALWAYS));
        let ran = finished || (once && started);
        let watched = record.is_some_and(|record| record.complete && record.files);
        let (blind, unseen) = match writes {
            _ if ran => (None, None),
            None => (None, Some(format!("nothing shows where {name} writes{}", cause(current)))),
            Some(writes) if !writes.complete => (None, Some(format!("the trial did not get through all files of {name}"))),
            Some(_) if watched => (None, None),
            Some(_) if !answered(control, name) => (Some(format!("no page of {name} answered well in the trial, so it only shows where {name} writes at its start")), None),
            Some(_) if !answered(candidate, name) => (None, Some(format!("no page of {name} answered well with the change{}", cause(changed)))),
            Some(_) => (None, None),
        };
        found.blocked = found.blocked.or(replaced).or_else(noted).or(blind);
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
        let writes = TrialWrites { directories: own(directories), files: own(files), complete: true, ..TrialWrites::default() };
        let pages = vec![Page { port: 3000, path: "/".into(), status, ..Page::default() }];
        TrialPod { outcome: PodOutcome::Healthy, looks: vec![TrialLook { container: "app".into(), pages, writes: Some(writes), ..TrialLook::default() }], ..TrialPod::default() }
    }

    fn recorded(writes: &[&str], files: bool) -> BTreeMap<String, ContainerEvidence> {
        let writes = writes.iter().map(|path| path.to_string()).collect();
        BTreeMap::from([("app".to_string(), ContainerEvidence { complete: true, files, writes, ..ContainerEvidence::default() })])
    }

    fn verdict(volumes: &[(&str, &str)], control: &TrialPod, records: &BTreeMap<String, ContainerEvidence>) -> (Vec<String>, Option<String>, Option<String>) {
        let found = judge(&pod(mounts(volumes), false), &pod(mounts(volumes), true), control, control, records, false);
        (found.directories.into_iter().map(|directory| directory.path).collect(), found.blocked, found.unproven)
    }

    #[test]
    fn only_an_empty_volume_for_a_root_that_is_read_only_already_counts_as_more_room() {
        let spec = |volumes: Value, mounts: Value, image: &str, locked: bool| {
            let app = json!({"name": "app", "image": image, "securityContext": {"readOnlyRootFilesystem": locked}, "volumeMounts": mounts});
            pod_spec(&json!({"volumes": volumes, "containers": [app, {"name": "helper", "image": "helper:1"}]})).unwrap()
        };
        let (none, room) = (json!([]), json!([{"name": "room", "mountPath": "/tmp"}]));
        let before = |locked: bool| spec(none.clone(), none.clone(), "app:1", locked);
        let after = |volume: Value, image: &str, locked: bool| spec(json!([volume]), room.clone(), image, locked);
        let empty = json!({"name": "room", "emptyDir": {}});
        let bare = pod_spec(&json!({"containers": [{"name": "app", "image": "app:1", "securityContext": {"readOnlyRootFilesystem": true}}, {"name": "helper", "image": "helper:1"}]})).unwrap();
        assert!(only_adds_room(&before(true), &after(empty.clone(), "app:1", true)));
        assert!(only_adds_room(&bare, &after(empty.clone(), "app:1", true)));
        assert!(!only_adds_room(&before(true), &before(true)), "nothing is added");
        assert!(!only_adds_room(&before(false), &after(empty.clone(), "app:1", false)), "the volume could hide files the app wrote to its root");
        assert!(!only_adds_room(&before(false), &after(empty.clone(), "app:1", true)), "the root becomes read-only");
        assert!(!only_adds_room(&before(true), &after(empty, "app:2", true)), "the image changes too");
        assert!(!only_adds_room(&before(true), &after(json!({"name": "room", "persistentVolumeClaim": {"claimName": "room"}}), "app:1", true)), "the volume is not empty");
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
    fn a_recorded_path_that_the_look_followed_does_not_block() {
        let mut control = seen(&["/var/tmp"], &[], Some(200));
        control.looks[0].writes.as_mut().unwrap().followed = vec!["/logs/access.log".into(), "/spool/x".into()];
        assert_eq!(verdict(&TMP_ONLY, &control, &recorded(&["/logs/access.log", "/spool/x"], true)), (vec!["/var/tmp".into()], None, None));
        assert_eq!(verdict(&TMP_ONLY, &control, &recorded(&["/logs/access.log", "/logs/error.log"], true)).1.as_deref(), Some("app was recorded writing to /logs/error.log"));
    }

    #[test]
    fn only_recorded_paths_without_a_volume_are_followed() {
        let records = recorded(&["/data/x", "/tmp/x", "/dev/null", "/etc/hosts", "/etc/resolv.conf", "/app/__pycache__/a.pyc", "/settings/x"], true);
        let volumes = || mounts(&[("data", "/data"), ("settings", "/settings")]);
        let open = |before: bool, records: &BTreeMap<String, ContainerEvidence>| uncovered(&pod(volumes(), before), &pod(volumes(), true), records);
        assert_eq!(open(false, &records), BTreeMap::from([("app".to_string(), vec!["/etc/resolv.conf".to_string(), "/settings/x".to_string()])]));
        assert_eq!(open(false, &BTreeMap::new()), BTreeMap::from([("app".to_string(), Vec::new())]));
        assert!(open(true, &records).is_empty());
        let many: Vec<String> = (0..=FOLLOWED).map(|number| format!("/cache/{number}")).collect();
        let many = recorded(&many.iter().map(String::as_str).collect::<Vec<_>>(), true);
        assert_eq!(open(false, &many)["app"].len(), FOLLOWED);
    }

    #[test]
    fn an_opened_page_or_a_recording_with_files_completes_the_own_look() {
        let blocked = |control: &TrialPod, records: &BTreeMap<String, ContainerEvidence>| verdict(&TMP_ONLY, control, records).1.unwrap_or_default();
        let nothing = BTreeMap::new();
        for status in [None, Some(301), Some(308), Some(400), Some(401), Some(403), Some(404), Some(421), Some(500)] {
            assert!(blocked(&seen(&[], &[], status), &nothing).starts_with("no page of app answered well in the trial"), "{status:?}");
            assert_eq!(blocked(&seen(&[], &[], status), &recorded(&[], true)), "");
            assert!(!blocked(&seen(&[], &[], status), &recorded(&[], false)).is_empty());
        }
        let mut partly = seen(&[], &[], Some(200));
        partly.looks[0].writes.as_mut().unwrap().complete = false;
        for records in [&nothing, &recorded(&[], true)] {
            assert_eq!(verdict(&TMP_ONLY, &partly, records), (vec![], None, Some("the trial did not get through all files of app".into())));
        }
        let unseen = TrialPod { looks: Vec::new(), ..seen(&[], &[], None) };
        assert_eq!(verdict(&TMP_ONLY, &unseen, &recorded(&[], true)).2.as_deref(), Some("nothing shows where app writes"));
    }

    #[test]
    fn only_a_page_of_a_healthy_app_that_opens_well_is_a_proof() {
        let with = |outcome: PodOutcome, pages: &[(PageKind, i32, Option<u16>)]| {
            let mut pod = seen(&["/tmp"], &[], None);
            pod.outcome = outcome;
            pod.looks[0].pages = pages.iter().map(|(kind, port, status)| Page { kind: *kind, port: *port, path: "/".into(), status: *status, ..Page::default() }).collect();
            verdict(&TMP_ONLY, &pod, &BTreeMap::new()) == (vec![], None, None)
        };
        use PageKind::{Port, Probe, Web};
        assert!(with(PodOutcome::Healthy, &[(Web, 80, Some(200)), (Probe, 80, Some(204)), (Port, 1883, None)]));
        assert!(with(PodOutcome::Healthy, &[(Port, 80, Some(200)), (Web, 81, Some(404))]));
        assert!(!with(PodOutcome::Running, &[(Web, 80, Some(200))]));
        assert!(!with(PodOutcome::Healthy, &[(Probe, 80, Some(200))]));
        for other in [(Web, 80, Some(500)), (Web, 80, None), (Probe, 80, None), (Port, 81, Some(503))] {
            assert!(!with(PodOutcome::Healthy, &[(Web, 82, Some(200)), other]), "{other:?}");
        }
    }

    #[test]
    fn a_look_that_did_not_work_is_no_reason_against_a_read_only_root() {
        let nothing = BTreeMap::new();
        let (before, after) = (pod(mounts(&TMP_ONLY), false), pod(mounts(&TMP_ONLY), true));
        let judged = |control: &TrialPod, candidate: &TrialPod| judge(&before, &after, control, candidate, &nothing, false);
        let open = |unproven: &str| Judgement { unproven: Some(unproven.into()), ..Judgement::default() };
        let failed = TrialPod { looks: vec![TrialLook { container: "app".into(), problem: Some("refused".into()), ..TrialLook::default() }], ..seen(&[], &[], None) };
        let fine = seen(&[], &[], Some(200));
        assert_eq!(judged(&failed, &fine), open("nothing shows where app writes (refused)"));
        assert_eq!(judged(&fine, &failed), open("no page of app answered well with the change (refused)"));
        assert_eq!(judged(&fine, &fine), Judgement::default());
        let done = TrialPod { outcome: PodOutcome::Completed, ..TrialPod::default() };
        assert_eq!(judge(&before, &after, &done, &done, &nothing, true), Judgement::default());
        assert_eq!(judged(&done, &done), open("nothing shows where app writes"));
    }

    #[test]
    fn a_page_that_fails_for_want_of_a_directory_still_names_the_directory() {
        let (before, after) = (pod(mounts(&TMP_ONLY), false), pod(mounts(&TMP_ONLY), true));
        let found = judge(&before, &after, &seen(&["/app/config"], &[], Some(200)), &seen(&[], &[], Some(500)), &BTreeMap::new(), false);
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
            assert_eq!(judge(&pod(json!([]), before), &pod(json!([]), after), &silent, &silent, &nothing, false), Judgement::default(), "{before} {after}");
        }
        let setup = |read_only: bool| pod_spec(&json!({"volumes": [{"name": "tmp", "emptyDir": {}}], "initContainers": [{"name": "setup", "volumeMounts": mounts(&TMP_ONLY), "securityContext": {"readOnlyRootFilesystem": read_only}}], "containers": [{"name": "app"}]})).unwrap();
        assert_eq!(judge(&setup(false), &setup(true), &silent, &silent, &nothing, false), Judgement::default());
        assert!(judge(&setup(false), &setup(true), &silent, &TrialPod::default(), &nothing, false).unproven.is_some());
    }

    #[test]
    fn a_reason_against_the_root_leaves_no_volume_to_add() {
        let wanted = Judgement { directories: vec![WritableDirectory { container: "app".into(), path: "/run".into() }], blocked: None, unproven: Some("unseen".into()) };
        let blocked = Judgement { blocked: Some("hidden".into()), ..Judgement::default() };
        assert_eq!(Judgement::default().and(wanted.clone()), wanted);
        assert_eq!(blocked.and(wanted), Judgement { directories: Vec::new(), blocked: Some("hidden".into()), unproven: Some("unseen".into()) });
    }

    #[test]
    fn the_missing_volumes_are_named_once() {
        let directory = |container: &str, path: &str| WritableDirectory { container: container.into(), path: path.into() };
        assert_eq!(wanting(&[]), None);
        assert_eq!(wanting(&[directory("app", "/tmp"), directory("job", "/tmp"), directory("app", "/run")]).unwrap(), "with a read-only root the app needs an empty volume on /run and /tmp");
    }
}
