use std::collections::BTreeSet;
use std::fs::{self, DirEntry};
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{Container, EmptyDirVolumeSource, Pod, PodSpec, SecurityContext, Volume, VolumeMount};

use super::super::pod::containers;
use super::super::status::{Clock, PULLING, STUCK};
use super::{COMMAND, Report, VERSION, writes};
use crate::tools::paths::TMP;

pub const COPY: &str = "copy";
pub const ASK: &str = "image";
pub const COPIER: &str = "trial-image-copy";
const PREFIX: &str = "trial-image-";
const VOLUME: &str = "trial-image";
const DIRECTORY: &str = "/trial-image";
const BINARY: &str = "/trial-image/remediator";

pub fn own(name: &str) -> bool {
    name.starts_with(PREFIX)
}

pub fn step(index: usize) -> String {
    format!("{PREFIX}{index}")
}

pub fn covered(before: &PodSpec, after: &PodSpec) -> Vec<(String, Vec<String>)> {
    let empty: BTreeSet<&str> = after.volumes.iter().flatten().filter(|volume| volume.empty_dir.is_some()).map(|volume| volume.name.as_str()).collect();
    let places = |container: &Container| -> Vec<(String, String)> {
        container.volume_mounts.iter().flatten().map(|mount| (mount.name.clone(), mount.mount_path.trim_end_matches('/').to_string())).collect()
    };
    let new = |container: &Container| {
        let known = places(containers(before).find(|known| known.name == container.name)?);
        let paths: Vec<String> = places(container).into_iter().filter(|(name, path)| empty.contains(name.as_str()) && path != TMP && known.iter().all(|(_, known)| known != path)).map(|(_, path)| path).collect();
        (!paths.is_empty()).then(|| (container.name.clone(), paths))
    };
    containers(after).filter_map(new).collect()
}

pub fn add(spec: &mut PodSpec, before: &PodSpec, image: &str) {
    let mount = |read_only: bool| Some(vec![VolumeMount { name: VOLUME.into(), mount_path: DIRECTORY.into(), read_only: read_only.then_some(true), ..VolumeMount::default() }]);
    let args = |mode: &str, paths: Vec<String>| Some([COMMAND, mode].into_iter().map(String::from).chain(paths).collect());
    let mut steps: Vec<Container> = Vec::new();
    for (index, (name, paths)) in covered(before, spec).into_iter().enumerate() {
        let (Some(current), Some(changed)) = (containers(before).find(|container| container.name == name), containers(spec).find(|container| container.name == name)) else {
            continue;
        };
        let rights = SecurityContext { allow_privilege_escalation: Some(false), read_only_root_filesystem: Some(true), ..current.security_context.clone().unwrap_or_default() };
        let blank = Container { resources: current.resources.clone(), security_context: Some(rights), ..Container::default() };
        if steps.is_empty() {
            steps.push(Container { name: COPIER.into(), image: Some(image.to_string()), args: args(COPY, Vec::new()), volume_mounts: mount(false), ..blank.clone() });
        }
        let image = changed.image.clone();
        steps.push(Container { name: step(index), image, image_pull_policy: changed.image_pull_policy.clone(), command: Some(vec![BINARY.into()]), args: args(ASK, paths), volume_mounts: mount(true), ..blank });
    }
    if steps.is_empty() {
        return;
    }
    spec.volumes.get_or_insert_default().push(Volume { name: VOLUME.into(), empty_dir: Some(EmptyDirVolumeSource::default()), ..Volume::default() });
    spec.init_containers.get_or_insert_default().splice(0..0, steps);
}

pub fn problem(pod: &Pod, clock: &Clock) -> Option<String> {
    let statuses = pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten()).filter(|status| own(&status.name));
    let failed = statuses.filter_map(|status| status.state.as_ref()).find_map(|state| {
        let ended = state.terminated.as_ref().filter(|ended| ended.exit_code != 0);
        let stuck = |reason: &String| STUCK.contains(&reason.as_str()) || (PULLING.contains(&reason.as_str()) && clock.now >= clock.deadline);
        ended.map(|ended| format!("exit code {}, {}", ended.exit_code, ended.reason.as_deref().unwrap_or("unknown reason"))).or_else(|| state.waiting.as_ref()?.reason.clone().filter(stuck))
    });
    failed.map(|how| format!("the look into the image of the app failed ({how})"))
}

pub fn copy() -> Result<()> {
    fs::copy("/proc/self/exe", BINARY).with_context(|| format!("copy the operator to {BINARY}"))?;
    Ok(())
}

pub fn ask(paths: &[String]) -> Result<Report> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").context("read the mount points of the look")?;
    Ok(Report { look: VERSION, filled: held(Path::new("/"), &writes::mounts(&mounts), paths), ..Report::default() })
}

fn held(root: &Path, mounts: &BTreeSet<String>, paths: &[String]) -> Vec<String> {
    paths.iter().filter(|path| filled(root, mounts, path, 0)).cloned().collect()
}

fn filled(root: &Path, mounts: &BTreeSet<String>, path: &str, depth: usize) -> bool {
    let entries = match fs::read_dir(root.join(path.trim_start_matches('/'))) {
        Ok(entries) => entries,
        Err(error) => return error.kind() != ErrorKind::NotFound,
    };
    let counts = |entry: DirEntry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        let inner = writes::child(path, &name);
        match entry.metadata() {
            _ if writes::harmless(&name) || mounts.contains(&inner) => false,
            Ok(metadata) if metadata.is_dir() => filled(root, mounts, &inner, depth + 1),
            Ok(metadata) => !writes::hollow(&metadata),
            Err(_) => true,
        }
    };
    depth > writes::DEPTH || entries.flatten().any(counts)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::super::pod_spec;
    use super::*;

    fn spec(mounts: Value) -> PodSpec {
        let volumes = json!([{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}, {"name": "tmp", "emptyDir": {}}, {"name": "cache", "emptyDir": {}}]);
        let context = json!({"runAsUser": 1000, "capabilities": {"drop": ["NET_RAW"]}});
        let app = json!({"name": "app", "image": "app:1", "imagePullPolicy": "Always", "securityContext": context, "resources": {"limits": {"memory": "64Mi"}}, "volumeMounts": mounts});
        pod_spec(&json!({"volumes": volumes, "initContainers": [{"name": "setup", "image": "setup:1"}], "containers": [app, {"name": "exporter", "image": "exporter:1"}]})).unwrap()
    }

    #[test]
    fn only_an_empty_volume_that_is_new_can_hide_files_of_the_image() {
        let before = spec(json!([{"name": "data", "mountPath": "/data"}]));
        let asked = |mounts: Value| covered(&before, &spec(mounts));
        assert!(asked(json!([{"name": "data", "mountPath": "/data"}, {"name": "tmp", "mountPath": "/tmp/"}])).is_empty());
        assert!(asked(json!([{"name": "cache", "mountPath": "/data/"}, {"name": "data", "mountPath": "/store"}])).is_empty());
        assert_eq!(asked(json!([{"name": "cache", "mountPath": "/app/cache/"}, {"name": "tmp", "mountPath": "/run"}])), [("app".to_string(), vec!["/app/cache".to_string(), "/run".to_string()])]);
    }

    #[test]
    fn the_image_is_asked_before_the_app_starts() {
        let before = spec(json!([]));
        let mut after = spec(json!([{"name": "cache", "mountPath": "/app/cache"}]));
        after.containers[0].security_context.as_mut().unwrap().run_as_user = Some(0);
        let app = after.containers.clone();
        add(&mut after, &before, "operator");
        let rights = json!({"runAsUser": 1000, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["NET_RAW"]}});
        let limits = json!({"limits": {"memory": "64Mi"}});
        let expected = json!([
            {"name": "trial-image-copy", "image": "operator", "args": ["look", "copy"], "volumeMounts": [{"name": "trial-image", "mountPath": "/trial-image"}], "securityContext": rights, "resources": limits},
            {"name": "trial-image-0", "image": "app:1", "imagePullPolicy": "Always", "command": ["/trial-image/remediator"], "args": ["look", "image", "/app/cache"], "volumeMounts": [{"name": "trial-image", "mountPath": "/trial-image", "readOnly": true}], "securityContext": rights, "resources": limits},
            {"name": "setup", "image": "setup:1"}
        ]);
        assert_eq!(serde_json::to_value(&after.init_containers).unwrap(), expected);
        assert_eq!((after.containers == app, after.volumes.unwrap().last().unwrap().name.as_str()), (true, "trial-image"));
        let mut same = before.clone();
        add(&mut same, &before, "operator");
        assert_eq!(same, before);
    }

    #[test]
    fn an_image_that_keeps_files_in_a_directory_is_told_from_an_empty_one() {
        let root = tempfile::tempdir().unwrap();
        for path in ["etc/app", "opt/app/lib/__pycache__", "opt/app/empty/deep", "srv/app", "var/log/app"] {
            fs::create_dir_all(root.path().join(path)).unwrap();
        }
        for (path, text) in [("etc/app/app.conf", "a"), ("opt/app/lib/__pycache__/main.pyc", "a"), ("opt/app/empty/.keep", ""), ("srv/app/settings.yaml", "a")] {
            fs::write(root.path().join(path), text).unwrap();
        }
        std::os::unix::fs::symlink("/dev/stdout", root.path().join("var/log/app/access.log")).unwrap();
        let mounts = BTreeSet::from(["/srv/app/settings.yaml".to_string()]);
        let paths = ["/etc", "/etc/app", "/opt/app", "/srv/app", "/missing", "/var/log/app", "/etc/app/app.conf"].map(String::from);
        assert_eq!(held(root.path(), &mounts, &paths), ["/etc", "/etc/app", "/var/log/app", "/etc/app/app.conf"]);
    }

    #[test]
    fn a_look_into_the_image_that_fails_is_told_from_the_app() {
        let clock = |deadline: i64| Clock { now: 100, deadline, ready_seconds: 0, copied: None };
        let told = |name: &str, state: Value, deadline: i64| {
            let status = json!({"name": name, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": state});
            problem(&serde_json::from_value(json!({"status": {"initContainerStatuses": [status]}})).unwrap(), &clock(deadline))
        };
        let ended = |code: i32| json!({"terminated": {"exitCode": code, "reason": "StartError"}});
        let waiting = |reason: &str| json!({"waiting": {"reason": reason}});
        assert_eq!(told("trial-image-0", ended(128), 200).as_deref(), Some("the look into the image of the app failed (exit code 128, StartError)"));
        assert_eq!(told("trial-image-0", waiting("CreateContainerError"), 200).as_deref(), Some("the look into the image of the app failed (CreateContainerError)"));
        assert_eq!(told("trial-image-copy", waiting("ErrImagePull"), 50).as_deref(), Some("the look into the image of the app failed (ErrImagePull)"));
        for (name, state) in [("trial-image-0", ended(0)), ("trial-image-copy", waiting("ErrImagePull")), ("trial-image-0", waiting("PodInitializing")), ("setup", ended(1))] {
            assert_eq!(told(name, state, 200), None, "{name}");
        }
    }
}
