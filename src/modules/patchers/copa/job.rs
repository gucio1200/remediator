use std::collections::BTreeMap;

use k8s_openapi::api::batch::v1::{Job, JobSpec};
use k8s_openapi::api::core::v1::{
    AppArmorProfile, Capabilities, ConfigMapVolumeSource, Container, EmptyDirVolumeSource, EnvVar, ExecAction, KeyToPath, PodSecurityContext, PodSpec,
    PodTemplateSpec, Probe, ResourceRequirements, SeccompProfile, Secret, SecretVolumeSource, SecurityContext, Volume, VolumeMount,
};
use k8s_openapi::ByteString;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use kube::api::ObjectMeta;
use kube::{Resource, ResourceExt};

use super::runner::{BUILDKIT_ADDRESS, COMMAND, Request};
use crate::api::{PatchingSpec, RegistryAuthType};
use crate::modules::forges::Ticket;

pub const RUNNER: &str = "patch";
pub const BUILDKIT: &str = "buildkitd";
pub const KEY_FILE: &str = "/cosign/cosign.key";
pub const TICKET_FILE: &str = "/handover/ticket";
pub const SCRATCH: &str = "/tmp";
const KEY_DIR: &str = "/cosign";
const TICKET_DIR: &str = "/handover";
const TICKET: &str = "ticket";
const DOCKER_DIR: &str = "/docker";
const CONFIG_DIR: &str = "/etc/buildkit";
const BUILDKIT_STATE: &str = "/home/user/.local/share/buildkit";
const BUILDKIT_USER: i64 = 1000;
const RUNNER_USER: i64 = 65532;
const SECRET_MODE: i32 = 0o444;

pub struct JobPlan<'a> {
    pub name: String,
    pub namespace: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub runner_image: &'a str,
    pub buildkit_image: &'a str,
    pub patching: &'a PatchingSpec,
    pub request: Request,
    pub deadline_seconds: i64,
}

pub fn build(plan: &JobPlan) -> Job {
    Job {
        metadata: ObjectMeta {
            name: Some(plan.name.clone()),
            namespace: Some(plan.namespace.clone()),
            labels: Some(plan.labels.clone()),
            annotations: Some(plan.annotations.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(JobSpec {
            backoff_limit: Some(0),
            active_deadline_seconds: Some(plan.deadline_seconds),
            ttl_seconds_after_finished: Some(i32::try_from(plan.patching.ttl_seconds_after_finished).unwrap_or(i32::MAX)),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta { labels: Some(plan.labels.clone()), annotations: Some(plan.annotations.clone()), ..ObjectMeta::default() }),
                spec: Some(pod(plan)),
            },
            ..JobSpec::default()
        }),
        status: None,
    }
}

pub fn handover(job: &Job, ticket: &Ticket) -> anyhow::Result<Secret> {
    Ok(Secret {
        metadata: ObjectMeta {
            name: Some(job.name_any()),
            namespace: job.namespace(),
            labels: job.metadata.labels.clone(),
            owner_references: job.owner_ref(&()).map(|owner| vec![owner]),
            ..ObjectMeta::default()
        },
        immutable: Some(true),
        data: Some(BTreeMap::from([(TICKET.to_string(), ByteString(serde_json::to_vec(ticket)?))])),
        ..Secret::default()
    })
}

fn pod(plan: &JobPlan) -> PodSpec {
    PodSpec {
        restart_policy: Some("Never".into()),
        automount_service_account_token: Some(false),
        enable_service_links: Some(false),
        termination_grace_period_seconds: Some(30),
        security_context: Some(PodSecurityContext {
            run_as_non_root: Some(true),
            seccomp_profile: Some(SeccompProfile { type_: "RuntimeDefault".into(), localhost_profile: None }),
            ..PodSecurityContext::default()
        }),
        node_selector: Some(plan.patching.node_selector.clone()).filter(|wanted| !wanted.is_empty()),
        init_containers: Some(vec![buildkit(plan)]),
        containers: vec![runner(plan)],
        volumes: Some(volumes(plan)),
        ..PodSpec::default()
    }
}

fn buildkit(plan: &JobPlan) -> Container {
    let patching = plan.patching;
    let mut mounts = vec![mount("buildkit", BUILDKIT_STATE, false)];
    let mut args = strings(&["--addr", BUILDKIT_ADDRESS, "--oci-worker-no-process-sandbox"]);
    if !patching.buildkit_config.is_empty() {
        mounts.push(mount("buildkit-config", CONFIG_DIR, true));
        args.extend(strings(&["--config", &format!("{CONFIG_DIR}/buildkitd.toml")]));
    }
    Container {
        name: BUILDKIT.into(),
        image: Some(plan.buildkit_image.into()),
        image_pull_policy: Some("IfNotPresent".into()),
        args: Some(args),
        restart_policy: Some("Always".into()),
        startup_probe: Some(Probe {
            exec: Some(ExecAction { command: Some(strings(&["buildctl", "--addr", BUILDKIT_ADDRESS, "debug", "workers"])) }),
            period_seconds: Some(2),
            timeout_seconds: Some(5),
            failure_threshold: Some(150),
            ..Probe::default()
        }),
        resources: Some(resources(("250m", "512Mi", &patching.resources.storage), (&patching.resources.cpu, &patching.resources.memory, &patching.resources.storage))),
        security_context: Some(SecurityContext {
            run_as_user: Some(BUILDKIT_USER),
            run_as_group: Some(BUILDKIT_USER),
            run_as_non_root: Some(true),
            seccomp_profile: Some(SeccompProfile { type_: "Unconfined".into(), localhost_profile: None }),
            app_armor_profile: Some(AppArmorProfile { type_: "Unconfined".into(), localhost_profile: None }),
            ..SecurityContext::default()
        }),
        volume_mounts: Some(mounts),
        ..Container::default()
    }
}

fn runner(plan: &JobPlan) -> Container {
    let patching = plan.patching;
    let mut mounts = vec![mount("tmp", SCRATCH, false)];
    let mut env = vec![variable("HOME", SCRATCH), variable("RUST_LOG", "info")];
    if patching.registry_auth.kind == RegistryAuthType::DockerConfigSecret {
        mounts.push(mount("docker", DOCKER_DIR, true));
        env.push(variable("DOCKER_CONFIG", DOCKER_DIR));
    }
    if patching.signing.is_some() {
        mounts.push(mount("cosign", KEY_DIR, true));
    }
    if plan.request.ticket.is_some() {
        mounts.push(mount("handover", TICKET_DIR, true));
    }
    let mut args = vec![COMMAND.to_string()];
    args.extend(plan.request.args());
    Container {
        name: RUNNER.into(),
        image: Some(plan.runner_image.into()),
        image_pull_policy: Some("IfNotPresent".into()),
        args: Some(args),
        env: Some(env),
        resources: Some(resources(("100m", "128Mi", "100Mi"), ("1", "1Gi", if plan.request.ticket.is_some() { &patching.resources.storage } else { "2Gi" }))),
        security_context: Some(SecurityContext {
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            run_as_non_root: Some(true),
            run_as_user: Some(RUNNER_USER),
            run_as_group: Some(RUNNER_USER),
            capabilities: Some(Capabilities { drop: Some(vec!["ALL".into()]), add: None }),
            seccomp_profile: Some(SeccompProfile { type_: "RuntimeDefault".into(), localhost_profile: None }),
            ..SecurityContext::default()
        }),
        termination_message_policy: Some("FallbackToLogsOnError".into()),
        volume_mounts: Some(mounts),
        ..Container::default()
    }
}

fn volumes(plan: &JobPlan) -> Vec<Volume> {
    let patching = plan.patching;
    let scratch: &str = if plan.request.ticket.is_some() { &patching.resources.storage } else { "1Gi" };
    let mut volumes = vec![empty_dir("buildkit", &patching.resources.storage), empty_dir("tmp", scratch)];
    if patching.registry_auth.kind == RegistryAuthType::DockerConfigSecret {
        let items = vec![KeyToPath { key: ".dockerconfigjson".into(), path: "config.json".into(), ..KeyToPath::default() }];
        volumes.push(secret("docker", &patching.registry_auth.secret, Some(items)));
    }
    if let Some(signing) = &patching.signing {
        volumes.push(secret("cosign", &signing.secret, None));
    }
    if plan.request.ticket.is_some() {
        volumes.push(secret("handover", &plan.name, None));
    }
    if !patching.buildkit_config.is_empty() {
        volumes.push(Volume {
            name: "buildkit-config".into(),
            config_map: Some(ConfigMapVolumeSource { name: patching.buildkit_config.clone(), ..ConfigMapVolumeSource::default() }),
            ..Volume::default()
        });
    }
    volumes
}

fn resources(requests: (&str, &str, &str), limits: (&str, &str, &str)) -> ResourceRequirements {
    let quantities = |(cpu, memory, storage): (&str, &str, &str)| Some(BTreeMap::from([("cpu", cpu), ("memory", memory), ("ephemeral-storage", storage)].map(|(name, value)| (name.to_string(), Quantity(value.to_string())))));
    ResourceRequirements { requests: quantities(requests), limits: quantities(limits), ..ResourceRequirements::default() }
}

fn empty_dir(name: &str, size: &str) -> Volume {
    Volume {
        name: name.into(),
        empty_dir: Some(EmptyDirVolumeSource { size_limit: Some(Quantity(size.into())), ..EmptyDirVolumeSource::default() }),
        ..Volume::default()
    }
}

fn secret(name: &str, secret_name: &str, items: Option<Vec<KeyToPath>>) -> Volume {
    Volume {
        name: name.into(),
        secret: Some(SecretVolumeSource { secret_name: Some(secret_name.into()), items, default_mode: Some(SECRET_MODE), optional: Some(false), ..SecretVolumeSource::default() }),
        ..Volume::default()
    }
}

fn mount(name: &str, path: &str, read_only: bool) -> VolumeMount {
    VolumeMount { name: name.into(), mount_path: path.into(), read_only: read_only.then_some(true), ..VolumeMount::default() }
}

fn variable(name: &str, value: &str) -> EnvVar {
    EnvVar { name: name.into(), value: Some(value.into()), value_from: None }
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::api::{RegistryAuthSpec, SigningSpec};

    fn request() -> Request {
        Request {
            image: "docker.io/speed/latest@sha256:ba63bc8396e5ea334b58b96d925cd173957649935abb88efc9d8ada112cc45f8".into(),
            target: "ghcr.io/example/patched/docker.io/speed/latest:v2.0.9-patched".into(),
            platform: "linux/amd64".into(),
            buildkit: BUILDKIT_ADDRESS.into(),
            timeout_seconds: 3300,
            source: None,
            key: None,
            transparency_log: false,
            ticket: None,
            scratch: PathBuf::from(SCRATCH),
        }
    }

    fn job(patching: &PatchingSpec, request: Request) -> Job {
        build(&JobPlan {
            name: "latest-0a1b2c3d".into(),
            namespace: "remediator-patch".into(),
            labels: BTreeMap::from([("app.kubernetes.io/managed-by".to_string(), "remediator".to_string())]),
            annotations: BTreeMap::new(),
            runner_image: "ghcr.io/example/remediator:main@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            buildkit_image: "docker.io/moby/buildkit:v0.35.2-rootless@sha256:2222222222222222222222222222222222222222222222222222222222222222",
            patching,
            request,
            deadline_seconds: 3600,
        })
    }

    fn pod(job: &Job) -> PodSpec {
        job.spec.clone().unwrap().template.spec.unwrap()
    }

    fn signed() -> PatchingSpec {
        PatchingSpec {
            registry_prefix: "ghcr.io/example/patched".into(),
            registry_auth: RegistryAuthSpec { kind: RegistryAuthType::DockerConfigSecret, secret: "ghcr-push".into() },
            signing: Some(SigningSpec { secret: "cosign-key".into(), transparency_log: false }),
            package_repository: "https://github.com/example/patched".into(),
            ..PatchingSpec::default()
        }
    }

    #[test]
    fn jobs_run_once_within_the_deadline_and_clean_up() {
        let job = job(&PatchingSpec::default(), request());
        let spec = job.spec.clone().unwrap();
        assert_eq!(spec.backoff_limit, Some(0));
        assert_eq!(spec.active_deadline_seconds, Some(3600));
        assert_eq!(spec.ttl_seconds_after_finished, Some(86400));
        assert_eq!(job.metadata.namespace.as_deref(), Some("remediator-patch"));
        let pod = pod(&job);
        assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
        assert_eq!(pod.automount_service_account_token, Some(false));
        assert_eq!(pod.enable_service_links, Some(false));
        assert_eq!(pod.service_account_name, None);
    }

    #[test]
    fn buildkit_is_a_rootless_native_sidecar() {
        let pod = pod(&job(&PatchingSpec::default(), request()));
        let sidecars = pod.init_containers.unwrap();
        assert_eq!(sidecars.len(), 1);
        let buildkit = &sidecars[0];
        assert_eq!(buildkit.name, BUILDKIT);
        assert_eq!(buildkit.restart_policy.as_deref(), Some("Always"));
        assert_eq!(buildkit.args.clone().unwrap(), ["--addr", BUILDKIT_ADDRESS, "--oci-worker-no-process-sandbox"]);
        let security = buildkit.security_context.clone().unwrap();
        assert_eq!(security.run_as_user, Some(1000));
        assert_eq!(security.run_as_non_root, Some(true));
        assert_eq!(security.privileged, None);
        assert_eq!(security.seccomp_profile.unwrap().type_, "Unconfined");
        assert_eq!(security.app_armor_profile.unwrap().type_, "Unconfined");
        let probe = buildkit.startup_probe.clone().unwrap().exec.unwrap().command.unwrap();
        assert_eq!(probe, ["buildctl", "--addr", BUILDKIT_ADDRESS, "debug", "workers"]);
        let limits = buildkit.resources.clone().unwrap().limits.unwrap();
        assert_eq!(limits["cpu"], Quantity("2".into()));
        assert_eq!(limits["memory"], Quantity("4Gi".into()));
        assert_eq!(limits["ephemeral-storage"], Quantity("20Gi".into()));
        assert_eq!(buildkit.resources.clone().unwrap().requests.unwrap()["ephemeral-storage"], Quantity("20Gi".into()));
        let state = pod.volumes.unwrap().into_iter().find(|volume| volume.name == "buildkit").unwrap();
        assert_eq!(state.empty_dir.unwrap().size_limit, Some(Quantity("20Gi".into())));
    }

    #[test]
    fn no_group_owns_the_volumes_because_buildkit_copies_whole_images_in_a_folder_of_a_foreign_group() {
        let pod = pod(&job(&signed(), request()));
        assert_eq!(pod.security_context.unwrap().fs_group, None);
        assert!(pod.volumes.unwrap().iter().filter_map(|volume| volume.secret.as_ref()).all(|secret| secret.default_mode == Some(0o444)));
    }

    #[test]
    fn the_runner_is_locked_down_and_gets_the_request() {
        let request = request();
        let pod = pod(&job(&PatchingSpec::default(), request.clone()));
        let runner = &pod.containers[0];
        assert_eq!(runner.name, RUNNER);
        let mut args = vec!["patch-image".to_string()];
        args.extend(request.args());
        assert_eq!(runner.args.clone().unwrap(), args);
        let security = runner.security_context.clone().unwrap();
        assert_eq!(security.allow_privilege_escalation, Some(false));
        assert_eq!(security.read_only_root_filesystem, Some(true));
        assert_eq!(security.capabilities.unwrap().drop.unwrap(), ["ALL"]);
        assert_eq!(security.seccomp_profile.unwrap().type_, "RuntimeDefault");
        assert_eq!(runner.termination_message_policy.as_deref(), Some("FallbackToLogsOnError"));
        let limits = runner.resources.clone().unwrap().limits.unwrap();
        assert!(limits.contains_key("cpu") && limits.contains_key("memory") && limits.contains_key("ephemeral-storage"));
    }

    #[test]
    fn builds_run_only_on_the_nodes_that_the_policy_names() {
        assert_eq!(pod(&job(&PatchingSpec::default(), request())).node_selector, None);
        let wanted = BTreeMap::from([("example.com/builds".to_string(), "true".to_string())]);
        let patching = PatchingSpec { node_selector: wanted.clone(), ..PatchingSpec::default() };
        assert_eq!(pod(&job(&patching, request())).node_selector, Some(wanted));
    }

    #[test]
    fn anonymous_registries_mount_no_credentials() {
        let pod = pod(&job(&PatchingSpec::default(), request()));
        let runner = &pod.containers[0];
        assert!(!runner.env.clone().unwrap().iter().any(|variable| variable.name == "DOCKER_CONFIG"));
        assert!(!pod.volumes.unwrap().iter().any(|volume| volume.secret.is_some()));
    }

    #[test]
    fn docker_config_secrets_become_the_docker_config_of_the_runner_only() {
        let patching = signed();
        let request = Request { key: Some(PathBuf::from(KEY_FILE)), source: Some(patching.package_repository.clone()), ..request() };
        let pod = pod(&job(&patching, request));
        let volumes = pod.volumes.clone().unwrap();
        let docker = volumes.iter().find(|volume| volume.name == "docker").unwrap().secret.clone().unwrap();
        assert_eq!(docker.secret_name.as_deref(), Some("ghcr-push"));
        assert_eq!(docker.items.unwrap()[0], KeyToPath { key: ".dockerconfigjson".into(), path: "config.json".into(), ..KeyToPath::default() });
        assert_eq!(docker.default_mode, Some(0o444));
        let cosign = volumes.iter().find(|volume| volume.name == "cosign").unwrap().secret.clone().unwrap();
        assert_eq!(cosign.secret_name.as_deref(), Some("cosign-key"));
        let runner = &pod.containers[0];
        assert!(runner.env.clone().unwrap().contains(&variable("DOCKER_CONFIG", DOCKER_DIR)));
        let mounts = runner.volume_mounts.clone().unwrap();
        assert!(mounts.contains(&mount("docker", DOCKER_DIR, true)) && mounts.contains(&mount("cosign", KEY_DIR, true)));
        let args = runner.args.clone().unwrap().join(" ");
        assert!(args.contains("--key /cosign/cosign.key") && args.contains("--source https://github.com/example/patched"), "{args}");
        let buildkit = &pod.init_containers.unwrap()[0];
        assert!(buildkit.volume_mounts.clone().unwrap().iter().all(|mount| mount.name != "docker" && mount.name != "cosign"));
        assert!(buildkit.env.is_none());
    }

    #[test]
    fn the_ticket_belongs_to_the_job_and_only_the_runner_sees_it() {
        let request = Request { ticket: Some(PathBuf::from(TICKET_FILE)), ..request() };
        let job = job(&PatchingSpec::default(), request);
        let pod = pod(&job);
        let volumes = pod.volumes.clone().unwrap();
        let volume = |name: &str| volumes.iter().find(|volume| volume.name == name).unwrap().clone();
        let handover_volume = volume("handover").secret.unwrap();
        assert_eq!((handover_volume.secret_name.as_deref(), handover_volume.default_mode), (Some("latest-0a1b2c3d"), Some(0o444)));
        assert_eq!(volume("tmp").empty_dir.unwrap().size_limit, Some(Quantity("20Gi".into())));
        let runner = &pod.containers[0];
        let resources = runner.resources.clone().unwrap();
        assert_eq!(resources.limits.unwrap()["ephemeral-storage"], Quantity("20Gi".into()));
        assert_eq!(resources.requests.unwrap()["ephemeral-storage"], Quantity("100Mi".into()));
        assert!(runner.volume_mounts.clone().unwrap().contains(&mount("handover", TICKET_DIR, true)));
        assert!(runner.args.clone().unwrap().join(" ").ends_with("--ticket /handover/ticket"));
        assert!(pod.init_containers.unwrap()[0].volume_mounts.clone().unwrap().iter().all(|mount| mount.name != "handover"));

        let mut created = job;
        created.metadata.uid = Some("0d5b8f0e".into());
        let ticket = Ticket { method: "POST".into(), url: "https://files.example/1".into(), authorization: "Bearer limited".into() };
        let secret = handover(&created, &ticket).unwrap();
        assert_eq!((secret.name_any(), secret.namespace(), secret.immutable), ("latest-0a1b2c3d".into(), Some("remediator-patch".into()), Some(true)));
        let owner = &secret.owner_references()[0];
        assert_eq!((owner.kind.as_str(), owner.name.as_str(), owner.uid.as_str()), ("Job", "latest-0a1b2c3d", "0d5b8f0e"));
        let stored: Ticket = serde_json::from_slice(&secret.data.unwrap()[TICKET].0).unwrap();
        assert_eq!((stored.url, stored.authorization), (ticket.url, ticket.authorization));
    }

    #[test]
    fn a_buildkit_config_map_is_passed_to_buildkitd() {
        let patching = PatchingSpec { buildkit_config: "buildkitd".into(), ..PatchingSpec::default() };
        let pod = pod(&job(&patching, request()));
        let buildkit = &pod.init_containers.clone().unwrap()[0];
        assert!(buildkit.args.clone().unwrap().join(" ").ends_with("--config /etc/buildkit/buildkitd.toml"));
        assert!(buildkit.volume_mounts.clone().unwrap().contains(&mount("buildkit-config", CONFIG_DIR, true)));
        let volume = pod.volumes.unwrap().into_iter().find(|volume| volume.name == "buildkit-config").unwrap();
        assert_eq!(volume.config_map.unwrap().name, "buildkitd");
    }
}
