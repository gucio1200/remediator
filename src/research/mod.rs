pub(crate) mod baseline;
pub(crate) mod exposure;
mod locations;
mod options;
mod releases;
pub(crate) mod runtime;
mod workload;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use sha2::{Digest, Sha256};

use crate::api::{
    Evidence, Finding, Location, RemediationOption, RemediationPolicy, Research, ResearchStatus, RuntimeFacts, StepPhase, Target, TargetType, WorkloadFacts,
    WorkloadRef,
};
use crate::context::Context;
use crate::modules::actions::Input;
use crate::tools::engine::{PATCHED_SUFFIX, upstream_of};
use crate::tools::image::ImageRef;
use crate::tools::repo::{self, Files};
use crate::tools::scan::gone;

const ADVISORIES: usize = 25;
const MAX_WORKLOADS: usize = 10;
const LIST_LIMIT: usize = 30;
const ENTRY_LENGTH: usize = 160;
const MESSAGE_LENGTH: usize = 480;

pub async fn investigate(ctx: &Context, research: &Research) -> Result<ResearchStatus> {
    let policy = ctx.policy().await?;
    let findings = findings(ctx, &research.spec.findings).await?;
    let target = &research.spec.target;
    let workloads = workloads(target, &findings);
    let images = match target.kind {
        TargetType::Image => {
            let Some(wanted) = target.image.as_ref().and_then(|image| ImageRef::parse(&image.name)) else {
                return Ok(failed("The target has no valid image name"));
            };
            let prefix = policy.spec.patching.as_ref().map(|patching| patching.registry_prefix.as_str());
            let images = images(&wanted, &findings, prefix);
            if images.is_empty() {
                return Ok(failed(format!("No finding names an image of {}", wanted.name())));
            }
            ctx.ready_to_scan().await?;
            images
        }
        TargetType::Workload if workloads.is_empty() => return Ok(failed("The target names no workload")),
        TargetType::Workload => Vec::new(),
        TargetType::Release if target.release.is_none() => return Ok(failed("The target names no release")),
        TargetType::Release => Vec::new(),
    };
    let snapshot = ctx.snapshot(&policy).await?;
    let occurrences: Vec<(ImageRef, Vec<repo::Occurrence>)> = images
        .into_iter()
        .map(|image| {
            let found = repo::locate(&snapshot.files, &image);
            (image, found)
        })
        .collect();
    let locations = locations::collect(ctx, &policy, &snapshot, target, &workloads, &occurrences).await?;
    let mut notes = Vec::new();
    let mut evidence = Evidence::default();
    let current = locations::current(&occurrences);
    let patched = current.as_ref().is_some_and(|image| patched_image(&policy, image));
    if let Some(image) = current {
        match baseline::current(ctx, &policy, &research.spec.remediation, target, &findings, &image).await {
            Ok(found) => {
                evidence.baseline = Some(found.report.summary());
                evidence.advisories = found.report.advisories(ADVISORIES);
                notes.extend(found.note);
            }
            Err(error) if gone(&error).is_some() => notes.push(error.to_string()),
            Err(error) => return Err(error),
        }
        let upstream = releases::collect(ctx, &policy, &image, &mut notes).await;
        evidence.source_repository = upstream.repository;
        evidence.releases = upstream.releases;
    }
    let observed = observe(ctx, &workloads, &mut notes).await?;
    evidence.workload = observed.workload;
    evidence.exposure = observed.exposure;
    evidence.runtime = observed.runtime;
    let clean = match target.kind {
        TargetType::Image => !patched && evidence.baseline.as_ref().is_some_and(|baseline| baseline.serious == 0),
        TargetType::Workload | TargetType::Release => findings.iter().all(|finding| finding.spec.controls.is_empty()),
    };
    let options = if clean {
        Vec::new()
    } else {
        let input = Input {
            ctx,
            policy: &policy,
            name: &research.spec.remediation,
            target,
            findings: &findings,
            snapshot: &snapshot,
            locations: &locations,
            evidence: &evidence,
            rejected: &research.spec.rejected,
        };
        options::collect(&input, &mut notes).await?
    };
    Ok(ResearchStatus {
        phase: StepPhase::Completed,
        clean,
        message: Some(message(target.kind, clean, options.len(), locations.len(), &notes)),
        evidence_hash: Some(evidence_hash(&evidence, &options)),
        option_count: count(options.len()),
        files_hash: files_hash(&snapshot.files, &locations),
        locations,
        options,
        evidence,
        ..ResearchStatus::default()
    })
}

pub(crate) fn files_hash(files: &Files, locations: &[Location]) -> Option<String> {
    let charts = locations.iter().filter_map(|location| location.chart.as_ref()?.source_path.as_deref());
    repo::fingerprint(files, locations.iter().map(|location| location.path.as_str()).chain(charts).filter(|path| !path.is_empty()))
}

fn failed(message: impl Into<String>) -> ResearchStatus {
    ResearchStatus { phase: StepPhase::Failed, message: Some(shorten(&message.into(), MESSAGE_LENGTH)), ..ResearchStatus::default() }
}

async fn findings(ctx: &Context, names: &[String]) -> Result<Vec<Finding>> {
    let api = ctx.api::<Finding>();
    let mut found = Vec::new();
    for name in names {
        if let Some(finding) = api.get_opt(name).await.with_context(|| format!("read finding {name}"))? {
            found.push(finding);
        }
    }
    Ok(found)
}

fn workloads(target: &Target, findings: &[Finding]) -> Vec<WorkloadRef> {
    let found: BTreeSet<WorkloadRef> = match target.kind {
        TargetType::Workload => target.workload.iter().cloned().collect(),
        TargetType::Image | TargetType::Release => findings.iter().flat_map(|finding| finding.spec.workloads.iter().cloned()).collect(),
    };
    found.into_iter().collect()
}

fn images(wanted: &ImageRef, findings: &[Finding], prefix: Option<&str>) -> Vec<ImageRef> {
    let follows = |image: &ImageRef| {
        image.name() == wanted.name() || prefix.and_then(|prefix| upstream_of(prefix, image)).is_some_and(|upstream| upstream.name() == wanted.name())
    };
    let mut found: Vec<ImageRef> = findings
        .iter()
        .filter_map(|finding| finding.spec.image.as_ref())
        .filter_map(|image| ImageRef::parse(&image.to_string()))
        .filter(follows)
        .collect();
    found.sort_by_key(ToString::to_string);
    found.dedup();
    found
}

struct Observed {
    workload: Option<WorkloadFacts>,
    exposure: Vec<String>,
    runtime: Option<RuntimeFacts>,
}

async fn observe(ctx: &Context, workloads: &[WorkloadRef], notes: &mut Vec<String>) -> Result<Observed> {
    let mut facts = Vec::new();
    let mut exposure = Vec::new();
    let mut profiles = Vec::new();
    let mut unreadable = false;
    let mut neighbourhoods: BTreeMap<String, exposure::Neighbourhood> = BTreeMap::new();
    for (reference, containers) in group(workloads).into_iter().take(MAX_WORKLOADS) {
        if let Some(found) = workload::fetch(ctx, &reference, notes).await? {
            if !neighbourhoods.contains_key(&reference.namespace) {
                let neighbourhood = exposure::neighbourhood(ctx, &reference.namespace).await?;
                neighbourhoods.insert(reference.namespace.clone(), neighbourhood);
            }
            if let Some(neighbourhood) = neighbourhoods.get(&reference.namespace) {
                exposure.extend(exposure::describe(&reference.namespace, &found.pod_labels, neighbourhood));
            }
            facts.push(found.facts);
        }
        match runtime::profiles(ctx, &reference, containers.as_ref()).await {
            Ok(found) => profiles.extend(found),
            Err(error) => {
                unreadable = true;
                notes.push(format!("Runtime profiles are not readable: {error:#}"));
            }
        }
    }
    let runtime = if unreadable { None } else { runtime::facts(&profiles) };
    Ok(Observed { workload: workload::merge(facts), exposure: limited(exposure), runtime })
}

fn group(workloads: &[WorkloadRef]) -> BTreeMap<WorkloadRef, Option<BTreeSet<String>>> {
    let mut grouped: BTreeMap<WorkloadRef, Option<BTreeSet<String>>> = BTreeMap::new();
    for workload in workloads {
        let key = WorkloadRef { container: None, ..workload.clone() };
        let containers = grouped.entry(key).or_insert_with(|| Some(BTreeSet::new()));
        match (&workload.container, containers.as_mut()) {
            (Some(container), Some(names)) => {
                names.insert(container.clone());
            }
            (None, _) => *containers = None,
            (Some(_), None) => {}
        }
    }
    grouped
}

fn optional<T: Default>(result: kube::Result<T>) -> kube::Result<T> {
    match result {
        Err(kube::Error::Api(status)) if status.is_not_found() || status.is_forbidden() => Ok(T::default()),
        other => other,
    }
}

fn limited(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let unique: BTreeSet<String> = items.into_iter().map(|item| shorten(&item, ENTRY_LENGTH)).filter(|item| !item.is_empty()).collect();
    unique.into_iter().take(LIST_LIMIT).collect()
}

fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut short: String = text.chars().take(limit.saturating_sub(1)).collect::<String>().trim_end().to_string();
    short.push('…');
    short
}

fn patched_image(policy: &RemediationPolicy, image: &ImageRef) -> bool {
    let Some(patching) = policy.spec.patching.as_ref() else {
        return false;
    };
    let prefix = format!("{}/", patching.registry_prefix.trim_end_matches('/'));
    image.name().starts_with(&prefix) && image.tag.as_deref().is_some_and(|tag| tag.ends_with(PATCHED_SUFFIX))
}

fn evidence_hash(evidence: &Evidence, options: &[RemediationOption]) -> String {
    let bytes = serde_json::to_vec(&(evidence, options)).unwrap_or_default();
    hex::encode(&Sha256::digest(&bytes)[..8])
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn plural(value: usize, word: &str) -> String {
    if value == 1 { format!("1 {word}") } else { format!("{value} {word}s") }
}

fn message(kind: TargetType, clean: bool, options: usize, locations: usize, notes: &[String]) -> String {
    let headline = match (clean, kind) {
        (true, TargetType::Image) => "No serious findings remain".to_string(),
        (true, TargetType::Workload | TargetType::Release) => "No failed controls remain".to_string(),
        (false, _) if locations == 0 => format!("{}, the target was not found in the repository", plural(options, "option")),
        (false, _) => format!("{} for {}", plural(options, "option"), plural(locations, "location")),
    };
    let mut parts = vec![headline];
    for note in notes.iter().map(|note| shorten(note, ENTRY_LENGTH)) {
        if !parts.contains(&note) {
            parts.push(note);
        }
    }
    shorten(&parts.join("; "), MESSAGE_LENGTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patched_images_need_the_prefix_and_the_suffix() {
        let mut policy = RemediationPolicy::new("default", Default::default());
        let image = ImageRef::parse("ghcr.io/owner/patched/docker.io/library/python:3.15-alpine-patched").unwrap();
        assert!(!patched_image(&policy, &image));
        policy.spec.patching = Some(crate::api::PatchingSpec { registry_prefix: "ghcr.io/owner/patched/".into(), ..Default::default() });
        assert!(patched_image(&policy, &image));
        assert!(!patched_image(&policy, &ImageRef::parse("ghcr.io/owner/patched/docker.io/library/python:3.15-alpine").unwrap()));
        assert!(!patched_image(&policy, &ImageRef::parse("docker.io/library/python:3.15-alpine-patched").unwrap()));
    }
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use kube::Client;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::api::{ActionKind, Advisory, FindingSpec, ImageTarget, ScanSummary};
    use crate::context::tests::context;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const PROFILES: &str = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/media/containerprofiles";

    fn workload(name: &str, container: Option<&str>) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "media".into(), name: name.into(), container: container.map(Into::into) }
    }

    fn finding(name: &str, image: Option<ImageTarget>, workloads: Vec<WorkloadRef>) -> Finding {
        Finding::new(name, FindingSpec { source: "kubescape".into(), image, workloads, ..FindingSpec::default() })
    }

    fn evidence() -> Evidence {
        Evidence {
            baseline: Some(ScanSummary { serious: 2, fixable: 1, os_fixable: 1, kev: 0, max_epss: Some(0.12), max_risk: Some(3.5) }),
            advisories: vec![Advisory { id: "VULN-1".into(), severity: "High".into(), package: "busybox".into(), ..Advisory::default() }],
            exposure: vec!["Service media/sonarr (ClusterIP)".into()],
            ..Evidence::default()
        }
    }

    fn option(id: &str, rank: u32) -> RemediationOption {
        RemediationOption { id: id.into(), action: ActionKind::ImageBump, rank, ..RemediationOption::default() }
    }

    #[test]
    fn evidence_hash_is_stable_and_follows_content() {
        let options = vec![option("bump:1.2.4", 1)];
        let first = evidence_hash(&evidence(), &options);
        assert_eq!(first.len(), 16);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(first, evidence_hash(&evidence(), &options));
        assert_ne!(first, evidence_hash(&evidence(), &[option("bump:1.2.5", 1)]));
        let mut changed = evidence();
        changed.exposure.push("Service media/sonarr-lb (LoadBalancer)".into());
        assert_ne!(first, evidence_hash(&changed, &options));
    }

    #[test]
    fn images_come_from_matching_findings() {
        let wanted = ImageRef::parse("ghcr.io/home-operations/prowlarr").unwrap();
        let image = |tag: &str| Some(ImageTarget { name: "ghcr.io/home-operations/prowlarr".into(), tag: Some(tag.into()), digest: Some(DIGEST.into()) });
        let other = Some(ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: Some("4.0.0".into()), digest: None });
        let findings = vec![finding("b", image("3.2.0"), vec![]), finding("a", image("3.1.0"), vec![]), finding("c", image("3.1.0"), vec![]), finding("d", other, vec![]), finding("e", None, vec![])];
        let found: Vec<String> = images(&wanted, &findings, None).iter().map(ToString::to_string).collect();
        assert_eq!(found, vec![format!("ghcr.io/home-operations/prowlarr:3.1.0@{DIGEST}"), format!("ghcr.io/home-operations/prowlarr:3.2.0@{DIGEST}")]);
        let patched = Some(ImageTarget { name: "ghcr.io/owner/patched/ghcr.io/home-operations/prowlarr".into(), tag: Some("3.1.0-patched".into()), digest: Some(DIGEST.into()) });
        let findings = vec![finding("p", patched, vec![])];
        assert!(images(&wanted, &findings, None).is_empty());
        let found: Vec<String> = images(&wanted, &findings, Some("ghcr.io/owner/patched")).iter().map(ToString::to_string).collect();
        assert_eq!(found, vec![format!("ghcr.io/owner/patched/ghcr.io/home-operations/prowlarr:3.1.0-patched@{DIGEST}")]);
    }

    #[test]
    fn workloads_follow_the_target_kind() {
        let findings = vec![finding("a", None, vec![workload("sonarr", Some("app")), workload("radarr", None)]), finding("b", None, vec![workload("sonarr", Some("app"))])];
        let image_target = Target::image("ghcr.io/home-operations/sonarr");
        assert_eq!(workloads(&image_target, &findings), vec![workload("radarr", None), workload("sonarr", Some("app"))]);
        let workload_target = Target::workload(workload("lidarr", Some("app")));
        assert_eq!(workloads(&workload_target, &findings), vec![workload("lidarr", None)]);
    }

    #[test]
    fn grouping_keeps_wanted_containers() {
        let grouped = group(&[workload("sonarr", Some("app")), workload("sonarr", Some("exporter")), workload("radarr", Some("app")), workload("radarr", None)]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[&workload("sonarr", None)], Some(BTreeSet::from(["app".to_string(), "exporter".to_string()])));
        assert_eq!(grouped[&workload("radarr", None)], None);
    }

    #[test]
    fn messages_stay_short_and_readable() {
        assert_eq!(message(TargetType::Image, true, 0, 2, &[]), "No serious findings remain");
        assert_eq!(message(TargetType::Workload, true, 0, 1, &[]), "No failed controls remain");
        assert_eq!(message(TargetType::Release, true, 0, 1, &[]), "No failed controls remain");
        assert_eq!(message(TargetType::Image, false, 1, 1, &[]), "1 option for 1 location");
        assert_eq!(message(TargetType::Image, false, 3, 0, &[]), "3 options, the target was not found in the repository");
        let repeated = "Runtime profiles are not readable: storage is down".to_string();
        let notes = vec!["ImageBump options failed: registry timeout".to_string(), repeated.clone(), repeated, "x".repeat(1000)];
        let text = message(TargetType::Image, false, 2, 2, &notes);
        assert!(text.starts_with("2 options for 2 locations; ImageBump options failed: registry timeout; Runtime profiles are not readable: storage is down; xxx"));
        assert_eq!(text.matches("Runtime profiles").count(), 1);
        assert!(text.chars().count() <= MESSAGE_LENGTH);
    }

    #[test]
    fn lists_are_sorted_unique_and_capped() {
        let items = (0..50).map(|index| format!("/data/{:02}", index % 40)).chain([String::new(), format!("!{}", "y".repeat(400))]);
        let limited = limited(items);
        assert_eq!(limited.len(), LIST_LIMIT);
        assert_eq!(limited[0].chars().count(), ENTRY_LENGTH);
        assert_eq!(limited[1], "/data/00");
        assert_eq!(limited[29], "/data/28");
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(shorten("abc", 4), "abc");
    }

    fn stored(workload: &str, name: &str, container: &str, created: &str, spec: Value) -> Value {
        json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "ContainerProfile",
            "metadata": {
                "name": name,
                "namespace": "media",
                "creationTimestamp": created,
                "labels": {"kubescape.io/workload-kind": "Deployment", "kubescape.io/workload-name": workload, "kubescape.io/workload-container-name": container},
                "annotations": {"kubescape.io/status": "completed", "kubescape.io/completion": "complete"}
            },
            "spec": spec
        })
    }

    async fn storage(profiles: Vec<Value>) -> (Client, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let profiles = Arc::new(profiles);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (profiles, seen) = (profiles.clone(), seen.clone());
                tokio::spawn(async move { answer(stream, &profiles, &seen).await });
            }
        });
        let client = Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap();
        (client, requests)
    }

    async fn answer(mut stream: TcpStream, profiles: &[Value], seen: &Mutex<Vec<String>>) {
        let mut head = Vec::new();
        let mut buffer = [0u8; 4096];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => head.extend_from_slice(&buffer[..read]),
            }
        }
        let target = String::from_utf8_lossy(&head).split_whitespace().nth(1).unwrap_or_default().to_string();
        seen.lock().unwrap().push(target.clone());
        let path = target.split('?').next().unwrap_or_default();
        let named = path.strip_prefix(PROFILES).and_then(|rest| rest.strip_prefix('/')).and_then(|name| profiles.iter().find(|profile| profile["metadata"]["name"] == name));
        let (status, body) = match named {
            _ if path == PROFILES => {
                let full = target.contains("fullSpec");
                let items: Vec<Value> = profiles.iter().map(|profile| if full { profile.clone() } else { json!({"metadata": profile["metadata"].clone(), "spec": {}}) }).collect();
                ("200 OK", json!({"apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1", "kind": "ContainerProfileList", "metadata": {}, "items": items}))
            }
            Some(profile) => ("200 OK", profile.clone()),
            None => ("404 Not Found", json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "reason": "NotFound", "code": 404})),
        };
        let body = serde_json::to_vec(&body).unwrap();
        let head = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.shutdown().await;
    }

    #[tokio::test]
    async fn runtime_facts_come_from_the_full_profiles() {
        let app = json!({"capabilities": ["NET_BIND_SERVICE"], "execs": [{"path": "/app/bin/Sonarr"}], "opens": [{"path": "/usr/lib/libssl.so.3", "flags": ["O_RDONLY"]}]});
        let profiles = vec![
            stored("sonarr", "replicaset-sonarr-aaa-app-1111", "app", "2026-11-01T10:00:00Z", json!({"capabilities": ["SYS_ADMIN"]})),
            stored("sonarr", "replicaset-sonarr-bbb-app-2222", "app", "2026-12-01T10:00:00Z", app),
            stored("sonarr", "replicaset-sonarr-bbb-exporter-3333", "exporter", "2026-12-01T10:00:00Z", json!({"execs": [{"path": "/exporter"}]})),
        ];
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        let (client, requests) = storage(profiles).await;
        ctx.client = client;
        let mut notes = Vec::new();
        let runtime = observe(&ctx, &[workload("sonarr", None)], &mut notes).await.unwrap().runtime.unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert!(runtime.profile_complete);
        assert_eq!(runtime.capabilities, vec!["NET_BIND_SERVICE"]);
        assert_eq!(runtime.execs, vec!["/app/bin/Sonarr", "/exporter"]);
        assert_eq!(runtime.loaded_packages, vec!["libssl.so.3"]);
        let requests = requests.lock().unwrap().clone();
        assert!(requests.iter().all(|request| !request.contains("fullSpec")), "{requests:?}");
        let prefix = format!("{PROFILES}/");
        let read: Vec<&str> = requests.iter().filter_map(|request| request.strip_prefix(prefix.as_str())).collect();
        assert_eq!(read, vec!["replicaset-sonarr-bbb-app-2222", "replicaset-sonarr-bbb-exporter-3333"]);
    }

    #[tokio::test]
    async fn oversized_profiles_leave_out_all_runtime_facts() {
        let huge = json!({"execs": [{"path": "/app/bin/Sonarr", "args": ["x".repeat(5 << 20)]}]});
        let profiles = vec![
            stored("radarr", "replicaset-radarr-ccc-app-5555", "app", "2026-12-01T10:00:00Z", json!({"capabilities": ["CHOWN"]})),
            stored("sonarr", "replicaset-sonarr-bbb-app-2222", "app", "2026-12-01T10:00:00Z", huge),
        ];
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        let (client, _) = storage(profiles).await;
        ctx.client = client;
        let mut notes = Vec::new();
        let observed = observe(&ctx, &[workload("sonarr", None), workload("radarr", None)], &mut notes).await.unwrap();
        assert!(observed.runtime.is_none());
        assert_eq!(notes, vec!["Runtime profiles are not readable: the container profile replicaset-sonarr-bbb-app-2222 is larger than 5 MiB"]);
    }

    #[tokio::test]
    async fn a_workload_that_cannot_be_read_is_noted_and_has_no_facts() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        (ctx.client, _) = storage(Vec::new()).await;
        let worker = WorkloadRef { api_version: "example.com/v1".into(), kind: "Worker".into(), ..workload("web", None) };
        let mut notes = Vec::new();
        let observed = observe(&ctx, &[worker, workload("web", None)], &mut notes).await.unwrap();
        assert_eq!(observed.workload, None);
        assert_eq!(notes, vec!["Worker media/web is not readable: the cluster offers the operator no namespaced Worker in API version \"example.com/v1\""]);
    }
}
