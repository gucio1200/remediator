mod generator;
pub mod policies;

use anyhow::{Context as _, anyhow, ensure};
use async_trait::async_trait;
use k8s_openapi::api::networking::v1::{NetworkPolicy as KubeNetworkPolicy, NetworkPolicyPeer, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::Value;

use self::policies::selected;
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, FileChange, Location, RemediationOption, ValueChange, WorkloadRef};
use crate::modules::profilers;
use crate::tools::repo::Files;
use crate::tools::sanitize;
use crate::tools::workload::{self, Live, View};

const POLICY_FILE: &str = "networkpolicy.yaml";
const KUSTOMIZATION: &str = "kustomization.yaml";

pub struct NetworkPolicy;

#[async_trait]
impl ActionModule for NetworkPolicy {
    fn kind(&self) -> ActionKind {
        ActionKind::NetworkPolicy
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        let Some(workload) = input.target.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let files = &input.snapshot.files;
        let Some(directory) = app_directory(input.locations, files) else {
            return Ok(Vec::new());
        };
        if files.contains_key(&policy_path(&directory)) {
            return Ok(Vec::new());
        }
        let Some((origin, traffic)) = profilers::traffic(&input.ctx.client, workload).await? else {
            return Ok(Vec::new());
        };
        let Live::Found(object) = workload::live(&input.ctx.client, workload).await? else {
            return Ok(Vec::new());
        };
        let Some(view) = View::of(&object) else {
            return Ok(Vec::new());
        };
        if selected(input.ctx, workload, &view.labels()).await? {
            return Ok(Vec::new());
        }
        let built = build_policy(&workload.name, None, generator::policy(&traffic));
        Ok(vec![option(workload, &directory, origin, &built)])
    }

    async fn render(&self, input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        let workload = input.target.workload.as_ref().ok_or_else(|| anyhow!("the remediation has no workload target"))?;
        let files = &input.snapshot.files;
        let directory = app_directory(input.locations, files).ok_or_else(|| anyhow!("no {KUSTOMIZATION} sits next to the files of {}", workload.name))?;
        let traffic = profilers::traffic(&input.ctx.client, workload).await?;
        let (_, traffic) = traffic.ok_or_else(|| anyhow!("no ready or completed container profile shows the traffic of {}", workload.name))?;
        let namespace = declares_namespace(input.locations, files).then(|| workload.namespace.clone());
        rendered(&workload.name, &directory, files, build_policy(&workload.name, namespace, generator::policy(&traffic)))
    }
}

struct Built {
    policy: KubeNetworkPolicy,
    ingress: usize,
    egress: usize,
    opened: usize,
}

fn option(workload: &WorkloadRef, directory: &str, origin: &str, built: &Built) -> RemediationOption {
    let mut notes = vec![format!("Built from the traffic in {origin} with {} for ingress and {} for egress", rules(built.ingress), rules(built.egress))];
    if built.opened > 0 {
        notes.push(format!("IP ranges are left out because the repository is public, which opens the ports of {} to any address", rules(built.opened)));
    }
    notes.push(format!("Creates {} and lists it in {directory}/{KUSTOMIZATION}", policy_path(directory)));
    RemediationOption {
        id: format!("netpol:{}/{}", workload.namespace, workload.name),
        action: ActionKind::NetworkPolicy,
        requires_analyst: true,
        notes,
        rank: 20,
        ..RemediationOption::default()
    }
}

fn rules(count: usize) -> String {
    if count == 1 { "1 rule".to_string() } else { format!("{count} rules") }
}

fn rendered(workload: &str, directory: &str, files: &Files, built: Built) -> anyhow::Result<Rendered> {
    ensure!(sanitize::name(workload), "the workload name {workload} cannot be published");
    let path = policy_path(directory);
    ensure!(!files.contains_key(&path), "{path} already exists");
    let kustomization_path = format!("{directory}/{KUSTOMIZATION}");
    let kustomization = files.get(&kustomization_path).ok_or_else(|| anyhow!("{kustomization_path} is missing"))?;
    let mut body = vec![
        "Issue:".to_string(),
        format!("- {workload} has a network policy to add"),
        String::new(),
        "Solution:".to_string(),
        format!("- Add a network policy for {workload} from its observed traffic"),
        format!("- List it in {KUSTOMIZATION}"),
    ];
    if built.opened > 0 {
        body.push("- Rules that named IP ranges keep only their ports".to_string());
    }
    Ok(Rendered {
        title: format!("Add a network policy for {workload}"),
        body: body.join("\n"),
        changes: resource_entry(&kustomization_path, kustomization)?.into_iter().collect(),
        files: vec![FileChange { path, content: Some(policy_yaml(&built.policy)?) }],
        ..Rendered::default()
    })
}

fn policy_path(directory: &str) -> String {
    format!("{directory}/{POLICY_FILE}")
}

fn app_directory(locations: &[Location], files: &Files) -> Option<String> {
    locations.iter().find_map(|location| {
        let (directory, _) = location.path.rsplit_once('/')?;
        files.contains_key(&format!("{directory}/{KUSTOMIZATION}")).then(|| directory.to_string())
    })
}

fn declares_namespace(locations: &[Location], files: &Files) -> bool {
    locations
        .iter()
        .filter_map(|location| files.get(&location.path))
        .filter_map(|text| serde_saphyr::from_multiple::<Value>(text).ok())
        .flatten()
        .any(|document| document.pointer("/metadata/namespace").and_then(Value::as_str).is_some_and(|namespace| !namespace.is_empty()))
}

fn build_policy(workload: &str, namespace: Option<String>, mut spec: NetworkPolicySpec) -> Built {
    let mut opened = 0;
    for rule in spec.ingress.iter_mut().flatten() {
        opened += usize::from(drop_ip_blocks(&mut rule.from));
    }
    for rule in spec.egress.iter_mut().flatten() {
        opened += usize::from(drop_ip_blocks(&mut rule.to));
    }
    Built {
        ingress: spec.ingress.as_ref().map_or(0, Vec::len),
        egress: spec.egress.as_ref().map_or(0, Vec::len),
        opened,
        policy: KubeNetworkPolicy {
            metadata: ObjectMeta { name: Some(format!("{workload}-remediator")), namespace, ..ObjectMeta::default() },
            spec: Some(spec),
        },
    }
}

fn drop_ip_blocks(peers: &mut Option<Vec<NetworkPolicyPeer>>) -> bool {
    let named = peers.iter().flatten().any(|peer| peer.ip_block.is_some());
    if named {
        *peers = None;
    }
    named
}

fn policy_yaml(policy: &KubeNetworkPolicy) -> anyhow::Result<String> {
    let text = serde_saphyr::to_string(policy).context("writing the network policy as YAML")?;
    Ok(format!("---\n{}", text.trim_start_matches("---\n")))
}

fn resource_entry(path: &str, text: &str) -> anyhow::Result<Option<ValueChange>> {
    let kustomization: Value = serde_saphyr::from_str(text).with_context(|| format!("reading {path}"))?;
    let resources: Vec<&str> = kustomization.get("resources").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    if resources.iter().any(|entry| entry.trim_start_matches("./") == POLICY_FILE) {
        return Ok(None);
    }
    let entry = if resources.iter().any(|entry| entry.starts_with("./")) { format!("./{POLICY_FILE}") } else { POLICY_FILE.to_string() };
    Ok(Some(ValueChange {
        file: path.to_string(),
        document: None,
        key: "resources[+]".into(),
        value: entry,
        reason: "List the generated network policy".into(),
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use super::*;
    use crate::api::{Evidence, LocationForm, RemediationPolicy, Target};
    use crate::context::tests::context;
    use crate::modules::Snapshot;
    use crate::modules::profilers::kubescape::tests::{profile, recorded};

    const DIRECTORY: &str = "k8s/apps/default/web/app";
    const KUSTOMIZATION_TEXT: &str = "---\napiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ./helmrelease.yaml\n  - ./ocirepository.yaml\n";

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None }
    }

    fn location(path: &str) -> Location {
        Location { platform: "flux".into(), form: LocationForm::HelmValues, path: path.into(), ..Location::default() }
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (format!("{DIRECTORY}/{path}"), text.to_string())).collect()
    }

    fn generated() -> NetworkPolicySpec {
        serde_json::from_value(json!({
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "network"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}}
                }],
                "ports": [{"port": 8080, "protocol": "TCP"}]
            }],
            "egress": [
                {"to": [{"ipBlock": {"cidr": "PUBLIC-RANGE"}}], "ports": [{"port": 443, "protocol": "TCP"}]},
                {
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
                    }],
                    "ports": [{"port": 53, "protocol": "UDP"}]
                }
            ]
        }))
        .unwrap()
    }

    #[test]
    fn ip_ranges_are_left_out_and_ports_kept() {
        let built = build_policy("web", None, generated());
        assert_eq!((built.ingress, built.egress, built.opened), (1, 2, 1));
        let yaml = policy_yaml(&built.policy).unwrap();
        assert!(yaml.starts_with("---\n"));
        assert!(!yaml.contains("ipBlock"));
        assert!(!yaml.contains("PUBLIC-RANGE"));
        let parsed: Value = serde_saphyr::from_str(&yaml).unwrap();
        let expected = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "web-remediator"},
            "spec": {
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "network"}},
                        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}}
                    }],
                    "ports": [{"port": 8080, "protocol": "TCP"}]
                }],
                "egress": [
                    {"ports": [{"port": 443, "protocol": "TCP"}]},
                    {
                        "to": [{
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
                        }],
                        "ports": [{"port": 53, "protocol": "UDP"}]
                    }
                ]
            }
        });
        assert_eq!(parsed, expected);
        let namespaced = build_policy("web", Some("default".into()), generated());
        assert_eq!(namespaced.policy.metadata.namespace.as_deref(), Some("default"));
    }

    #[tokio::test]
    async fn an_option_names_the_profiles_behind_its_rules() {
        let egress = json!([{"podSelector": {"matchLabels": {"app": "api"}}, "ports": [{"protocol": "TCP", "port": 8080}]}]);
        let seen = profile("replicaset-web-bbb-app-2222", "web", "app", "2026-12-01T10:00:00Z", "complete", json!({"egress": egress}));
        let pod = json!({"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "app", "image": "registry.example/web:1.0.0"}]}});
        let live = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "store"}, "spec": {"template": pod}});
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = recorded(&[&seen], vec![("/apis/apps/v1/namespaces/store/deployments/web", StatusCode::OK, live)]).await;
        let snapshot = Snapshot { sha: "abc".into(), files: files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("helmrelease.yaml", "kind: HelmRelease\n")]) };
        let (policy, evidence, locations) = (RemediationPolicy::new("default", Default::default()), Evidence::default(), [location(&format!("{DIRECTORY}/helmrelease.yaml"))]);
        for (namespace, notes) in [
            (
                "store",
                vec![
                    "Built from the traffic in the Kubescape container profiles with 0 rules for ingress and 1 rule for egress",
                    "Creates k8s/apps/default/web/app/networkpolicy.yaml and lists it in k8s/apps/default/web/app/kustomization.yaml",
                ],
            ),
            ("shop", Vec::new()),
        ] {
            let target = Target::workload(WorkloadRef { namespace: namespace.into(), ..workload() });
            let input = Input { ctx: &ctx, policy: &policy, name: "web", target: &target, findings: &[], snapshot: &snapshot, locations: &locations, evidence: &evidence, rejected: &[] };
            let options = NetworkPolicy.options(&input).await.unwrap();
            assert_eq!(options.iter().flat_map(|option| &option.notes).collect::<Vec<_>>(), notes, "{namespace}");
        }
    }

    #[test]
    fn option_needs_an_analyst_and_has_a_stable_id() {
        let built = build_policy("web", None, generated());
        let option = option(&workload(), DIRECTORY, "the recorded profiles", &built);
        assert_eq!(option.id, "netpol:default/web");
        assert_eq!(option.action, ActionKind::NetworkPolicy);
        assert!(option.requires_analyst);
        assert!(option.changes.is_empty());
        assert_eq!(option.notes[0], "Built from the traffic in the recorded profiles with 1 rule for ingress and 2 rules for egress");
        assert!(option.notes[1].ends_with("opens the ports of 1 rule to any address"));
        assert!(option.notes[2].contains("k8s/apps/default/web/app/networkpolicy.yaml"));
    }

    #[test]
    fn renders_the_policy_file_and_lists_it() {
        let repo = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("helmrelease.yaml", "kind: HelmRelease\n")]);
        let output = rendered("web", DIRECTORY, &repo, build_policy("web", None, generated())).unwrap();
        assert_eq!(output.title, "Add a network policy for web");
        assert_eq!(
            output.body,
            "Issue:\n- web has a network policy to add\n\nSolution:\n- Add a network policy for web from its observed traffic\n- List it in kustomization.yaml\n- Rules that named IP ranges keep only their ports"
        );
        assert!(crate::tools::sanitize::public_text(&output.body, &Default::default()).is_empty());
        assert!(rendered("Web <b>", DIRECTORY, &repo, build_policy("web", None, generated())).is_err());
        assert_eq!(output.files.len(), 1);
        assert_eq!(output.files[0].path, "k8s/apps/default/web/app/networkpolicy.yaml");
        assert!(output.files[0].content.as_deref().is_some_and(|content| content.contains("name: web-remediator")));
        let entry = ValueChange {
            file: "k8s/apps/default/web/app/kustomization.yaml".into(),
            document: None,
            key: "resources[+]".into(),
            value: "./networkpolicy.yaml".into(),
            reason: "List the generated network policy".into(),
        };
        assert_eq!(output.changes, vec![entry]);
        let existing = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("networkpolicy.yaml", "kind: NetworkPolicy\n")]);
        assert!(rendered("web", DIRECTORY, &existing, build_policy("web", None, generated())).is_err());
        assert!(rendered("web", DIRECTORY, &files(&[]), build_policy("web", None, generated())).is_err());
    }

    #[test]
    fn kustomization_entries_follow_the_existing_style() {
        let path = "k8s/apps/default/web/app/kustomization.yaml";
        assert_eq!(resource_entry(path, KUSTOMIZATION_TEXT).unwrap().map(|change| change.value).as_deref(), Some("./networkpolicy.yaml"));
        let plain = "resources:\n  - helmrelease.yaml\n";
        assert_eq!(resource_entry(path, plain).unwrap().map(|change| change.value).as_deref(), Some("networkpolicy.yaml"));
        assert!(resource_entry(path, "resources:\n  - ./networkpolicy.yaml\n").unwrap().is_none());
        assert!(resource_entry(path, "resources:\n  - networkpolicy.yaml\n").unwrap().is_none());
        assert!(resource_entry(path, "resources: [unclosed").is_err());
    }

    #[test]
    fn finds_the_app_directory_and_namespace() {
        let repo = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("helmrelease.yaml", "---\nkind: HelmRelease\nmetadata:\n  name: web\n")]);
        let release = location(&format!("{DIRECTORY}/helmrelease.yaml"));
        let elsewhere = location("k8s/components/common/values.yaml");
        assert_eq!(app_directory(&[elsewhere.clone(), release.clone()], &repo).as_deref(), Some(DIRECTORY));
        assert_eq!(app_directory(&[elsewhere], &repo), None);
        assert!(!declares_namespace(std::slice::from_ref(&release), &repo));
        let namespaced = files(&[("helmrelease.yaml", "---\nkind: HelmRelease\nmetadata:\n  name: web\n  namespace: default\n---\nkind: ConfigMap\n")]);
        assert!(declares_namespace(&[release], &namespaced));
    }
}
