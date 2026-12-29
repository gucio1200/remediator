use serde_json::json;

use super::*;
use super::deployed::{NO_PATCHES, only_release};
use super::sources::{HELM, chart_repository};
use crate::api::{ChartRef, LocationForm};
use crate::modules::platforms::release::{Patching, Release, same_repository, text, unreadable};
use crate::tools::image::ImageRef;

const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
const OURS: &str = "https://github.com/gucio1200/home-infra.git";
const HERE: &str = "https://kubernetes.default.svc";
const CHARTS: &str = "https://registry.example/charts";

fn repository() -> RepositorySpec {
    RepositorySpec { owner: "gucio1200".into(), name: "home-infra".into(), base_branch: "main".into(), ..RepositorySpec::default() }
}

fn files(entries: &[(&str, &str)]) -> Files {
    entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
}

fn application(name: &str, spec: Value, status: Value) -> Value {
    json!({"apiVersion": APPLICATION_API, "kind": "Application", "metadata": {"name": name, "namespace": "argocd"}, "spec": spec, "status": status})
}

fn placed(mut object: Value, namespace: &str) -> Value {
    object["metadata"]["namespace"] = json!(namespace);
    object
}

fn said(found: Result<Release>) -> String {
    found.err().map(|error| unreadable(&error).expect("a reason the status can show").0.clone()).unwrap_or_default()
}

fn deployment(namespace: &str, name: &str) -> WorkloadRef {
    WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: namespace.into(), name: name.into(), container: None }
}

fn workload(annotations: Value, labels: Value) -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "shop", "annotations": annotations, "labels": labels}})
}

fn listing(name: &str, namespace: &str, resources: Value) -> Value {
    placed(application(name, json!({}), json!({"controllerNamespace": "argocd", "resources": resources})), namespace)
}

#[test]
fn workloads_name_their_application() {
    let web = json!([{"kind": "Service", "name": "web", "namespace": "shop", "status": "Synced", "version": "v1"}, {"group": "apps", "kind": "Deployment", "name": "web", "namespace": "shop", "status": "Synced", "version": "v1"}]);
    let applications = [listing("web", "argocd", json!([])), listing("web", "team-a", web.clone()), listing("api", "argocd", json!([]))];
    let named = |found: owner::Owner| match found {
        owner::Owner::Application(application) => format!("{}/{}", text(application, "/metadata/namespace").unwrap(), text(application, "/metadata/name").unwrap()),
        other => format!("{other:?}"),
    };
    let owner = |applications: &[Value], live: Option<Value>| named(owner::owner(applications, &deployment("shop", "web"), live.as_ref()));
    let tracking = |instance: &str| json!({"argocd.argoproj.io/tracking-id": format!("{instance}:apps/Deployment:shop/web")});
    let instance = |name: &str| json!({"app.kubernetes.io/instance": name});
    assert_eq!(owner(&applications, Some(workload(tracking("team-a_web"), json!({})))), "team-a/web");
    assert_eq!(owner(&applications, Some(workload(tracking("web"), json!({})))), "argocd/web");
    assert_eq!(owner(&applications, Some(workload(tracking("team-a_web"), instance("api")))), "team-a/web");
    assert_eq!(owner(&applications, Some(workload(json!({}), instance("team-a_web")))), "team-a/web");
    assert_eq!(owner(&applications, Some(workload(json!({}), instance("web")))), "Nobody");
    assert_eq!(owner(&applications, Some(workload(json!({}), json!({"app.kubernetes.io/instance": "team-a_web", "helm.toolkit.fluxcd.io/name": "web"})))), "Nobody");
    assert_eq!(owner(&applications, Some(workload(json!({}), json!({})))), "Nobody");
    assert_eq!(owner(&applications, Some(workload(tracking("other_web"), json!({})))), r#"Unclear("Deployment shop/web is tracked by Application other_web, which was not found")"#);
    assert_eq!(owner(&applications, None), "team-a/web");
    let unknown: Vec<Value> = [listing("web", "argocd", web.clone()), listing("web", "team-a", json!([]))].into_iter().map(|mut application| {
        application["status"].as_object_mut().unwrap().remove("controllerNamespace");
        application
    }).collect();
    assert_eq!(owner(&unknown, Some(workload(tracking("web"), json!({})))), "argocd/web");
    assert_eq!(owner(&unknown, Some(workload(tracking("team-a_web"), json!({})))), "team-a/web");
    let both = [listing("web", "argocd", web.clone()), placed(listing("web", "team-a", web), "team-a")].map(|mut application| {
        application["status"].as_object_mut().unwrap().remove("controllerNamespace");
        application
    });
    assert_eq!(owner(&both, Some(workload(tracking("web"), json!({})))), r#"Unclear("Deployment shop/web is tracked by 2 Applications (argocd/web, team-a/web)")"#);
}

#[test]
fn repository_urls_match_the_policy() {
    let ours = repository();
    for url in [OURS, "https://github.com/gucio1200/home-infra", "git@github.com:gucio1200/home-infra.git", "ssh://git@github.com/Gucio1200/home-infra/"] {
        assert!(same_repository(url, &ours), "{url}");
    }
    assert!(!same_repository("https://github.com/someone/home-infra.git", &ours));
    assert!(!same_repository("home-infra", &ours));
    let nested = RepositorySpec { owner: "group/subgroup".into(), name: "gitops".into(), ..RepositorySpec::default() };
    for url in ["https://git.example.com/group/subgroup/gitops.git", "git@git.example.com:Group/subgroup/gitops.git", "https://example.com/git/group/subgroup/gitops"] {
        assert!(same_repository(url, &nested), "{url}");
    }
    for url in ["https://git.example.com/other/subgroup/gitops.git", "https://git.example.com/subgroup/gitops.git", "https://git.example.com/mygroup/subgroup/gitops"] {
        assert!(!same_repository(url, &nested), "{url}");
    }
    assert_eq!(chart_repository("ghcr.io/example/helm"), "oci://ghcr.io/example/helm");
    assert_eq!(chart_repository("https://charts.example.com/"), "https://charts.example.com");
}

const VALUES_FILE: &str = "web:\n  image:\n    repository: ghcr.io/example/web\n    tag: 1.0.0\n";

fn chart(helm: Value) -> Value {
    json!({"repoURL": "registry.example.com/charts", "chart": "generic", "targetRevision": "1.0.0", "helm": helm})
}

fn values_source() -> Value {
    json!({"repoURL": OURS, "targetRevision": "main", "ref": "values"})
}

fn helm(deployment: &Deployment) -> (&Release, &[String]) {
    match deployment {
        Deployment::Helm { release, gaps, .. } => (release, gaps),
        Deployment::Manifests { directory, .. } => panic!("expected a Helm deployment instead of the manifests in {directory}"),
    }
}

fn values_files(release: &Release) -> Vec<&str> {
    release.sources.iter().map(|source| source.place.file.as_str()).collect()
}

#[test]
fn sources_become_manifest_and_helm_deployments() {
    let multi = application(
        "web",
        json!({"sources": [
            chart(json!({"valueFiles": ["$values/k8s/apps/web/values.yaml", "$values/missing.yaml"]})),
            values_source(),
            {"repoURL": OURS, "path": "./k8s/apps/manifests"},
            {"repoURL": "https://github.com/someone/else.git", "path": "deploy"}
        ]}),
        json!({}),
    );
    let repo = files(&[
        ("k8s/argo/apps.yaml", &multi.to_string()),
        ("k8s/apps/web/values.yaml", VALUES_FILE),
        ("k8s/apps/manifests/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: plain\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/example/plain:1\n"),
        ("k8s/charts/local/Chart.yaml", "apiVersion: v2\nname: local\nversion: 0.1.0\n"),
        ("k8s/charts/local/values.yaml", "image:\n  repository: ghcr.io/example/local\n"),
        ("k8s/charts/local/values-prod.yaml", "image:\n  tag: 2.0.0\n"),
    ]);
    let found = deployments(&multi, None, &repo, &repository());
    assert_eq!(found.len(), 2);
    let (release, gaps) = helm(&found[0]);
    let inline = Place { file: "k8s/argo/apps.yaml".into(), object: Some("Application/web".into()), root: "spec.sources[0].helm.valuesObject".into() };
    assert_eq!((release.name.as_str(), release.namespace.as_str()), ("web", "default"));
    assert_eq!((release.fallback(), &release.overrides, release.own.as_ref()), (&Place::whole("k8s/apps/web/values.yaml"), &Place::whole("k8s/apps/web/values.yaml"), Some(&inline)));
    assert_eq!(values_files(release), ["k8s/apps/web/values.yaml"]);
    assert_eq!(gaps, ["takes values from $values/missing.yaml, which is not in this repository"]);
    assert_eq!(
        release.chart,
        Some(ChartRef { name: "generic".into(), version: "1.0.0".into(), repository: "oci://registry.example.com/charts".into(), source_path: Some("k8s/argo/apps.yaml".into()) })
    );
    assert_eq!(release.owner, ArgoCd.owner("argocd", "web"));
    let Deployment::Manifests { directory, .. } = &found[1] else { panic!("expected manifests") };
    assert_eq!(directory, "k8s/apps/manifests");
    let local = application("local", json!({"source": {"repoURL": OURS, "path": "k8s/charts/local", "helm": {"releaseName": "edge", "namespace": "shop", "valueFiles": ["values-prod.yaml"]}}}), json!({}));
    let found = deployments(&local, None, &repo, &repository());
    let (release, _) = helm(&found[0]);
    assert_eq!((found.len(), release.name.as_str(), release.namespace.as_str()), (1, "edge", "shop"));
    assert_eq!(release.chart, None);
    assert_eq!(values_files(release), ["k8s/charts/local/values.yaml", "k8s/charts/local/values-prod.yaml"]);
    assert_eq!(release.fallback().file, "k8s/charts/local/values-prod.yaml");
    let remote = application("remote", json!({"source": {"repoURL": "https://charts.example.com", "chart": "remote", "targetRevision": "1.0.0"}}), json!({}));
    assert!(deployments(&remote, None, &repo, &repository()).into_iter().filter_map(Deployment::located).next().is_none());
    let described = files(&[("remote.yaml", &remote.to_string())]);
    let found: Vec<_> = deployments(&remote, None, &described, &repository()).into_iter().filter_map(Deployment::located).map(|release| release.overrides).collect();
    assert_eq!(found, [Place { file: "remote.yaml".into(), object: Some("Application/remote".into()), root: "spec.source.helm.valuesObject".into() }]);
}

#[test]
fn values_of_an_application_win_in_the_order_of_argo_cd() {
    let values = json!({"replicas": 4, "web": {"image": {"tag": "2.0.0"}}});
    let object = application("web", json!({"sources": [chart(json!({"valueFiles": ["$values/a.yaml", "$values/b.yaml", "$values/a.yaml"], "valuesObject": values})), values_source()]}), json!({}));
    let read = |a: &str, b: &str| {
        let repo = files(&[("a.yaml", a), ("b.yaml", b), ("web.yaml", &object.to_string())]);
        only_release(&object, None, &repo, &repository())
    };
    let release = read("port: 1\n", "replicas: 2\nworker: 1\n").expect("the order does not matter for these files");
    let inline = Place { file: "web.yaml".into(), object: Some("Application/web".into()), root: "spec.sources[0].helm.valuesObject".into() };
    assert_eq!(values_files(&release), ["a.yaml", "b.yaml", "web.yaml"]);
    assert_eq!(release.merged(), json!({"port": 1, "replicas": 4, "worker": 1, "web": {"image": {"tag": "2.0.0"}}}));
    assert_eq!((release.defining("/port"), release.defining("/replicas")), (Some(&Place::whole("a.yaml")), Some(&inline)));
    assert_eq!((&release.overrides, release.own.as_ref()), (&inline, Some(&inline)));
    let twice = "Application web lists a.yaml twice, and which of the two places counts depends on the version of Argo CD";
    assert_eq!(said(read("port: 1\n", "port: 2\n")), twice);
    assert_eq!(said(read("port: 1\n", "port: 1\n")), twice);
}

#[test]
fn variables_in_value_files_stand_for_the_application() {
    let entries = json!(["$values/values/$ARGOCD_APP_NAME.yaml", "$values/values/${ARGOCD_APP_NAMESPACE}/$ARGOCD_APP_PROJECT_NAME.yaml", "$values/values/cost-$$.yaml"]);
    let spec = json!({"project": "shop", "destination": {"server": HERE, "namespace": "store"}, "sources": [chart(json!({"valueFiles": entries})), values_source()]});
    let repo = files(&[("values/web.yaml", "a: 1\n"), ("values/team-a_web.yaml", "a: 2\n"), ("values/store/shop.yaml", "b: 1\n"), ("values/cost-$.yaml", "c: 1\n")]);
    let object = application("web", spec, json!({"controllerNamespace": "argocd"}));
    for (namespace, own) in [("argocd", "values/web.yaml"), ("team-a", "values/team-a_web.yaml")] {
        let release = only_release(&placed(object.clone(), namespace), None, &repo, &repository()).expect("every variable is known");
        assert_eq!(values_files(&release), [own, "values/store/shop.yaml", "values/cost-$.yaml"], "{namespace}");
    }
    let mut unknown = object.clone();
    unknown["status"] = json!({});
    let reason = "Application web takes values from $values/values/$ARGOCD_APP_NAME.yaml, and what ARGOCD_APP_NAME stands for is not known here";
    assert_eq!(said(only_release(&unknown, None, &repo, &repository())), reason);
}

#[test]
fn an_application_that_cannot_be_read_completely_says_why() {
    let ours = RepositorySpec { path_prefix: "apps/".into(), ..repository() };
    let repo = files(&[
        ("apps/values.yaml", VALUES_FILE),
        ("apps/list.yaml", "- a\n"),
        ("apps/empty.yaml", "---\n"),
        ("apps/manifests/service.yaml", "kind: Service\n"),
        ("apps/chart/Chart.yaml", "name: local\n"),
    ]);
    let from = |entry: &str| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml", entry]})), values_source(), {"repoURL": "https://github.com/someone/else.git", "ref": "other"}]});
    let optional = |entry: &str| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml", entry], "ignoreMissingValueFiles": true})), values_source()]});
    let with = |field: &str, value: Value| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml"], field: value})), values_source()]});
    let pinned = |revision: &str| json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml"]})), {"repoURL": OURS, "targetRevision": revision, "ref": "values"}]});
    let local = |revision: &str| json!({"source": {"repoURL": OURS, "path": "apps/chart", "targetRevision": revision, "helm": {"valueFiles": ["../values.yaml"]}}});
    let follows = |revision: &str| format!("Application web takes values from $values/apps/values.yaml, whose source follows {revision} and not the branch main");
    let cases = [
        (from("$values/apps/values.yaml"), String::new()),
        (from("$values/apps/empty.yaml"), String::new()),
        (from("$values/apps/list.yaml"), "Application web takes values from apps/list.yaml, which holds no mapping".into()),
        (from("$values/apps/missing.yaml"), "Application web takes values from $values/apps/missing.yaml, which is not in this repository".into()),
        (from("$other/apps/values.yaml"), "Application web takes values from $other/apps/values.yaml, which is not in this repository".into()),
        (from("https://example.com/values.yaml"), "Application web takes values from https://example.com/values.yaml, which is not in this repository".into()),
        (from("values-prod.yaml"), "Application web takes values from values-prod.yaml, which is a file of the chart, not of this repository".into()),
        (optional("$values/apps/missing.yaml"), String::new()),
        (optional("$values/apps/*.yaml"), "Application web takes values from $values/apps/*.yaml, a pattern, and which files it stands for is not looked up".into()),
        (optional("$values/elsewhere/values.yaml"), "Application web takes values from $values/elsewhere/values.yaml, which is outside apps/, the part of this repository that is read".into()),
        (optional("$values/apps/values.json"), "Application web takes values from $values/apps/values.json, and only .yaml and .yml files of this repository are read".into()),
        (from("$values/apps/$ARGOCD_APP_REVISION.yaml"), "Application web takes values from $values/apps/$ARGOCD_APP_REVISION.yaml, and what ARGOCD_APP_REVISION stands for is not known here".into()),
        (with("values", json!("replicas: 2\n")), "Application web keeps its values as text, so no key of them can be changed".into()),
        (with("values", json!(" \n")), String::new()),
        (with("valuesObject", json!({"replicas": 2})), "Application web has inline values and is declared by no manifest in this repository".into()),
        (with("parameters", json!([{"name": "replicas", "value": "2"}])), "Application web sets Helm parameters, which win over its values".into()),
        (with("fileParameters", json!([{"name": "config", "path": "config.json"}])), "Application web sets Helm fileParameters, which win over its values".into()),
        (with("parameters", json!([])), String::new()),
        (pinned("v1"), follows("v1")),
        (pinned("production"), follows("production")),
        (pinned(MERGED), follows(MERGED)),
        (pinned("refs/heads/main"), String::new()),
        (pinned("HEAD"), String::new()),
        (pinned(""), String::new()),
        (json!({"source": chart(json!({}))}), "Application web has no values in this repository".into()),
        (json!({"source": {"repoURL": OURS, "path": "apps/chart"}}), "Application web has no values in this repository".into()),
        (local("main"), "Application web keeps its chart in Git, so there is no package to render".into()),
        (local("v1"), "Application web takes its chart from a source that follows v1 and not the branch main".into()),
        (json!({"source": {"repoURL": OURS, "path": "apps/manifests"}}), "Application web has no chart that this repository describes".into()),
        (json!({"sources": [chart(json!({"valueFiles": ["$values/apps/values.yaml"]})), values_source(), chart(json!({}))]}), "Application web renders more than one chart".into()),
        (json!({}), "Application web has no chart that this repository describes".into()),
    ];
    for (spec, reason) in cases {
        assert_eq!(said(only_release(&application("web", spec.clone(), json!({})), None, &repo, &ours)), reason, "{spec}");
    }
}

fn manifest(values: &str, revision: &str) -> String {
    format!("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: argocd\nspec:\n  destination:\n    server: {HERE}\n  source:\n    repoURL: {CHARTS}\n    chart: web\n    targetRevision: {revision}\n    helm:\n      valuesObject:\n{values}")
}

#[test]
fn the_manifest_that_equals_the_live_application_is_read() {
    let git = "        probes:\n          startup: null\n        replicas: 1.0\n        mode: 0644\n        enabled: yes\n";
    let shown = json!({"probes": {}, "replicas": 1, "mode": 420, "enabled": true});
    let live = application("web", json!({"destination": {"server": HERE}, "source": {"repoURL": CHARTS, "chart": "web", "targetRevision": "1.0.0", "helm": {"valuesObject": shown}}}), json!({}));
    let other = manifest("        replicas: 2\n", "1.0.0");
    let read = |entries: &[(&str, &str)], parent: Option<&Parent>| only_release(&live, parent, &files(entries), &repository());
    let release = read(&[("apps/web.yaml", &manifest(git, "1.0.0")), ("old/web.yaml", &other)], None).expect("the manifest only looks different");
    let inline = Place { file: "apps/web.yaml".into(), object: Some("Application/web".into()), root: "spec.source.helm.valuesObject".into() };
    assert_eq!((values_files(&release), release.merged()), (vec!["apps/web.yaml"], shown));
    assert_eq!(release.chart.as_ref().and_then(|chart| chart.source_path.as_deref()), Some("apps/web.yaml"));
    assert!(read(&[("apps/web.yaml", &manifest(git, "0.9.0"))], None).is_ok());
    let alike = [("apps/web.yaml", manifest(git, "1.0.0")), ("copy/web.yaml", manifest(git, "1.0.0"))];
    let alike: Vec<(&str, &str)> = alike.iter().map(|(file, content)| (*file, content.as_str())).collect();
    assert_eq!(said(read(&alike, None)), "Application web has inline values and is declared alike by 2 manifests (apps/web.yaml and copy/web.yaml)");
    let root = |revision: &str| application("root", json!({"source": {"repoURL": OURS, "path": "apps", "targetRevision": revision}}), json!({}));
    let release = read(&alike, Some(&Parent::of(&root("main"), &repository()))).expect("the parent reads only one of them");
    assert_eq!(release.own, Some(inline));
    let refused = "Application web is declared in apps/web.yaml, and Application root that reads it follows v1 and not the branch main";
    assert_eq!(said(read(&alike, Some(&Parent::of(&root("v1"), &repository())))), refused);
    assert_eq!(said(read(&[("apps/web.yaml", &other)], None)), "Application web has inline values and is declared with other values in apps/web.yaml");
    let pair = format!("{}---\n{}", manifest(git, "1.0.0"), other.replace("namespace: argocd", "namespace: team-a"));
    let crowded = "Application web has inline values and is declared in apps/web.yaml next to another Application web, so a change cannot name its document";
    assert_eq!(said(read(&[("apps/web.yaml", &pair)], None)), crowded);
    let renamed = manifest(git, "1.0.0").replace("chart: web", "chart: api");
    assert_eq!(said(read(&[("apps/web.yaml", &renamed)], None)), "Application web has inline values and is declared with another chart in apps/web.yaml");
    let mut generated = live.clone();
    generated["metadata"]["ownerReferences"] = json!([{"apiVersion": APPLICATION_API, "kind": "ApplicationSet", "name": "crew", "uid": "1"}]);
    let found = only_release(&generated, None, &files(&[("apps/web.yaml", &manifest(git, "1.0.0"))]), &repository());
    assert_eq!(said(found), "Application web has inline values and is generated by ApplicationSet crew");
}

#[test]
fn native_oci_charts_are_read_from_their_artifact() {
    let oci = |path: &str, revision: &str| json!({"repoURL": "oci://registry.example/charts/web", "path": path, "targetRevision": revision, "helm": {"valueFiles": ["$values/values/web.yaml"], "skipSchemaValidation": true}});
    let read = |source: Value, kinds: Value| only_release(&application("web", json!({"sources": [source, values_source()]}), json!({"sourceTypes": kinds})), None, &files(&[("values/web.yaml", VALUES_FILE)]), &repository());
    for revision in ["1.0.0", "sha256:775196d6177d75492492af6146b3c34c6d34de730f26365391"] {
        let release = read(oci(".", revision), json!(["Helm", ""])).expect("the artifact is a chart");
        let wanted = ChartRef { name: "web".into(), version: revision.into(), repository: "oci://registry.example/charts/web".into(), source_path: None };
        assert_eq!((release.chart.clone(), release.skip_schema, values_files(&release)), (Some(wanted), true, vec!["values/web.yaml"]));
    }
    assert_eq!(said(read(oci("charts/web", "1.0.0"), json!(["Helm", ""]))), "Application web takes its chart from charts/web inside an OCI artifact, so there is no package to render");
    let mut plain = oci(".", "1.0.0");
    plain.as_object_mut().unwrap().remove("helm");
    assert_eq!(said(read(plain, json!(["Directory", ""]))), "Application web has no chart that this repository describes");
}

#[tokio::test]
async fn helm_deployments_locate_their_images() {
    let sources = json!([chart(json!({"valueFiles": ["$values/k8s/web/values.yaml"], "valuesObject": {"worker": {"image": "ghcr.io/example/worker:1"}}})), values_source()]);
    let object = application("web", json!({"destination": {"namespace": "apps"}, "sources": sources}), json!({}));
    let repo = files(&[("k8s/web/values.yaml", VALUES_FILE), ("k8s/web/application.yaml", &object.to_string())]);
    let found = deployments(&object, None, &repo, &repository());
    let (release, _) = helm(&found[0]);
    assert_eq!((found.len(), release.namespace.as_str()), (1, "apps"));
    for (image, file, key) in [("ghcr.io/example/web", "k8s/web/values.yaml", "web.image"), ("ghcr.io/example/worker", "k8s/web/application.yaml", "worker.image")] {
        let found = release.locations(Some(&ImageRef::parse(image).unwrap()), &mut Defaults::new()).await;
        let places: Vec<_> = found.iter().map(|location| (location.platform.as_str(), location.form, location.path.as_str(), location.values_path.as_deref())).collect();
        assert_eq!(places, [(PLATFORM, LocationForm::HelmValues, file, Some(key))], "{image}");
    }
}

async fn serving(objects: Vec<(&str, Value)>) -> kube::Client {
    let objects = objects.into_iter().map(|(path, body)| (path, axum::http::StatusCode::OK, body)).collect();
    crate::modules::sources::kubescape::tests::storage(objects).await.0
}

#[tokio::test]
async fn an_edited_application_is_read_again() {
    let spec = json!({"destination": {"server": HERE, "namespace": "shop"}, "sources": [chart(json!({"valueFiles": ["$values/values.yaml"], "valuesObject": {"port": 1, "mode": 420}})), values_source()]});
    let live = application("web", spec, json!({"resources": [{"group": "apps", "version": "v1", "kind": "Deployment", "namespace": "shop", "name": "web"}]}));
    let client = serving(vec![("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web", live.clone())]).await;
    let declared = |port: u8| format!("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: argocd\nspec: {}\n", live["spec"].to_string().replace("\"port\":1", &format!("\"port\":{port}")).replace("420", "0644"));
    let before = files(&[("values.yaml", VALUES_FILE), ("web.yaml", &declared(1))]);
    let owner = ArgoCd.owner("argocd", "web");
    let found = ArgoCd.release(Some(&client), &repository(), &before, &owner).await.expect("the application is read").expect("the application is served");
    assert_eq!(found.workloads, inventory(&live));
    assert_eq!(found.workloads.len(), 1);
    assert_eq!(found.patching, Patching::Refused(NO_PATCHES.into()));
    assert!(found.release.renderers.is_empty() && found.live_renderers.is_empty());
    let after = files(&[("values.yaml", &VALUES_FILE.replace("1.0.0", "1.1.0")), ("web.yaml", &declared(2))]);
    let merged = found.read(&after).expect("the edited application is read").merged();
    assert_eq!(merged, json!({"mode": 420, "port": 2, "web": {"image": {"repository": "ghcr.io/example/web", "tag": "1.1.0"}}}));
    assert!(found.read(&files(&[("values.yaml", VALUES_FILE)])).is_none());
    let offline = ArgoCd.release(None, &repository(), &files(&[("values.yaml", VALUES_FILE), ("web.yaml", &declared(1).replace("  namespace: argocd\n", ""))]), &owner).await;
    let offline = offline.expect("the manifest is read").expect("the manifest is in the repository");
    assert_eq!((offline.release.owner.clone(), offline.release.namespace.as_str(), offline.release.merged()["mode"].clone()), (owner, "shop", json!(420)));
}

#[tokio::test]
async fn only_applications_of_the_cluster_are_read() {
    let object = application("web", json!({"destination": {"server": HERE}, "source": chart(json!({"valuesObject": {"port": 1}}))}), json!({}));
    let remote = application("api", json!({"destination": {"server": "https://192.0.2.1:6443"}, "source": chart(json!({"valuesObject": {"port": 1}}))}), json!({}));
    let repo = files(&[("web.yaml", &object.to_string()), ("api.yaml", &remote.to_string())]);
    let client = serving(vec![("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web", object), ("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/api", remote)]).await;
    let (known, missing) = (ArgoCd.owner("argocd", "web"), ArgoCd.owner("argocd", "worker"));
    let foreign = ObjectRef { api_version: "example.com/v1".into(), ..known.clone() };
    for (owner, read) in [(known, true), (foreign, false), (missing, false)] {
        let found = ArgoCd.release(Some(&client), &repository(), &repo, &owner).await.unwrap_or_else(|error| panic!("{owner:?}: {error:#}"));
        assert_eq!(found.is_some(), read, "{owner:?}");
    }
    let elsewhere = ArgoCd.release(Some(&client), &repository(), &repo, &ArgoCd.owner("argocd", "api")).await.err().map(|error| format!("{error:#}"));
    assert_eq!(elsewhere.as_deref(), Some("Application api deploys to https://192.0.2.1:6443, and nothing shows that this is the same cluster"));
    assert!(ArgoCd.releases(&client).await.expect("a cluster without Argo CD is no error").is_empty());
}

#[tokio::test]
async fn applications_with_a_chart_are_listed_with_their_workloads() {
    let here = json!({"server": HERE, "namespace": "shop"});
    let resource = |group: &str, kind: &str, name: &str| json!({"group": group, "version": "v1", "kind": kind, "namespace": "shop", "name": name, "status": "Synced"});
    let mut hook = resource("batch", "Job", "migrate");
    hook["hook"] = json!(true);
    let mut pruned = resource("apps", "Deployment", "old");
    pruned["requiresPruning"] = json!(true);
    let resources = json!([resource("apps", "StatefulSet", "worker"), resource("apps", "Deployment", "web"), resource("", "Service", "web"), resource("batch", "CronJob", "backup"), hook, pruned]);
    let alias = |name: &str, workload: &str| application(name, json!({"destination": {"name": name}, "source": chart(json!({}))}), json!({"controllerNamespace": "argocd", "resources": [resource("apps", "Deployment", workload)]}));
    let items = [
        application("web", json!({"destination": here, "source": chart(json!({}))}), json!({"resources": resources})),
        application("api", json!({"destination": {"name": "in-cluster"}, "source": {"repoURL": OURS, "path": "charts/api"}}), json!({"sourceType": HELM})),
        application("data", json!({"destination": here, "sources": [{"repoURL": OURS, "path": "charts/data"}]}), json!({"sourceTypes": ["Directory", HELM]})),
        application("plain", json!({"destination": here, "source": {"repoURL": OURS, "path": "plain"}}), json!({"sourceType": "Directory"})),
        application("remote", json!({"destination": {"server": "https://192.0.2.1:6443"}, "source": chart(json!({}))}), json!({})),
        alias("home", "operator"),
        alias("lab", "registry"),
    ];
    let list = json!({"apiVersion": APPLICATION_API, "kind": "ApplicationList", "metadata": {}, "items": items});
    let tracked = |instance: &str, name: &str| json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "shop", "annotations": {"argocd.argoproj.io/tracking-id": format!("{instance}:apps/Deployment:shop/{name}")}}});
    let client = serving(vec![
        ("/apis/argoproj.io/v1alpha1/applications", list),
        ("/apis/apps/v1/namespaces/shop/deployments/operator", tracked("home", "operator")),
        ("/apis/apps/v1/namespaces/shop/deployments/registry", tracked("other", "registry")),
    ])
    .await;
    let found = ArgoCd.releases(&client).await.expect("the applications are listed");
    let workload = |api_version: &str, kind: &str, name: &str| WorkloadRef { api_version: api_version.into(), kind: kind.into(), namespace: "shop".into(), name: name.into(), container: None };
    let workloads = vec![workload("apps/v1", "Deployment", "web"), workload("apps/v1", "StatefulSet", "worker"), workload("batch/v1", "CronJob", "backup")];
    let home = (ArgoCd.owner("argocd", "home"), vec![workload("apps/v1", "Deployment", "operator")]);
    assert_eq!(found, [(ArgoCd.owner("argocd", "web"), workloads), (ArgoCd.owner("argocd", "api"), Vec::new()), (ArgoCd.owner("argocd", "data"), Vec::new()), home]);
}

fn status(revision: &str, sync: &str, health: &str) -> Value {
    json!({"sync": {"status": sync, "revision": revision}, "health": {"status": health, "message": "Deployment web exceeded its progress deadline"}})
}

#[test]
fn applications_report_the_merged_revision() {
    let wanted = Wanted::new(MERGED, None);
    let state = |status: Value| state::state(&application("web", json!({}), status), &wanted);
    assert_eq!(state(status(MERGED, "Synced", "Healthy")), Rollout::Applied);
    assert_eq!(state(status(OLDER, "Synced", "Healthy")), Rollout::Pending("Application argocd/web has not picked up 4c4a620 yet".into()));
    assert_eq!(state(status(MERGED, "OutOfSync", "Healthy")), Rollout::Pending("Application argocd/web is OutOfSync and Healthy".into()));
    assert_eq!(state(status(MERGED, "Synced", "Progressing")), Rollout::Pending("Application argocd/web is Synced and Progressing".into()));
    assert_eq!(
        state(status(MERGED, "Synced", "Degraded")),
        Rollout::Failed("Application argocd/web is Degraded: Deployment web exceeded its progress deadline".into())
    );
    let multi = json!({"sync": {"status": "Synced", "revisions": ["5.3.0", MERGED]}, "health": {"status": "Healthy"}});
    assert_eq!(state(multi), Rollout::Applied);
    let mut failed = status(MERGED, "OutOfSync", "Healthy");
    failed["operationState"] = json!({"phase": "Failed", "message": "one or more objects failed to apply", "operation": {"sync": {"revision": MERGED}}});
    assert_eq!(state(failed), Rollout::Failed("Application argocd/web sync failed: one or more objects failed to apply".into()));
    let mut old_failure = status(MERGED, "Synced", "Healthy");
    old_failure["operationState"] = json!({"phase": "Error", "message": "old", "syncResult": {"revision": OLDER}});
    assert_eq!(state(old_failure), Rollout::Applied);
    let head = Wanted::new(OLDER, Some(MERGED));
    assert_eq!(state::state(&application("web", json!({}), status(MERGED, "Synced", "Healthy")), &head), Rollout::Applied);
    let chart_only = application("web", json!({"source": chart(json!({}))}), json!({}));
    let oci_only = application("web", json!({"sources": [{"repoURL": "oci://registry.example/charts/web", "path": "."}]}), json!({}));
    let with_values = application("web", json!({"sources": [chart(json!({})), values_source()]}), json!({}));
    assert_eq!([&chart_only, &oci_only, &with_values].map(state::follows_git), [false, false, true]);
}

#[test]
fn applications_without_git_see_the_merged_manifest() {
    let source = |message: &str| json!({"repoURL": CHARTS, "chart": "web", "targetRevision": "1.0.0", "helm": {"valuesObject": {"probes": {}, "ui": {"message": message}}}});
    let status = |compared: &str, sync: &str| json!({"controllerNamespace": "argocd", "sourceType": "Helm", "health": {"status": "Healthy"}, "sync": {"status": sync, "revision": "1.0.0", "comparedTo": {"destination": {"server": HERE}, "source": source(compared)}}});
    let live = |message: &str, status: Value| application("web", json!({"destination": {"server": HERE}, "source": source(message)}), status);
    let merged = files(&[("apps/web.yaml", &manifest("        probes:\n          startup: null\n        ui:\n          message: new\n", "1.0.0"))]);
    let state = |object: &Value| state::packaged_state(object, &Manifest::of(object, None, &merged));
    assert_eq!(state(&live("old", status("old", "Synced"))), Rollout::Pending("Application argocd/web does not have the sources of its manifest yet".into()));
    assert_eq!(state(&live("new", status("old", "OutOfSync"))), Rollout::Pending("Application argocd/web has not compared the cluster with its latest sources yet".into()));
    assert_eq!(state(&live("new", status("new", "OutOfSync"))), Rollout::Pending("Application argocd/web is OutOfSync and Healthy".into()));
    assert_eq!(state(&live("new", status("new", "Synced"))), Rollout::Applied);
    let operation = |message: &str| json!({"phase": "Failed", "message": "one or more objects failed to apply", "operation": {"sync": {"revision": "1.0.0", "source": source(message)}}, "syncResult": {"revision": "1.0.0", "source": source(message)}});
    let mut failed = live("new", status("new", "OutOfSync"));
    failed["status"]["operationState"] = operation("new");
    assert_eq!(state(&failed), Rollout::Failed("Application argocd/web sync failed: one or more objects failed to apply".into()));
    let mut recovered = live("new", status("new", "Synced"));
    recovered["status"]["operationState"] = operation("old");
    assert_eq!(state(&recovered), Rollout::Applied);
    let mut generated = live("new", status("new", "Synced"));
    generated["metadata"]["ownerReferences"] = json!([{"apiVersion": APPLICATION_API, "kind": "ApplicationSet", "name": "crew", "uid": "1"}]);
    let reason = "Application argocd/web is generated by ApplicationSet crew, so whether it carries the merged change is not known";
    assert_eq!(state(&generated), Rollout::Pending(reason.into()));
}

#[test]
fn failing_applications_say_why() {
    let sources = json!([chart(json!({"valueFiles": ["$values/values/web.yaml"]})), values_source()]);
    let object = |status: Value| application("web", json!({"destination": {"server": HERE}, "sources": sources}), status);
    let synced = |sync: &str, health: &str| json!({"controllerNamespace": "argocd", "sync": {"status": sync, "revisions": ["1.0.0", MERGED]}, "health": {"status": health}});
    let mut sync_error = synced("OutOfSync", "Healthy");
    let quantity = "Failed last sync attempt to [1.0.0 4c4a620]: one or more synchronization tasks completed unsuccessfully, reason: Deployment in version \"v1\" cannot be handled as a Deployment: quantities must match the regular expression (retried 5 times).";
    sync_error["conditions"] = json!([{"type": "SharedResourceWarning", "message": "shared"}, {"type": "SyncError", "message": quantity}]);
    sync_error["operationState"] = json!({"phase": "Failed", "retryCount": 5, "message": "one or more synchronization tasks completed unsuccessfully", "operation": {"sync": {"revisions": ["1.0.0", MERGED]}}});
    assert_eq!(state::failure(&object(sync_error)), Some(format!("Application argocd/web: SyncError: {quantity}")));
    let mut comparison = json!({"controllerNamespace": "argocd", "sync": {"status": "Unknown"}, "health": {"status": "Healthy"}});
    comparison["conditions"] = json!([{"type": "ComparisonError", "message": "Failed to load target state: failed to generate manifest for source 1 of 2"}]);
    assert_eq!(state::failure(&object(comparison)), Some("Application argocd/web: ComparisonError: Failed to load target state: failed to generate manifest for source 1 of 2".into()));
    let mut retried = synced("OutOfSync", "Healthy");
    retried["operationState"] = json!({"phase": "Running", "retryCount": 2, "message": "retrying attempt #2 at 10:01AM"});
    assert_eq!(state::failure(&object(retried)), Some("Application argocd/web: sync is retried: retrying attempt #2 at 10:01AM".into()));
    let mut failed = synced("OutOfSync", "Healthy");
    failed["operationState"] = json!({"phase": "Error", "message": "the sync was interrupted"});
    assert_eq!(state::failure(&object(failed)), Some("Application argocd/web: sync failed: the sync was interrupted".into()));
    let mut degraded = synced("Synced", "Degraded");
    degraded["resources"] = json!([{"group": "apps", "kind": "Deployment", "namespace": "shop", "name": "web", "health": {"status": "Degraded", "message": "Deployment \"web\" exceeded its progress deadline"}}, {"kind": "Service", "namespace": "shop", "name": "web", "health": {"status": "Healthy"}}]);
    assert_eq!(state::failure(&object(degraded)), Some("Application argocd/web: Degraded: Deployment shop/web (Deployment \"web\" exceeded its progress deadline)".into()));
    let mut old = synced("Synced", "Healthy");
    old["operationState"] = json!({"phase": "Failed", "retryCount": 1, "message": "an older sync failed"});
    assert_eq!(state::failure(&object(old)), None);
}

#[test]
fn applications_name_the_files_they_read() {
    let files = files(&[
        ("apps/common.yaml", VALUES_FILE),
        ("apps/web/values.yaml", VALUES_FILE),
        ("apps/api/values.yaml", VALUES_FILE),
        ("apps/web/extra.yaml", VALUES_FILE),
        ("apps/api/extra.yaml", VALUES_FILE),
        ("charts/web/Chart.yaml", "name: web\n"),
        ("charts/web/values.yaml", VALUES_FILE),
        ("charts/web/production.yaml", VALUES_FILE),
    ]);
    let status = json!({"controllerNamespace": "argocd"});
    let listed = |entries: &[&str]| json!({"valueFiles": entries});
    let read = |application: &Value| read_places(application, &files, &repository()).into_iter().map(|place| place.file).collect::<Vec<_>>();
    let layered = application("web", json!({"sources": [chart(listed(&["$values/apps/common.yaml", "$values/apps/$ARGOCD_APP_NAME/values.yaml", "$values/apps/*/extra.yaml", "$values/apps/missing.yaml"])), values_source()]}), status.clone());
    assert_eq!(read(&layered), ["apps/api/extra.yaml", "apps/common.yaml", "apps/web/extra.yaml", "apps/web/values.yaml"]);
    let unknown = application("web", json!({"sources": [chart(listed(&["$values/apps/${ARGOCD_APP_NAME}/values.yaml"])), values_source()]}), json!({}));
    assert_eq!(read(&unknown), ["apps/api/values.yaml", "apps/web/values.yaml"]);
    let pinned = application("web", json!({"sources": [chart(listed(&["$values/apps/common.yaml"])), {"repoURL": OURS, "targetRevision": "v1", "ref": "values"}]}), status.clone());
    assert!(read(&pinned).is_empty());
    let foreign = application("web", json!({"sources": [chart(listed(&["$values/apps/common.yaml"])), {"repoURL": "https://git.example/other.git", "ref": "values"}]}), status.clone());
    assert!(read(&foreign).is_empty());
    let local = application("web", json!({"source": {"repoURL": OURS, "path": "charts/web", "helm": listed(&["production.yaml", "../../apps/common.yaml"])}}), status.clone());
    assert_eq!(read(&local), ["apps/common.yaml", "charts/web/production.yaml", "charts/web/values.yaml"]);
    let manifests = application("web", json!({"source": {"repoURL": OURS, "path": "apps/web"}}), status);
    assert!(read(&manifests).is_empty());
}

#[tokio::test]
async fn releases_that_read_the_same_file_are_named() {
    let spec = |files: &[&str]| json!({"destination": {"server": HERE, "namespace": "shop"}, "sources": [chart(json!({"valueFiles": files})), values_source()]});
    let status = json!({"controllerNamespace": "argocd", "resources": [{"group": "apps", "version": "v1", "kind": "Deployment", "namespace": "shop", "name": "web"}]});
    let web = application("web", spec(&["$values/apps/common.yaml", "$values/apps/web.yaml"]), status.clone());
    let api = application("api", spec(&["$values/apps/common.yaml"]), status.clone());
    let lone = application("lone", spec(&["$values/apps/lone.yaml"]), status);
    let list = json!({"apiVersion": APPLICATION_API, "kind": "ApplicationList", "metadata": {}, "items": [web.clone(), api, lone]});
    let client = serving(vec![("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/web", web), ("/apis/argoproj.io/v1alpha1/applications", list)]).await;
    let files = files(&[("apps/common.yaml", VALUES_FILE), ("apps/web.yaml", VALUES_FILE), ("apps/lone.yaml", VALUES_FILE)]);
    let mut deployed = ArgoCd.release(Some(&client), &repository(), &files, &ArgoCd.owner("argocd", "web")).await.expect("the application is read").expect("the application exists");
    crate::modules::platforms::share(&client, &repository(), &files, &mut deployed).await.expect("the releases are listed");
    assert_eq!(deployed.readers, [(Place::whole("apps/common.yaml"), ArgoCd.owner("argocd", "api"))]);
}
