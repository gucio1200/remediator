use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use kube::api::{Api, ApiResource, DynamicObject};
use serde_json::Value;
use tracing::warn;

use super::Rollout;
use super::release::{dotted, find_document, pointer, text};
use crate::api::{Location, LocationForm, ObjectRef, Target, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::checkout::Checkout;
use crate::modules::forges::Forge;
use crate::tools::image::ImageRef;
use crate::tools::repo::Files;
use crate::tools::workload::{self, Live, View};

pub const MESSAGE_LIMIT: usize = 300;

pub type Labels = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub namespace: String,
    pub name: String,
}

impl Key {
    pub fn new(namespace: &str, name: &str) -> Key {
        Key { namespace: namespace.into(), name: name.into() }
    }

    pub fn reference(&self, api_version: &str, kind: &str) -> ObjectRef {
        ObjectRef { api_version: api_version.into(), kind: kind.into(), namespace: Some(self.namespace.clone()), name: self.name.clone() }
    }
}

pub fn labels_of(object: &Value) -> Labels {
    workload::strings(object.pointer("/metadata/labels"))
}

pub fn annotations_of(object: &Value) -> Labels {
    workload::strings(object.pointer("/metadata/annotations"))
}

pub fn target_image(target: &Target) -> Option<ImageRef> {
    target.image.as_ref().and_then(|image| ImageRef::parse(&image.name))
}

pub fn unique(workloads: &[WorkloadRef]) -> Vec<&WorkloadRef> {
    let mut seen = BTreeSet::new();
    workloads.iter().filter(|workload| seen.insert((workload.kind.to_ascii_lowercase(), &workload.namespace, &workload.name, &workload.container))).collect()
}

pub async fn live_workload(cluster: &Cluster, workload: &WorkloadRef) -> Result<Option<Value>> {
    Ok(match workload::live(&cluster.client, workload).await? {
        Live::Found(object) => Some(object),
        Live::Missing => None,
        Live::Unreadable(reason) => {
            warn!(workload = %workload.name, namespace = %workload.namespace, reason = %reason, "the owner of a workload is not known");
            None
        }
    })
}

pub async fn fetch(cluster: &Cluster, resource: &ApiResource, key: &Key) -> Result<Option<Value>> {
    fetch_with(&cluster.client, resource, key).await
}

pub async fn fetch_with(client: &kube::Client, resource: &ApiResource, key: &Key) -> Result<Option<Value>> {
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &key.namespace, resource);
    let found = api.get_opt(&key.name).await.with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))?;
    found.map(|object| serde_json::to_value(object).with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))).transpose()
}

pub fn manifest_locations(
    platform: &'static str,
    owner: &ObjectRef,
    files: &Files,
    directory: Option<&str>,
    workload: &WorkloadRef,
    live: &Value,
    image: Option<&ImageRef>,
) -> Vec<Location> {
    let Some(View { path: pod, .. }) = View::of(live) else {
        return Vec::new();
    };
    let Some((path, document)) = find_document(files, directory, &workload.kind, &workload.name, Some(&workload.namespace)) else {
        return Vec::new();
    };
    let location = |values_path: String| Location {
        platform: platform.into(),
        form: LocationForm::Manifest,
        path: path.clone(),
        owner: Some(owner.clone()),
        values_path: Some(values_path),
        chart: None,
        image: None,
    };
    if workload.container.is_none() && image.is_none() {
        return vec![location(dotted(pod))];
    }
    let containers = document.pointer(&pointer(pod)).and_then(|spec| spec.get("containers")).and_then(Value::as_array).cloned().unwrap_or_default();
    containers
        .iter()
        .filter(|container| match (&workload.container, image) {
            (Some(name), _) => text(container, "/name") == Some(name.as_str()),
            (None, Some(image)) => text(container, "/image").and_then(ImageRef::parse).is_some_and(|found| found.name() == image.name()),
            (None, None) => false,
        })
        .filter_map(|container| text(container, "/name"))
        .map(|name| location(format!("{}.containers[name={name}]", dotted(pod))))
        .collect()
}

pub struct Wanted {
    merged: String,
    head: Option<String>,
    forge: Option<Arc<dyn Forge>>,
    checked: BTreeMap<String, bool>,
}

impl Wanted {
    pub fn new(merged: &str, head: Option<&str>) -> Wanted {
        Wanted { merged: merged.trim().to_ascii_lowercase(), head: head.map(|head| head.trim().to_ascii_lowercase()), forge: None, checked: BTreeMap::new() }
    }

    pub async fn fetch(cluster: &Cluster, checkout: &Checkout, merged: &str) -> Wanted {
        let forge = match base_forge(cluster, checkout).await {
            Ok(forge) => forge,
            Err(error) => {
                warn!(error = %format!("{error:#}"), "the base branch head is not available");
                return Wanted::new(merged, None);
            }
        };
        let head = forge.head().await.inspect_err(|error| warn!(error = %format!("{error:#}"), "the base branch head is not available")).ok();
        Wanted::with_forge(forge, merged, head.as_deref())
    }

    pub fn with_forge(forge: Arc<dyn Forge>, merged: &str, head: Option<&str>) -> Wanted {
        Wanted { forge: Some(forge), ..Wanted::new(merged, head) }
    }

    pub fn includes(&self, sha: &str) -> bool {
        same_sha(sha, &self.merged)
            || self.head.as_deref().is_some_and(|head| same_sha(sha, head))
            || self.checked.iter().any(|(checked, contains)| *contains && same_sha(sha, checked))
    }

    pub async fn learn(&mut self, sha: &str) {
        let sha = sha.trim().to_ascii_lowercase();
        if self.includes(&sha) || self.checked.contains_key(&sha) || revision_sha(&sha).is_none() || revision_sha(&self.merged).is_none() {
            return;
        }
        let Some(forge) = self.forge.clone() else {
            return;
        };
        let contains = match forge.contains(&sha, &self.merged).await {
            Ok(contains) => contains,
            Err(error) => {
                warn!(error = %format!("{error:#}"), "the deployed commit could not be compared with the merged one");
                false
            }
        };
        self.checked.insert(sha, contains);
    }

    pub async fn reached(&self, sha: &str) -> bool {
        let Some(forge) = self.forge.as_ref().filter(|_| !same_sha(sha, &self.merged)) else {
            return same_sha(sha, &self.merged);
        };
        forge.contains(sha, &self.merged).await.inspect_err(|error| warn!(error = %format!("{error:#}"), "the base branch could not be compared with the merged commit")).unwrap_or_default()
    }

    pub fn merged(&self) -> &str {
        short(&self.merged)
    }
}

async fn base_forge(cluster: &Cluster, checkout: &Checkout) -> Result<Arc<dyn Forge>> {
    let policy = cluster.policy().await?;
    checkout.forge(cluster, &policy).await
}

pub fn revision_sha(revision: &str) -> Option<String> {
    let revision = revision.trim();
    let candidate = match (revision.rsplit_once("sha1:"), revision.rsplit_once('/')) {
        (Some((_, sha)), _) => sha,
        (None, Some((_, last))) => last,
        (None, None) => revision,
    };
    (candidate.len() >= 7 && candidate.len() <= 64 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| candidate.to_ascii_lowercase())
}

fn same_sha(left: &str, right: &str) -> bool {
    let (left, right) = (left.trim().to_ascii_lowercase(), right.trim().to_ascii_lowercase());
    left.len() >= 7 && right.len() >= 7 && (left.starts_with(&right) || right.starts_with(&left))
}

pub fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

pub fn combine(states: Vec<Rollout>) -> Rollout {
    let failed = states.iter().find(|state| matches!(state, Rollout::Failed(_)));
    let pending = states.iter().find(|state| matches!(state, Rollout::Pending(_)));
    failed.or(pending).cloned().unwrap_or(Rollout::Applied)
}

#[cfg(test)]
pub mod tests {
    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::api::PullRequestRef;
    use crate::modules::forges::{Draft, PullRequestState, Withdrawal};

    pub const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    pub const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    pub const BETWEEN: &str = "2222222f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    pub const HEAD: &str = "3333333f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";

    pub fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    pub fn workload(kind: &str, namespace: &str, name: &str, container: Option<&str>) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: namespace.into(), name: name.into(), container: container.map(String::from) }
    }

    pub fn image(name: &str) -> ImageRef {
        ImageRef::parse(name).unwrap()
    }

    pub fn values_paths(locations: &[Location]) -> Vec<(&str, &str)> {
        locations.iter().map(|location| (location.path.as_str(), location.values_path.as_deref().unwrap_or_default())).collect()
    }

    #[derive(Default)]
    pub struct Commits {
        pub descendants: Vec<&'static str>,
        pub broken: bool,
        pub compared: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Forge for Commits {
        async fn head(&self) -> Result<String> {
            Ok(HEAD.into())
        }

        async fn snapshot(&self, _sha: &str) -> Result<Files> {
            anyhow::bail!("not used")
        }

        async fn open_pull_requests(&self) -> Result<u32> {
            anyhow::bail!("not used")
        }

        async fn propose(&self, _draft: &Draft) -> Result<PullRequestRef> {
            anyhow::bail!("not used")
        }

        async fn pull_request(&self, _number: u64) -> Result<PullRequestState> {
            anyhow::bail!("not used")
        }

        async fn ready(&self, _number: u64) -> Result<()> {
            anyhow::bail!("not used")
        }

        async fn revert(&self, _number: u64, _title: &str, _body: &str) -> Result<PullRequestRef> {
            anyhow::bail!("not used")
        }

        async fn open_pull_request(&self, _branch: &str) -> Result<Option<PullRequestRef>> {
            anyhow::bail!("not used")
        }

        async fn open_revert(&self, _number: u64) -> Result<Option<PullRequestRef>> {
            anyhow::bail!("not used")
        }

        async fn close(&self, _number: u64, _comment: &str) -> Result<Withdrawal> {
            anyhow::bail!("not used")
        }

        async fn contains(&self, sha: &str, ancestor: &str) -> Result<bool> {
            self.compared.lock().unwrap().push(format!("{}...{}", short(ancestor), short(sha)));
            if self.broken {
                anyhow::bail!("compare {ancestor} with {sha}: GitHub answered 502 Bad Gateway");
            }
            Ok(self.descendants.contains(&sha))
        }
    }

    #[test]
    fn a_workload_is_looked_up_once() {
        let workloads = [workload("Deployment", "ai", "a", None), workload("deployment", "ai", "a", None), workload("Deployment", "ai", "a", Some("x"))];
        assert_eq!(unique(&workloads).len(), 2);
    }

    #[test]
    fn manifests_count_only_pod_template_containers() {
        let directory = "k8s/apps/default/web";
        let repo = files(&[
            (
                &format!("{directory}/deployment.yaml"),
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      initContainers:\n        - name: init\n          image: docker.io/library/nginx:1.29\n      containers:\n        - name: app\n          image: nginx:1.29\n        - name: sidecar\n          image: busybox:1.37\n",
            ),
            (&format!("{directory}/cronjob.yaml"), "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: report\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: job\n              image: ghcr.io/example/report:1\n"),
        ]);
        let owner = Key::new("gitops", "web").reference("example.com/v1", "Release");
        let deployment = format!("{directory}/deployment.yaml");
        let running = json!({"apiVersion": "apps/v1", "kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"name": "app"}]}}}});
        let scheduled = json!({"apiVersion": "batch/v1", "kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "job"}]}}}}}});
        let locate_in = |live: &Value, workload: &WorkloadRef, target: Option<&ImageRef>| manifest_locations("gitops", &owner, &repo, Some(directory), workload, live, target);
        let locate = |workload: &WorkloadRef, target: Option<&ImageRef>| locate_in(&running, workload, target);
        let nginx = image("nginx");
        let found = locate(&workload("Deployment", "default", "web", None), Some(&nginx));
        assert_eq!(values_paths(&found), [(deployment.as_str(), "spec.template.spec.containers[name=app]")]);
        assert_eq!(found[0].form, LocationForm::Manifest);
        assert_eq!(found[0].owner, Some(owner.clone()));
        let sidecar = locate(&workload("Deployment", "default", "web", Some("sidecar")), Some(&nginx));
        assert_eq!(values_paths(&sidecar), [(deployment.as_str(), "spec.template.spec.containers[name=sidecar]")]);
        assert!(locate(&workload("Deployment", "default", "web", Some("init")), None).is_empty());
        assert!(locate(&workload("Deployment", "default", "web", None), Some(&image("ghcr.io/example/other"))).is_empty());
        let posture = locate(&workload("Deployment", "default", "web", None), None);
        assert_eq!(values_paths(&posture), [(deployment.as_str(), "spec.template.spec")]);
        let cronjob = locate_in(&scheduled, &workload("CronJob", "default", "report", None), Some(&image("ghcr.io/example/report")));
        assert_eq!(values_paths(&cronjob), [(format!("{directory}/cronjob.yaml").as_str(), "spec.jobTemplate.spec.template.spec.containers[name=job]")]);
        assert!(locate(&workload("Deployment", "default", "missing", None), None).is_empty());
    }

    #[test]
    fn manifests_of_custom_kinds_are_found_by_their_pod_template() {
        let repo = files(&[
            ("k8s/shop/worker.yaml", "apiVersion: example.com/v1\nkind: Worker\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: example/app:1\n"),
            ("k8s/shop/database.yaml", "apiVersion: example.com/v1\nkind: Database\nmetadata:\n  name: data\nspec:\n  containers:\n    - name: app\n      image: example/app:1\n"),
        ]);
        let owner = Key::new("gitops", "shop").reference("example.com/v1", "Release");
        let pod = json!({"containers": [{"name": "app", "image": "example/app:1"}]});
        let worker = json!({"apiVersion": "example.com/v1", "kind": "Worker", "spec": {"template": {"spec": pod}}});
        let database = json!({"apiVersion": "example.com/v1", "kind": "Database", "spec": pod});
        let app = image("example/app");
        for (live, name, target, expected) in [
            (&worker, "web", None, vec![("k8s/shop/worker.yaml", "spec.template.spec")]),
            (&worker, "web", Some(&app), vec![("k8s/shop/worker.yaml", "spec.template.spec.containers[name=app]")]),
            (&database, "data", None, Vec::new()),
            (&database, "data", Some(&app), Vec::new()),
        ] {
            let kind = live["kind"].as_str().unwrap();
            let found = manifest_locations("gitops", &owner, &repo, Some("k8s/shop"), &workload(kind, "shop", name, None), live, target);
            assert_eq!(values_paths(&found), expected, "{kind} {target:?}");
        }
    }

    #[test]
    fn revisions_name_git_commits() {
        let sha = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
        assert_eq!(revision_sha(&format!("main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("refs/heads/main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("main/{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(sha).as_deref(), Some(sha));
        assert_eq!(revision_sha("latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789"), None);
        assert_eq!(revision_sha("5.3.0"), None);
        let wanted = Wanted::new(sha, Some("ffffffffffffffffffffffffffffffffffffffff"));
        assert!(wanted.includes(&sha.to_uppercase()) && wanted.includes(&sha[..10]) && wanted.includes("fffffff"));
        assert!(!wanted.includes("4c4a62") && !wanted.includes("0123456789"));
        assert_eq!(wanted.merged(), "4c4a620");
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into()), Rollout::Failed("b".into())]), Rollout::Failed("b".into()));
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into())]), Rollout::Pending("a".into()));
        assert_eq!(combine(Vec::new()), Rollout::Applied);
    }

    #[tokio::test]
    async fn a_commit_that_contains_the_merge_counts_as_rolled_out() {
        let commits = Arc::new(Commits { descendants: vec![BETWEEN], ..Commits::default() });
        let mut wanted = Wanted::with_forge(commits.clone(), MERGED, Some(HEAD));
        for sha in [MERGED, HEAD, BETWEEN, BETWEEN, OLDER, "main", ""] {
            wanted.learn(sha).await;
        }
        assert!(wanted.includes(BETWEEN) && wanted.includes(&BETWEEN[..7]) && wanted.includes(HEAD));
        assert!(!wanted.includes(OLDER));
        assert_eq!(*commits.compared.lock().unwrap(), ["4c4a620...2222222", "4c4a620...1111111"]);
    }

    #[tokio::test]
    async fn an_unknown_ancestry_keeps_waiting() {
        let commits = Arc::new(Commits { broken: true, ..Commits::default() });
        let mut wanted = Wanted::with_forge(commits.clone(), MERGED, None);
        wanted.learn(BETWEEN).await;
        wanted.learn(BETWEEN).await;
        assert!(!wanted.includes(BETWEEN));
        assert_eq!(commits.compared.lock().unwrap().len(), 1);
        let mut offline = Wanted::new(MERGED, None);
        offline.learn(BETWEEN).await;
        assert!(!offline.includes(BETWEEN));
        let mut unmerged = Wanted::with_forge(commits.clone(), "", None);
        unmerged.learn(BETWEEN).await;
        assert_eq!(commits.compared.lock().unwrap().len(), 1);
    }
}
