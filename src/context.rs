use std::ops::Deref;
use std::sync::Arc;

use kube::Client;

use crate::api::RemediationPolicy;
use crate::base::Cluster;
use crate::base::metrics::Metrics;
use crate::base::settings::Settings;
use crate::modules::forges::Forge;
use crate::modules::forges::checkout::Checkout;
use crate::modules::scanners::Scans;
use crate::tools::repo::Snapshot;
use crate::tools::scan::Report;
use crate::tools::trial::copies::Refusals;

pub struct Context {
    pub cluster: Cluster,
    pub checkout: Checkout,
    pub scans: Scans,
    pub refusals: Refusals,
}

impl Deref for Context {
    type Target = Cluster;

    fn deref(&self) -> &Cluster {
        &self.cluster
    }
}

impl Context {
    pub fn new(client: Client, settings: Settings, metrics: Arc<Metrics>) -> Context {
        let scans = Scans::new(settings.variables.clone(), settings.scratch());
        Context { cluster: Cluster::new(client, settings, metrics), checkout: Checkout::default(), scans, refusals: Refusals::default() }
    }

    pub async fn prepare(&self) {
        self.scans.prepare().await;
    }

    pub async fn ready_to_scan(&self, policy: &RemediationPolicy) -> anyhow::Result<()> {
        self.scans.ready(policy.spec.scanner.kind).await
    }

    pub async fn lookup(&self, policy: &RemediationPolicy, reference: &str) -> anyhow::Result<(Arc<Report>, bool)> {
        self.scans.lookup(&self.cluster, policy, reference).await
    }

    pub async fn forge(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
        self.checkout.forge(&self.cluster, policy).await
    }

    pub async fn snapshot(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<Snapshot>> {
        self.checkout.snapshot(&self.cluster, policy).await
    }
}

#[cfg(test)]
pub mod tests {
    use std::ops::DerefMut;
    use std::path::Path;
    use std::time::Duration;

    use anyhow::anyhow;
    use axum::http::StatusCode;
    use chrono::DateTime;
    use serde_json::json;

    use super::*;
    use crate::base::hosts::tests::{expire, known, set};
    use crate::base::hosts::unpublishable;
    use crate::modules::forges::checkout::tests as checkout;
    use crate::tools::sanitize::Hosts;
    use crate::modules::scanners::tests::{idle, stub};
    use crate::modules::sources::kubescape::tests::storage;
    use crate::tools::unavailable::unavailable;

    impl DerefMut for Context {
        fn deref_mut(&mut self) -> &mut Cluster {
            &mut self.cluster
        }
    }

    pub const OFFLINE: &str = r#"[ "$1" = db ] || exit 3
echo "network down" >&2
exit 1"#;

    pub fn context(root: &Path, script: &str) -> Context {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let settings = Settings {
            namespace: "remediator".into(),
            policy: "default".into(),
            instance: None,
            kustomize: "kustomize".into(),
            workdir: root.join("work"),
            resync: Duration::from_secs(900),
            metrics_port: 0,
            controllers: Vec::new(),
            build: None,
            volume_copies: false,
            trial_looks: None,
            trial_policies: false,
            seal: None,
            variables: stub(root, &format!("echo \"$*\" >> \"$(dirname \"$0\")/calls\"\n{script}")),
        };
        let client = Client::try_from(kube::Config::new("http://127.0.0.1:9".parse().unwrap())).unwrap();
        let mut ctx = Context::new(client, settings, Arc::new(Metrics::new()));
        ctx.cluster.started = DateTime::default();
        ctx.cluster.hosts = known(Hosts::default());
        ctx
    }

    pub fn calls(root: &Path) -> Vec<String> {
        std::fs::read_to_string(root.join("calls")).unwrap_or_default().lines().map(String::from).collect()
    }

    pub async fn with_forge(ctx: &Context, policy: &RemediationPolicy, forge: Arc<dyn Forge>) {
        checkout::with_forge(&ctx.checkout, policy, forge).await;
    }

    pub async fn with_hosts(ctx: &Context, hosts: Option<Hosts>) {
        set(&ctx.cluster.hosts, hosts).await;
    }

    async fn expire_hosts(ctx: &Context) {
        expire(&ctx.cluster.hosts).await;
    }

    #[tokio::test]
    async fn the_hostnames_of_the_cluster_stay_known_after_the_first_read() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), OFFLINE);
        with_hosts(&ctx, None).await;
        let reason = "Nothing can be published before the hostnames of the cluster are known: services, ingresses.networking.k8s.io, httproutes.gateway.networking.k8s.io could not be listed";
        let error = ctx.hosts().await.unwrap_err();
        assert!(format!("{error:#}").starts_with(&format!("{reason}: ")), "{error:#}");
        assert_eq!(unpublishable(&error.context("rendering")).as_deref(), Some(reason));
        assert_eq!(unpublishable(&anyhow!("no route to host")), None);
        assert!(ctx.ready_to_publish().await.is_err());

        let listed = |items: serde_json::Value| (StatusCode::OK, json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}));
        let (found, body) = listed(json!([{"metadata": {"name": "web", "namespace": "shop"}}]));
        let (client, requests) = storage(vec![("/api/v1/services", found, body), ("/apis/networking.k8s.io/v1/ingresses", StatusCode::OK, listed(json!([])).1)]).await;
        let offline = std::mem::replace(&mut ctx.client, client);
        let known: Hosts = ["web.shop"].into_iter().collect();
        assert_eq!(*ctx.hosts().await.unwrap(), known);
        ctx.ready_to_publish().await.unwrap();
        assert_eq!(requests.lock().unwrap().len(), 3);
        expire_hosts(&ctx).await;
        assert_eq!(*ctx.hosts().await.unwrap(), known);
        assert_eq!(requests.lock().unwrap().len(), 6);

        ctx.client = offline;
        expire_hosts(&ctx).await;
        assert_eq!(*ctx.hosts().await.unwrap(), known);
        ctx.ready_to_publish().await.unwrap();
    }

    #[tokio::test]
    async fn scans_wait_while_no_database_is_installed() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), OFFLINE);
        let policy = RemediationPolicy::new("default", Default::default());
        let error = ctx.ready_to_scan(&policy).await.unwrap_err();
        assert_eq!(unavailable(&error).map(ToString::to_string).as_deref(), Some("Waiting for the vulnerability database: grype db update failed: network down"));
        assert!(idle(&ctx.scans).await);
        let error = ctx.lookup(&policy, "docker.io/library/alpine:3").await.unwrap_err();
        assert!(unavailable(&error).is_some());
        assert!(ctx.ready_to_scan(&policy).await.is_err());
        assert_eq!(calls(root.path()), vec!["db update"]);
    }

    #[tokio::test]
    async fn scans_go_ahead_with_a_fresh_or_an_old_database() {
        let fresh = tempfile::tempdir().unwrap();
        let ctx = context(fresh.path(), "exit 0");
        let policy = RemediationPolicy::new("default", Default::default());
        ctx.ready_to_scan(&policy).await.unwrap();
        assert!(idle(&ctx.scans).await);
        let old = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(old.path().join("cache/6")).unwrap();
        std::fs::write(old.path().join("cache/6/vulnerability.db"), b"").unwrap();
        let ctx = context(old.path(), OFFLINE);
        ctx.ready_to_scan(&policy).await.unwrap();
        assert!(idle(&ctx.scans).await);
        assert_eq!(calls(old.path()), vec!["db update"]);
    }

    #[tokio::test]
    async fn repeated_scans_come_from_the_cache_and_are_counted() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), r#"printf '{"matches":[]}'"#);
        let policy = RemediationPolicy::new("default", Default::default());
        let reference = "ghcr.io/example/app@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
        let (report, cached) = ctx.lookup(&policy, reference).await.unwrap();
        assert!(!cached && report.findings.is_empty());
        let (_, cached) = ctx.lookup(&policy, reference).await.unwrap();
        assert!(cached);
        let text = ctx.metrics.render();
        assert!(text.contains("remediator_scans_total{outcome=\"scanned\"} 1"), "{text}");
        assert!(text.contains("remediator_scans_total{outcome=\"cached\"} 1"), "{text}");
        assert!(text.contains("remediator_scan_duration_seconds_count 1"), "{text}");
        assert_eq!(calls(root.path()).iter().filter(|call| call.starts_with("registry:")).count(), 1);
    }
}
