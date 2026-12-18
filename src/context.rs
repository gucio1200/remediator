use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use chrono::{DateTime, SecondsFormat, Utc};
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::{Client, Resource};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use secrecy::SecretString;
use secrecy::zeroize::Zeroize;
use tokio::sync::{Mutex, RwLock, RwLockReadGuard, Semaphore};
use tracing::warn;

use crate::api::{LABEL_REMEDIATION, MANAGER, RemediationPolicy};
use crate::metrics::Metrics;
use crate::modules::Snapshot;
use crate::modules::forges::{self, Forge};
use crate::research::exposure::{self, Unlisted};
use crate::tools::image::ImageRef;
use crate::tools::sanitize::Hosts;
use crate::tools::scan::{self, Database, Report, Scanner};
use crate::tools::unavailable::Unavailable;
use crate::tools::trial::copies::Refusals;
use crate::tools::trial::seal::Seal;

#[derive(Debug)]
pub struct Error(pub anyhow::Error);

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:#}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Error {
        Error(error)
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub namespace: String,
    pub policy: String,
    pub instance: Option<String>,
    pub grype: PathBuf,
    pub grype_cache: Option<PathBuf>,
    pub kustomize: PathBuf,
    pub workdir: PathBuf,
    pub resync: Duration,
    pub metrics_port: u16,
    pub controllers: Vec<String>,
    pub build: Option<String>,
    pub volume_copies: bool,
    pub trial_policies: bool,
    pub seal: Option<Seal>,
}

const MIN_RESYNC_SECONDS: u64 = 60;

impl Settings {
    pub fn from_env() -> anyhow::Result<Settings> {
        Settings::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Settings> {
        let var = |name: &str| lookup(name).map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
        let resync = match var("RESYNC_SECONDS") {
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|seconds| *seconds >= MIN_RESYNC_SECONDS)
                .ok_or_else(|| anyhow!("RESYNC_SECONDS must be a whole number of seconds, at least {MIN_RESYNC_SECONDS}, not {value:?}"))?,
            None => 900,
        };
        let metrics_port = match var("METRICS_PORT") {
            Some(value) => value
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| anyhow!("METRICS_PORT must be a port from 1 to 65535, not {value:?}"))?,
            None => 8080,
        };
        let enabled = |name: &str| var(name).is_some_and(|value| value == "true");
        let trial_policies = enabled("TRIAL_NETWORK_POLICY");
        let address = var("TRIAL_PEER_ADDRESS").and_then(|address| address.parse().ok()).filter(|_| trial_policies);
        let seal = var("BUILD").zip(address).map(|(image, address)| Seal { image, peer: SocketAddr::new(address, metrics_port) });
        Ok(Settings {
            namespace: var("POD_NAMESPACE").unwrap_or_else(|| "remediator".into()),
            policy: var("POLICY").unwrap_or_else(|| "default".into()),
            instance: var("POD_NAME"),
            grype: var("GRYPE_PATH").unwrap_or_else(|| "grype".into()).into(),
            grype_cache: var("GRYPE_DB_CACHE_DIR").map(PathBuf::from),
            kustomize: var("KUSTOMIZE_PATH").unwrap_or_else(|| "kustomize".into()).into(),
            workdir: var("WORK_DIR").unwrap_or_else(|| "/tmp/remediator".into()).into(),
            resync: Duration::from_secs(resync),
            metrics_port,
            controllers: var("CONTROLLERS")
                .map(|value| value.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect())
                .unwrap_or_default(),
            build: var("BUILD"),
            volume_copies: enabled("TRIAL_VOLUME_COPIES") && (seal.is_some() || !trial_policies),
            trial_policies,
            seal,
        })
    }

    pub fn enabled(&self, controller: &str) -> bool {
        self.controllers.is_empty() || self.controllers.iter().any(|name| name == controller)
    }
}

fn secret_key(mut secret: Secret, name: &str, key: &str) -> anyhow::Result<SecretString> {
    let mut data = secret.data.take().unwrap_or_default();
    let value = data.remove(key);
    for other in data.values_mut() {
        other.0.zeroize();
    }
    let mut bytes = value.ok_or_else(|| anyhow!("secret {name} has no key {key}"))?.0;
    match String::from_utf8(std::mem::take(&mut bytes)) {
        Ok(text) => Ok(SecretString::from(text)),
        Err(error) => {
            error.into_bytes().zeroize();
            Err(anyhow!("secret {name} key {key} is not text"))
        }
    }
}

const SCAN_TTL: Duration = Duration::from_secs(6 * 3600);
const DATABASE_REFRESH: Duration = Duration::from_secs(6 * 3600);
const DATABASE_RETRY: Duration = Duration::from_secs(600);
const DATABASE_MISSING_RETRY: Duration = Duration::from_secs(60);
const DATABASE_TIMEOUT: Duration = Duration::from_secs(1800);
const HOSTS_REFRESH: Duration = Duration::from_secs(300);
const HOSTS_RETRY: Duration = Duration::from_secs(60);
pub const HOSTS_UNKNOWN: &str = "Nothing can be published before the hostnames of the cluster are known";

#[derive(Default)]
struct Freshness {
    updated: Option<Instant>,
    failed: Option<Instant>,
    missing: Option<String>,
}

impl Freshness {
    fn current(&self) -> bool {
        let retry = if self.missing.is_some() { DATABASE_MISSING_RETRY } else { DATABASE_RETRY };
        self.updated.is_some_and(|at| at.elapsed() < DATABASE_REFRESH) || self.failed.is_some_and(|at| at.elapsed() < retry)
    }
}

pub struct Context {
    pub client: Client,
    pub settings: Settings,
    pub recorder: Recorder,
    pub metrics: Arc<Metrics>,
    pub started: DateTime<Utc>,
    pub refusals: Refusals,
    forge: Mutex<Option<(String, Arc<dyn Forge>)>>,
    snapshot: Mutex<Option<(String, Arc<Snapshot>)>>,
    scans: Mutex<HashMap<String, (Instant, Arc<Report>)>>,
    scan_slots: Semaphore,
    database: RwLock<Freshness>,
    hosts: Mutex<Option<(Instant, Arc<Hosts>)>>,
}

impl Context {
    pub fn new(client: Client, settings: Settings, metrics: Arc<Metrics>) -> Context {
        let reporter = Reporter { controller: MANAGER.into(), instance: settings.instance.clone() };
        let recorder = Recorder::new(client.clone(), reporter);
        Context {
            client,
            settings,
            recorder,
            metrics,
            started: Utc::now(),
            refusals: Refusals::default(),
            forge: Mutex::new(None),
            snapshot: Mutex::new(None),
            scans: Mutex::new(HashMap::new()),
            scan_slots: Semaphore::new(2),
            database: RwLock::new(Freshness::default()),
            hosts: Mutex::new(None),
        }
    }

    pub async fn scan(&self, policy: &RemediationPolicy, reference: &str) -> anyhow::Result<Arc<Report>> {
        self.lookup(policy, reference).await.map(|(report, _)| report)
    }

    pub async fn lookup(&self, policy: &RemediationPolicy, reference: &str) -> anyhow::Result<(Arc<Report>, bool)> {
        let key = ImageRef::parse(reference)
            .and_then(|image| image.digest.as_ref().map(|digest| format!("{}@{digest}", image.name())))
            .unwrap_or_else(|| reference.to_string());
        if let Some((at, report)) = self.scans.lock().await.get(&key)
            && at.elapsed() < SCAN_TTL
        {
            self.metrics.scanned("cached", None);
            return Ok((report.clone(), true));
        }
        let _slot = self.scan_slots.acquire().await?;
        let _database = self.database().await?;
        let scanner = Scanner {
            binary: self.settings.grype.clone(),
            timeout: Duration::from_secs(u64::from(policy.spec.limits.scan_timeout_seconds)),
            scratch: self.scratch(),
        };
        let started = Instant::now();
        let scanned = scanner.scan(reference).await;
        self.metrics.scanned(if scanned.is_ok() { "scanned" } else { "failed" }, Some(started.elapsed()));
        let report = Arc::new(scanned?);
        let mut scans = self.scans.lock().await;
        scans.retain(|_, (at, _)| at.elapsed() < SCAN_TTL);
        scans.insert(key, (Instant::now(), report.clone()));
        Ok((report, false))
    }

    pub fn scratch(&self) -> PathBuf {
        self.settings.workdir.join("scans")
    }

    pub fn database_updater(&self) -> Database {
        Database { binary: self.settings.grype.clone(), cache: self.settings.grype_cache.clone(), timeout: DATABASE_TIMEOUT }
    }

    pub async fn prepare(&self) {
        scan::remove(&self.scratch()).await;
        self.database_updater().clean().await;
    }

    pub async fn ready_to_scan(&self) -> anyhow::Result<()> {
        drop(self.database().await?);
        Ok(())
    }

    async fn database(&self) -> anyhow::Result<RwLockReadGuard<'_, Freshness>> {
        let state = self.database.read().await;
        let state = if state.current() {
            state
        } else {
            drop(state);
            let mut state = self.database.write().await;
            if !state.current() {
                let updater = self.database_updater();
                match updater.update().await {
                    Ok(()) => *state = Freshness { updated: Some(Instant::now()), ..Freshness::default() },
                    Err(error) => {
                        let cause = format!("{error:#}");
                        warn!(error = %cause, "the vulnerability database could not be updated");
                        state.failed = Some(Instant::now());
                        state.missing = (!updater.installed().await).then_some(cause);
                    }
                }
            }
            state.downgrade()
        };
        match &state.missing {
            Some(cause) => Err(Unavailable::database(cause).into()),
            None => Ok(state),
        }
    }

    pub async fn ready_to_publish(&self) -> anyhow::Result<()> {
        self.hosts().await.map(drop)
    }

    pub async fn hosts(&self) -> anyhow::Result<Arc<Hosts>> {
        let mut known = self.hosts.lock().await;
        if let Some((due, hosts)) = known.as_ref()
            && Instant::now() < *due
        {
            return Ok(hosts.clone());
        }
        let (wait, hosts) = match (exposure::hosts(&self.client).await, known.take()) {
            (Ok(hosts), _) => (HOSTS_REFRESH, Arc::new(hosts)),
            (Err(error), Some((_, hosts))) => {
                warn!(error = %format!("{:#}", anyhow::Error::new(error)), "the hostnames of the cluster could not be read again, the last ones stay");
                (HOSTS_RETRY, hosts)
            }
            (Err(error), None) => return Err(anyhow::Error::new(error).context(HOSTS_UNKNOWN)),
        };
        *known = Some((Instant::now() + wait, hosts.clone()));
        Ok(hosts)
    }

    pub fn api<K>(&self) -> Api<K>
    where
        K: Resource<Scope = NamespaceResourceScope>,
        <K as Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), &self.settings.namespace)
    }

    pub async fn policy(&self) -> anyhow::Result<RemediationPolicy> {
        self.find_policy().await?.ok_or_else(|| anyhow!("RemediationPolicy {} is missing", self.settings.policy))
    }

    pub async fn find_policy(&self) -> anyhow::Result<Option<RemediationPolicy>> {
        self.api::<RemediationPolicy>()
            .get_opt(&self.settings.policy)
            .await
            .with_context(|| format!("reading RemediationPolicy {}", self.settings.policy))
    }

    pub async fn secret_value(&self, name: &str, key: &str) -> anyhow::Result<SecretString> {
        let secret = self.api::<Secret>().get(name).await.with_context(|| format!("secret {name} is not readable"))?;
        secret_key(secret, name, key)
    }

    pub async fn secret_exists(&self, name: &str) -> anyhow::Result<bool> {
        let found = self.api::<Secret>().get_metadata_opt(name).await.with_context(|| format!("secret {name} is not readable"))?;
        Ok(found.is_some())
    }

    pub async fn apply<K>(&self, object: &K) -> anyhow::Result<K>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + Serialize + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
    {
        let name = object.meta().name.clone().ok_or_else(|| anyhow!("object has no name"))?;
        Ok(self.api::<K>().patch(&name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(object)).await?)
    }

    pub async fn apply_status<K, S>(&self, name: &str, status: &S) -> anyhow::Result<()>
    where
        K: Resource<Scope = NamespaceResourceScope> + Clone + DeserializeOwned + std::fmt::Debug,
        <K as Resource>::DynamicType: Default,
        S: Serialize,
    {
        let types = Default::default();
        let body = json!({
            "apiVersion": K::api_version(&types),
            "kind": K::kind(&types),
            "metadata": {"name": name},
            "status": status,
        });
        self.api::<K>().patch_status(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
        Ok(())
    }

    pub async fn event<K>(&self, object: &K, warning: bool, reason: &str, note: &str)
    where
        K: Resource<DynamicType = ()>,
    {
        let event = Event {
            action: reason.into(),
            reason: reason.into(),
            note: Some(note.chars().take(1000).collect()),
            type_: if warning { EventType::Warning } else { EventType::Normal },
            secondary: None,
        };
        if let Err(error) = self.recorder.publish(&event, &object.object_ref(&())).await {
            warn!(error = %error, "event was not recorded");
        }
    }

    pub async fn forge(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
        Ok(self.keyed_forge(policy).await?.1)
    }

    async fn keyed_forge(&self, policy: &RemediationPolicy) -> anyhow::Result<(String, Arc<dyn Forge>)> {
        let secret = &policy.spec.repository.credentials_secret;
        let version = if secret.is_empty() {
            String::new()
        } else {
            let meta = self.api::<Secret>().get_metadata(secret).await.with_context(|| format!("secret {secret} is not readable"))?;
            meta.metadata.resource_version.unwrap_or_default()
        };
        let key = format!("{}/{}/{version}", policy.metadata.uid.clone().unwrap_or_default(), policy.metadata.generation.unwrap_or_default());
        let mut cache = self.forge.lock().await;
        if let Some((cached, forge)) = cache.as_ref()
            && *cached == key
        {
            return Ok((key, forge.clone()));
        }
        let forge = forges::build(self, policy).await?;
        *cache = Some((key.clone(), forge.clone()));
        Ok((key, forge))
    }

    pub async fn snapshot(&self, policy: &RemediationPolicy) -> anyhow::Result<Arc<Snapshot>> {
        let (key, forge) = self.keyed_forge(policy).await?;
        let sha = forge.head().await?;
        let key = format!("{key}@{sha}");
        let mut cache = self.snapshot.lock().await;
        if let Some((cached, snapshot)) = cache.as_ref()
            && *cached == key
        {
            return Ok(snapshot.clone());
        }
        let files = forge.snapshot(&sha).await?;
        let snapshot = Arc::new(Snapshot { sha, files });
        *cache = Some((key, snapshot.clone()));
        Ok(snapshot)
    }
}

pub fn child_meta<K>(owner: &K, name: &str) -> ObjectMeta
where
    K: Resource<DynamicType = ()>,
{
    ObjectMeta {
        name: Some(name.into()),
        namespace: owner.meta().namespace.clone(),
        labels: Some([(LABEL_REMEDIATION.to_string(), owner.meta().name.clone().unwrap_or_default())].into()),
        owner_references: owner.controller_owner_ref(&()).map(|reference| vec![reference]),
        ..ObjectMeta::default()
    }
}

pub fn unpublishable(error: &anyhow::Error) -> Option<String> {
    let cause = error.chain().find_map(|cause| cause.downcast_ref::<Unlisted>())?;
    Some(format!("{HOSTS_UNKNOWN}: {cause}"))
}

pub fn current<K: Resource>(object: &K, observed: Option<i64>) -> bool {
    object.meta().generation.is_some() && object.meta().generation == observed
}

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
pub mod tests {
    use std::path::Path;

    use std::collections::BTreeMap;

    use axum::http::StatusCode;
    use k8s_openapi::ByteString;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;
    use crate::tools::scan::tests::tool;
    use crate::tools::unavailable::unavailable;

    pub const OFFLINE: &str = r#"[ "$1" = db ] || exit 3
echo "network down" >&2
exit 1"#;

    pub fn context(root: &Path, grype: &str) -> Context {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let settings = Settings {
            namespace: "remediator".into(),
            policy: "default".into(),
            instance: None,
            grype: tool(root, &format!("echo \"$*\" >> \"$(dirname \"$0\")/calls\"\n{grype}")),
            grype_cache: Some(cache),
            kustomize: "kustomize".into(),
            workdir: root.join("work"),
            resync: Duration::from_secs(900),
            metrics_port: 0,
            controllers: Vec::new(),
            build: None,
            volume_copies: false,
            trial_policies: false,
            seal: None,
        };
        let client = Client::try_from(kube::Config::new("http://127.0.0.1:9".parse().unwrap())).unwrap();
        let hosts = Mutex::new(Some((Instant::now() + HOSTS_REFRESH, Arc::default())));
        Context { started: DateTime::default(), hosts, ..Context::new(client, settings, Arc::new(Metrics::new())) }
    }

    pub fn calls(root: &Path) -> Vec<String> {
        std::fs::read_to_string(root.join("calls")).unwrap_or_default().lines().map(String::from).collect()
    }

    pub async fn with_forge(ctx: &Context, policy: &RemediationPolicy, forge: Arc<dyn Forge>) {
        assert!(policy.spec.repository.credentials_secret.is_empty(), "a test forge stands in only for a policy without credentials");
        let key = format!("{}/{}/", policy.metadata.uid.clone().unwrap_or_default(), policy.metadata.generation.unwrap_or_default());
        *ctx.forge.lock().await = Some((key, forge));
    }

    pub async fn with_hosts(ctx: &Context, hosts: Option<Hosts>) {
        *ctx.hosts.lock().await = hosts.map(|hosts| (Instant::now() + HOSTS_REFRESH, Arc::new(hosts)));
    }

    async fn expire_hosts(ctx: &Context) {
        ctx.hosts.lock().await.as_mut().unwrap().0 = Instant::now();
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
        let error = ctx.ready_to_scan().await.unwrap_err();
        assert_eq!(unavailable(&error).map(ToString::to_string).as_deref(), Some("Waiting for the vulnerability database: grype db update failed: network down"));
        assert!(ctx.database.try_write().is_ok());
        let policy = RemediationPolicy::new("default", Default::default());
        let error = ctx.scan(&policy, "docker.io/library/alpine:3").await.unwrap_err();
        assert!(unavailable(&error).is_some());
        assert!(ctx.ready_to_scan().await.is_err());
        assert_eq!(calls(root.path()), vec!["db update"]);
    }

    #[tokio::test]
    async fn scans_go_ahead_with_a_fresh_or_an_old_database() {
        let fresh = tempfile::tempdir().unwrap();
        let ctx = context(fresh.path(), "exit 0");
        ctx.ready_to_scan().await.unwrap();
        assert!(ctx.database.try_write().is_ok());
        let old = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(old.path().join("cache/6")).unwrap();
        std::fs::write(old.path().join("cache/6/vulnerability.db"), b"").unwrap();
        let ctx = context(old.path(), OFFLINE);
        ctx.ready_to_scan().await.unwrap();
        assert!(ctx.database.try_write().is_ok());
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

    fn settings(pairs: &[(&str, &str)]) -> anyhow::Result<Settings> {
        let values: HashMap<String, String> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
        Settings::from_lookup(|name| values.get(name).cloned())
    }

    #[test]
    fn settings_reject_ports_and_resync_periods_out_of_range() {
        let defaults = settings(&[]).unwrap();
        assert_eq!(defaults.metrics_port, 8080);
        assert_eq!(defaults.resync, Duration::from_secs(900));
        assert_eq!((defaults.build, defaults.volume_copies, defaults.trial_policies, defaults.seal), (None, false, false, None));
        assert_eq!(defaults.kustomize, PathBuf::from("kustomize"));
        let set = settings(&[("METRICS_PORT", " 9090 "), ("RESYNC_SECONDS", "60"), ("BUILD", "ghcr.io/example/remediator:abc1234"), ("KUSTOMIZE_PATH", "/opt/kustomize")]).unwrap();
        assert_eq!(set.kustomize, PathBuf::from("/opt/kustomize"));
        assert_eq!(set.metrics_port, 9090);
        assert_eq!(set.resync, Duration::from_secs(60));
        assert_eq!(set.build.as_deref(), Some("ghcr.io/example/remediator:abc1234"));
        for port in ["65536", "0", "-1", "http"] {
            let error = settings(&[("METRICS_PORT", port)]).unwrap_err();
            assert!(error.to_string().starts_with("METRICS_PORT must be a port from 1 to 65535"), "{error}");
        }
        for seconds in ["0", "59", "1.5", "soon"] {
            let error = settings(&[("RESYNC_SECONDS", seconds)]).unwrap_err();
            assert!(error.to_string().starts_with("RESYNC_SECONDS must be a whole number of seconds, at least 60"), "{error}");
        }
    }

    #[test]
    fn volumes_are_copied_only_where_trial_pods_can_prove_that_they_are_cut_off() {
        let build = ("BUILD", "ghcr.io/example/remediator:abc1234");
        let (copies, policy, peer) = (("TRIAL_VOLUME_COPIES", "true"), ("TRIAL_NETWORK_POLICY", "true"), ("TRIAL_PEER_ADDRESS", "fd00::7"));
        let cases = [
            (vec![copies, build], true, false),
            (vec![copies, build, peer], true, false),
            (vec![copies, build, policy], false, false),
            (vec![copies, policy, peer], false, false),
            (vec![policy, build, peer], false, true),
            (vec![copies, policy, build, peer], true, true),
        ];
        for (pairs, copied, sealed) in cases {
            let set = settings(&pairs).unwrap();
            assert_eq!((set.volume_copies, set.seal.is_some()), (copied, sealed), "{pairs:?}");
            assert!(set.seal.is_none_or(|seal| seal.image == build.1 && seal.peer.to_string() == "[fd00::7]:8080"), "{pairs:?}");
        }
    }

    #[test]
    fn secret_values_come_from_one_key() {
        let data = BTreeMap::from([("token".to_string(), ByteString(b"value".to_vec())), ("other".to_string(), ByteString(b"x".to_vec()))]);
        let secret = Secret { data: Some(data), ..Secret::default() };
        assert_eq!(secret_key(secret.clone(), "github", "token").unwrap().expose_secret(), "value");
        assert_eq!(secret_key(secret, "github", "missing").unwrap_err().to_string(), "secret github has no key missing");
        let binary = Secret { data: Some(BTreeMap::from([("token".to_string(), ByteString(vec![0xff, 0xfe]))])), ..Secret::default() };
        assert_eq!(secret_key(binary, "github", "token").unwrap_err().to_string(), "secret github key token is not text");
    }
}
