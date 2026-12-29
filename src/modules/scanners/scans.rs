use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, RwLock, RwLockReadGuard, Semaphore};
use tracing::{info, warn};

use super::{Scanner, build, remove};
use crate::api::{RemediationPolicy, ScannerType};
use crate::base::Cluster;
use crate::base::settings::Variables;
use crate::base::metrics::Metrics;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;
use crate::tools::unavailable::Unavailable;

const PARALLEL_SCANS: usize = 2;
const SCAN_TTL: Duration = Duration::from_secs(6 * 3600);
const DATABASE_REFRESH: Duration = Duration::from_secs(6 * 3600);
const DATABASE_RETRY: Duration = Duration::from_secs(600);
const DATABASE_MISSING_RETRY: Duration = Duration::from_secs(60);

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

struct Selected {
    kind: ScannerType,
    scanner: Arc<dyn Scanner>,
    reports: Mutex<HashMap<String, (Instant, Arc<Report>)>>,
    slots: Semaphore,
    database: RwLock<Freshness>,
}

impl Selected {
    fn new(kind: ScannerType, variables: &Variables, scratch: &Path) -> Selected {
        Selected {
            kind,
            scanner: build(kind, variables, scratch.into()),
            reports: Mutex::new(HashMap::new()),
            slots: Semaphore::new(PARALLEL_SCANS),
            database: RwLock::new(Freshness::default()),
        }
    }

    async fn lookup(&self, reference: &str, timeout: Duration, metrics: &Metrics) -> anyhow::Result<(Arc<Report>, bool)> {
        let key = ImageRef::parse(reference)
            .and_then(|image| image.digest.as_ref().map(|digest| format!("{}@{digest}", image.name())))
            .unwrap_or_else(|| reference.to_string());
        if let Some((at, report)) = self.reports.lock().await.get(&key)
            && at.elapsed() < SCAN_TTL
        {
            metrics.scanned("cached", None);
            return Ok((report.clone(), true));
        }
        let _slot = self.slots.acquire().await?;
        let _database = self.database().await?;
        let started = Instant::now();
        let scanned = self.scanner.scan(reference, timeout).await;
        metrics.scanned(if scanned.is_ok() { "scanned" } else { "failed" }, Some(started.elapsed()));
        let report = Arc::new(scanned?);
        let mut reports = self.reports.lock().await;
        reports.retain(|_, (at, _)| at.elapsed() < SCAN_TTL);
        reports.insert(key, (Instant::now(), report.clone()));
        Ok((report, false))
    }

    async fn database(&self) -> anyhow::Result<RwLockReadGuard<'_, Freshness>> {
        let state = self.database.read().await;
        let state = if state.current() {
            state
        } else {
            drop(state);
            let mut state = self.database.write().await;
            if !state.current() {
                match self.scanner.refresh().await {
                    Ok(()) => *state = Freshness { updated: Some(Instant::now()), ..Freshness::default() },
                    Err(error) => {
                        let cause = format!("{error:#}");
                        warn!(error = %cause, "the vulnerability database could not be updated");
                        state.failed = Some(Instant::now());
                        state.missing = (!self.scanner.installed().await).then_some(cause);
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
}

pub struct Scans {
    variables: Variables,
    scratch: PathBuf,
    selected: Mutex<Arc<Selected>>,
}

impl Scans {
    pub fn new(variables: Variables, scratch: PathBuf) -> Scans {
        let selected = Mutex::new(Arc::new(Selected::new(ScannerType::default(), &variables, &scratch)));
        Scans { variables, scratch, selected }
    }

    pub async fn prepare(&self) {
        remove(&self.scratch).await;
        self.selected.lock().await.scanner.clean().await;
    }

    pub async fn ready(&self, kind: ScannerType) -> anyhow::Result<()> {
        self.select(kind).await.database().await.map(drop)
    }

    pub async fn lookup(&self, cluster: &Cluster, policy: &RemediationPolicy, reference: &str) -> anyhow::Result<(Arc<Report>, bool)> {
        let timeout = Duration::from_secs(u64::from(policy.spec.limits.scan_timeout_seconds));
        self.select(policy.spec.scanner.kind).await.lookup(reference, timeout, &cluster.metrics).await
    }

    pub async fn scanner(&self, kind: ScannerType) -> Arc<dyn Scanner> {
        self.select(kind).await.scanner.clone()
    }

    async fn select(&self, kind: ScannerType) -> Arc<Selected> {
        let mut selected = self.selected.lock().await;
        if selected.kind != kind {
            *selected = Arc::new(Selected::new(kind, &self.variables, &self.scratch));
            info!(scanner = selected.scanner.name(), "the policy selects another image scanner");
            selected.scanner.clean().await;
        }
        selected.clone()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub async fn idle(scans: &Scans) -> bool {
        scans.selected.lock().await.database.try_write().is_ok()
    }
}
