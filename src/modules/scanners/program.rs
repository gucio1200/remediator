use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::Command;
use tracing::warn;

use super::remove;
use crate::tools::scan::{Gone, Installed, one_line};
use crate::tools::{bom, endpoint, process};

pub const ERROR_LENGTH: usize = 600;
const PACKAGES: &str = "packages.json";
const MAX_REPORT: usize = 256 << 20;
const MAX_UPDATE_OUTPUT: usize = 1 << 20;
const UPDATE_TIMEOUT: Duration = Duration::from_secs(1800);

static SCANS: AtomicU64 = AtomicU64::new(0);

pub struct Program {
    name: &'static str,
    binary: PathBuf,
    scratch: PathBuf,
    pub limit: usize,
}

pub struct Scanned {
    pub printed: Vec<u8>,
    packages: Result<Vec<u8>>,
    reference: String,
}

impl Scanned {
    pub fn installed(self) -> Installed {
        self.packages.and_then(|list| bom::read(&list)).unwrap_or_else(|error| {
            warn!(image = %self.reference, error = %format!("{error:#}"), "the scan lists no packages");
            Installed::default()
        })
    }
}

impl Program {
    pub fn new(name: &'static str, path: Option<String>, scratch: PathBuf) -> Program {
        Program { name, binary: path.unwrap_or_else(|| name.into()).into(), scratch, limit: MAX_REPORT }
    }

    pub fn command(&self) -> Command {
        Command::new(&self.binary)
    }

    pub async fn scan(&self, reference: &str, timeout: Duration, missing: fn(&str) -> bool, command: impl FnOnce(&Path) -> Command + Send) -> Result<Scanned> {
        let scratch = self.scratch.join(format!("{}-{}", std::process::id(), SCANS.fetch_add(1, Ordering::Relaxed)));
        tokio::fs::create_dir_all(&scratch).await.with_context(|| format!("create {}", scratch.display()))?;
        let list = scratch.join(PACKAGES);
        let printed = self.run(command(&list).env("TMPDIR", &scratch), reference, timeout, missing).await;
        let packages = self.written(&list).await;
        remove(&scratch).await;
        Ok(Scanned { printed: printed?, packages, reference: reference.to_string() })
    }

    async fn written(&self, list: &Path) -> Result<Vec<u8>> {
        let size = tokio::fs::metadata(list).await.with_context(|| format!("{} wrote no list of packages", self.name))?.len();
        if size > self.limit as u64 {
            bail!("the list of packages from {} is larger than {}", self.name, endpoint::size(self.limit));
        }
        tokio::fs::read(list).await.with_context(|| format!("read the list of packages from {}", self.name))
    }

    async fn run(&self, command: &mut Command, reference: &str, timeout: Duration, missing: fn(&str) -> bool) -> Result<Vec<u8>> {
        let name = self.name;
        let output = tokio::time::timeout(timeout, process::output(command, self.limit))
            .await
            .with_context(|| format!("{name} timed out on {reference}"))?
            .with_context(|| format!("run {name} on {reference}"))?;
        if output.overflow {
            bail!("{name} printed more than {} for {reference}", endpoint::size(self.limit));
        }
        if !output.status.success() {
            let message = format!("{name} failed on {reference}: {}", one_line(&process::redact(&output.stderr), ERROR_LENGTH));
            if missing(&output.stderr) {
                return Err(Gone(message).into());
            }
            bail!(message);
        }
        Ok(output.stdout)
    }

    pub async fn update(&self, arguments: &[&str]) -> Result<()> {
        let what = format!("{} {}", self.name, arguments.join(" "));
        let output = tokio::time::timeout(UPDATE_TIMEOUT, process::output(self.command().args(arguments), MAX_UPDATE_OUTPUT))
            .await
            .with_context(|| format!("{what} timed out"))?
            .with_context(|| format!("run {what}"))?;
        if output.overflow {
            bail!("{what} printed more than {}", endpoint::size(MAX_UPDATE_OUTPUT));
        }
        if !output.status.success() {
            bail!("{what} failed: {}", one_line(&process::redact(&output.stderr), ERROR_LENGTH));
        }
        Ok(())
    }
}
