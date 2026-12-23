use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use super::remove;
use crate::tools::scan::{Gone, one_line};
use crate::tools::{endpoint, process};

pub const ERROR_LENGTH: usize = 600;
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

impl Program {
    pub fn new(name: &'static str, path: Option<String>, scratch: PathBuf) -> Program {
        Program { name, binary: path.unwrap_or_else(|| name.into()).into(), scratch, limit: MAX_REPORT }
    }

    pub fn command(&self) -> Command {
        Command::new(&self.binary)
    }

    pub async fn scan(&self, mut command: Command, reference: &str, timeout: Duration, missing: fn(&str) -> bool) -> Result<Vec<u8>> {
        let scratch = self.scratch.join(format!("{}-{}", std::process::id(), SCANS.fetch_add(1, Ordering::Relaxed)));
        tokio::fs::create_dir_all(&scratch).await.with_context(|| format!("create {}", scratch.display()))?;
        let output = self.run(command.env("TMPDIR", &scratch), reference, timeout, missing).await;
        remove(&scratch).await;
        output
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
