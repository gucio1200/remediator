use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

use super::{only, policy};
use crate::base::settings::Settings;
use crate::modules::scanners::{self, Scanner};
use crate::tools::engine::{Current, pinned, reference, scan_candidates};
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Decision, Scanned};
use crate::tools::registry::Registry;
use crate::tools::repo::{self, Files, Occurrence};
use crate::tools::scan::Report;

struct Engine {
    registry: Registry,
    scanner: Arc<dyn Scanner>,
    timeout: Duration,
    patched_prefix: String,
    patching: bool,
}

struct Evaluation {
    current: ImageRef,
    occurrences: Vec<Occurrence>,
    baseline: Report,
    candidates: Vec<Scanned>,
    decision: Decision,
}

impl Engine {
    async fn evaluate(&self, files: &Files, image: &ImageRef, rejected: &[String]) -> Result<Option<Evaluation>> {
        if image.digest.is_none() {
            bail!("image {image} has no digest");
        }
        let Some(found) = pinned(files, image)? else {
            return Ok(None);
        };
        let current = Current::new(found.image, Some(&self.patched_prefix));
        let (scanner, timeout) = (&self.scanner, self.timeout);
        let baseline = scanner.scan(&reference(&current.image), timeout).await?;
        let scanned = scan_candidates(&self.registry, &current, |_| true, |_, image| async move { scanner.scan(&image, timeout).await.map(Arc::new) }).await?;
        let decision = plan::decide(&baseline, &scanned, self.patching, rejected, current.patched);
        Ok(Some(Evaluation { current: current.image, occurrences: found.occurrences, baseline, candidates: scanned, decision }))
    }
}

pub async fn run(args: &[String]) -> Result<()> {
    only(args, &["--image", "--patched-prefix"])?;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let named = option("--image").context("--image is required")?;
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let policy = policy(option)?;
    let patched_prefix = option("--patched-prefix").or(policy.patching.map(|patching| patching.registry_prefix)).unwrap_or_default();
    let settings = Settings::from_env()?;
    let image = ImageRef::parse(&named).context("invalid image reference")?;
    let files = repo::from_directory(&root, &policy.repository.path_prefix)?;
    let scanner = scanners::build(policy.scanner.kind, &settings.variables, settings.scratch());
    if let Err(error) = scanner.refresh().await {
        eprintln!("the vulnerability database could not be updated: {error:#}");
    }
    let engine = Engine {
        registry: Registry::new(),
        scanner,
        timeout: Duration::from_secs(900),
        patching: !patched_prefix.is_empty(),
        patched_prefix,
    };
    let Some(evaluation) = engine.evaluate(&files, &image, &[]).await? else {
        println!("unmanaged {named}");
        return Ok(());
    };
    let baseline = &evaluation.baseline;
    println!(
        "current   {} serious={} os_fixable={}",
        reference(&evaluation.current),
        baseline.serious().len(),
        baseline.serious_os_fixable()
    );
    for occurrence in &evaluation.occurrences {
        println!("location  {}", occurrence.path);
    }
    for candidate in &evaluation.candidates {
        println!(
            "candidate {}@{} serious={} os_fixable={}",
            candidate.tag,
            candidate.digest,
            candidate.report.serious().len(),
            candidate.report.serious_os_fixable()
        );
    }
    println!("decision  {:?}", evaluation.decision);
    Ok(())
}
