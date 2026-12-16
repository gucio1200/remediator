mod api;
mod context;
mod controllers;
mod flow;
mod metrics;
mod modules;
mod research;
mod tools;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => run().await,
        Some("crds") => {
            for crd in api::crds() {
                print!("---\n{}", serde_saphyr::to_string(&crd)?);
            }
            Ok(())
        }
        Some("plan") => plan(&args[1..]).await,
        Some("audit") => audit(&args[1..]).await,
        Some("patch-image") => tools::copa::run(&args[1..]).await,
        _ => bail!(
            "usage: remediator <run | crds | plan --image REF --repo DIR [--prefix k8s/] [--patched-prefix PREFIX] | audit --repo DIR --release NAMESPACE/NAME... [--prefix k8s/] [--cluster] [--seccomp-default] [--github OWNER/NAME [--branch-prefix remediation/]] | patch-image --image REF@DIGEST --target REF:TAG [--platform OS/ARCH] [--source URL] [--key FILE]>"
        ),
    }
}

async fn run() -> Result<()> {
    let settings = context::Settings::from_env()?;
    let client = kube::Client::try_default().await?;
    let metrics = Arc::new(metrics::Metrics::new());
    let port = settings.metrics_port;
    let ctx = Arc::new(context::Context::new(client, settings, metrics.clone()));
    ctx.prepare().await;
    tokio::select! {
        result = metrics::serve(metrics, port) => result,
        result = controllers::run(ctx) => result,
        _ = shutdown() => Ok(()),
    }
}

async fn shutdown() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate => {},
    }
}

async fn plan(args: &[String]) -> Result<()> {
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let reference = option("--image").context("--image is required")?;
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let prefix = option("--prefix").unwrap_or_else(|| "k8s/".into());
    let patched_prefix = option("--patched-prefix").unwrap_or_default();
    let settings = context::Settings::from_env()?;
    let image = tools::image::ImageRef::parse(&reference).context("invalid image reference")?;
    let files = tools::repo::from_directory(&root, &prefix)?;
    let database = tools::scan::Database { binary: settings.grype.clone(), cache: settings.grype_cache.clone(), timeout: Duration::from_secs(1800) };
    if let Err(error) = database.update().await {
        eprintln!("the vulnerability database could not be updated: {error:#}");
    }
    let engine = tools::engine::Engine {
        registry: tools::registry::Registry::new(),
        scanner: tools::scan::Scanner { binary: settings.grype.clone(), timeout: Duration::from_secs(900), scratch: settings.workdir.join("scans") },
        patching: !patched_prefix.is_empty(),
        patched_prefix,
    };
    let Some(evaluation) = engine.evaluate(&files, &image, &[]).await? else {
        println!("unmanaged {reference}");
        return Ok(());
    };
    let baseline = &evaluation.baseline;
    println!(
        "current   {} serious={} os_fixable={}",
        tools::engine::Engine::reference(&evaluation.current),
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

async fn audit(args: &[String]) -> Result<()> {
    use modules::actions::hardening;
    use modules::platforms::flux;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let prefix = option("--prefix").unwrap_or_else(|| "k8s/".into());
    let releases: Vec<&String> = args.windows(2).filter(|pair| pair[0] == "--release").map(|pair| &pair[1]).collect();
    if releases.is_empty() {
        bail!("--release NAMESPACE/NAME is required");
    }
    let files = tools::repo::from_directory(&root, &prefix)?;
    let client = if args.iter().any(|arg| arg == "--cluster") { Some(kube::Client::try_default().await?) } else { None };
    let addresses = match &client {
        Some(client) => hardening::api_server_addresses(client).await.ok(),
        None => None,
    };
    let hosts = match &client {
        Some(client) => research::exposure::hosts(client).await?,
        None => tools::sanitize::Hosts::default(),
    };
    let forge = match option("--github") {
        Some(repository) => {
            let (owner, name) = repository.split_once('/').context("--github takes OWNER/NAME")?;
            let branch_prefix = option("--branch-prefix").unwrap_or_else(|| "remediation/".into());
            let spec = api::RepositorySpec { provider: "github".into(), owner: owner.into(), name: name.into(), branch_prefix, ..api::RepositorySpec::default() };
            let token = std::env::var("GITHUB_TOKEN").ok().filter(|token| !token.trim().is_empty()).map(|token| secrecy::SecretString::from(token.trim()));
            Some((modules::forges::reading(&spec, token)?, spec.branch_prefix))
        }
        None => None,
    };
    for release in releases {
        let (namespace, name) = release.split_once('/').context("--release takes NAMESPACE/NAME")?;
        let key = flux::Key::new(namespace, name);
        let resolved = match &client {
            Some(client) => flux::resolve(client, &files, &key).await?,
            None => offline_release(&files, &key),
        };
        let Some(resolved) = resolved else {
            println!("unmanaged {release}");
            continue;
        };
        let chart = resolved.found.release.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)).unwrap_or_default();
        println!("release   {release} chart {chart}");
        let evidence = match &client {
            Some(client) => {
                let workloads: Vec<api::WorkloadRef> = modules::sources::inventory(&resolved.live).iter().map(|entry| entry.reference()).collect();
                hardening::collect_evidence(client, workloads.iter()).await
            }
            None => hardening::audit::RuntimeEvidence::new(),
        };
        for (workload, containers) in &evidence {
            for (container, found) in containers {
                println!("evidence  {workload} {container} complete={} syscalls={} writes={} capabilities={}", found.complete, found.syscalls.len(), found.writes.len(), found.capabilities.len());
            }
        }
        let merged = match &forge {
            Some((forge, prefix)) => {
                let branch = format!("{prefix}{}", api::Target::release(resolved.found.release.owner.clone()).slug());
                let paths: Vec<String> = resolved.found.release.sources.iter().map(|source| source.path.clone()).collect();
                match forge.merged(&branch, &paths).await {
                    Ok(merged) => {
                        println!("branch    {branch} merged={}", merged.len());
                        merged
                    }
                    Err(error) => {
                        println!("unread    {branch}: {error:#}");
                        Vec::new()
                    }
                }
            }
            None => Vec::new(),
        };
        for owned in hardening::provenance::owned(&resolved.found.release, &merged) {
            println!("owned     PR #{} {} {} = {}", owned.pull, owned.file, modules::platforms::flux::dotted(&owned.path), owned.value);
        }
        let mode = hardening::Mode { seccomp_default: args.iter().any(|arg| arg == "--seccomp-default"), trial: true };
        let found = match hardening::audit_release(&resolved, &files, &evidence, addresses.as_deref(), None, mode, &merged).await {
            Ok(found) => found,
            Err(error) => {
                println!("failed    {error:#}");
                continue;
            }
        };
        for item in &found.gaps {
            println!("gap       {} {:?}: {}", item.workload, item.gap.check, item.gap.detail);
        }
        for fixed in &found.fixed {
            println!("fixed     {} {} {:?}", fixed.workload, fixed.container.as_deref().unwrap_or("-"), fixed.check);
        }
        for change in &found.changes {
            println!("change    {} [{}] {} = {}", change.file, change.document.as_deref().unwrap_or("-"), change.key, change.value);
        }
        for correction in &found.corrections {
            println!("correct   {} {} {} -> {} (PR #{})", correction.file, correction.key, correction.from, correction.to, correction.pull);
        }
        for allowed in &found.allowed {
            let id = allowed.run_as_id.map(|id| format!(" runAsId={id}")).unwrap_or_default();
            println!("allowed   {:?} {} {}{id}", allowed.scope, allowed.file, allowed.key);
        }
        for concern in &found.concerns {
            println!("concern   {concern}");
        }
        for note in &found.notes {
            println!("note      {note}");
        }
        for remediation in hardening::audit_options(name, &found) {
            println!("option    {} rank={} analyst={} changes={} allowed={}", remediation.id, remediation.rank, remediation.requires_analyst, remediation.changes.len(), remediation.allowed_keys.len());
            if !remediation.requires_analyst {
                match hardening::preview(name, &remediation, &hosts) {
                    Ok((title, body)) => println!("title     {title}\n{body}"),
                    Err(error) => println!("refused   {error:#}"),
                }
            }
        }
    }
    Ok(())
}

fn offline_release(files: &tools::repo::Files, key: &modules::platforms::flux::Key) -> Option<modules::platforms::flux::Resolved> {
    use modules::platforms::flux;
    let (_, document) = flux::find_document(files, None, "HelmRelease", &key.name, Some(&key.namespace))?;
    let mut live = document;
    if let Some(metadata) = live.get_mut("metadata").and_then(serde_json::Value::as_object_mut) {
        metadata.insert("namespace".into(), serde_json::Value::String(key.namespace.clone()));
    }
    let found = flux::flux_release(files, None, &live)?;
    let namespace = flux::release_namespace(&live);
    Some(flux::Resolved { live, directory: None, found, namespace })
}
