mod api;
mod context;
mod controllers;
mod flow;
mod metrics;
mod modules;
mod research;
mod tools;
mod upgrade;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

const SHARED_OPTIONS: [&str; 6] = ["--repo", "--policy", "--prefix", "--repository", "--base-branch", "--branch-prefix"];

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
        Some(modules::patchers::COMMAND) => modules::patchers::run(&args[1..]).await,
        Some(tools::trial::seal::COMMAND) => tools::trial::seal::run(&args[1..]).await,
        _ => bail!(
            "usage: remediator <run | crds | plan --image REF --repo DIR [--policy FILE] [--prefix k8s/] [--patched-prefix PREFIX] | audit --repo DIR --release NAMESPACE/NAME... [--policy FILE] [--prefix k8s/] [--cluster] [--seccomp-default] [--repository OWNER/NAME] [--branch-prefix remediation/] | patch-image --image REF@DIGEST --target REF:TAG [--platform OS/ARCH] [--source URL] [--key FILE] | await-isolation ADDRESS:PORT>"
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
    let controllers = async {
        upgrade::run(&ctx).await;
        controllers::run(ctx.clone()).await
    };
    tokio::select! {
        result = metrics::serve(metrics, port) => result,
        result = controllers => result,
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

fn only(args: &[String], own: &[&str]) -> Result<()> {
    let known = |arg: &str| SHARED_OPTIONS.contains(&arg) || own.contains(&arg);
    match args.iter().find(|arg| arg.starts_with("--") && !known(arg)) {
        Some(unknown) => bail!("there is no option {unknown}"),
        None => Ok(()),
    }
}

fn policy(option: impl Fn(&str) -> Option<String>) -> Result<api::RemediationPolicySpec> {
    let mut spec = match option("--policy") {
        Some(file) => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("read {file}"))?;
            serde_saphyr::from_str::<api::RemediationPolicy>(&text).with_context(|| format!("{file} is not a RemediationPolicy"))?.spec
        }
        None => {
            let repository = api::RepositorySpec { base_branch: "main".into(), path_prefix: "k8s/".into(), branch_prefix: "remediation/".into(), ..api::RepositorySpec::default() };
            api::RemediationPolicySpec { repository, ..api::RemediationPolicySpec::default() }
        }
    };
    let repository = &mut spec.repository;
    if let Some(named) = option("--repository") {
        let (owner, name) = named.rsplit_once('/').context("--repository takes OWNER/NAME")?;
        (repository.owner, repository.name) = (owner.into(), name.into());
    }
    for (name, setting) in [("--prefix", &mut repository.path_prefix), ("--base-branch", &mut repository.base_branch), ("--branch-prefix", &mut repository.branch_prefix)] {
        if let Some(value) = option(name) {
            *setting = value;
        }
    }
    Ok(spec)
}

async fn plan(args: &[String]) -> Result<()> {
    only(args, &["--image", "--patched-prefix"])?;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let reference = option("--image").context("--image is required")?;
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let policy = policy(option)?;
    let patched_prefix = option("--patched-prefix").or(policy.patching.map(|patching| patching.registry_prefix)).unwrap_or_default();
    let settings = context::Settings::from_env()?;
    let image = tools::image::ImageRef::parse(&reference).context("invalid image reference")?;
    let files = tools::repo::from_directory(&root, &policy.repository.path_prefix)?;
    let scanner = modules::scanners::build(policy.scanner.kind, &settings.variables, settings.scratch());
    if let Err(error) = scanner.refresh().await {
        eprintln!("the vulnerability database could not be updated: {error:#}");
    }
    let engine = tools::engine::Engine {
        registry: tools::registry::Registry::new(),
        scanner,
        timeout: Duration::from_secs(900),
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
    use modules::platforms::{self, release::unreadable};
    only(args, &["--release", "--cluster", "--seccomp-default"])?;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let policy = policy(option)?;
    let repository = policy.repository;
    let releases: Vec<&String> = args.windows(2).filter(|pair| pair[0] == "--release").map(|pair| &pair[1]).collect();
    if releases.is_empty() {
        bail!("--release NAMESPACE/NAME is required");
    }
    let files = tools::repo::from_directory(&root, &repository.path_prefix)?;
    let client = if args.iter().any(|arg| arg == "--cluster") { Some(kube::Client::try_default().await?) } else { None };
    let hosts = match &client {
        Some(client) => research::exposure::hosts(client).await?,
        None => tools::sanitize::Hosts::default(),
    };
    let forge = if repository.name.is_empty() { None } else { Some(modules::forges::reading(&repository, |variable| std::env::var(variable).ok())?) };
    for release in releases {
        let (namespace, name) = release.split_once('/').context("--release takes NAMESPACE/NAME")?;
        let deployed = match platforms::named(client.as_ref(), &repository, &files, namespace, name).await {
            Err(error) if unreadable(&error).is_some() => {
                println!("failed    {error:#}");
                continue;
            }
            found => found?,
        };
        let Some(mut deployed) = deployed else {
            println!("unmanaged {release}");
            continue;
        };
        if let Some(client) = &client {
            if let Err(error) = platforms::share(client, &repository, &files, &mut deployed).await {
                println!("failed    {error:#}");
                continue;
            }
            for (place, reader) in &deployed.readers {
                println!("shared    {} {} {}/{}", place.file, reader.kind, reader.namespace.as_deref().unwrap_or_default(), reader.name);
            }
        }
        let chart = deployed.release.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)).unwrap_or_default();
        println!("release   {release} chart {chart}");
        let evidence = match &client {
            Some(client) => hardening::collect_evidence(client, deployed.workloads.iter()).await,
            None => hardening::audit::RuntimeEvidence::new(),
        };
        for (workload, containers) in &evidence {
            for (container, found) in containers {
                println!("evidence  {workload} {container} complete={} syscalls={} writes={} capabilities={}", found.complete, found.syscalls.len(), found.writes.len(), found.capabilities.len());
            }
        }
        let merged = match &forge {
            Some(forge) => {
                let branch = format!("{}{}", repository.branch_prefix, api::Target::release(deployed.release.owner.clone()).slug());
                let paths: Vec<String> = deployed.release.sources.iter().map(|source| source.place.file.clone()).collect();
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
        for owned in hardening::provenance::owned(&deployed.release, &merged) {
            println!("owned     PR #{} {} {} = {}", owned.pull, owned.file, platforms::release::dotted(&owned.path), owned.value);
        }
        let seccomp_default = policy.sources.seccomp_default || args.iter().any(|arg| arg == "--seccomp-default");
        let mode = hardening::Mode { seccomp_default, trial: true };
        let found = match hardening::audit_release(&deployed, &files, &evidence, None, mode, &merged).await {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_works_with_the_settings_of_a_policy() {
        let file = |name: &str| format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"));
        let given = |options: &[(&str, &str)]| {
            let options: Vec<(String, String)> = options.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            policy(move |name| options.iter().find(|(known, _)| known == name).map(|(_, value)| value.clone()))
        };
        for name in ["policy-minimal.yaml", "policy-full.yaml"] {
            let written: serde_json::Value = serde_saphyr::from_str(&std::fs::read_to_string(file(name)).unwrap()).unwrap();
            let read = serde_json::to_value(given(&[("--policy", &file(name))]).unwrap()).unwrap();
            for (setting, value) in written["spec"]["repository"].as_object().unwrap() {
                assert_eq!(&read["repository"][setting], value, "{name}");
            }
        }
        let plain = given(&[]).unwrap().repository;
        assert_eq!((plain.path_prefix.as_str(), plain.base_branch.as_str(), plain.branch_prefix.as_str(), plain.name.as_str()), ("k8s/", "main", "remediation/", ""));
        let adjusted = given(&[("--policy", &file("policy-full.yaml")), ("--repository", "group/team/shop"), ("--prefix", "apps/")]).unwrap().repository;
        assert_eq!((adjusted.owner.as_str(), adjusted.name.as_str(), adjusted.path_prefix.as_str()), ("group/team", "shop", "apps/"));
        assert_eq!(given(&[("--repository", "shop")]).unwrap_err().to_string(), "--repository takes OWNER/NAME");
        let wrong = given(&[("--policy", &file("../Cargo.toml"))]).unwrap_err().to_string();
        assert!(wrong.ends_with("Cargo.toml is not a RemediationPolicy"), "{wrong}");
    }

    #[test]
    fn a_command_refuses_an_option_it_does_not_have() {
        let args = |line: &str| line.split_whitespace().map(String::from).collect::<Vec<String>>();
        assert!(only(&args("--repo /repo --release web/shop --cluster"), &["--release", "--cluster"]).is_ok());
        let error = only(&args("--repo /repo --release web/shop --github example/gitops"), &["--release"]).unwrap_err();
        assert_eq!(error.to_string(), "there is no option --github");
    }
}
