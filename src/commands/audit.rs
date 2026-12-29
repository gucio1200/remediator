use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};

use super::{only, policy};
use crate::api::Target;
use crate::base::hosts;
use crate::decide::actions::hardening;
use crate::modules::forges;
use crate::modules::platforms::{self, release::unreadable};
use crate::tools::repo;
use crate::tools::sanitize::Hosts;

pub async fn run(args: &[String]) -> Result<()> {
    only(args, &["--release", "--cluster", "--seccomp-default"])?;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let policy = policy(option)?;
    let repository = policy.repository;
    let releases: Vec<&String> = args.windows(2).filter(|pair| pair[0] == "--release").map(|pair| &pair[1]).collect();
    if releases.is_empty() {
        bail!("--release NAMESPACE/NAME is required");
    }
    let files = repo::from_directory(&root, &repository.path_prefix)?;
    let client = if args.iter().any(|arg| arg == "--cluster") { Some(kube::Client::try_default().await?) } else { None };
    let hosts = match &client {
        Some(client) => hosts::hosts(client).await?,
        None => Hosts::default(),
    };
    let forge = if repository.name.is_empty() { None } else { Some(forges::reading(&repository, |variable| std::env::var(variable).ok())?) };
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
            Some(client) => hardening::release::collect_evidence(client, deployed.workloads.iter()).await,
            None => hardening::audit::RuntimeEvidence::new(),
        };
        for (workload, containers) in &evidence {
            for (container, found) in containers {
                println!("evidence  {workload} {container} complete={} syscalls={} writes={} capabilities={}", found.complete, found.syscalls.len(), found.writes.len(), found.capabilities.len());
            }
        }
        let merged = match &forge {
            Some(forge) => {
                let branch = format!("{}{}", repository.branch_prefix, Target::release(deployed.release.owner.clone()).slug());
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
        let mode = hardening::release::Mode { seccomp_default, trial: true };
        let found = match hardening::release::audit_release(&deployed, &files, &evidence, None, mode, &merged).await {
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
        for remediation in hardening::release::audit_options(name, &found) {
            println!("option    {} rank={} analyst={} changes={} allowed={}", remediation.id, remediation.rank, remediation.requires_analyst, remediation.changes.len(), remediation.allowed_keys.len());
            if !remediation.requires_analyst {
                match hardening::text::preview(name, &remediation, &hosts) {
                    Ok((title, body)) => println!("title     {title}\n{body}"),
                    Err(error) => println!("refused   {error:#}"),
                }
            }
        }
    }
    Ok(())
}
