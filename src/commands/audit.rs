use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};

use super::{only, policy};
use crate::api::{RepositorySpec, Target};
use crate::base::hosts;
use crate::decide::actions::hardening::audit::{Audit, Correction, RuntimeEvidence};
use crate::decide::actions::hardening::{provenance, release, text};
use crate::modules::forges::{self, Forge, Merged};
use crate::modules::platforms::release::{dotted, unreadable};
use crate::modules::platforms::{self, Deployed};
use crate::tools::repo::{self, Files};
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
    let seccomp_default = policy.sources.seccomp_default || args.iter().any(|arg| arg == "--seccomp-default");
    let auditor = Auditor { repository, files, client, hosts, forge, seccomp_default };
    for release in releases {
        auditor.audit(release).await?;
    }
    Ok(())
}

struct Auditor {
    repository: RepositorySpec,
    files: Files,
    client: Option<kube::Client>,
    hosts: Hosts,
    forge: Option<Arc<dyn Forge>>,
    seccomp_default: bool,
}

impl Auditor {
    async fn audit(&self, wanted: &str) -> Result<()> {
        let (namespace, name) = wanted.split_once('/').context("--release takes NAMESPACE/NAME")?;
        let Some(deployed) = self.deployed(namespace, name).await? else {
            return Ok(());
        };
        let chart = deployed.release.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)).unwrap_or_default();
        println!("release   {wanted} chart {chart}");
        let known = release::Known { evidence: self.evidence(&deployed).await, provable: Some(BTreeSet::new()) };
        let merged = self.merged(&deployed).await;
        for owned in provenance::owned(&deployed.release, &merged) {
            println!("owned     PR #{} {} {} = {}", owned.pull, owned.file, dotted(&owned.path), owned.value);
        }
        let mode = release::Mode { seccomp_default: self.seccomp_default, trial: true };
        match release::audit_release(&deployed, &self.files, &known, None, mode, &merged).await {
            Ok(found) => {
                print(&found);
                self.print_options(name, &found);
            }
            Err(error) => println!("failed    {error:#}"),
        }
        Ok(())
    }

    async fn deployed(&self, namespace: &str, name: &str) -> Result<Option<Deployed>> {
        let found = match platforms::named(self.client.as_ref(), &self.repository, &self.files, namespace, name).await {
            Err(error) if unreadable(&error).is_some() => {
                println!("failed    {error:#}");
                return Ok(None);
            }
            found => found?,
        };
        let Some(mut deployed) = found else {
            println!("unmanaged {namespace}/{name}");
            return Ok(None);
        };
        if let Some(client) = &self.client {
            if let Err(error) = platforms::share(client, &self.repository, &self.files, &mut deployed).await {
                println!("failed    {error:#}");
                return Ok(None);
            }
            for (place, reader) in &deployed.readers {
                println!("shared    {} {} {}/{}", place.file, reader.kind, reader.namespace.as_deref().unwrap_or_default(), reader.name);
            }
        }
        Ok(Some(deployed))
    }

    async fn evidence(&self, deployed: &Deployed) -> RuntimeEvidence {
        let evidence = match &self.client {
            Some(client) => release::collect_evidence(client, deployed.workloads.iter()).await,
            None => RuntimeEvidence::new(),
        };
        for (workload, containers) in &evidence {
            for (container, found) in containers {
                println!("evidence  {workload} {container} complete={} syscalls={} writes={} capabilities={}", found.complete, found.syscalls.len(), found.writes.len(), found.capabilities.len());
            }
        }
        evidence
    }

    async fn merged(&self, deployed: &Deployed) -> Vec<Merged> {
        let Some(forge) = &self.forge else {
            return Vec::new();
        };
        let branch = format!("{}{}", self.repository.branch_prefix, Target::release(deployed.release.owner.clone()).slug());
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

    fn print_options(&self, name: &str, found: &Audit) {
        for remediation in release::audit_options(name, found) {
            println!("option    {} rank={} analyst={} changes={} allowed={}", remediation.id, remediation.rank, remediation.requires_analyst, remediation.changes.len(), remediation.allowed_keys.len());
            if !remediation.requires_analyst {
                match text::preview(name, &remediation, &self.hosts) {
                    Ok((title, body)) => println!("title     {title}\n{body}"),
                    Err(error) => println!("refused   {error:#}"),
                }
            }
        }
    }
}

fn print(found: &Audit) {
    for item in &found.gaps {
        println!("gap       {} {:?}: {}", item.workload, item.gap.check, item.gap.detail);
    }
    for fixed in &found.fixed {
        println!("fixed     {} {} {:?}", fixed.workload, fixed.container.as_deref().unwrap_or("-"), fixed.check);
    }
    for change in found.repairs.iter().chain(&found.changes) {
        println!("change    {} [{}] {} = {}", change.file, change.document.as_deref().unwrap_or("-"), change.key, change.value);
    }
    for correction in &found.corrections {
        match correction {
            Correction::Id { pull, file, key, from, to } => println!("correct   {file} {key} {from} -> {to} (PR #{pull})"),
            Correction::Temporary { pull, workload, containers } => println!("correct   {workload} {} without a writable /tmp (PR #{pull})", containers.join(", ")),
        }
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
}
