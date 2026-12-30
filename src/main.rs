mod api;
mod base;
mod check;
mod commands;
mod context;
mod decide;
mod find;
mod flow;
mod modules;
mod runner;
mod tools;
mod r#try;
mod upgrade;

use std::sync::Arc;

use anyhow::{Result, bail};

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
        Some("plan") => commands::plan::run(&args[1..]).await,
        Some("audit") => commands::audit::run(&args[1..]).await,
        Some(modules::patchers::COMMAND) => modules::patchers::run(&args[1..]).await,
        Some(tools::trial::seal::COMMAND) => tools::trial::seal::run(&args[1..]).await,
        Some(tools::trial::look::COMMAND) => tools::trial::look::run(&args[1..]).await,
        _ => bail!(
            "usage: remediator <run | crds | plan --image REF --repo DIR [--policy FILE] [--prefix k8s/] [--patched-prefix PREFIX] | audit --repo DIR --release NAMESPACE/NAME... [--policy FILE] [--prefix k8s/] [--cluster] [--seccomp-default] [--repository OWNER/NAME] [--branch-prefix remediation/] | patch-image --image REF@DIGEST --target REF:TAG [--platform OS/ARCH] [--source URL] [--key FILE] | await-isolation ADDRESS:PORT | look PLAN>"
        ),
    }
}

async fn run() -> Result<()> {
    let settings = base::settings::Settings::from_env()?;
    let client = kube::Client::try_default().await?;
    let metrics = Arc::new(base::metrics::Metrics::new());
    let port = settings.metrics_port;
    let ctx = Arc::new(context::Context::new(client, settings, metrics.clone()));
    ctx.prepare().await;
    let controllers = async {
        upgrade::run(&ctx).await;
        runner::run(ctx.clone()).await
    };
    tokio::select! {
        result = base::metrics::serve(metrics, port) => result,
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
