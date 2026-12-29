use std::sync::Arc;

use anyhow::bail;
use tracing::info;

use crate::context::Context;
use crate::r#try::{patch, proposal, trial};
use crate::{check, decide, find, flow};

pub const ALL: [&str; 9] = ["sources", "policy", "remediation", "research", "analysis", "patch", "proposal", "trial", "verification"];

pub async fn run(ctx: Arc<Context>) -> anyhow::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for name in ALL.into_iter().filter(|name| ctx.settings.enabled(name)) {
        info!(controller = name, "starting");
        let ctx = ctx.clone();
        tasks.spawn(async move {
            match name {
                "sources" => find::run(ctx).await,
                "policy" => flow::policy::run(ctx).await,
                "remediation" => flow::run(ctx).await,
                "research" => decide::research::run(ctx).await,
                "analysis" => decide::analysis::run(ctx).await,
                "patch" => patch::run(ctx).await,
                "proposal" => proposal::run(ctx).await,
                "trial" => trial::run(ctx).await,
                _ => check::run(ctx).await,
            }
            name
        });
    }
    match tasks.join_next().await {
        Some(Ok(name)) => bail!("the {name} controller stopped"),
        Some(Err(error)) => bail!("a controller stopped: {error}"),
        None => Ok(()),
    }
}
