use std::collections::BTreeSet;

use futures::{StreamExt, stream};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use tracing::warn;

use super::label;
use super::live::pod_condition;
use crate::api::{Page, PageKind, WorkloadRef};
use crate::context::Context;
use crate::decide::evidence::pages::pages;
use crate::tools::page::{self, answer, failing, same, shown};

const PARALLEL: usize = 4;

pub struct Visit {
    workload: WorkloadRef,
    address: String,
    spec: PodSpec,
}

impl Visit {
    pub fn of<'a>(workload: &WorkloadRef, pods: impl IntoIterator<Item = &'a Pod>) -> Option<Visit> {
        let visit = |pod: &Pod| Some(Visit { workload: workload.clone(), address: pod.status.as_ref()?.pod_ip.clone()?, spec: pod.spec.clone()? });
        pods.into_iter().filter(|pod| pod_condition(pod, "Ready")).find_map(visit)
    }

    pub fn label(&self) -> String {
        label(&self.workload)
    }

    pub async fn look(&self, ctx: &Context) -> Vec<Page> {
        let opened = async { self.open(self.web(ctx).await?).await };
        self.noted(opened.await).unwrap_or_default()
    }

    pub async fn broken(&self, ctx: &Context, before: &[Page]) -> Option<Vec<String>> {
        let offered = self.noted(self.web(ctx).await)?;
        let answered: Vec<Page> = before.iter().filter(|page| !failing(page.status) && offered.iter().any(|known| same(known, page))).cloned().collect();
        if answered.is_empty() {
            return None;
        }
        let after = self.noted(self.open(answered.clone()).await)?;
        let broken: BTreeSet<String> = answered.iter().zip(&after).filter(|(_, after)| failing(after.status)).map(|(before, after)| turned(before, after)).collect();
        Some(broken.into_iter().collect())
    }

    fn noted<T>(&self, found: anyhow::Result<T>) -> Option<T> {
        found.inspect_err(|error| warn!(workload = %self.label(), error = %format!("{error:#}"), "the web pages could not be opened")).ok()
    }

    async fn web(&self, ctx: &Context) -> anyhow::Result<BTreeSet<Page>> {
        let found = pages(ctx, &self.workload, &self.spec).await?;
        Ok(found.into_iter().filter(|opening| opening.page.kind != PageKind::Port).map(|opening| opening.page).collect())
    }

    async fn open(&self, pages: impl IntoIterator<Item = Page>) -> anyhow::Result<Vec<Page>> {
        let (http, address) = (&page::client()?, self.address.as_str());
        let opening: Vec<_> = pages.into_iter().map(|page| async move { page::open(http, address, &page).await }).collect();
        Ok(stream::iter(opening).buffered(PARALLEL).collect().await)
    }
}

fn turned(before: &Page, after: &Page) -> String {
    format!("{} on port {} went from {} to {}", shown(&before.path), before.port, answer(before.status), answer(after.status))
}
