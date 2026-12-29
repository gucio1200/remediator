use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use serde_json::Value;

use super::chart::Chart;
use crate::modules::platforms::Deployed;
use crate::tools::posture::{self, Workload};
use crate::tools::{schema, work};

pub const MAX_PROBES: usize = 60;

pub struct Rendered {
    pub workloads: Vec<Workload>,
    pub accounts: BTreeMap<String, bool>,
    pub invalid: Vec<String>,
}

impl Rendered {
    fn parse(manifests: &str) -> Rendered {
        let documents = posture::documents(manifests);
        let mut workloads = posture::workloads(&documents);
        workloads.sort_by_key(Workload::key);
        Rendered { workloads, accounts: posture::service_accounts(&documents), invalid: schema::problems_in(&documents) }
    }

    pub fn workload(&self, key: &str) -> Option<&Workload> {
        self.workloads.iter().find(|workload| workload.key() == key)
    }
}

pub struct Renderer<'a> {
    pub chart: &'a dyn Chart,
    renderers: Vec<Value>,
    probes: usize,
}

impl<'a> Renderer<'a> {
    pub fn new(chart: &'a dyn Chart, deployed: &Deployed) -> Renderer<'a> {
        Renderer { chart, renderers: deployed.live_renderers.clone(), probes: 0 }
    }
}

impl Renderer<'_> {
    pub async fn rendered(&self, values: &Value, added: &[Value]) -> Result<Rendered> {
        let manifests = self.chart.render(values).await?;
        let renderers: Vec<Value> = self.renderers.iter().chain(added).cloned().collect();
        let manifests = if renderers.is_empty() { manifests } else { self.chart.post_render(manifests, &renderers).await? };
        work::heavy(move || Rendered::parse(&manifests)).await.context("read the rendered manifests")
    }

    pub async fn probe(&mut self, values: &Value) -> Option<Result<Rendered>> {
        if self.probes >= MAX_PROBES {
            return None;
        }
        self.probes += 1;
        Some(self.rendered(values, &[]).await)
    }
}
