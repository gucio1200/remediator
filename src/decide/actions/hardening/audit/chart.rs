use anyhow::{Context as _, Result};
use async_trait::async_trait;
use serde_json::{Value, json};

use crate::api::ChartRef;
use crate::tools::render::{self, LocalChart};
use crate::tools::work;

#[async_trait]
pub trait Chart: Send + Sync {
    async fn render(&self, values: &Value) -> Result<String>;
    async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String>;
    fn defaults(&self) -> &Value;
    fn schema(&self) -> Option<&Value>;
}

pub struct HelmChart {
    local: LocalChart,
    release: String,
    namespace: String,
    defaults: Value,
    schema: Option<Value>,
    skip_schema: bool,
}

impl HelmChart {
    pub async fn pull(chart: &ChartRef, release: &str, namespace: &str) -> Result<HelmChart> {
        let local = render::helm_pull(chart).await?;
        let read = work::heavy(move || {
            let defaults = local.file("values.yaml").and_then(|text| serde_saphyr::from_str::<Value>(&text).ok()).filter(Value::is_object).unwrap_or_else(|| json!({}));
            let schema = local.file("values.schema.json").and_then(|text| serde_json::from_str::<Value>(&text).ok()).filter(Value::is_object);
            (local, defaults, schema)
        });
        let (local, defaults, schema) = read.await.context("read the chart values")?;
        Ok(HelmChart { local, release: release.to_string(), namespace: namespace.to_string(), defaults, schema, skip_schema: false })
    }

    pub fn skipping_schema(self, skip_schema: bool) -> HelmChart {
        HelmChart { skip_schema, ..self }
    }
}

#[async_trait]
impl Chart for HelmChart {
    async fn render(&self, values: &Value) -> Result<String> {
        let text = serde_json::to_string(values).context("writing the values for helm")?;
        self.local.template(&text, &self.release, &self.namespace, self.skip_schema).await
    }

    async fn post_render(&self, manifests: String, renderers: &[Value]) -> Result<String> {
        render::post_render(&manifests, renderers).await
    }

    fn defaults(&self) -> &Value {
        &self.defaults
    }

    fn schema(&self) -> Option<&Value> {
        self.schema.as_ref()
    }
}
