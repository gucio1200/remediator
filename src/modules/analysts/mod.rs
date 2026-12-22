mod http;
mod kagent;
mod openai;
pub mod prompt;

use async_trait::async_trait;

use crate::api::{AnalystSpec, AnalystType, Decision};
use crate::context::Context;

pub struct Request {
    pub system: String,
    pub prompt: String,
    pub schema: serde_json::Value,
}

pub struct Answer {
    pub decision: Decision,
    pub model: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: Option<u64>,
    pub output: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub text: String,
    pub model: String,
    pub usage: Usage,
}

#[async_trait]
pub trait Analyst: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> String;
    async fn ask(&self, request: &Request) -> anyhow::Result<Response>;
}

pub async fn build(ctx: &Context, spec: &AnalystSpec) -> anyhow::Result<Box<dyn Analyst>> {
    let key = match &spec.credentials {
        Some(reference) => Some(ctx.secret_value(&reference.name, &reference.key).await?),
        None => None,
    };
    Ok(match spec.kind {
        AnalystType::OpenAI => Box::new(openai::OpenAi::new(spec.clone(), key)?),
        AnalystType::Kagent => Box::new(kagent::Kagent::new(spec.clone(), key)?),
    })
}
