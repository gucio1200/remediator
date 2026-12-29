use anyhow::{Context as _, bail};
use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};

use super::http::{EXCERPT, client, credential, endpoint_url, fetch, timeout};
use super::{Analyst, Request, Response, Usage};
use crate::api::AnalystSpec;
use crate::tools::text::clip;

const SCHEMA_NAME: &str = "remediation_decision";

pub struct OpenAi {
    spec: AnalystSpec,
    key: Option<SecretString>,
    model: String,
    url: reqwest::Url,
    http: reqwest::Client,
}

impl OpenAi {
    pub fn new(spec: AnalystSpec, key: Option<SecretString>) -> anyhow::Result<OpenAi> {
        let model = spec.model.clone().filter(|model| !model.trim().is_empty()).with_context(|| format!("analyst {} has no model", spec.name))?;
        let address = format!("{}/chat/completions", spec.endpoint.trim().trim_end_matches('/'));
        let url = endpoint_url(&spec, &address)?;
        Ok(OpenAi { key: credential(key), model, url, http: client()?, spec })
    }

    fn body(&self, request: &Request) -> Value {
        json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": SCHEMA_NAME, "strict": true, "schema": request.schema},
            },
        })
    }

    fn http_request(&self, request: &Request) -> anyhow::Result<reqwest::Request> {
        let mut builder = self.http.post(self.url.clone()).timeout(timeout(&self.spec)).json(&self.body(request));
        if let Some(key) = &self.key {
            builder = builder.bearer_auth(key.expose_secret());
        }
        builder.build().context("building the analyst request")
    }
}

#[async_trait]
impl Analyst for OpenAi {
    fn name(&self) -> &str {
        &self.spec.name
    }

    fn model(&self) -> String {
        self.model.clone()
    }

    async fn ask(&self, request: &Request) -> anyhow::Result<Response> {
        let body = fetch(&self.http, self.http_request(request)?).await?;
        answer(&body, &self.model)
    }
}

#[derive(Deserialize)]
struct Completion {
    #[serde(default)]
    model: String,
    #[serde(default)]
    choices: Vec<Choice>,
    #[serde(default)]
    usage: Option<Value>,
}

#[derive(Deserialize)]
struct Choice {
    #[serde(default)]
    message: Option<Reply>,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct Reply {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    refusal: Option<String>,
}

fn answer(body: &str, model: &str) -> anyhow::Result<Response> {
    let completion: Completion = serde_json::from_str(body).context("the analyst endpoint returned no chat completion")?;
    let usage = tokens(completion.usage.as_ref());
    let choice = completion.choices.into_iter().next().context("the analyst answer has no choices")?;
    if choice.finish_reason.as_deref() == Some("length") {
        bail!("the analyst answer was cut off at the token limit");
    }
    let reply = choice.message.unwrap_or_default();
    if let Some(refusal) = reply.refusal.filter(|refusal| !refusal.trim().is_empty()) {
        bail!("the model refused: {}", clip(&refusal, EXCERPT));
    }
    let model = if completion.model.trim().is_empty() { model.to_string() } else { completion.model };
    Ok(Response { text: reply.content.unwrap_or_default(), model, usage })
}

fn tokens(usage: Option<&Value>) -> Usage {
    let count = |key: &str| usage.and_then(|usage| usage.get(key)).and_then(Value::as_u64);
    Usage { input: count("prompt_tokens"), output: count("completion_tokens") }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::api::{ActionKind, AnalystType};

    fn spec(model: Option<&str>) -> AnalystSpec {
        AnalystSpec {
            name: "proxy".into(),
            kind: AnalystType::OpenAI,
            endpoint: "http://proxy.proxy.svc.cluster.local:4000/v1/".into(),
            model: model.map(str::to_string),
            credentials: None,
            timeout_seconds: 120,
        }
    }

    fn request() -> Request {
        Request { system: "system rules".into(), prompt: r#"{"options":[]}"#.into(), schema: json!({"type": "object"}) }
    }

    fn body(request: &reqwest::Request) -> Value {
        serde_json::from_slice(request.body().and_then(|body| body.as_bytes()).unwrap()).unwrap()
    }

    const DECISION: &str = r#"{"option":"bump-1.2.3","action":"ImageBump","risk":"Low","breakingChanges":[],"changes":[],"exceptionDays":null,"justification":null,"rationale":"The patch release fixes the findings.","summary":"Bump to 1.2.3","upgradeNotes":["No config changes"],"evidence":["1.2.3 scans clean"]}"#;

    fn completion(content: Value, finish_reason: &str) -> String {
        json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1765400000,
            "model": "claude-sonnet-5",
            "choices": [{"index": 0, "finish_reason": finish_reason, "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020},
        })
        .to_string()
    }

    #[test]
    fn request_follows_the_chat_completions_shape() {
        let analyst = OpenAi::new(spec(Some("ha-assist")), Some(" sk-test\n".into())).unwrap();
        let built = analyst.http_request(&request()).unwrap();
        assert_eq!(built.url().as_str(), "http://proxy.proxy.svc.cluster.local:4000/v1/chat/completions");
        assert_eq!(built.method(), reqwest::Method::POST);
        assert_eq!(built.headers()["authorization"], "Bearer sk-test");
        assert_eq!(built.timeout(), Some(&Duration::from_secs(120)));
        let body = body(&built);
        assert_eq!(body["model"], "ha-assist");
        assert!(body.get("temperature").is_none());
        assert_eq!(body["messages"][0], json!({"role": "system", "content": "system rules"}));
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"][1]["content"], r#"{"options":[]}"#);
        let format = &body["response_format"];
        assert_eq!(format["type"], "json_schema");
        assert_eq!(format["json_schema"]["name"], "remediation_decision");
        assert_eq!(format["json_schema"]["strict"], true);
        assert_eq!(format["json_schema"]["schema"], json!({"type": "object"}));
    }

    #[test]
    fn request_without_key_has_no_authorization() {
        let analyst = OpenAi::new(spec(Some("ha-assist")), None).unwrap();
        assert!(analyst.http_request(&request()).unwrap().headers().get("authorization").is_none());
        let analyst = OpenAi::new(spec(Some("ha-assist")), Some("  ".into())).unwrap();
        assert!(analyst.http_request(&request()).unwrap().headers().get("authorization").is_none());
    }

    #[test]
    fn analyst_needs_a_model_and_a_valid_endpoint() {
        assert!(format!("{:#}", OpenAi::new(spec(None), None).err().unwrap()).contains("has no model"));
        let broken = AnalystSpec { endpoint: "not a url".into(), ..spec(Some("m")) };
        assert!(format!("{:#}", OpenAi::new(broken, None).err().unwrap()).contains("invalid endpoint"));
    }

    #[test]
    fn keys_go_only_to_https_or_cluster_services() {
        let plain = AnalystSpec { endpoint: "http://proxy.example:4000/v1/".into(), ..spec(Some("m")) };
        let error = format!("{:#}", OpenAi::new(plain, Some("sk-test".into())).err().unwrap());
        assert!(error.starts_with("analyst proxy has an insecure endpoint: only https is allowed"), "{error}");
        let public = AnalystSpec { endpoint: "https://api.example.com/v1".into(), ..spec(Some("m")) };
        let built = OpenAi::new(public, Some("sk-test".into())).unwrap().http_request(&request()).unwrap();
        assert_eq!(built.url().as_str(), "https://api.example.com/v1/chat/completions");
        assert!(built.headers()["authorization"].is_sensitive());
    }

    fn decision(body: &str) -> anyhow::Result<crate::api::Decision> {
        answer(body, "ha-assist").and_then(|reply| crate::decide::question::parse(&reply.text))
    }

    #[test]
    fn completion_fixture_gives_the_decision_and_model() {
        let parsed = answer(&completion(json!(DECISION), "stop"), "ha-assist").unwrap();
        assert_eq!(parsed.text, DECISION);
        assert_eq!(parsed.model, "claude-sonnet-5");
        assert_eq!(parsed.usage, Usage { input: Some(900), output: Some(120) });
        let chosen = decision(&completion(json!(DECISION), "stop")).unwrap();
        assert_eq!(chosen.option, "bump-1.2.3");
        assert_eq!(chosen.action, ActionKind::ImageBump);
        assert_eq!(chosen.upgrade_notes, ["No config changes"]);
        let fenced = completion(json!(format!("```json\n{DECISION}\n```")), "stop");
        assert_eq!(decision(&fenced).unwrap().option, "bump-1.2.3");
        let unnamed = completion(json!(DECISION), "stop").replace("claude-sonnet-5", "");
        assert_eq!(answer(&unnamed, "ha-assist").unwrap().model, "ha-assist");
    }

    #[test]
    fn token_counts_are_optional() {
        let plain = json!({"model": "m", "choices": [{"message": {"content": DECISION}}]}).to_string();
        assert_eq!(answer(&plain, "m").unwrap().usage, Usage::default());
        let odd = json!({"choices": [{"message": {"content": DECISION}}], "usage": {"prompt_tokens": null, "completion_tokens": "many"}}).to_string();
        assert_eq!(answer(&odd, "m").unwrap().usage, Usage::default());
        let partial = json!({"choices": [{"message": {"content": DECISION}}], "usage": {"prompt_tokens": 12}}).to_string();
        assert_eq!(answer(&partial, "m").unwrap().usage, Usage { input: Some(12), output: None });
    }

    #[test]
    fn bad_completions_give_clear_errors() {
        let error = |body: String| format!("{:#}", decision(&body).err().unwrap());
        assert!(error(completion(Value::Null, "stop")).contains("empty answer"));
        assert!(error(completion(json!("I think you should bump."), "stop")).contains("no JSON object"));
        assert!(error(completion(json!(r#"{"option":"x"}"#), "stop")).contains("not a valid decision"));
        assert!(error(completion(json!(DECISION), "length")).contains("cut off"));
        assert!(error(json!({"choices": []}).to_string()).contains("no choices"));
        assert!(error("<html>bad gateway</html>".into()).contains("no chat completion"));
        let refused = json!({"choices": [{"message": {"content": null, "refusal": "I cannot help with that."}}]}).to_string();
        assert!(error(refused).contains("refused: I cannot help with that."));
    }
}
