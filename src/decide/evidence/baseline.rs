use std::sync::Arc;

use anyhow::{Context as _, Result};

use crate::api::{Finding, RemediationPolicy, Target};
use crate::context::Context;

use crate::modules::sources;
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::scan::{Report, gone};
use crate::decide::log;

const DIGEST_LENGTH: usize = 19;

pub struct Baseline {
    pub report: Arc<Report>,
    pub note: Option<String>,
}

pub async fn current(ctx: &Context, policy: &RemediationPolicy, remediation: &str, target: &Target, findings: &[Finding], image: &ImageRef) -> Result<Baseline> {
    let error = match log::scan(ctx, policy, remediation, target, "current", &engine::reference(image), image.tag.as_deref()).await {
        Ok(report) => return Ok(Baseline { report, note: None }),
        Err(error) if gone(&error).is_some() => error,
        Err(error) => return Err(error),
    };
    let running = running(image);
    let sources = sources::reporting(findings);
    for source in &sources {
        let title = source.title();
        let stored = source.scanned(ctx, &ctx.scans, policy, findings, image).await;
        if let Some(report) = stored.with_context(|| format!("{running} is gone upstream and its {title} scan is not readable"))? {
            return Ok(Baseline { report: Arc::new(report), note: Some(format!("{running} is gone upstream, so the baseline is the {title} scan of it")) });
        }
    }
    let title = sources.first().map(|source| source.title()).unwrap_or_default();
    Err(error.context(format!("{running} is gone upstream and {title} holds no scan of it")))
}

fn running(image: &ImageRef) -> String {
    let digest = image.digest.as_deref().unwrap_or_default();
    let tag = image.tag.as_deref().map(|tag| format!(" {tag}")).unwrap_or_default();
    format!("The running digest {} of {}{tag}", digest.get(..DIGEST_LENGTH).unwrap_or(digest), image.short())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::context::tests::{calls, context};
    use crate::modules::scanners::tests::{GONE, UNREACHABLE};
    use crate::modules::sources::kubescape::tests::{MANIFEST_PATH, NGINX, RUNNING, SUMMARY_PATH, gateway_finding, gateway_manifest, gateway_summary, storage};

    const GRYPE: &str = r#"[ "$1" = db ] && exit 0
cat "$(dirname "$0")/stderr" >&2
exit 1"#;

    #[tokio::test]
    async fn a_gone_digest_takes_its_baseline_from_kubescape() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("stderr"), GONE).unwrap();
        let mut ctx = context(root.path(), GRYPE);
        let (client, requests) = storage(vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "ready"))]).await;
        ctx.client = client;
        let policy = RemediationPolicy::new("default", Default::default());
        let target = Target::image(NGINX);
        let findings = vec![gateway_finding(RUNNING)];
        let running = ImageRef::parse(&format!("{NGINX}:1.27.4-alpine@{RUNNING}")).unwrap();
        let found = current(&ctx, &policy, "nginx-unprivileged-307c1cee1e", &target, &findings, &running).await.unwrap();
        assert_eq!(
            found.note.as_deref(),
            Some("The running digest sha256:c0b9a4ee62da of nginx-unprivileged 1.27.4-alpine is gone upstream, so the baseline is the Kubescape scan of it")
        );
        assert_eq!(found.report.summary().serious, 3);
        assert_eq!(calls(root.path()).last().map(String::as_str), Some(format!("registry:{NGINX}@{RUNNING} -o json").as_str()));
        assert_eq!(requests.lock().unwrap().clone(), vec![SUMMARY_PATH, MANIFEST_PATH]);
        let error = current(&ctx, &policy, "nginx-unprivileged-307c1cee1e", &target, &[], &running).await.err().unwrap();
        assert!(gone(&error).is_some());
        assert_eq!(error.to_string(), "The running digest sha256:c0b9a4ee62da of nginx-unprivileged 1.27.4-alpine is gone upstream and Kubescape holds no scan of it");
    }

    #[tokio::test]
    async fn other_scan_failures_are_retried_without_kubescape() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("stderr"), UNREACHABLE).unwrap();
        let mut ctx = context(root.path(), GRYPE);
        let (client, requests) = storage(vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "ready"))]).await;
        ctx.client = client;
        let policy = RemediationPolicy::new("default", Default::default());
        let running = ImageRef::parse(&format!("{NGINX}:1.27.4-alpine@{RUNNING}")).unwrap();
        let error = current(&ctx, &policy, "nginx-unprivileged-307c1cee1e", &Target::image(NGINX), &[gateway_finding(RUNNING)], &running).await.err().unwrap();
        assert!(gone(&error).is_none());
        assert!(error.to_string().contains("network is unreachable"), "{error}");
        assert!(requests.lock().unwrap().is_empty());
        let forbidden = serde_json::json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "code": 403});
        std::fs::write(root.path().join("stderr"), GONE).unwrap();
        let (client, _) = storage(vec![(SUMMARY_PATH, StatusCode::FORBIDDEN, forbidden)]).await;
        ctx.client = client;
        let error = current(&ctx, &policy, "nginx-unprivileged-307c1cee1e", &Target::image(NGINX), &[gateway_finding(RUNNING)], &running).await.err().unwrap();
        assert!(gone(&error).is_none());
        assert!(
            format!("{error:#}").starts_with("The running digest sha256:c0b9a4ee62da of nginx-unprivileged 1.27.4-alpine is gone upstream and its Kubescape scan is not readable: read the Kubescape summary monitoring/deployment-logstore-gateway-nginx: "),
            "{error:#}"
        );
    }
}
