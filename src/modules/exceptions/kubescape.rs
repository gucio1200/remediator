use anyhow::Context as _;
use async_trait::async_trait;
use chrono::SecondsFormat;
use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, GroupVersionKind, Patch, PatchParams};
use serde_json::{Value, json};

use super::{Exception, ExceptionStore};
use crate::api::{LABEL_REMEDIATION, MANAGER};
use crate::modules::sources::kubescape::SOURCE;
use crate::tools::image::ImageRef;

const GROUP: &str = "kubescape.io";
const VERSION: &str = "v1beta1";
const KIND: &str = "ClusterSecurityException";
const PLURAL: &str = "clustersecurityexceptions";

pub struct Kubescape;

#[async_trait]
impl ExceptionStore for Kubescape {
    fn source(&self) -> &'static str {
        SOURCE
    }

    fn note(&self) -> &'static str {
        "Applies a ClusterSecurityException in the cluster that expires and ends once a fix exists"
    }

    async fn apply(&self, client: &kube::Client, exception: &Exception<'_>) -> anyhow::Result<()> {
        let name = exception_name(exception.remediation);
        api(client)
            .patch(&name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&object(exception)))
            .await
            .with_context(|| format!("applying {KIND} {name}"))?;
        Ok(())
    }

    async fn withdraw(&self, client: &kube::Client, remediation: &str) -> anyhow::Result<()> {
        let name = exception_name(remediation);
        match api(client).delete(&name, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.is_not_found() => Ok(()),
            Err(error) => Err(anyhow::Error::from(error).context(format!("deleting {KIND} {name}"))),
        }
    }
}

fn api(client: &kube::Client) -> Api<DynamicObject> {
    Api::all_with(client.clone(), &ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, KIND), PLURAL))
}

fn object(exception: &Exception<'_>) -> Value {
    let vulnerabilities: Vec<Value> = exception
        .advisories
        .iter()
        .map(|id| {
            json!({
                "vulnerability": {"id": id},
                "status": "not_affected",
                "justification": exception.vex_justification,
                "impactStatement": exception.justification,
                "expiredOnFix": true,
            })
        })
        .collect();
    json!({
        "apiVersion": format!("{GROUP}/{VERSION}"),
        "kind": KIND,
        "metadata": {
            "name": exception_name(exception.remediation),
            "labels": {
                LABEL_REMEDIATION: exception.remediation,
                "app.kubernetes.io/managed-by": MANAGER,
            },
        },
        "spec": {
            "author": MANAGER,
            "reason": exception.justification,
            "expiresAt": exception.expires.to_rfc3339_opts(SecondsFormat::Secs, true),
            "match": {"images": [image_pattern(exception.image)]},
            "vulnerabilities": vulnerabilities,
        },
    })
}

fn exception_name(remediation: &str) -> String {
    format!("{MANAGER}-{remediation}")
}

fn image_pattern(image: &str) -> String {
    ImageRef::parse(image).map_or_else(|| image.to_string(), |reference| reference.name())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::http::StatusCode;
    use chrono::{TimeZone, Utc};

    use super::*;
    use crate::modules::sources::kubescape::tests::storage;

    const IMAGE: &str = "ghcr.io/example/catalog";
    const PATH: &str = "/apis/kubescape.io/v1beta1/clustersecurityexceptions/remediator-catalog-0a1b2c3d4e";

    fn exception() -> Exception<'static> {
        Exception {
            remediation: "catalog-0a1b2c3d4e",
            image: IMAGE,
            advisories: BTreeSet::from(["TEST-2", "TEST-1"]),
            justification: "Vulnerable code not in execute path",
            vex_justification: "vulnerable_code_not_in_execute_path",
            expires: Utc.with_ymd_and_hms(2027, 1, 9, 12, 0, 0).unwrap(),
        }
    }

    #[test]
    fn builds_a_cluster_security_exception() {
        let object = object(&exception());
        assert_eq!(object["apiVersion"], "kubescape.io/v1beta1");
        assert_eq!(object["kind"], "ClusterSecurityException");
        assert_eq!(object["metadata"]["name"], "remediator-catalog-0a1b2c3d4e");
        assert_eq!(object["metadata"]["labels"][LABEL_REMEDIATION], "catalog-0a1b2c3d4e");
        assert!(object["metadata"].get("ownerReferences").is_none());
        assert_eq!(object["spec"]["expiresAt"], "2027-01-09T12:00:00Z");
        assert_eq!(object["spec"]["match"]["images"], json!([IMAGE]));
        assert_eq!(object["spec"]["reason"], "Vulnerable code not in execute path");
        let entries = object["spec"]["vulnerabilities"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["vulnerability"]["id"], "TEST-1");
        assert_eq!(entries[0]["status"], "not_affected");
        assert_eq!(entries[0]["justification"], "vulnerable_code_not_in_execute_path");
        assert_eq!(entries[0]["expiredOnFix"], true);
    }

    #[test]
    fn images_match_by_repository() {
        assert_eq!(image_pattern("python"), "docker.io/library/python");
        assert_eq!(image_pattern(IMAGE), IMAGE);
    }

    #[tokio::test]
    async fn an_exception_that_is_gone_counts_as_withdrawn() {
        let status = |code: u16, reason: &str| json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": if code == 200 { "Success" } else { "Failure" }, "reason": reason, "message": "no", "code": code});
        let cases = [
            (StatusCode::OK, status(200, ""), None),
            (StatusCode::NOT_FOUND, status(404, "NotFound"), None),
            (StatusCode::FORBIDDEN, status(403, "Forbidden"), Some("deleting ClusterSecurityException remediator-catalog-0a1b2c3d4e")),
        ];
        for (code, body, expected) in cases {
            let (client, requests) = storage(vec![(PATH, code, body)]).await;
            let failure = Kubescape.withdraw(&client, "catalog-0a1b2c3d4e").await.err().map(|error| error.to_string());
            assert_eq!(failure.as_deref(), expected, "{code}");
            assert_eq!(requests.lock().unwrap().clone(), [PATH]);
        }
        let (client, _) = storage(vec![(PATH, StatusCode::FORBIDDEN, status(403, "Forbidden"))]).await;
        let failure = Kubescape.apply(&client, &exception()).await.unwrap_err();
        assert_eq!(failure.to_string(), "applying ClusterSecurityException remediator-catalog-0a1b2c3d4e");
    }
}
