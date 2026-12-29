use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context as _, Result};
use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, ListParams, Patch, PatchParams};
use kube::core::NamespaceResourceScope;
use kube::{Resource, ResourceExt};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tracing::warn;

use crate::api::{self, Proposal, Reason, Remediation, RemediationStatus, Transition};
use crate::context::Context;

const RETRY: Duration = Duration::from_secs(10);

pub async fn run(ctx: &Context) {
    while let Err(error) = clear(ctx).await {
        warn!(error = %format!("{error:#}"), "the stored objects could not be checked, the controllers wait");
        tokio::time::sleep(RETRY).await;
    }
}

async fn clear(ctx: &Context) -> Result<()> {
    rename(ctx).await?;
    repair(ctx).await?;
    discard::<api::Research>(ctx).await?;
    discard::<api::Analysis>(ctx).await?;
    discard::<api::Patch>(ctx).await?;
    discard::<api::Proposal>(ctx).await?;
    discard::<api::Trial>(ctx).await?;
    discard::<api::Verification>(ctx).await
}

async fn rename(ctx: &Context) -> Result<()> {
    let everything = ListParams::default();
    let proposals = raw::<Proposal>(ctx).list(&everything).await.context("list proposals")?.items;
    let tried: BTreeMap<String, &str> = proposals.iter().filter_map(|proposal| Some((proposal.name_any(), proposal.data["status"]["phase"].as_str()?))).collect();
    let api = raw::<Remediation>(ctx);
    for object in api.list(&everything).await.context("list remediations")?.items {
        let (name, status) = (object.name_any(), &object.data["status"]);
        if status["phase"].is_null() || !status["reason"].is_null() {
            continue;
        }
        let reason = reason(status, tried.get(&name).copied());
        let change = json!({"phase": reason.phase(), "reason": reason, "history": results(&status["history"])});
        api.patch_status(&name, &PatchParams::default(), &Patch::Merge(json!({"status": change}))).await.with_context(|| format!("rename the state of {name}"))?;
    }
    Ok(())
}

fn reason(status: &Value, tried: Option<&str>) -> Reason {
    let message = status["message"].as_str().unwrap_or_default();
    match status["phase"].as_str().unwrap_or_default() {
        "Waiting" if message.contains("No pull request: ") => match tried {
            Some("TrialFailed") => Reason::TrialFailed,
            Some("Inconclusive") => Reason::Inconclusive,
            Some("Repeated") => Reason::Repeated,
            Some("Closed") => Reason::Withdrawn,
            _ => Reason::Blocked,
        },
        "Waiting" if message.ends_with(" is disabled in the policy") => Reason::Disabled,
        "Waiting" if message.starts_with("The options need an analyst") => Reason::NoAnalyst,
        "Waiting" if !status["decision"]["analyst"].is_null() => Reason::Deferred,
        "Waiting" => Reason::NoFix,
        "Failed" if message.starts_with("The revert failed") => Reason::RevertFailed,
        "Failed" if !status["decision"].is_null() => Reason::ProposalFailed,
        "Failed" => Reason::ResearchFailed,
        phase => renamed(phase).unwrap_or_default(),
    }
}

fn renamed(phase: &str) -> Option<Reason> {
    match phase {
        "Pending" => Some(Reason::Starting),
        "Proposing" => Some(Reason::Testing),
        "Proposed" => Some(Reason::Open),
        "Unmanaged" => Some(Reason::NotInRepository),
        other => serde_json::from_value(json!(other)).ok(),
    }
}

fn results(history: &Value) -> Vec<Transition> {
    let mut results: Vec<Transition> = Vec::new();
    for entry in history.as_array().into_iter().flatten() {
        let text = |field: &str| entry[field].as_str().unwrap_or_default().to_string();
        let (at, was, message) = (text("at"), text("phase"), text("message"));
        let reason = renamed(&was);
        let phase = reason.map_or(was, |reason| format!("{:?}", reason.phase()));
        let result = Transition { at, phase, reason: reason.map(|reason| format!("{reason:?}")).unwrap_or_default(), message };
        let repeated = results.last().is_some_and(|last| (&last.phase, &last.reason, &last.message) == (&result.phase, &result.reason, &result.message));
        if !repeated && !reason.is_some_and(Reason::routine) {
            results.push(result);
        }
    }
    results
}

async fn repair(ctx: &Context) -> Result<()> {
    let api = raw::<Remediation>(ctx);
    for mut object in unreadable::<Remediation>(&api).await? {
        let name = object.name_any();
        let lost = lost(&object.data["status"]);
        let mut fields = json!({"nextEvaluation": null});
        for field in &lost {
            fields[field] = Value::Null;
            object.data["status"][field] = Value::Null;
        }
        if lost.is_empty() || !readable::<Remediation>(&object) {
            remove::<Remediation>(&api, &object).await?;
            continue;
        }
        api.patch_status(&name, &PatchParams::default(), &Patch::Merge(json!({"status": fields}))).await.with_context(|| format!("repair remediation {name}"))?;
        warn!(remediation = %name, fields = %lost.join(", "), "this version cannot read what an older one stored in these fields, the target is checked again");
    }
    Ok(())
}

async fn discard<K>(ctx: &Context) -> Result<()>
where
    K: Resource<DynamicType = (), Scope = NamespaceResourceScope> + DeserializeOwned,
{
    let api = raw::<K>(ctx);
    for object in unreadable::<K>(&api).await? {
        remove::<K>(&api, &object).await?;
    }
    Ok(())
}

fn raw<K: Resource<DynamicType = (), Scope = NamespaceResourceScope>>(ctx: &Context) -> Api<DynamicObject> {
    Api::namespaced_with(ctx.client.clone(), &ctx.settings.namespace, &ApiResource::erase::<K>(&()))
}

async fn unreadable<K: Resource<DynamicType = ()> + DeserializeOwned>(api: &Api<DynamicObject>) -> Result<Vec<DynamicObject>> {
    let stored = api.list(&ListParams::default()).await.with_context(|| format!("list {}", K::plural(&())))?.items;
    Ok(stored.into_iter().filter(|object| !readable::<K>(object)).collect())
}

fn readable<K: DeserializeOwned>(object: &DynamicObject) -> bool {
    serde_json::to_value(object).and_then(serde_json::from_value::<K>).is_ok()
}

fn lost(status: &Value) -> Vec<String> {
    let fields = status.as_object().into_iter().flatten();
    fields.filter(|(name, value)| serde_json::from_value::<RemediationStatus>(json!({name.as_str(): value})).is_err()).map(|(name, _)| name.clone()).collect()
}

async fn remove<K: Resource<DynamicType = ()>>(api: &Api<DynamicObject>, object: &DynamicObject) -> Result<()> {
    let (kind, name) = (K::kind(&()), object.name_any());
    if !object.finalizers().is_empty() {
        let released = json!({"metadata": {"finalizers": null}});
        api.patch(&name, &PatchParams::default(), &Patch::Merge(released)).await.with_context(|| format!("release {kind} {name}"))?;
    }
    match api.delete(&name, &DeleteParams::default()).await {
        Err(kube::Error::Api(answer)) if answer.is_not_found() => {}
        deleted => {
            deleted.with_context(|| format!("delete {kind} {name}"))?;
        }
    }
    warn!(kind = %kind, name = %name, "this version cannot read an object an older one stored, it was removed");
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri, header};

    use super::*;
    use crate::api::{Phase, Trial};
    use crate::context::tests::context;

    #[derive(Default)]
    pub struct Cluster {
        pub objects: Mutex<BTreeMap<String, Value>>,
        pub writes: Mutex<Vec<String>>,
    }

    const PREFIX: &str = "/apis/remediation.gucio1200.github.io/v1alpha1/namespaces/remediator";

    fn merge(target: &mut Value, change: &Value) {
        let Some(change) = change.as_object() else {
            *target = change.clone();
            return;
        };
        if !target.is_object() {
            *target = json!({});
        }
        for (name, value) in change {
            match value {
                Value::Null => {
                    target.as_object_mut().unwrap().remove(name);
                }
                value => merge(&mut target[name], value),
            }
        }
    }

    async fn answer(State(cluster): State<Arc<Cluster>>, method: Method, uri: Uri, body: Bytes) -> (StatusCode, [(header::HeaderName, &'static str); 1], String) {
        let mut objects = cluster.objects.lock().unwrap();
        let sent = uri.path().trim_start_matches(PREFIX);
        let path = sent.trim_end_matches("/status").to_string();
        if method != Method::GET {
            cluster.writes.lock().unwrap().push(format!("{method} {sent}"));
        }
        let answer = match method {
            Method::GET => {
                let items: Vec<&Value> = objects.iter().filter(|(name, _)| name.starts_with(&format!("{path}/"))).map(|(_, object)| object).collect();
                json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items})
            }
            Method::PATCH => {
                let object = objects.entry(path).or_default();
                merge(object, &serde_json::from_slice(&body).unwrap());
                object.clone()
            }
            Method::DELETE => objects.remove(&path).unwrap(),
            _ => panic!("{method} is not expected"),
        };
        (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], answer.to_string())
    }

    pub async fn cluster(objects: Vec<Value>) -> (Context, tempfile::TempDir, Arc<Cluster>) {
        let path = |object: &Value| {
            let plural = match object["kind"].as_str().unwrap() {
                "Analysis" => "analyses".to_string(),
                "Research" => "researches".to_string(),
                kind => format!("{}s", kind.to_ascii_lowercase()),
            };
            format!("/{plural}/{}", object["metadata"]["name"].as_str().unwrap())
        };
        let cluster = Arc::new(Cluster { objects: Mutex::new(objects.into_iter().map(|object| (path(&object), object)).collect()), ..Cluster::default() });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(answer).with_state(cluster.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap();
        (ctx, root, cluster)
    }

    pub fn object(kind: &str, name: &str, spec: Value, status: Value) -> Value {
        json!({"apiVersion": "remediation.gucio1200.github.io/v1alpha1", "kind": kind, "metadata": {"name": name, "namespace": "remediator"}, "spec": spec, "status": status})
    }

    fn proposal(name: &str, action: &str) -> Value {
        let mut spec = serde_json::to_value(api::ProposalSpec { remediation: name.into(), ..api::ProposalSpec::default() }).unwrap();
        spec["action"] = json!(action);
        object("Proposal", name, spec, json!({"phase": "DryRun"}))
    }

    fn remediation(name: &str, status: Value) -> Value {
        object("Remediation", name, json!({"target": {"type": "Image", "image": {"name": "ghcr.io/example/shop"}}}), status)
    }

    fn decision(action: &str) -> Value {
        json!({"action": action, "option": "change:shop", "risk": "Low"})
    }

    #[test]
    fn every_field_of_a_status_can_be_read_alone() {
        assert_eq!(serde_json::from_value::<RemediationStatus>(json!({})).unwrap(), RemediationStatus::default());
        let status = json!({"phase": "Waiting", "reason": "DryRun", "decision": decision("Teleport"), "rejected": ["bump:1.2.3"], "seed": "0123"});
        assert_eq!(lost(&status), ["decision"]);
        assert_eq!(lost(&json!({"decision": decision("ImageBump")})), Vec::<String>::new());
        assert_eq!(lost(&Value::Null), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_remediation_loses_only_the_fields_this_version_cannot_read() {
        let history = json!([{"at": "2026-12-11T10:00:00Z", "phase": "DryRun", "message": "Would open: a change"}]);
        let old = json!({"phase": "DryRun", "decision": decision("Teleport"), "rejected": ["bump:1.2.3"], "seed": "0123", "nextEvaluation": "2026-12-12T10:00:00Z", "history": history});
        let kept = remediation("kept", json!({"phase": "Waiting", "reason": "DryRun", "decision": decision("ImageBump"), "nextEvaluation": "2026-12-12T10:00:00Z"}));
        let (ctx, _root, stored) = cluster(vec![remediation("old", old), kept.clone()]).await;
        run(&ctx).await;
        let read = |name: &str| serde_json::from_value::<Remediation>(stored.objects.lock().unwrap()[&format!("/remediations/{name}")].clone()).unwrap();
        let status = read("old").status.unwrap();
        assert_eq!((status.phase, status.reason, status.decision, status.next_evaluation), (Some(Phase::Waiting), Some(Reason::DryRun), None, None));
        assert_eq!((status.rejected, status.seed.as_deref()), (vec!["bump:1.2.3".to_string()], Some("0123")));
        assert_eq!(status.history, [Transition { at: "2026-12-11T10:00:00Z".into(), phase: "Waiting".into(), reason: "DryRun".into(), message: "Would open: a change".into() }]);
        assert_eq!(stored.objects.lock().unwrap()["/remediations/kept"], kept);
    }

    #[tokio::test]
    async fn states_of_older_versions_get_their_new_names_and_keep_everything_else() {
        let waiting = |message: &str| json!({"phase": "Waiting", "message": message});
        let decided = |phase: &str, message: &str| json!({"phase": phase, "message": message, "decision": decision("ImageBump")});
        let deferred = json!({"phase": "Waiting", "message": "A fix is announced", "decision": {"action": "Wait", "option": "wait", "risk": "Low", "analyst": "proxy"}});
        let untried = waiting("No pull request: the trial of a stricter setting failed");
        let cases = [
            (json!({"phase": "Pending"}), None, Phase::Deciding, Reason::Starting),
            (json!({"phase": "Researching"}), None, Phase::Deciding, Reason::Researching),
            (json!({"phase": "Analyzing"}), None, Phase::Deciding, Reason::Analyzing),
            (json!({"phase": "Patching"}), None, Phase::Trying, Reason::Patching),
            (json!({"phase": "Proposing"}), Some("Pending"), Phase::Trying, Reason::Testing),
            (json!({"phase": "Proposed"}), Some("Open"), Phase::PullRequest, Reason::Open),
            (json!({"phase": "Verifying"}), Some("Merged"), Phase::Checking, Reason::Verifying),
            (json!({"phase": "Reverting"}), Some("Open"), Phase::Checking, Reason::Reverting),
            (json!({"phase": "Clean"}), None, Phase::Done, Reason::Clean),
            (json!({"phase": "Verified"}), Some("Merged"), Phase::Done, Reason::Verified),
            (json!({"phase": "Excepted"}), None, Phase::Done, Reason::Excepted),
            (json!({"phase": "DryRun"}), Some("DryRun"), Phase::Waiting, Reason::DryRun),
            (json!({"phase": "Unmanaged"}), None, Phase::Waiting, Reason::NotInRepository),
            (json!({"phase": "Rejected"}), Some("Closed"), Phase::Waiting, Reason::Rejected),
            (json!({"phase": "Unverified"}), Some("Merged"), Phase::Waiting, Reason::Unverified),
            (untried.clone(), Some("TrialFailed"), Phase::Waiting, Reason::TrialFailed),
            (untried.clone(), Some("Inconclusive"), Phase::Waiting, Reason::Inconclusive),
            (untried.clone(), Some("Repeated"), Phase::Waiting, Reason::Repeated),
            (untried.clone(), Some("Closed"), Phase::Waiting, Reason::Withdrawn),
            (untried.clone(), Some("Blocked"), Phase::Waiting, Reason::Blocked),
            (untried, None, Phase::Waiting, Reason::Blocked),
            (waiting("ChartBump is disabled in the policy"), None, Phase::Waiting, Reason::Disabled),
            (waiting("The options need an analyst and none is configured"), None, Phase::Waiting, Reason::NoAnalyst),
            (deferred, None, Phase::Waiting, Reason::Deferred),
            (waiting("No remediation option is available yet"), None, Phase::Waiting, Reason::NoFix),
            (json!({"phase": "Reverted"}), Some("Merged"), Phase::Failed, Reason::Reverted),
            (decided("Failed", "The revert failed: a conflict"), None, Phase::Failed, Reason::RevertFailed),
            (decided("Failed", "The branch could not be written"), None, Phase::Failed, Reason::ProposalFailed),
            (json!({"phase": "Failed", "message": "The registry gave no answer"}), None, Phase::Failed, Reason::ResearchFailed),
        ];
        let mut objects = Vec::new();
        for (index, (status, tried, ..)) in cases.iter().enumerate() {
            let mut status = status.clone();
            merge(&mut status, &json!({"seed": "0123", "rejected": ["bump:1.2.3"], "nextEvaluation": "2026-12-30T10:00:00Z", "pullRequest": 7, "updatedAt": "2026-12-29T10:00:00Z"}));
            objects.push(remediation(&format!("case-{index}"), status));
            if let Some(phase) = tried {
                let mut stored = proposal(&format!("case-{index}"), "ImageBump");
                stored["status"]["phase"] = json!(phase);
                objects.push(stored);
            }
        }
        let (ctx, _root, stored) = cluster(objects.clone()).await;
        run(&ctx).await;
        let after = stored.objects.lock().unwrap().clone();
        for (index, (_, tried, phase, reason)) in cases.into_iter().enumerate() {
            let found = &after[&format!("/remediations/case-{index}")];
            let mut expected = objects.iter().find(|object| object["kind"] == "Remediation" && object["metadata"]["name"] == found["metadata"]["name"]).unwrap().clone();
            merge(&mut expected, &json!({"status": {"phase": phase, "reason": reason, "history": []}}));
            assert_eq!(found, &expected, "{reason:?} after {tried:?}");
            assert_eq!(reason.phase(), phase);
            assert!(readable::<Remediation>(&serde_json::from_value(found.clone()).unwrap()));
        }
        stored.writes.lock().unwrap().clear();
        run(&ctx).await;
        assert_eq!(*stored.writes.lock().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_history_keeps_only_results() {
        let entry = |phase: &str, message: &str| json!({"at": "2026-12-11T10:00:00Z", "phase": phase, "message": message});
        let old = json!([
            entry("Researching", "Collecting evidence"),
            entry("Waiting", "No fix yet"),
            entry("Researching", "Collecting evidence"),
            entry("Analyzing", "Weighing 3 options"),
            entry("Waiting", "No fix yet"),
            entry("Proposing", "Preparing a change"),
            entry("Proposed", "PR #7 is open"),
            entry("Pending", "Option bump:1.2.3 could not be rendered"),
            entry("Failed", "The registry gave no answer"),
        ]);
        let kept = results(&old);
        let kept: Vec<(&str, &str, &str)> = kept.iter().map(|entry| (entry.phase.as_str(), entry.reason.as_str(), entry.message.as_str())).collect();
        assert_eq!(kept, [
            ("Waiting", "", "No fix yet"),
            ("PullRequest", "Open", "PR #7 is open"),
            ("Deciding", "Starting", "Option bump:1.2.3 could not be rendered"),
            ("Failed", "", "The registry gave no answer"),
        ]);
        assert_eq!(results(&Value::Null), Vec::<Transition>::new());
    }

    #[tokio::test]
    async fn other_objects_this_version_cannot_read_are_removed() {
        let mut trial = object("Trial", "old", json!({"remediation": 5}), json!({}));
        trial["metadata"]["finalizers"] = json!(["remediation.gucio1200.github.io/trial-pods"]);
        let broken = object("Remediation", "broken", json!({"target": "shop"}), json!({}));
        let (ctx, _root, stored) = cluster(vec![proposal("old", "Teleport"), proposal("kept", "ImageBump"), trial, broken]).await;
        run(&ctx).await;
        assert_eq!(stored.objects.lock().unwrap().keys().collect::<Vec<_>>(), ["/proposals/kept"]);
        assert!(ctx.api::<Proposal>().list(&ListParams::default()).await.is_ok());
        assert!(ctx.api::<Trial>().list(&ListParams::default()).await.unwrap().items.is_empty());
    }
}
