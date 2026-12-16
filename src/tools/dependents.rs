use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use k8s_openapi::api::authorization::v1::{ResourceAttributes, ResourceRule, SelfSubjectRulesReview, SelfSubjectRulesReviewSpec, SubjectAccessReview, SubjectAccessReviewSpec};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ManagedFieldsEntry;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, ObjectList, PostParams};
use kube::discovery::{Discovery, Scope, verbs};
use kube::{Client, ResourceExt};
use serde_json::Value;
use tracing::warn;

const KEPT: Duration = Duration::from_secs(24 * 3600);
const RETRIED: Duration = Duration::from_secs(600);
const FOLLOWED: usize = 1_000;
const PAGE: u32 = 250;
const PAGES: usize = 4;
const PARALLEL: usize = 8;
const NAMED: usize = 3;
const ANY: &str = "*";
const STATUS: &str = "status";
const WRITES: [&str; 2] = ["patch", "update"];
const CONDITIONS: [&str; 2] = ["Ready", "Available"];
const BUILT_IN: [&str; 24] = [
    "",
    "admissionregistration.k8s.io",
    "apiextensions.k8s.io",
    "apiregistration.k8s.io",
    "apps",
    "authentication.k8s.io",
    "authorization.k8s.io",
    "autoscaling",
    "batch",
    "certificates.k8s.io",
    "coordination.k8s.io",
    "discovery.k8s.io",
    "events.k8s.io",
    "extensions",
    "flowcontrol.apiserver.k8s.io",
    "internal.apiserver.k8s.io",
    "networking.k8s.io",
    "node.k8s.io",
    "policy",
    "rbac.authorization.k8s.io",
    "resource.k8s.io",
    "scheduling.k8s.io",
    "storage.k8s.io",
    "storagemigration.k8s.io",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator {
    namespace: String,
    name: String,
    account: String,
}

impl Operator {
    pub fn of(namespace: &str, name: &str, pod: &Value) -> Option<Operator> {
        let volumes = pod.get("volumes").and_then(Value::as_array).into_iter().flatten();
        let projected = volumes.filter_map(|volume| volume.pointer("/projected/sources")?.as_array()).flatten().any(|source| source.get("serviceAccountToken").is_some());
        let mounted = projected || pod.get("automountServiceAccountToken").and_then(Value::as_bool) != Some(false);
        let account = pod.get("serviceAccountName").and_then(Value::as_str).filter(|account| !account.is_empty()).unwrap_or("default");
        mounted.then(|| Operator { namespace: namespace.into(), name: name.into(), account: account.into() })
    }

    fn review(&self, verb: &str, group: &str, plural: &str, namespace: Option<&str>) -> SubjectAccessReview {
        let attributes = ResourceAttributes {
            verb: Some(verb.into()),
            group: Some(group.into()),
            resource: Some(plural.into()),
            subresource: Some(STATUS.into()),
            namespace: namespace.map(String::from),
            ..ResourceAttributes::default()
        };
        let spec = SubjectAccessReviewSpec {
            user: Some(format!("system:serviceaccount:{}:{}", self.namespace, self.account)),
            groups: Some(vec!["system:serviceaccounts".into(), format!("system:serviceaccounts:{}", self.namespace), "system:authenticated".into()]),
            resource_attributes: Some(attributes),
            ..SubjectAccessReviewSpec::default()
        };
        SubjectAccessReview { spec, ..SubjectAccessReview::default() }
    }

    async fn writes(&self, client: &Client, group: &str, plural: &str, namespace: Option<&str>) -> anyhow::Result<bool> {
        let api = Api::<SubjectAccessReview>::all(client.clone());
        for verb in WRITES {
            let answer = api.create(&PostParams::default(), &self.review(verb, group, plural, namespace)).await.context("reviewing the rights of a service account")?;
            if answer.status.is_some_and(|status| status.allowed) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn watches(&self, client: &Client, kind: &Kind, bounded: bool) -> anyhow::Result<Option<Watched>> {
        let (group, plural) = (kind.resource.group.as_str(), kind.resource.plural.as_str());
        let here = (bounded && kind.namespaced).then_some(self.namespace.as_str());
        if here.is_some() && !self.writes(client, group, plural, here).await? {
            return Ok(None);
        }
        let everywhere = self.writes(client, group, plural, None).await?;
        let namespace = here.filter(|_| !everywhere).map(String::from);
        Ok((everywhere || here.is_some()).then(|| Watched { resource: kind.resource.clone(), namespace, home: self.namespace.clone(), foreign: BTreeSet::new() }))
    }

    async fn neighbours(&self, client: &Client) -> anyhow::Result<Vec<Operator>> {
        let pods = Api::<Pod>::namespaced(client.clone(), &self.namespace).list(&ListParams::default()).await.context("listing the pods next to a workload")?;
        let found = pods.items.iter().filter_map(|pod| Operator::of(&self.namespace, &workload_of(pod)?, &serde_json::to_value(pod.spec.as_ref()?).ok()?));
        let distinct: BTreeMap<String, Operator> = found.filter(|other| other.name != self.name).map(|other| (other.name.clone(), other)).collect();
        Ok(distinct.into_values().collect())
    }

    fn namesake<'a>(&self, writer: &str, neighbours: &'a [Operator]) -> Option<&'a Operator> {
        let own = if signs(writer, &self.name) { self.name.len() } else { 0 };
        let told = |other: &&Operator| signs(writer, &other.name) && !signs(&self.name, &other.name) && other.name.len() > own;
        neighbours.iter().filter(told).max_by_key(|other| other.name.len())
    }
}

fn workload_of(pod: &Pod) -> Option<String> {
    let owner = pod.owner_references().iter().find(|owner| owner.controller == Some(true))?;
    let hash = pod.labels().get("pod-template-hash").map(|hash| format!("-{hash}")).unwrap_or_default();
    Some(owner.name.strip_suffix(&hash).unwrap_or(&owner.name).to_string())
}

fn signs(writer: &str, name: &str) -> bool {
    let plain = |text: &str| text.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
    let name = plain(name);
    !name.is_empty() && plain(writer).contains(&name)
}

#[derive(Debug)]
struct Kind {
    resource: ApiResource,
    namespaced: bool,
}

async fn custom_kinds(client: &Client) -> anyhow::Result<Vec<Kind>> {
    let discovery = Discovery::new(client.clone()).exclude(&BUILT_IN).run_aggregated().await.context("reading the served kinds")?;
    let mut kinds: Vec<Kind> = discovery
        .groups()
        .flat_map(|group| group.resources_by_stability())
        .filter(|(_, capabilities)| capabilities.supports_operation(verbs::LIST) && capabilities.subresources.iter().any(|(part, _)| part.plural == STATUS))
        .map(|(resource, capabilities)| Kind { resource, namespaced: capabilities.scope == Scope::Namespaced })
        .collect();
    kinds.sort_by(|left, right| (&left.resource.group, &left.resource.plural).cmp(&(&right.resource.group, &right.resource.plural)));
    Ok(kinds)
}

async fn own_rules(client: &Client, namespace: &str) -> anyhow::Result<Vec<ResourceRule>> {
    let review = SelfSubjectRulesReview { spec: SelfSubjectRulesReviewSpec { namespace: Some(namespace.into()) }, ..SelfSubjectRulesReview::default() };
    let answer = Api::<SelfSubjectRulesReview>::all(client.clone()).create(&PostParams::default(), &review).await.context("reviewing the own rights")?;
    Ok(answer.status.map(|status| status.resource_rules).unwrap_or_default())
}

fn may_list(rules: &[ResourceRule], resource: &ApiResource) -> bool {
    let holds = |entries: &[String], wanted: &str| entries.iter().any(|entry| entry == ANY || entry == wanted);
    rules.iter().any(|rule| {
        holds(&rule.verbs, verbs::LIST)
            && holds(rule.api_groups.as_deref().unwrap_or_default(), &resource.group)
            && holds(rule.resources.as_deref().unwrap_or_default(), &resource.plural)
            && rule.resource_names.as_ref().is_none_or(Vec::is_empty)
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Dependent {
    pub label: String,
    pub ready: bool,
    pub message: String,
    pub turned: Option<DateTime<Utc>>,
    pub changed: Option<(String, DateTime<Utc>)>,
}

#[derive(Clone, Debug, PartialEq)]
struct Watched {
    resource: ApiResource,
    namespace: Option<String>,
    home: String,
    foreign: BTreeSet<String>,
}

impl Watched {
    async fn page(&self, client: &Client, token: Option<String>) -> kube::Result<ObjectList<DynamicObject>> {
        let api: Api<DynamicObject> = match &self.namespace {
            Some(namespace) => Api::namespaced_with(client.clone(), namespace, &self.resource),
            None => Api::all_with(client.clone(), &self.resource),
        };
        api.list(&ListParams { limit: Some(PAGE), continue_token: token, ..ListParams::default() }).await
    }

    async fn read(&self, client: &Client) -> kube::Result<(Vec<Dependent>, bool)> {
        let mut found = Vec::new();
        let mut token = None;
        for _ in 0..PAGES {
            let page = self.page(client, token).await?;
            let judged = !found.is_empty() || page.items.iter().any(|item| readiness(&item.data).is_some());
            found.extend(page.items.iter().filter_map(|item| self.dependent(item)));
            token = page.metadata.continue_.filter(|token| judged && !token.is_empty());
            if token.is_none() {
                break;
            }
        }
        Ok((found, token.is_some()))
    }

    fn dependent(&self, object: &DynamicObject) -> Option<Dependent> {
        let condition = readiness(&object.data)?;
        let field = |name: &str| condition.get(name).and_then(Value::as_str).unwrap_or_default();
        let ready = match field("status") {
            "True" => true,
            "False" => false,
            _ => return None,
        };
        let writers = status_writers(object.managed_fields());
        if object.metadata.deletion_timestamp.is_some() || self.written_next_door(&writers) {
            return None;
        }
        let place = object.namespace().map(|namespace| format!("{namespace}/")).unwrap_or_default();
        Some(Dependent {
            label: format!("{} {place}{}", self.resource.kind, object.name_any()),
            ready,
            message: format!("{}: {}", field("reason"), field("message")),
            turned: DateTime::parse_from_rfc3339(field("lastTransitionTime")).ok().map(|at| at.with_timezone(&Utc)),
            changed: last_change(object.managed_fields(), &writers).filter(|_| object.namespace().as_ref() != Some(&self.home)),
        })
    }

    fn written_next_door(&self, writers: &BTreeSet<&str>) -> bool {
        !writers.is_empty() && writers.iter().all(|writer| self.foreign.contains(*writer))
    }

    fn unread(&self, error: &kube::Error) -> String {
        let cause = match error {
            kube::Error::Api(status) => status.message.clone(),
            error => error.to_string(),
        };
        warn!(kind = %self.resource.plural, group = %self.resource.group, error = %cause, "the custom resources could not be listed");
        format!("{}.{} could not be listed: {cause}", self.resource.plural, self.resource.group)
    }
}

fn readiness(object: &Value) -> Option<&Value> {
    let conditions = object.pointer("/status/conditions")?.as_array()?;
    CONDITIONS.iter().find_map(|name| conditions.iter().find(|condition| condition.get("type").and_then(Value::as_str) == Some(name)))
}

fn status_writers(fields: &[ManagedFieldsEntry]) -> BTreeSet<&str> {
    fields.iter().filter(|entry| entry.subresource.as_deref() == Some(STATUS)).filter_map(|entry| entry.manager.as_deref()).collect()
}

fn last_change(fields: &[ManagedFieldsEntry], writers: &BTreeSet<&str>) -> Option<(String, DateTime<Utc>)> {
    let changes = fields.iter().filter(|entry| entry.subresource.as_deref().unwrap_or_default().is_empty()).filter_map(|entry| {
        let manager = entry.manager.as_deref().filter(|manager| !writers.contains(manager))?;
        Some((manager.to_string(), DateTime::from_timestamp(entry.time.as_ref()?.0.as_second(), 0)?))
    });
    changes.max_by_key(|(_, at)| *at)
}

#[derive(Debug, Default)]
pub struct Look {
    pub states: Vec<Dependent>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
struct Selection {
    watched: Vec<Watched>,
    hidden: BTreeMap<String, BTreeSet<String>>,
    unbounded: BTreeSet<String>,
    unread: Vec<String>,
}

impl Selection {
    async fn of(client: &Client, operators: &[Operator], ready: Option<&[String]>) -> anyhow::Result<Selection> {
        let mut selection = Selection::default();
        let kinds = if operators.is_empty() { Vec::new() } else { custom_kinds(client).await? };
        for operator in operators {
            selection.add(client, operator, &kinds, ready).await?;
        }
        Ok(selection)
    }

    async fn add(&mut self, client: &Client, operator: &Operator, kinds: &[Kind], ready: Option<&[String]>) -> anyhow::Result<()> {
        if operator.writes(client, ANY, ANY, None).await? {
            self.unbounded.insert(format!("{}/{}", operator.namespace, operator.name));
            return Ok(());
        }
        let bounded = !operator.writes(client, ANY, ANY, Some(&operator.namespace)).await?;
        let rules = own_rules(client, &operator.namespace).await?;
        let followed = |kind: &Kind| ready.is_none_or(|labels| labels.iter().any(|label| label.split(' ').next() == Some(kind.resource.kind.as_str())));
        let asked = kinds.iter().filter(|kind| if may_list(&rules, &kind.resource) { followed(kind) } else { ready.is_some() });
        let reviews: Vec<_> = asked.map(|kind| operator.watches(client, kind, bounded)).collect();
        let owned: Vec<Option<Watched>> = stream::iter(reviews).buffered(PARALLEL).try_collect().await?;
        let (listed, hidden): (Vec<Watched>, Vec<Watched>) = owned.into_iter().flatten().partition(|watched| may_list(&rules, &watched.resource));
        hidden.iter().for_each(|watched| self.hide(&watched.resource));
        let neighbours = if listed.is_empty() { Vec::new() } else { operator.neighbours(client).await? };
        for watched in listed {
            self.attribute(client, operator, &neighbours, watched).await?;
        }
        Ok(())
    }

    async fn attribute(&mut self, client: &Client, operator: &Operator, neighbours: &[Operator], mut watched: Watched) -> anyhow::Result<()> {
        let page = match watched.page(client, None).await {
            Ok(page) => page,
            Err(kube::Error::Api(status)) if status.is_forbidden() => {
                self.hide(&watched.resource);
                return Ok(());
            }
            Err(error) => {
                self.unread.push(watched.unread(&error));
                return Ok(());
            }
        };
        let writers: BTreeSet<&str> = page.items.iter().filter(|item| readiness(&item.data).is_some()).flat_map(|item| status_writers(item.managed_fields())).collect();
        for writer in &writers {
            if let Some(other) = operator.namesake(writer, neighbours)
                && other.writes(client, &watched.resource.group, &watched.resource.plural, watched.namespace.as_deref()).await?
            {
                watched.foreign.insert(writer.to_string());
            }
        }
        if !watched.written_next_door(&writers) {
            self.watched.push(watched);
        }
        Ok(())
    }

    fn hide(&mut self, resource: &ApiResource) {
        self.hidden.entry(resource.group.clone()).or_default().insert(resource.plural.clone());
    }

    async fn look(&self, client: &Client) -> Look {
        let reads: Vec<_> = self.watched.iter().map(|watched| watched.read(client)).collect();
        let read: Vec<kube::Result<(Vec<Dependent>, bool)>> = stream::iter(reads).buffered(PARALLEL).collect().await;
        let mut unread = self.unread.clone();
        let mut cut = false;
        let mut ranked: Vec<(usize, Dependent)> = Vec::new();
        for (watched, answer) in self.watched.iter().zip(read) {
            match answer {
                Ok((items, more)) => {
                    cut |= more;
                    ranked.extend(items.into_iter().enumerate());
                }
                Err(error) => unread.push(watched.unread(&error)),
            }
        }
        let mut known = BTreeSet::new();
        ranked.retain(|(_, item)| known.insert(item.label.clone()));
        ranked.sort_by_key(|(rank, _)| *rank);
        cut |= ranked.len() > FOLLOWED;
        let cut = cut.then(|| format!("only the first {FOLLOWED} custom resources are followed"));
        Look { states: ranked.into_iter().take(FOLLOWED).map(|(_, item)| item).collect(), notes: self.notes().into_iter().chain(unread).chain(cut).collect() }
    }

    fn notes(&self) -> Vec<String> {
        let plurals = |plurals: &BTreeSet<String>| if plurals.len() > NAMED { format!("{} kinds", plurals.len()) } else { plurals.iter().cloned().collect::<Vec<_>>().join(", ") };
        let hidden = self.hidden.iter().map(|(group, found)| format!("{} of {group}", plurals(found))).collect::<Vec<_>>().join("; ");
        let hidden = (!hidden.is_empty()).then(|| format!("not checked, because they may not be listed: {hidden}"));
        hidden.into_iter().chain(self.unbounded.iter().map(|name| format!("{name} may write every custom resource, so none is known to be its own"))).collect()
    }
}

#[derive(Debug, Default)]
pub struct Selections(Mutex<HashMap<String, (Instant, Arc<Selection>)>>);

impl Selections {
    pub async fn look(&self, client: &Client, key: &str, operators: &[Operator], ready: Option<&[String]>) -> Look {
        match self.select(client, key, operators, ready).await {
            Ok(selection) => selection.look(client).await,
            Err(error) => {
                let error = format!("{error:#}");
                warn!(%error, "the custom resources could not be checked");
                Look { notes: vec![format!("they could not be checked: {error}")], ..Look::default() }
            }
        }
    }

    async fn select(&self, client: &Client, key: &str, operators: &[Operator], ready: Option<&[String]>) -> anyhow::Result<Arc<Selection>> {
        let accounts = operators.iter().map(|operator| format!("{}/{}/{}", operator.namespace, operator.name, operator.account)).collect::<Vec<_>>().join(",");
        let key = format!("{key} {} {accounts}", ready.is_some());
        let known = self.0.lock().unwrap_or_else(PoisonError::into_inner).get(&key).filter(|(until, _)| Instant::now() < *until).map(|(_, selection)| selection.clone());
        if let Some(known) = known {
            return Ok(known);
        }
        let selection = Arc::new(Selection::of(client, operators, ready).await?);
        let until = Instant::now() + if selection.unread.is_empty() { KEPT } else { RETRIED };
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.retain(|_, (until, _)| Instant::now() < *until);
        kept.insert(key, (until, selection.clone()));
        Ok(selection)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{StatusCode, Uri, header};
    use serde_json::json;

    use super::*;

    const SHOP: &str = "shop.example.io";
    const DATA: &str = "data.example.io";
    const SELF: &str = "self";

    #[derive(Default)]
    pub(crate) struct State {
        groups: BTreeMap<String, Vec<Value>>,
        rights: Vec<(String, Option<String>, ResourceRule)>,
        pub(crate) objects: BTreeMap<String, Vec<Value>>,
        pub(crate) fixed: BTreeMap<String, Value>,
        requests: Vec<String>,
    }

    #[derive(Clone, Default)]
    pub(crate) struct Cluster(Arc<Mutex<State>>);

    pub(crate) fn account(namespace: &str, name: &str) -> String {
        format!("system:serviceaccount:{namespace}:{name}")
    }

    pub(crate) fn object(namespace: &str, name: &str, ready: &str) -> Value {
        let condition = json!({"type": "Ready", "status": ready, "reason": "Checked", "message": "the last check"});
        json!({"metadata": {"name": name, "namespace": namespace}, "status": {"conditions": [condition]}})
    }

    fn covers(rule: &ResourceRule, verb: &str, group: &str, resource: &str) -> bool {
        let holds = |entries: &[String], wanted: &[&str]| entries.iter().any(|entry| wanted.contains(&entry.as_str()));
        let any = resource.split_once('/').map_or(ANY.to_string(), |(_, part)| format!("*/{part}"));
        holds(&rule.verbs, &[ANY, verb]) && holds(rule.api_groups.as_deref().unwrap(), &[ANY, group]) && holds(rule.resources.as_deref().unwrap(), &[ANY, &any, resource])
    }

    impl State {
        fn allowed(&self, user: &str, namespace: Option<&str>, verb: &str, group: &str, resource: &str) -> bool {
            self.rights.iter().any(|(holder, place, rule)| holder == user && (place.is_none() || place.as_deref() == namespace) && covers(rule, verb, group, resource))
        }

        fn review(&mut self, body: &Value) -> Value {
            let asked = |name: &str| body.pointer(&format!("/spec/resourceAttributes/{name}")).and_then(Value::as_str);
            let (verb, group, plural) = (asked("verb").unwrap(), asked("group").unwrap(), asked("resource").unwrap());
            let resource = format!("{plural}/{}", asked("subresource").unwrap());
            self.requests.push(format!("review {verb} {group} {resource} {}", asked("namespace").unwrap_or("everywhere")));
            let allowed = self.allowed(body["spec"]["user"].as_str().unwrap(), asked("namespace"), verb, group, &resource);
            json!({"metadata": {}, "spec": body["spec"], "status": {"allowed": allowed}})
        }

        fn rules(&mut self, body: &Value) -> Value {
            let namespace = body["spec"]["namespace"].as_str().unwrap();
            self.requests.push(format!("rules {namespace}"));
            let held = self.rights.iter().filter(|(holder, place, _)| holder == SELF && place.as_deref().is_none_or(|place| place == namespace)).map(|(_, _, rule)| rule);
            json!({"metadata": {}, "spec": {}, "status": {"incomplete": false, "nonResourceRules": [], "resourceRules": held.collect::<Vec<_>>()}})
        }

        fn list(&mut self, path: &str, query: &str) -> Option<(StatusCode, Value)> {
            let parts: Vec<&str> = path.trim_start_matches("/apis/").split('/').collect();
            let (group, namespace, plural) = match parts.as_slice() {
                [group, _, plural] => (*group, None, *plural),
                [group, _, "namespaces", namespace, plural] => (*group, Some(*namespace), *plural),
                _ => return None,
            };
            let items = self.objects.get(plural)?.clone();
            self.requests.push(format!("list {plural} {} {}", namespace.unwrap_or("everywhere"), query.trim_start_matches('&')));
            if !self.allowed(SELF, namespace, "list", group, plural) {
                return Some((StatusCode::FORBIDDEN, json!({"kind": "Status", "status": "Failure", "reason": "Forbidden", "message": "no right", "code": 403})));
            }
            let asked = |name: &str| query.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('=')?.parse::<usize>().ok());
            let (from, limit) = (asked("continue").unwrap_or_default(), asked("limit").unwrap());
            let here: Vec<Value> = items.into_iter().filter(|item| namespace.is_none_or(|namespace| item["metadata"]["namespace"] == namespace)).collect();
            let token = if here.len() > from + limit { (from + limit).to_string() } else { String::new() };
            let page: Vec<Value> = here.into_iter().skip(from).take(limit).collect();
            Some((StatusCode::OK, json!({"kind": "List", "apiVersion": "v1", "metadata": {"continue": token}, "items": page})))
        }

        fn answer(&mut self, uri: &Uri, body: &[u8]) -> (StatusCode, Value) {
            let body = || serde_json::from_slice::<Value>(body).unwrap();
            let groups = |groups: &BTreeMap<String, Vec<Value>>| groups.iter().map(|(name, resources)| json!({"metadata": {"name": name}, "versions": [{"version": "v1", "freshness": "Current", "resources": resources}]})).collect::<Vec<_>>();
            if let Some(found) = self.fixed.get(uri.path()) {
                return (StatusCode::OK, found.clone());
            }
            match uri.path() {
                "/apis" => {
                    self.requests.push("discovery".into());
                    (StatusCode::OK, json!({"kind": "APIGroupDiscoveryList", "apiVersion": "apidiscovery.k8s.io/v2", "metadata": {}, "items": groups(&self.groups)}))
                }
                "/apis/authorization.k8s.io/v1/subjectaccessreviews" => (StatusCode::CREATED, self.review(&body())),
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" => (StatusCode::CREATED, self.rules(&body())),
                path if path.ends_with("/pods") => (StatusCode::OK, json!({"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": []})),
                path => {
                    let missing = (StatusCode::NOT_FOUND, json!({"kind": "Status", "status": "Failure", "reason": "NotFound", "message": "not served", "code": 404}));
                    self.list(path, uri.query().unwrap_or_default()).unwrap_or(missing)
                }
            }
        }
    }

    impl Cluster {
        pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.0.lock().unwrap()
        }

        pub(crate) fn kind(&self, group: &str, kind: &str, scope: &str, subresource: &str) {
            let answers = json!({"group": group, "version": "v1", "kind": kind});
            let parts = [json!({"subresource": subresource, "responseKind": answers, "verbs": ["get", "patch", "update"]})];
            let resource = json!({"resource": plural(kind), "responseKind": answers, "scope": scope, "singularResource": kind, "verbs": ["get", "list", "patch", "update"], "subresources": parts});
            self.state().groups.entry(group.into()).or_default().push(resource);
            self.state().objects.entry(plural(kind)).or_default();
        }

        pub(crate) fn grant(&self, holder: &str, namespace: Option<&str>, group: &str, resource: &str, verb: &str) {
            let rule = ResourceRule { api_groups: Some(vec![group.into()]), resources: Some(vec![resource.into()]), verbs: vec![verb.into()], resource_names: None };
            self.state().rights.push((holder.into(), namespace.map(String::from), rule));
        }

        pub(crate) fn readable(&self, group: &str) {
            self.grant(SELF, None, group, ANY, "list");
        }

        pub(crate) fn put(&self, kind: &str, objects: Vec<Value>) {
            self.state().objects.insert(plural(kind), objects);
        }

        pub(crate) fn asked(&self, prefix: &str) -> Vec<String> {
            let mut state = self.state();
            let (found, rest) = std::mem::take(&mut state.requests).into_iter().partition(|request| request.starts_with(prefix));
            state.requests = rest;
            found
        }

        pub(crate) async fn client(&self) -> Client {
            let cluster = self.clone();
            let app = Router::new().fallback(move |uri: Uri, body: Bytes| {
                let (status, answer) = cluster.state().answer(&uri, &body);
                let body = answer.as_str().filter(|_| uri.path().ends_with("/log")).map_or_else(|| answer.to_string(), String::from);
                async move { (status, [(header::CONTENT_TYPE, "application/json")], body) }
            });
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap()
        }
    }

    fn plural(kind: &str) -> String {
        format!("{}s", kind.to_ascii_lowercase())
    }

    fn operator() -> Operator {
        Operator::of("shop", "operator", &json!({"serviceAccountName": "operator"})).unwrap()
    }

    async fn looked(cluster: &Cluster, ready: Option<&[String]>) -> Look {
        Selections::default().look(&cluster.client().await, "change", &[operator()], ready).await
    }

    fn labels(look: &Look) -> Vec<&str> {
        let mut labels: Vec<&str> = look.states.iter().map(|item| item.label.as_str()).collect();
        labels.sort_unstable();
        labels
    }

    fn written(mut object: Value, managers: &[(&str, &str, &str)]) -> Value {
        object["metadata"]["managedFields"] = managers.iter().map(|(manager, subresource, time)| json!({"manager": manager, "operation": "Update", "subresource": subresource, "time": time})).collect();
        object
    }

    #[tokio::test]
    async fn a_workload_looks_after_the_kinds_whose_status_its_account_may_write() {
        let cluster = Cluster::default();
        let account = account("shop", "operator");
        for (kind, scope, part) in [("Worker", "Namespaced", "status"), ("Queue", "Namespaced", "status"), ("Table", "Namespaced", "status"), ("Report", "Namespaced", "scale"), ("Store", "Cluster", "status")] {
            cluster.kind(SHOP, kind, scope, part);
            cluster.put(kind, vec![object("shop", "api", "True"), object("web", "web", "False")]);
        }
        cluster.put("Store", vec![json!({"metadata": {"name": "main"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}})]);
        cluster.kind("apps", "Deployment", "Namespaced", "status");
        cluster.readable(ANY);
        cluster.grant(&account, None, SHOP, "workers/status", "patch");
        cluster.grant(&account, Some("shop"), SHOP, "queues/status", "update");
        cluster.grant(&account, None, SHOP, "tables", ANY);
        cluster.grant(&account, None, SHOP, "reports/scale", ANY);
        cluster.grant(&account, None, SHOP, "stores/status", ANY);
        cluster.grant(&account, None, "apps", ANY, ANY);

        let look = looked(&cluster, None).await;
        assert_eq!(labels(&look), ["Queue shop/api", "Store main", "Worker shop/api", "Worker web/web"]);
        let broken: Vec<&Dependent> = look.states.iter().filter(|item| !item.ready).collect();
        assert_eq!((broken.len(), broken[0].label.as_str(), broken[0].message.as_str()), (1, "Worker web/web", "Checked: the last check"));
        assert!(look.notes.is_empty(), "{:?}", look.notes);
        let lists = cluster.asked("list");
        assert!(lists.iter().all(|list| !list.contains("deployments") && !list.contains("tables") && !list.contains("reports")), "{lists:?}");
        assert!(lists.contains(&"list queues shop limit=250".to_string()) && lists.contains(&"list workers everywhere limit=250".to_string()), "{lists:?}");
        assert!(cluster.asked("review").iter().all(|review| !review.contains("reports") && !review.contains(" apps ")));
    }

    #[tokio::test]
    async fn rights_on_everything_do_not_tell_what_a_workload_looks_after() {
        let cluster = Cluster::default();
        let account = account("shop", "operator");
        for kind in ["Worker", "Queue"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True"), object("web", "web", "True")]);
        }
        cluster.readable(SHOP);
        cluster.grant(&account, Some("shop"), ANY, ANY, ANY);
        assert!(looked(&cluster, None).await.states.is_empty());
        cluster.grant(&account, None, SHOP, "workers/status", "update");
        assert_eq!(labels(&looked(&cluster, None).await), ["Worker shop/api", "Worker web/web"]);

        cluster.asked("");
        cluster.grant(&account, None, ANY, "*/status", "update");
        let look = looked(&cluster, None).await;
        assert!(look.states.is_empty());
        assert_eq!(look.notes, ["shop/operator may write every custom resource, so none is known to be its own"]);
        assert!(cluster.asked("list").is_empty());
    }

    #[test]
    fn a_workload_acts_with_the_account_whose_token_it_mounts() {
        let token = json!([{"name": "data", "emptyDir": {}}, {"name": "access", "projected": {"sources": [{"configMap": {"name": "ca"}}, {"serviceAccountToken": {"path": "token"}}]}}]);
        let cases = [
            (json!({}), Some("default")),
            (json!({"serviceAccountName": "operator"}), Some("operator")),
            (json!({"serviceAccountName": "operator", "automountServiceAccountToken": true}), Some("operator")),
            (json!({"serviceAccountName": "operator", "automountServiceAccountToken": false}), None),
            (json!({"serviceAccountName": "operator", "automountServiceAccountToken": false, "volumes": token}), Some("operator")),
        ];
        for (pod, account) in cases {
            assert_eq!(Operator::of("shop", "operator", &pod).map(|operator| operator.account).as_deref(), account, "{pod}");
        }
    }

    #[tokio::test]
    async fn kinds_that_may_not_be_listed_are_named_once_the_change_is_live() {
        let cluster = Cluster::default();
        let account = account("shop", "operator");
        for kind in ["Worker", "Queue", "Table"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        for kind in ["Account", "Address", "Invoice", "Order"] {
            cluster.kind(DATA, kind, "Namespaced", "status");
        }
        cluster.grant(SELF, None, SHOP, "workers", "list");
        cluster.grant(SELF, None, SHOP, "tables", "get");
        for group in [SHOP, DATA] {
            cluster.grant(&account, None, group, "*/status", "patch");
        }
        let before = looked(&cluster, None).await;
        assert_eq!((labels(&before), before.notes.len()), (vec!["Worker shop/api"], 0));
        assert!(cluster.asked("review").iter().all(|review| review.contains("workers/status") || review.contains(" * ")));

        let after = looked(&cluster, Some(&["Worker shop/api".into()])).await;
        assert_eq!(labels(&after), ["Worker shop/api"]);
        assert_eq!(after.notes, [format!("not checked, because they may not be listed: 4 kinds of {DATA}; queues, tables of {SHOP}")]);
        assert!(cluster.asked("list").iter().all(|list| list.starts_with("list workers ")));
    }

    #[tokio::test]
    async fn a_right_to_list_that_ends_at_a_namespace_hides_the_kind_instead_of_failing_the_look() {
        let cluster = Cluster::default();
        for kind in ["Worker", "Queue"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        cluster.grant(SELF, Some("shop"), SHOP, "workers", "list");
        cluster.grant(SELF, None, SHOP, "queues", "list");
        cluster.grant(&account("shop", "operator"), None, SHOP, ANY, "update");
        let look = looked(&cluster, Some(&["Worker shop/api".into(), "Queue shop/api".into()])).await;
        assert_eq!((labels(&look), look.notes.clone()), (vec!["Queue shop/api"], vec![format!("not checked, because they may not be listed: workers of {SHOP}")]));
    }

    #[tokio::test]
    async fn the_rights_are_reviewed_once_before_and_once_after_the_change() {
        let cluster = Cluster::default();
        for kind in ["Worker", "Queue"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, "workers/status", "patch");
        let (client, selections) = (cluster.client().await, Selections::default());
        let ready = ["Worker shop/api".to_string()];
        let mut reviews = Vec::new();
        for (key, ready) in [("first", None), ("first", None), ("first", Some(ready.as_slice())), ("first", Some(ready.as_slice())), ("second", None)] {
            assert_eq!(labels(&selections.look(&client, key, &[operator()], ready).await), ["Worker shop/api"]);
            reviews.push((cluster.asked("discovery").len(), cluster.asked("rules").len(), cluster.asked("review").len()));
        }
        assert_eq!(reviews, [(1, 1, 8), (0, 0, 0), (1, 1, 6), (0, 0, 0), (1, 1, 8)]);
        assert!(selections.look(&client, "third", &[], None).await.states.is_empty());
        assert!(cluster.asked("").iter().all(|request| request.starts_with("list ")));
    }

    #[tokio::test]
    async fn rights_that_cannot_be_reviewed_are_asked_for_again() {
        let cluster = Cluster::default();
        let (client, selections) = (cluster.client().await, Selections::default());
        cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
        let look = selections.look(&client, "change", &[operator()], None).await;
        assert!(look.states.is_empty() && look.notes.len() == 1 && look.notes[0].starts_with("they could not be checked: reading the served kinds: "), "{:?}", look.notes);
        cluster.state().fixed.clear();
        assert!(selections.look(&client, "change", &[operator()], None).await.notes.is_empty());
    }

    #[tokio::test]
    async fn a_kind_that_cannot_be_read_does_not_hide_the_others() {
        let cluster = Cluster::default();
        for kind in ["Worker", "Queue"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, ANY, "update");
        cluster.state().fixed.insert(format!("/apis/{SHOP}/v1/queues"), json!("unreadable"));
        let look = looked(&cluster, None).await;
        assert_eq!(labels(&look), ["Worker shop/api"]);
        assert!(look.notes.len() == 1 && look.notes[0].starts_with(&format!("queues.{SHOP} could not be listed: ")), "{:?}", look.notes);
    }

    #[test]
    fn an_object_is_judged_by_its_ready_or_else_its_available_condition() {
        let watched = |kind: &str| Watched { resource: ApiResource { group: SHOP.into(), version: "v1".into(), api_version: format!("{SHOP}/v1"), kind: kind.into(), plural: plural(kind) }, namespace: None, home: "shop".into(), foreign: BTreeSet::new() };
        let state = |conditions: Value| {
            let object = serde_json::from_value(json!({"metadata": {"name": "api", "namespace": "web"}, "status": {"conditions": conditions}})).unwrap();
            watched("Worker").dependent(&object).map(|item| item.ready)
        };
        let condition = |name: &str, status: &str| json!({"type": name, "status": status});
        let cases = [
            (json!([condition("Ready", "True")]), Some(true)),
            (json!([condition("Available", "True"), condition("Ready", "False")]), Some(false)),
            (json!([condition("Available", "False"), condition("Ready", "Unknown")]), None),
            (json!([condition("Progressing", "True"), condition("Available", "False")]), Some(false)),
            (json!([condition("Available", "Degraded")]), None),
            (json!([condition("Healthy", "False"), condition("Degraded", "True")]), None),
            (json!([]), None),
            (json!("Ready"), None),
            (Value::Null, None),
        ];
        for (conditions, ready) in cases {
            assert_eq!(state(conditions.clone()), ready, "{conditions}");
        }
        let placed = |metadata: Value| watched("Store").dependent(&serde_json::from_value(json!({"metadata": metadata, "status": {"conditions": [condition("Ready", "False")]}})).unwrap()).map(|item| item.label);
        assert_eq!(placed(json!({"name": "main"})).as_deref(), Some("Store main"));
        assert_eq!(placed(json!({"name": "main", "deletionTimestamp": "2026-12-13T22:50:00Z"})), None);
    }

    #[tokio::test]
    async fn lists_come_in_pages_and_end_where_no_object_tells_its_state() {
        let cluster = Cluster::default();
        let many = |count: usize, ready: &str| (0..count).map(|index| object("shop", &format!("worker-{index:04}"), ready)).collect::<Vec<Value>>();
        for (kind, objects) in [("Queue", many(3, "True")), ("Table", vec![json!({"metadata": {"name": "api", "namespace": "shop"}, "status": {"phase": "Ready"}}); 600]), ("Worker", many(600, "True"))] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, objects);
        }
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, ANY, "patch");
        let (client, selections) = (cluster.client().await, Selections::default());
        let look = selections.look(&client, "change", &[operator()], None).await;
        assert_eq!((look.states.len(), look.notes.len()), (603, 0));
        cluster.asked("");
        selections.look(&client, "change", &[operator()], None).await;
        let mut lists = cluster.asked("list");
        lists.sort_unstable();
        assert_eq!(lists, ["list queues everywhere limit=250", "list tables everywhere limit=250", "list workers everywhere limit=250", "list workers everywhere limit=250&continue=250", "list workers everywhere limit=250&continue=500"]);

        cluster.put("Worker", many(1_200, "True"));
        let look = selections.look(&client, "change", &[operator()], None).await;
        assert_eq!((look.states.len(), look.notes), (FOLLOWED, vec!["only the first 1000 custom resources are followed".to_string()]));
        assert_eq!(look.states.iter().filter(|item| item.label.starts_with("Queue ")).count(), 3);
    }

    #[tokio::test]
    async fn objects_another_workload_writes_belong_to_that_workload() {
        let pod = |name: &str, hash: Option<&str>, owner: &str| {
            let labels = hash.map(|hash| json!({"pod-template-hash": hash})).unwrap_or_default();
            json!({"metadata": {"name": format!("{name}-1"), "namespace": "shop", "labels": labels, "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": owner, "uid": owner, "controller": true}]}, "spec": {"serviceAccountName": name, "containers": []}})
        };
        let cluster = Cluster::default();
        cluster.kind(SHOP, "Worker", "Namespaced", "status");
        cluster.readable(SHOP);
        let pods = [
            pod("shop-operator", Some("6d9f7c9b8"), "shop-operator-6d9f7c9b8"),
            pod("worker-controller", Some("7c4b5d6f9"), "worker-controller-7c4b5d6f9"),
            pod("shop-operator-webhook", Some("54b9c"), "shop-operator-webhook-54b9c"),
            pod("shop", None, "shop"),
            pod("api", None, "api"),
        ];
        cluster.state().fixed.insert("/api/v1/namespaces/shop/pods".into(), json!({"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": pods}));
        for name in ["shop-operator", "worker-controller", "shop-operator-webhook", "shop"] {
            cluster.grant(&account("shop", name), None, SHOP, "workers/status", "patch");
        }
        let operator = Operator { name: "shop-operator".into(), account: "shop-operator".into(), ..operator() };
        let looked = async |cluster: &Cluster| Selections::default().look(&cluster.client().await, "change", std::slice::from_ref(&operator), None).await;
        let owned = async |writers: &[&str]| {
            let fields: Vec<(&str, &str, &str)> = writers.iter().map(|writer| (*writer, "status", "2026-12-13T22:50:00Z")).chain([("worker-controller", "", "2026-12-13T22:50:00Z")]).collect();
            cluster.put("Worker", vec![written(object("web", "web", "True"), &fields)]);
            !looked(&cluster).await.states.is_empty()
        };
        for writer in ["shop-operator", "the-shop-operator", "manager", "api", "shop-operator-api", "shop", "shop-manager"] {
            assert!(owned(&[writer]).await, "{writer}");
        }
        for writer in ["worker-controller", "shop-worker-controller", "WorkerController", "shop-operator-webhook"] {
            assert!(!owned(&[writer]).await, "{writer}");
        }
        assert!(owned(&[]).await && owned(&["worker-controller", "shop-operator"]).await);
        cluster.put("Worker", vec![written(object("web", "web", "True"), &[("worker-controller", "status", "2026-12-13T22:50:00Z")]), written(object("web", "api", "True"), &[("shop-operator", "status", "2026-12-13T22:50:00Z")])]);
        assert_eq!(labels(&looked(&cluster).await), ["Worker web/api"]);
    }

    #[tokio::test]
    async fn a_change_somebody_else_made_to_an_object_is_told() {
        let cluster = Cluster::default();
        cluster.kind(SHOP, "Worker", "Namespaced", "status");
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, "workers/status", "patch");
        let fields = [("operator", "status", "2026-12-13T22:59:00Z"), ("operator", "", "2026-12-13T22:58:00Z"), ("delivery", "", "2026-12-13T22:53:00Z"), ("person", "", "2026-12-13T22:40:00Z"), ("scaler", "scale", "2026-12-13T22:57:00Z")];
        cluster.put("Worker", vec![written(object("web", "web", "False"), &fields), written(object("shop", "api", "False"), &fields), object("web", "api", "False")]);
        let look = looked(&cluster, None).await;
        let changed: BTreeMap<&str, Option<&str>> = look.states.iter().map(|item| (item.label.as_str(), item.changed.as_ref().map(|(manager, _)| manager.as_str()))).collect();
        assert_eq!(changed, BTreeMap::from([("Worker shop/api", None), ("Worker web/api", None), ("Worker web/web", Some("delivery"))]));
    }
}
