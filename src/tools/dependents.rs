use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::Context as _;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use futures::{StreamExt, TryStreamExt, stream};
use k8s_openapi::api::authorization::v1::{ResourceAttributes, ResourceRule, SelfSubjectRulesReview, SelfSubjectRulesReviewSpec, SubjectAccessReview, SubjectAccessReviewSpec};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ManagedFieldsEntry;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, ObjectList, PostParams};
use kube::discovery::{Discovery, Scope, verbs};
use kube::{Client, ResourceExt};
use serde_json::Value;
use tracing::warn;

use crate::api::{CustomKind, Survey};

const KEPT: TimeDelta = TimeDelta::hours(24);
const RETRIED: TimeDelta = TimeDelta::minutes(10);
const FOLLOWED: usize = 1_000;
const PAGE: u32 = 250;
const PAGES: usize = 4;
const PARALLEL: usize = 8;
const NAMED: usize = 3;
const ANY: &str = "*";
const STATUS: &str = "status";
const CONDITION_LIST: &str = "conditions";
const SAME_WRITE: TimeDelta = TimeDelta::minutes(1);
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

impl fmt::Display for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{} as {}", self.namespace, self.name, self.account)
    }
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

    async fn watches(&self, client: &Client, served: &Served, bounded: bool) -> anyhow::Result<Option<CustomKind>> {
        let (group, plural) = (served.resource.group.as_str(), served.resource.plural.as_str());
        let here = (bounded && served.namespaced).then_some(self.namespace.as_str());
        if here.is_some() && !self.writes(client, group, plural, here).await? {
            return Ok(None);
        }
        let everywhere = self.writes(client, group, plural, None).await?;
        let namespace = here.filter(|_| !everywhere).map(String::from);
        let kind = CustomKind { group: group.into(), plural: plural.into(), kind: served.resource.kind.clone(), home: self.namespace.clone(), namespace, foreign: Vec::new() };
        Ok((everywhere || here.is_some()).then_some(kind))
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
struct Served {
    resource: ApiResource,
    namespaced: bool,
}

async fn custom_kinds(client: &Client) -> anyhow::Result<Vec<Served>> {
    let discovery = Discovery::new(client.clone()).exclude(&BUILT_IN).run_aggregated().await.context("reading the served kinds")?;
    let mut kinds: Vec<Served> = discovery
        .groups()
        .flat_map(|group| group.resources_by_stability())
        .filter(|(_, capabilities)| capabilities.supports_operation(verbs::LIST) && capabilities.subresources.iter().any(|(part, _)| part.plural == STATUS))
        .map(|(resource, capabilities)| Served { resource, namespaced: capabilities.scope == Scope::Namespaced })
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

#[derive(Debug, Default)]
struct Draft {
    kinds: Vec<CustomKind>,
    hidden: BTreeMap<String, BTreeSet<String>>,
    unbounded: BTreeSet<String>,
    unread: BTreeSet<String>,
}

impl Draft {
    async fn add(&mut self, client: &Client, operator: &Operator, served: &[Served]) -> anyhow::Result<()> {
        if operator.writes(client, ANY, ANY, None).await? {
            self.unbounded.insert(format!("{}/{}", operator.namespace, operator.name));
            return Ok(());
        }
        let bounded = !operator.writes(client, ANY, ANY, Some(&operator.namespace)).await?;
        let rules = own_rules(client, &operator.namespace).await?;
        let reviews: Vec<_> = served.iter().map(|served| operator.watches(client, served, bounded)).collect();
        let owned: Vec<Option<CustomKind>> = stream::iter(reviews).buffered(PARALLEL).try_collect().await?;
        let owned = served.iter().zip(owned).filter_map(|(served, kind)| Some((served, kind?)));
        let (listed, hidden): (Vec<_>, Vec<_>) = owned.partition(|(served, _)| may_list(&rules, &served.resource));
        hidden.into_iter().for_each(|(_, kind)| self.hide(kind));
        let neighbours = if listed.is_empty() { Vec::new() } else { operator.neighbours(client).await? };
        for (served, kind) in listed {
            self.attribute(client, operator, &neighbours, served, kind).await?;
        }
        Ok(())
    }

    async fn attribute(&mut self, client: &Client, operator: &Operator, neighbours: &[Operator], served: &Served, mut kind: CustomKind) -> anyhow::Result<()> {
        let watched = Watched { resource: &served.resource, kind: &kind };
        let objects = match watched.page(client, None).await {
            Ok(page) => page.items,
            Err(kube::Error::Api(status)) if status.is_forbidden() => {
                self.hide(kind);
                return Ok(());
            }
            Err(error) => {
                self.unread.insert(watched.unread(&error));
                return Ok(());
            }
        };
        let writers: BTreeSet<&str> = objects.iter().filter(|object| readiness(&object.data).is_some()).flat_map(|object| status_writers(object.managed_fields())).collect();
        for writer in &writers {
            if let Some(other) = operator.namesake(writer, neighbours)
                && other.writes(client, &kind.group, &kind.plural, kind.namespace.as_deref()).await?
            {
                kind.foreign.push(writer.to_string());
            }
        }
        if !foreign(&kind, &writers) && !self.kinds.contains(&kind) {
            self.kinds.push(kind);
        }
        Ok(())
    }

    fn hide(&mut self, kind: CustomKind) {
        self.hidden.entry(kind.group).or_default().insert(kind.plural);
    }

    fn notes(&self) -> Vec<String> {
        let plurals = |plurals: &BTreeSet<String>| if plurals.len() > NAMED { format!("{} kinds", plurals.len()) } else { plurals.iter().cloned().collect::<Vec<_>>().join(", ") };
        let hidden = self.hidden.iter().map(|(group, found)| format!("{} of {group}", plurals(found))).collect::<Vec<_>>().join("; ");
        let hidden = (!hidden.is_empty()).then(|| format!("not checked, because they may not be listed: {hidden}"));
        let unbounded = self.unbounded.iter().map(|name| format!("{name} may write every custom resource, so none is known to be its own"));
        hidden.into_iter().chain(unbounded).chain(self.unread.iter().cloned()).collect()
    }
}

pub async fn survey(client: &Client, operators: &[Operator], now: DateTime<Utc>) -> anyhow::Result<Survey> {
    let served = custom_kinds(client).await?;
    let mut draft = Draft::default();
    for operator in operators {
        draft.add(client, operator, &served).await?;
    }
    let renewal = now + if draft.unread.is_empty() { KEPT } else { RETRIED };
    Ok(Survey { renew_at: Some(renewal.to_rfc3339_opts(SecondsFormat::Secs, true)), accounts: accounts(operators), notes: draft.notes(), kinds: draft.kinds })
}

pub fn accounts(operators: &[Operator]) -> Vec<String> {
    operators.iter().map(Operator::to_string).collect()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dependent {
    pub label: String,
    pub ready: bool,
    pub message: String,
    pub turned: Option<DateTime<Utc>>,
    pub changed: Option<(String, DateTime<Utc>)>,
    pub written: Option<DateTime<Utc>>,
    pub dated: bool,
    pub uses: BTreeSet<String>,
}

impl Dependent {
    pub fn kind(&self) -> &str {
        kind_of(&self.label)
    }

    pub fn records_checks(&self) -> bool {
        self.ready && self.dated && self.written.zip(self.turned).is_some_and(|(written, turned)| written - turned > SAME_WRITE)
    }
}

pub fn kind_of(label: &str) -> &str {
    label.split(' ').next().unwrap_or_default()
}

#[derive(Clone, Copy, Debug)]
struct Watched<'a> {
    resource: &'a ApiResource,
    kind: &'a CustomKind,
}

impl Watched<'_> {
    async fn page(&self, client: &Client, token: Option<String>) -> kube::Result<ObjectList<DynamicObject>> {
        let api: Api<DynamicObject> = match &self.kind.namespace {
            Some(namespace) => Api::namespaced_with(client.clone(), namespace, self.resource),
            None => Api::all_with(client.clone(), self.resource),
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
        if object.metadata.deletion_timestamp.is_some() || foreign(self.kind, &writers) {
            return None;
        }
        let place = object.namespace().map(|namespace| format!("{namespace}/")).unwrap_or_default();
        let written = last_report(object.managed_fields(), &self.kind.foreign);
        Some(Dependent {
            label: format!("{} {place}{}", self.kind.kind, object.name_any()),
            ready,
            message: [field("reason"), field("message")].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(": "),
            turned: time_in(field("lastTransitionTime")),
            changed: last_change(object.managed_fields(), &writers).filter(|_| object.namespace().as_ref() != Some(&self.kind.home)),
            written,
            dated: written.is_some_and(|at| object.data.get(STATUS).is_some_and(|status| dated(status, at))),
            uses: names(object),
        })
    }

    fn unread(&self, error: &kube::Error) -> String {
        let cause = match error {
            kube::Error::Api(status) => status.message.clone(),
            error => error.to_string(),
        };
        warn!(kind = %self.kind.plural, group = %self.kind.group, error = %cause, "the custom resources could not be listed");
        format!("{}.{} could not be listed: {cause}", self.kind.plural, self.kind.group)
    }
}

fn foreign(kind: &CustomKind, writers: &BTreeSet<&str>) -> bool {
    !writers.is_empty() && writers.iter().all(|writer| kind.foreign.iter().any(|known| known == writer))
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
        Some((manager.to_string(), entry_time(entry)?))
    });
    changes.max_by_key(|(_, at)| *at)
}

fn last_report(fields: &[ManagedFieldsEntry], foreign: &[String]) -> Option<DateTime<Utc>> {
    let own = |entry: &&ManagedFieldsEntry| entry.subresource.as_deref() == Some(STATUS) && entry.manager.as_ref().is_some_and(|manager| !foreign.contains(manager));
    fields.iter().filter(own).filter_map(entry_time).max()
}

fn entry_time(entry: &ManagedFieldsEntry) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(entry.time.as_ref()?.0.as_second(), 0)
}

fn time_in(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

fn dated(value: &Value, written: DateTime<Utc>) -> bool {
    match value {
        Value::String(text) => time_in(text).is_some_and(|at| (at - written).abs() <= SAME_WRITE),
        Value::Array(items) => items.iter().any(|item| dated(item, written)),
        Value::Object(fields) => fields.iter().any(|(name, field)| name != CONDITION_LIST && dated(field, written)),
        _ => false,
    }
}

fn names(object: &DynamicObject) -> BTreeSet<String> {
    let home = object.namespace();
    let mut found = BTreeSet::new();
    let mut add = |kind: Option<&str>, namespace: Option<&str>, name: &str| {
        let place = namespace.or(home.as_deref()).map_or_else(|| name.to_string(), |namespace| format!("{namespace}/{name}"));
        match kind {
            Some(kind) => found.extend([format!("{kind} {place}"), format!("{kind} {name}")]),
            None => found.extend([place]),
        }
    };
    object.owner_references().iter().for_each(|owner| add(Some(&owner.kind), None, &owner.name));
    let mut open: Vec<&Value> = object.data.as_object().into_iter().flatten().filter(|(field, _)| *field != STATUS).map(|(_, value)| value).collect();
    while let Some(value) = open.pop() {
        let text = |field: &str| value.get(field).and_then(Value::as_str).filter(|text| !text.is_empty());
        if let Some(name) = text("name") {
            add(text("kind"), text("namespace"), name);
        }
        match value {
            Value::Array(items) => open.extend(items),
            Value::Object(fields) => open.extend(fields.values()),
            _ => {}
        }
    }
    found
}

fn connect(states: &mut [Dependent]) {
    let mut known: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in states.iter() {
        let place = item.label.split_once(' ').map_or("", |(_, place)| place);
        for name in [&item.label, place] {
            known.entry(name.to_string()).or_default().insert(item.label.clone());
        }
    }
    for item in states {
        item.uses = item.uses.iter().filter_map(|name| known.get(name)).flatten().filter(|label| **label != item.label).cloned().collect();
    }
}

#[derive(Debug, Default)]
pub struct Look {
    pub states: Vec<Dependent>,
    pub notes: Vec<String>,
}

pub async fn look(client: &Client, kinds: &[CustomKind]) -> Look {
    if kinds.is_empty() {
        return Look::default();
    }
    let served = match custom_kinds(client).await {
        Ok(served) => served,
        Err(error) => {
            let error = format!("{error:#}");
            warn!(%error, "the custom resources could not be checked");
            return Look { notes: vec![format!("they could not be checked: {error}")], ..Look::default() };
        }
    };
    let found = |kind: &CustomKind| served.iter().map(|served| &served.resource).find(|resource| resource.group == kind.group && resource.plural == kind.plural);
    let mut notes: Vec<String> = kinds.iter().filter(|kind| found(kind).is_none()).map(|kind| format!("{}.{} is no longer served", kind.plural, kind.group)).collect();
    let watched: Vec<Watched> = kinds.iter().filter_map(|kind| Some(Watched { resource: found(kind)?, kind })).collect();
    let reads: Vec<_> = watched.iter().map(|watched| watched.read(client)).collect();
    let read: Vec<kube::Result<(Vec<Dependent>, bool)>> = stream::iter(reads).buffered(PARALLEL).collect().await;
    let mut cut = false;
    let mut ranked: Vec<(usize, Dependent)> = Vec::new();
    for (watched, answer) in watched.iter().zip(read) {
        match answer {
            Ok((items, more)) => {
                cut |= more;
                ranked.extend(items.into_iter().enumerate());
            }
            Err(error) => notes.push(watched.unread(&error)),
        }
    }
    let mut known = BTreeSet::new();
    ranked.retain(|(_, item)| known.insert(item.label.clone()));
    ranked.sort_by_key(|(rank, _)| *rank);
    cut |= ranked.len() > FOLLOWED;
    notes.extend(cut.then(|| format!("only the first {FOLLOWED} custom resources are followed")));
    let mut states: Vec<Dependent> = ranked.into_iter().take(FOLLOWED).map(|(_, item)| item).collect();
    connect(&mut states);
    Look { states, notes }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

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
        pub(crate) rights: Vec<(String, Option<String>, ResourceRule)>,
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

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_797_202_200, 0).unwrap()
    }

    async fn looked(cluster: &Cluster) -> (Survey, Look) {
        let client = cluster.client().await;
        let survey = survey(&client, &[operator()], now()).await.unwrap();
        let look = look(&client, &survey.kinds).await;
        (survey, look)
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

        let (survey, look) = looked(&cluster).await;
        let kinds: Vec<(&str, Option<&str>)> = survey.kinds.iter().map(|kind| (kind.plural.as_str(), kind.namespace.as_deref())).collect();
        assert_eq!(kinds, [("queues", Some("shop")), ("stores", None), ("workers", None)]);
        assert_eq!(labels(&look), ["Queue shop/api", "Store main", "Worker shop/api", "Worker web/web"]);
        let broken: Vec<&Dependent> = look.states.iter().filter(|item| !item.ready).collect();
        assert_eq!((broken.len(), broken[0].label.as_str(), broken[0].message.as_str()), (1, "Worker web/web", "Checked: the last check"));
        assert!(survey.notes.is_empty() && look.notes.is_empty(), "{:?} {:?}", survey.notes, look.notes);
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
        assert!(looked(&cluster).await.1.states.is_empty());
        cluster.grant(&account, None, SHOP, "workers/status", "update");
        assert_eq!(labels(&looked(&cluster).await.1), ["Worker shop/api", "Worker web/web"]);

        cluster.asked("");
        cluster.grant(&account, None, ANY, "*/status", "update");
        let (survey, look) = looked(&cluster).await;
        assert!(survey.kinds.is_empty() && look.states.is_empty());
        assert_eq!(survey.notes, ["shop/operator may write every custom resource, so none is known to be its own"]);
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
    async fn kinds_that_may_not_be_listed_are_named() {
        let cluster = Cluster::default();
        let account = account("shop", "operator");
        for kind in ["Worker", "Queue", "Table"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        for kind in ["Account", "Address", "Invoice", "Order"] {
            cluster.kind(DATA, kind, "Namespaced", "status");
        }
        cluster.kind("web.example.io", "Page", "Namespaced", "status");
        cluster.grant(SELF, None, SHOP, "workers", "list");
        cluster.grant(SELF, None, SHOP, "tables", "get");
        let one = ResourceRule { api_groups: Some(vec![SHOP.into()]), resources: Some(vec!["queues".into()]), verbs: vec!["list".into()], resource_names: Some(vec!["api".into()]) };
        cluster.state().rights.push((SELF.into(), None, one));
        for group in [SHOP, DATA] {
            cluster.grant(&account, None, group, "*/status", "patch");
        }
        let (survey, look) = looked(&cluster).await;
        assert_eq!(labels(&look), ["Worker shop/api"]);
        assert_eq!(survey.notes, [format!("not checked, because they may not be listed: 4 kinds of {DATA}; queues, tables of {SHOP}")]);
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
        let (survey, look) = looked(&cluster).await;
        assert_eq!((labels(&look), look.notes.len()), (vec!["Queue shop/api"], 0));
        assert_eq!(survey.notes, [format!("not checked, because they may not be listed: workers of {SHOP}")]);
    }

    #[tokio::test]
    async fn workloads_that_share_an_account_are_looked_at_once() {
        let cluster = Cluster::default();
        cluster.kind(SHOP, "Worker", "Namespaced", "status");
        cluster.put("Worker", vec![written(object("shop", "api", "True"), &[("manager", "status", "2026-12-13T22:50:00Z")])]);
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, "workers/status", "patch");
        let client = cluster.client().await;
        let found = survey(&client, &[operator(), Operator { name: "webhook".into(), ..operator() }], now()).await.unwrap();
        cluster.asked("");
        assert_eq!(labels(&look(&client, &found.kinds).await), ["Worker shop/api"]);
        assert_eq!(cluster.asked(""), ["discovery", "list workers everywhere limit=250"]);
    }

    #[tokio::test]
    async fn a_kind_that_cannot_be_read_does_not_hide_the_others() {
        let cluster = Cluster::default();
        for kind in ["Worker", "Queue", "Table"] {
            cluster.kind(SHOP, kind, "Namespaced", "status");
            cluster.put(kind, vec![object("shop", "api", "True")]);
        }
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, ANY, "update");
        let unreadable = |cluster: &Cluster| cluster.state().fixed.insert(format!("/apis/{SHOP}/v1/queues"), json!("unreadable"));
        let untold = |notes: &[String]| notes.len() == 1 && notes[0].starts_with(&format!("queues.{SHOP} could not be listed: "));
        let (complete, whole) = looked(&cluster).await;
        assert_eq!((labels(&whole), complete.notes.len()), (vec!["Queue shop/api", "Table shop/api", "Worker shop/api"], 0));
        unreadable(&cluster);
        let part = look(&cluster.client().await, &complete.kinds).await;
        assert!(labels(&part) == ["Table shop/api", "Worker shop/api"] && untold(&part.notes), "{part:?}");

        let (survey, rest) = looked(&cluster).await;
        assert!(labels(&rest) == ["Table shop/api", "Worker shop/api"] && rest.notes.is_empty() && untold(&survey.notes), "{:?} {rest:?}", survey.notes);
        let renewals = [&complete, &survey].map(|survey| DateTime::parse_from_rfc3339(survey.renew_at.as_deref().unwrap()).unwrap().with_timezone(&Utc) - now());
        assert_eq!(renewals, [TimeDelta::hours(24), TimeDelta::minutes(10)]);

        cluster.state().fixed.clear();
        cluster.state().groups.get_mut(SHOP).unwrap().retain(|kind| kind["resource"] != "tables");
        let after = look(&cluster.client().await, &complete.kinds).await;
        assert_eq!((labels(&after), after.notes.clone()), (vec!["Queue shop/api", "Worker shop/api"], vec![format!("tables.{SHOP} is no longer served")]));

        cluster.state().fixed.insert("/apis".into(), json!({"items": "unreadable"}));
        let failed = look(&cluster.client().await, &survey.kinds).await;
        assert!(failed.states.is_empty() && failed.notes.len() == 1 && failed.notes[0].starts_with("they could not be checked: reading the served kinds: "), "{:?}", failed.notes);
    }

    #[test]
    fn an_object_is_judged_by_its_ready_or_else_its_available_condition() {
        let judged = |kind: &str, object: Value| {
            let resource = ApiResource { group: SHOP.into(), version: "v1".into(), api_version: format!("{SHOP}/v1"), kind: kind.into(), plural: plural(kind) };
            let kind = CustomKind { group: SHOP.into(), plural: plural(kind), kind: kind.into(), home: "shop".into(), ..CustomKind::default() };
            Watched { resource: &resource, kind: &kind }.dependent(&serde_json::from_value(object).unwrap())
        };
        let state = |conditions: &Value| judged("Worker", json!({"metadata": {"name": "api", "namespace": "web"}, "status": {"conditions": conditions}})).map(|item| item.ready);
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
            assert_eq!(state(&conditions), ready, "{conditions}");
        }
        let placed = |metadata: Value| judged("Store", json!({"metadata": metadata, "status": {"conditions": [condition("Ready", "False")]}})).map(|item| format!("{}|{}", item.label, item.message));
        assert_eq!(placed(json!({"name": "main"})).as_deref(), Some("Store main|"));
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
        let client = cluster.client().await;
        let kinds = survey(&client, &[operator()], now()).await.unwrap().kinds;
        cluster.asked("");
        let found = look(&client, &kinds).await;
        assert_eq!((found.states.len(), found.notes.len()), (603, 0));
        let mut asked = cluster.asked("");
        asked.sort_unstable();
        assert_eq!(
            asked,
            [
                "discovery",
                "list queues everywhere limit=250",
                "list tables everywhere limit=250",
                "list workers everywhere limit=250",
                "list workers everywhere limit=250&continue=250",
                "list workers everywhere limit=250&continue=500"
            ]
        );

        cluster.put("Worker", many(1_200, "True"));
        let found = look(&client, &kinds).await;
        assert_eq!((found.states.len(), found.notes.as_slice()), (1_000, ["only the first 1000 custom resources are followed".to_string()].as_slice()));
        assert_eq!(found.states.iter().filter(|item| item.label.starts_with("Queue ")).count(), 3);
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
            pod("agent", None, "agent"),
        ];
        cluster.state().fixed.insert("/api/v1/namespaces/shop/pods".into(), json!({"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": pods}));
        for name in ["shop-operator", "worker-controller", "shop-operator-webhook", "shop", "agent"] {
            cluster.grant(&account("shop", name), None, SHOP, "workers/status", "patch");
        }
        let operator = Operator { name: "shop-operator".into(), account: "shop-operator".into(), ..operator() };
        let seen = async || {
            let client = cluster.client().await;
            let kinds = survey(&client, std::slice::from_ref(&operator), now()).await.unwrap().kinds;
            labels(&look(&client, &kinds).await).join(", ")
        };
        let owned = async |writers: &[&str]| {
            let fields: Vec<(&str, &str, &str)> = writers.iter().map(|writer| (*writer, "status", "2026-12-13T22:50:00Z")).chain([("worker-controller", "", "2026-12-13T22:50:00Z")]).collect();
            cluster.put("Worker", vec![written(object("web", "web", "True"), &fields)]);
            seen().await == "Worker web/web"
        };
        for writer in ["shop-operator", "the-shop-operator", "manager", "api", "shop-operator-agent", "shop", "shop-manager"] {
            assert!(owned(&[writer]).await, "{writer}");
        }
        for writer in ["worker-controller", "shop-worker-controller", "WorkerController", "shop-operator-webhook", "agent"] {
            assert!(!owned(&[writer]).await, "{writer}");
        }
        assert!(owned(&[]).await && owned(&["worker-controller", "shop-operator"]).await);
        let by = |name: &str, writer: &str| written(object("web", name, "True"), &[(writer, "status", "2026-12-13T22:50:00Z")]);
        cluster.put("Worker", vec![by("web", "worker-controller"), by("api", "shop-operator")]);
        assert_eq!(seen().await, "Worker web/api");
    }

    #[tokio::test]
    async fn a_change_somebody_else_made_to_an_object_is_told() {
        let cluster = Cluster::default();
        cluster.kind(SHOP, "Worker", "Namespaced", "status");
        cluster.readable(SHOP);
        cluster.grant(&account("shop", "operator"), None, SHOP, "workers/status", "patch");
        let fields = [("operator", "status", "2026-12-13T22:59:00Z"), ("operator", "", "2026-12-13T22:58:00Z"), ("delivery", "", "2026-12-13T22:53:00Z"), ("person", "", "2026-12-13T22:40:00Z"), ("scaler", "scale", "2026-12-13T22:57:00Z")];
        cluster.put("Worker", vec![written(object("web", "web", "False"), &fields), written(object("shop", "api", "False"), &fields), object("web", "api", "False")]);
        let (_, look) = looked(&cluster).await;
        let changed: BTreeMap<&str, Option<&str>> = look.states.iter().map(|item| (item.label.as_str(), item.changed.as_ref().map(|(manager, _)| manager.as_str()))).collect();
        assert_eq!(changed, BTreeMap::from([("Worker shop/api", None), ("Worker web/api", None), ("Worker web/web", Some("delivery"))]));
    }

    fn judged_worker(object: Value) -> Dependent {
        let resource = ApiResource { group: SHOP.into(), version: "v1".into(), api_version: format!("{SHOP}/v1"), kind: "Worker".into(), plural: "workers".into() };
        let kind = CustomKind { group: SHOP.into(), plural: "workers".into(), kind: "Worker".into(), home: "shop".into(), foreign: vec!["helper".into()], ..CustomKind::default() };
        Watched { resource: &resource, kind: &kind }.dependent(&serde_json::from_value(object).unwrap()).unwrap()
    }

    #[test]
    fn an_object_tells_when_its_own_workload_reported_on_it_and_whether_the_report_names_the_time_of_a_check() {
        let reported = |checked: &str, turned: &str, writes: &[(&str, &str, &str)]| {
            let condition = json!({"type": "Ready", "status": "True", "lastTransitionTime": turned, "lastHeartbeatTime": "2026-12-13T22:59:30Z"});
            let status = json!({"refresh": {"lastChecked": checked}, "conditions": [condition]});
            let mut object = written(json!({"metadata": {"name": "web", "namespace": "web"}, "status": status}), writes);
            object["metadata"]["managedFields"].as_array_mut().unwrap().iter_mut().filter(|entry| entry["time"] == "").for_each(|entry| entry["time"] = Value::Null);
            judged_worker(object)
        };
        let own = [("operator", "status", "2026-12-13T22:59:00Z"), ("helper", "status", "2026-12-13T23:10:00Z"), ("delivery", "", "2026-12-13T23:20:00Z")];
        let facts = |item: Dependent| (item.written, item.dated, item.records_checks());
        let written_at = time_in("2026-12-13T22:59:00Z");
        assert_eq!(facts(reported("2026-12-13T22:58:05Z", "2026-12-13T20:00:00Z", &own)), (written_at, true, true));
        assert_eq!(facts(reported("2026-12-13T22:57:59Z", "2026-12-13T20:00:00Z", &own)), (written_at, false, false));
        assert_eq!(facts(reported("2026-12-13T22:58:05Z", "2026-12-13T22:58:30Z", &own)), (written_at, true, false));
        assert_eq!(facts(reported("never", "2026-12-13T20:00:00Z", &own)), (written_at, false, false));
        let untimed = [("operator", "status", ""), ("helper", "status", "2026-12-13T23:10:00Z")];
        assert_eq!(facts(reported("2026-12-13T23:10:00Z", "2026-12-13T20:00:00Z", &untimed)), (None, false, false));
        let unready = Dependent { ready: false, ..reported("2026-12-13T22:58:05Z", "2026-12-13T20:00:00Z", &own) };
        assert!(!unready.records_checks());
        assert_eq!(unready.kind(), "Worker");
    }

    #[test]
    fn an_object_uses_the_followed_objects_it_names_outside_its_status() {
        let item = |name: &str, spec: Value| {
            let owners = json!([{"apiVersion": "v1", "kind": "Queue", "name": "jobs", "uid": "1"}]);
            let status = json!({"storeRef": {"kind": "Store", "name": "reported"}, "conditions": [{"type": "Ready", "status": "True"}]});
            judged_worker(json!({"metadata": {"name": name, "namespace": "web", "ownerReferences": owners}, "spec": spec, "status": status}))
        };
        let other = |label: &str| Dependent { label: label.into(), ..Dependent::default() };
        let spec = json!({"storeRef": {"kind": "Store", "name": "main"}, "sources": [{"name": "api"}, {"name": ""}], "copy": {"name": "elsewhere", "namespace": "data"}, "self": {"name": "web"}});
        let mut states = vec![item("web", spec), item("api", json!({})), other("Store main"), other("Store reported"), other("Queue web/jobs"), other("Worker data/elsewhere"), other("Store web")];
        connect(&mut states);
        let uses = |index: usize| states[index].uses.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(uses(0), ["Queue web/jobs", "Store main", "Worker data/elsewhere", "Worker web/api"]);
        assert_eq!(uses(1), ["Queue web/jobs"]);
        assert!(uses(2).is_empty());
    }
}
