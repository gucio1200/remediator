use std::collections::BTreeMap;

use serde_json::Value;

use super::render::Rendered;
use super::values::merge;
use crate::modules::platforms::release::pointer;

const MAX_DEPTH: usize = 12;
const MAX_VISITS: usize = 20_000;
pub const POD_FIELDS: [&str; 5] = ["automountServiceAccountToken", "automount", "hostNetwork", "hostPID", "hostIPC"];

const CONTEXT_FIELDS: [&str; 19] = [
    "allowPrivilegeEscalation",
    "appArmorProfile",
    "capabilities",
    "enabled",
    "fsGroup",
    "fsGroupChangePolicy",
    "privileged",
    "procMount",
    "readOnlyRootFilesystem",
    "runAsGroup",
    "runAsNonRoot",
    "runAsUser",
    "seLinuxChangePolicy",
    "seLinuxOptions",
    "seccompProfile",
    "supplementalGroups",
    "supplementalGroupsPolicy",
    "sysctls",
    "windowsOptions",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Release,
    Default,
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Context,
    PodField,
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub path: Vec<String>,
    pub origin: Origin,
    pub shape: Shape,
    pub toggled: bool,
}

fn plain(step: &str) -> bool {
    !step.is_empty() && step.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

fn context_name(key: &str) -> bool {
    key.to_ascii_lowercase().ends_with("securitycontext")
}

pub fn worth(candidate: &Candidate, baseline: &Rendered) -> bool {
    if !candidate.path.iter().all(|step| plain(step)) {
        return false;
    }
    let field = candidate.path.last().map(String::as_str).unwrap_or_default();
    match candidate.shape {
        Shape::Context => true,
        Shape::PodField if matches!(field, "hostNetwork" | "hostPID" | "hostIPC") => {
            baseline.workloads.iter().any(|workload| workload.pod.get(field).and_then(Value::as_bool) == Some(true))
        }
        Shape::PodField => baseline.workloads.iter().any(|workload| workload.automount(&baseline.accounts)),
    }
}

pub fn discover(defaults: &Value, values: &Value, schema: Option<&Value>) -> Vec<Candidate> {
    let mut merged = defaults.clone();
    merge(&mut merged, values);
    let mut found: BTreeMap<Vec<String>, Candidate> = BTreeMap::new();
    walk_values(&merged, &mut Vec::new(), values, &mut found);
    if let Some(schema) = schema {
        SchemaWalk { root: schema, visits: 0, found: &mut found }.walk(schema, &mut Vec::new(), Some(&merged), 0);
    }
    let mut candidates: Vec<Candidate> = found.into_values().collect();
    candidates.sort_by(|left, right| (left.origin, left.path.len(), &left.path).cmp(&(right.origin, right.path.len(), &right.path)));
    candidates
}

fn walk_values(node: &Value, path: &mut Vec<String>, values: &Value, found: &mut BTreeMap<Vec<String>, Candidate>) {
    let Some(map) = node.as_object() else {
        return;
    };
    for (key, child) in map {
        path.push(key.clone());
        let origin = if values.pointer(&pointer(path)).is_some() { Origin::Release } else { Origin::Default };
        if context_name(key) && (child.is_object() || child.is_null()) {
            let toggled = child.get("enabled").and_then(Value::as_bool) == Some(false);
            found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::Context, toggled });
            for (component, inner) in child.as_object().into_iter().flatten().filter(|(name, inner)| !CONTEXT_FIELDS.contains(&name.as_str()) && inner.is_object()) {
                path.push(component.clone());
                let origin = if values.pointer(&pointer(path)).is_some() { Origin::Release } else { Origin::Default };
                let toggled = inner.get("enabled").and_then(Value::as_bool) == Some(false);
                found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::Context, toggled });
                path.pop();
            }
        } else if POD_FIELDS.contains(&key.as_str()) && (child.is_boolean() || child.is_null()) {
            found.insert(path.clone(), Candidate { path: path.clone(), origin, shape: Shape::PodField, toggled: false });
        } else if child.is_object() && path.len() < MAX_DEPTH {
            walk_values(child, path, values, found);
        }
        path.pop();
    }
}

fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut current = node;
    for _ in 0..8 {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            break;
        };
        let Some(target) = reference.strip_prefix('#').and_then(|pointer| root.pointer(pointer)) else {
            break;
        };
        current = target;
    }
    current
}

struct SchemaWalk<'a, 'f> {
    root: &'a Value,
    visits: usize,
    found: &'f mut BTreeMap<Vec<String>, Candidate>,
}

impl<'a> SchemaWalk<'a, '_> {
    fn walk(&mut self, node: &'a Value, path: &mut Vec<String>, values: Option<&Value>, depth: usize) {
        self.visits += 1;
        if depth > MAX_DEPTH * 2 || self.visits > MAX_VISITS || path.len() > MAX_DEPTH {
            return;
        }
        let node = resolve(self.root, node);
        for combinator in ["allOf", "anyOf", "oneOf"] {
            for sub in node.get(combinator).and_then(Value::as_array).into_iter().flatten() {
                self.walk(sub, path, values, depth + 1);
            }
        }
        let properties = node.get("properties").and_then(Value::as_object);
        for (name, sub) in properties.into_iter().flatten() {
            self.property(name, sub, path, values, depth);
        }
        let existing: Vec<&String> = values.and_then(Value::as_object).map(|map| map.keys().filter(|key| properties.is_none_or(|known| !known.contains_key(*key))).collect()).unwrap_or_default();
        let mut open: Vec<&'a Value> = node.get("additionalProperties").filter(|sub| sub.is_object()).into_iter().collect();
        open.extend(node.get("patternProperties").and_then(Value::as_object).into_iter().flat_map(|patterns| patterns.values()));
        for sub in open {
            for key in &existing {
                self.property(key, sub, path, values, depth);
            }
        }
    }

    fn property(&mut self, name: &str, sub: &'a Value, path: &mut Vec<String>, values: Option<&Value>, depth: usize) {
        path.push(name.to_string());
        let resolved = resolve(self.root, sub);
        let boolean = resolved.get("type").is_some_and(|kind| kind == "boolean" || kind.as_array().is_some_and(|kinds| kinds.iter().any(|kind| kind == "boolean")));
        if !self.found.contains_key(path.as_slice()) {
            let shape = if context_name(name) {
                Some(Shape::Context)
            } else if POD_FIELDS.contains(&name) && boolean {
                Some(Shape::PodField)
            } else {
                None
            };
            match shape {
                Some(shape) => {
                    self.found.insert(path.clone(), Candidate { path: path.clone(), origin: Origin::Schema, shape, toggled: false });
                    if shape == Shape::Context {
                        self.components(resolved, path);
                    }
                }
                None => self.walk(sub, path, values.and_then(|values| values.get(name)), depth + 1),
            }
        }
        path.pop();
    }
}

impl SchemaWalk<'_, '_> {
    fn components(&mut self, context: &Value, path: &mut Vec<String>) {
        for (component, sub) in context.get("properties").and_then(Value::as_object).into_iter().flatten() {
            let resolved = resolve(self.root, sub);
            let object = resolved.get("type").is_some_and(|kind| kind == "object" || kind.as_array().is_some_and(|kinds| kinds.iter().any(|kind| kind == "object")))
                || resolved.get("properties").is_some();
            if CONTEXT_FIELDS.contains(&component.as_str()) || !object {
                continue;
            }
            path.push(component.clone());
            if !self.found.contains_key(path.as_slice()) {
                self.found.insert(path.clone(), Candidate { path: path.clone(), origin: Origin::Schema, shape: Shape::Context, toggled: false });
            }
            path.pop();
        }
    }
}
