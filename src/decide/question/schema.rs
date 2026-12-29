use serde_json::{Value, json};

use crate::api::{ActionKind, RemediationOption, Risk};

pub fn schema(options: &[&RemediationOption]) -> Value {
    let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
    let change = strict(json!({
        "file": {"type": "string"},
        "document": {"type": ["string", "null"]},
        "key": {"type": "string"},
        "value": {"type": "string"},
        "reason": {"type": "string"},
    }));
    strict(json!({
        "option": {"type": "string", "enum": ids},
        "action": {"type": "string", "enum": variants::<ActionKind>()},
        "risk": {"type": "string", "enum": variants::<Risk>()},
        "breakingChanges": strings(),
        "changes": {"type": "array", "items": change},
        "exceptionDays": {"type": ["integer", "null"]},
        "justification": {"type": ["string", "null"]},
        "rationale": {"type": "string"},
        "summary": {"type": "string"},
        "upgradeNotes": strings(),
        "evidence": strings(),
    }))
}

fn strict(properties: Value) -> Value {
    let required: Vec<String> = properties.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default();
    json!({"type": "object", "properties": properties, "required": required, "additionalProperties": false})
}

fn strings() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

fn variants<T: schemars::JsonSchema>() -> Vec<Value> {
    schemars::schema_for!(T).get("enum").and_then(Value::as_array).cloned().unwrap_or_default()
}
