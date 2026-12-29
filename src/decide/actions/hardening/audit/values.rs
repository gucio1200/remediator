use serde_json::{Map, Value};

pub fn remove_at(values: &mut Value, path: &[String]) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    if let Some(Value::Object(map)) = parents.iter().try_fold(values, |node, step| node.get_mut(step.as_str())) {
        map.remove(last);
    }
}

pub fn merge(base: &mut Value, overlay: &Value) {
    if let (Value::Object(target), Value::Object(source)) = (&mut *base, overlay) {
        for (key, value) in source {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
        return;
    }
    *base = overlay.clone();
}

pub fn set_at(values: &mut Value, path: &[String], leaf: Value) {
    let Some((first, rest)) = path.split_first() else {
        *values = leaf;
        return;
    };
    if !values.is_object() {
        *values = Value::Object(Map::new());
    }
    if let Value::Object(map) = values {
        set_at(map.entry(first.clone()).or_insert(Value::Null), rest, leaf);
    }
}
