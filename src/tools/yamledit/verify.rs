use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value};

use super::file::{get, select};
use super::path::{Segment, display};
use super::quote::is_null;
use super::value::NewValue;

pub fn verify(original: &str, text: &str, document: Option<&str>, key: &str, path: &[Segment], value: &NewValue, shared: bool) -> Result<()> {
    if let Err(error) = serde_saphyr::from_multiple::<serde::de::IgnoredAny>(text) {
        let message = error.to_string();
        bail!("the edit would leave invalid YAML: {}", message.lines().next().unwrap_or_default());
    }
    if let NewValue::Scalar { text: wanted, .. } = value
        && path.last() != Some(&Segment::Append)
    {
        let found = get(text, document, key);
        let null = found.is_none() && is_null(wanted);
        if found.as_deref() != Some(wanted.as_str()) && !null {
            bail!("the edited file does not read back {wanted}");
        }
    }
    contained(original, text, document, path, shared)
}

pub fn contained(before: &str, after: &str, document: Option<&str>, path: &[Segment], shared: bool) -> Result<()> {
    let old = select(before, document)?;
    let new = select(after, document)?;
    let (old_start, old_end) = old.span();
    let (new_start, new_end) = new.span();
    if before[..old_start] != after[..new_start] || before[old_end..] != after[new_end..] {
        bail!("the edit would change other documents in the file");
    }
    let Ok(old_value) = serde_saphyr::from_str::<Value>(&before[old_start..old_end]) else {
        if shared {
            bail!("the document does not parse, so the values shared through YAML anchors cannot be checked");
        }
        return Ok(());
    };
    let new_value = serde_saphyr::from_str::<Value>(&after[new_start..new_end])
        .map_err(|error| anyhow!("the edited document does not parse: {}", error.to_string().lines().next().unwrap_or_default()))?;
    match elsewhere(&old_value, &new_value, &old.concrete(path), &mut Vec::new()) {
        Some(other) => bail!("the edit would also change {other}"),
        None => Ok(()),
    }
}

fn elsewhere(old: &Value, new: &Value, path: &[Segment], at: &mut Vec<Segment>) -> Option<String> {
    let (segment, rest) = path.split_first()?;
    let empty = Map::new();
    match (segment, old, new) {
        (Segment::Key(key), Value::Object(_) | Value::Null, Value::Object(after)) => {
            let before = old.as_object().unwrap_or(&empty);
            if let Some(other) = before.keys().chain(after.keys()).find(|name| *name != key && before.get(*name) != after.get(*name)) {
                at.push(Segment::Key(other.clone()));
                return Some(display(at));
            }
            at.push(segment.clone());
            match (before.get(key), after.get(key)) {
                (Some(old), Some(new)) => elsewhere(old, new, rest, at),
                (Some(_), None) => Some(display(at)),
                _ => None,
            }
        }
        (Segment::Index(index), Value::Array(before), Value::Array(after)) if before.len() == after.len() && *index < before.len() => {
            if let Some(other) = (0..before.len()).find(|position| position != index && before[*position] != after[*position]) {
                at.push(Segment::Index(other));
                return Some(display(at));
            }
            at.push(segment.clone());
            elsewhere(&before[*index], &after[*index], rest, at)
        }
        (Segment::Append, Value::Array(before), Value::Array(after)) if after.len() == before.len() + 1 && after.starts_with(before) => None,
        (Segment::Append, Value::Null, Value::Array(after)) if after.len() == 1 => None,
        _ if old == new => None,
        _ => Some(display(at)),
    }
}
