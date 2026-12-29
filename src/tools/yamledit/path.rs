use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Key(String),
    Index(usize),
    Select(String, String),
    Append,
}

pub fn parse_path(key: &str) -> Result<Vec<Segment>> {
    let mut segments = Vec::new();
    let mut rest = key.trim();
    if rest.is_empty() {
        bail!("the key is empty");
    }
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let close = inner.find(']').ok_or_else(|| anyhow!("key {key} has an unclosed ["))?;
            segments.push(bracket(&inner[..close]).with_context(|| format!("key {key}"))?);
            rest = &inner[close + 1..];
        } else if let Some(inner) = rest.strip_prefix('"') {
            let close = inner.find('"').ok_or_else(|| anyhow!("key {key} has an unclosed quote"))?;
            segments.push(Segment::Key(inner[..close].to_string()));
            rest = &inner[close + 1..];
        } else {
            let end = rest.find(['.', '[']).unwrap_or(rest.len());
            if end == 0 {
                bail!("key {key} has an empty part");
            }
            segments.push(Segment::Key(rest[..end].to_string()));
            rest = &rest[end..];
        }
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix('.') {
            if after.is_empty() || after.starts_with('[') {
                bail!("key {key} has an empty part");
            }
            rest = after;
        } else if !rest.starts_with('[') {
            bail!("key {key} is not valid near {rest}");
        }
    }
    if segments.iter().rev().skip(1).any(|segment| *segment == Segment::Append) {
        bail!("[+] must be the last part of key {key}");
    }
    Ok(segments)
}

fn bracket(inner: &str) -> Result<Segment> {
    let inner = inner.trim();
    if inner == "+" {
        return Ok(Segment::Append);
    }
    if let Ok(index) = inner.parse::<usize>() {
        return Ok(Segment::Index(index));
    }
    let (field, value) = inner.split_once('=').ok_or_else(|| anyhow!("[{inner}] is not an index, [+] or [field=value]"))?;
    let field = field.trim();
    if field.is_empty() {
        bail!("[{inner}] has no field name");
    }
    let value = value.trim().trim_matches(|character| character == '"' || character == '\'');
    Ok(Segment::Select(field.to_string(), value.to_string()))
}

pub fn display(path: &[Segment]) -> String {
    let mut text = String::new();
    for segment in path {
        match segment {
            Segment::Key(key) => {
                if !text.is_empty() {
                    text.push('.');
                }
                if key.contains(['.', '[', ']']) {
                    text.push_str(&format!("\"{key}\""));
                } else {
                    text.push_str(key);
                }
            }
            Segment::Index(index) => text.push_str(&format!("[{index}]")),
            Segment::Select(field, value) => text.push_str(&format!("[{field}={value}]")),
            Segment::Append => text.push_str("[+]"),
        }
    }
    if text.is_empty() { "the document".into() } else { text }
}

pub fn lookup<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in parse_path(key).ok()? {
        current = match segment {
            Segment::Key(name) => current.get(name.as_str())?,
            Segment::Index(index) => current.get(index)?,
            Segment::Select(field, wanted) => current.as_array()?.iter().find(|item| item.get(field.as_str()).and_then(Value::as_str) == Some(wanted.as_str()))?,
            Segment::Append => return None,
        };
    }
    Some(current)
}
