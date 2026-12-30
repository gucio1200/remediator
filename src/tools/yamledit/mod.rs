mod anchors;
mod decode;
mod document;
mod file;
mod find;
mod flow;
mod parse;
mod path;
mod plan;
mod quote;
mod read;
mod shared;
mod tree;
mod value;
mod verify;
mod write;

use anyhow::{Context, Result, bail};

use file::select;
use path::{Segment, display, parse_path};
use value::NewValue;
use verify::verify;
use write::{Plan, apply};

pub use file::{documents, get};
pub use path::lookup;

const STEPS: usize = 128;

pub struct Edited {
    pub text: String,
    pub overrides: Vec<String>,
}

pub fn scalar(text: &str) -> String {
    quote::format_scalar(text, true, None, true)
}

pub fn set(content: &str, document: Option<&str>, key: &str, value: &str) -> Result<String> {
    edit(content, document, key, value).map(|edited| edited.text)
}

pub fn edit(content: &str, document: Option<&str>, key: &str, value: &str) -> Result<Edited> {
    let path = parse_path(key)?;
    let value = NewValue::parse(value).with_context(|| format!("value for {key}"))?;
    let mut text = content.to_string();
    let mut local = Vec::new();
    for _ in 0..STEPS {
        let plan = select(&text, document)?.plan(&path, &value)?;
        let (edits, shared) = match plan {
            Plan::Expand(edits) => (edits, None),
            Plan::Local(edits, at) => (edits, Some(at)),
            Plan::Done(edits) => {
                let updated = apply(&text, edits);
                verify(content, &updated, document, key, &path, &value, !local.is_empty()).with_context(|| format!("cannot set {key}"))?;
                return Ok(Edited { text: updated, overrides: outermost(local) });
            }
        };
        let updated = apply(&text, edits);
        if updated == text {
            bail!("cannot set {key}: rewriting the values around it changed nothing");
        }
        text = updated;
        local.extend(shared);
    }
    bail!("cannot set {key}: it needs more rewrites of flow collections or shared values than allowed")
}

fn outermost(paths: Vec<Vec<Segment>>) -> Vec<String> {
    let mut kept: Vec<Vec<Segment>> = Vec::new();
    for path in paths {
        if kept.iter().any(|other| path.starts_with(other)) {
            continue;
        }
        kept.retain(|other| !other.starts_with(&path));
        kept.push(path);
    }
    kept.iter().map(|path| display(path)).collect()
}

#[cfg(test)]
mod tests;
