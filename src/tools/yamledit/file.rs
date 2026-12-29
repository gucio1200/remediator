use anyhow::{Result, anyhow, bail};

use super::document::{Document, Lines};
use super::path::{Segment, parse_path};

pub fn get(content: &str, document: Option<&str>, key: &str) -> Option<String> {
    let path = parse_path(key).ok()?;
    let parsed = select(content, document).ok()?;
    let node = parsed.find(&path)?;
    parsed.value(node)
}

pub fn documents(content: &str) -> Vec<&str> {
    split(content)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(lines, _)| Some(&content[lines.first()?.0..lines.last()?.1]))
        .filter(|document| document.lines().any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#')))
        .collect()
}

pub fn select<'a>(text: &'a str, selector: Option<&str>) -> Result<Document<'a>> {
    let mut parsed = Vec::new();
    let mut failures = Vec::new();
    for (lines, first) in split(text)? {
        match Document::parse(text, lines, first) {
            Ok(document) if document.root.is_some() => parsed.push(document),
            Ok(_) => {}
            Err(error) => failures.push(error),
        }
    }
    let Some(selector) = selector else {
        if let Some(error) = failures.into_iter().next() {
            return Err(error);
        }
        return match parsed.len() {
            1 => Ok(parsed.remove(0)),
            0 => bail!("the file has no YAML document"),
            count => bail!("the file has {count} YAML documents; name one as Kind/name"),
        };
    };
    let (kind, name) = selector.split_once('/').ok_or_else(|| anyhow!("document {selector} is not written as Kind/name"))?;
    let mut matching: Vec<Document> = parsed
        .into_iter()
        .filter(|document| {
            document.text_at(&[Segment::Key("kind".into())]).as_deref() == Some(kind)
                && document.text_at(&[Segment::Key("metadata".into()), Segment::Key("name".into())]).as_deref() == Some(name)
        })
        .collect();
    match matching.len() {
        1 => Ok(matching.remove(0)),
        0 => match failures.into_iter().next() {
            Some(error) => Err(error.context(format!("no readable {selector} document in the file"))),
            None => bail!("the file has no {selector} document"),
        },
        count => bail!("{count} documents in the file match {selector}"),
    }
}

fn split(text: &str) -> Result<Vec<(Lines, usize)>> {
    let mut documents = Vec::new();
    let mut current = Vec::new();
    let mut first = 0;
    for (number, (start, end)) in line_spans(text).into_iter().enumerate() {
        let line = &text[start..end];
        if let Some(rest) = marker(line) {
            if !rest.is_empty() && !rest.starts_with('#') {
                bail!("line {}: content after a document marker is not supported", number + 1);
            }
            documents.push((std::mem::take(&mut current), first));
            first = number + 1;
        } else if current.is_empty() && line.starts_with('%') {
            first = number + 1;
        } else {
            current.push((start, end));
        }
    }
    documents.push((current, first));
    Ok(documents)
}

pub fn marker(line: &str) -> Option<&str> {
    ["---", "..."].into_iter().find_map(|mark| {
        let rest = line.strip_prefix(mark)?;
        (rest.is_empty() || rest.starts_with([' ', '\t'])).then(|| rest.trim_start())
    })
}

pub fn line_spans(text: &str) -> Lines {
    let mut spans = Vec::new();
    let mut start = if text.starts_with('\u{feff}') { '\u{feff}'.len_utf8() } else { 0 };
    while start <= text.len() {
        let end = text[start..].find('\n').map(|offset| start + offset);
        let stop = end.unwrap_or(text.len());
        let trimmed = if stop > start && text.as_bytes()[stop - 1] == b'\r' { stop - 1 } else { stop };
        if end.is_none() && start == text.len() {
            break;
        }
        spans.push((start, trimmed));
        match end {
            Some(end) => start = end + 1,
            None => break,
        }
    }
    spans
}
