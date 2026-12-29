use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};

use super::decode::{decode_double, decode_single};
use super::document::{Document, Entry, Item, Kind, Lines, Props, Style};

impl<'a> Document<'a> {
    pub fn parse(text: &'a str, lines: Lines, first_line: usize) -> Result<Document<'a>> {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut document = Document { text, lines, first_line, newline, nodes: Vec::new(), anchors: HashMap::new(), root: None };
        document.root = document.parse_root()?;
        Ok(document)
    }

    fn parse_root(&mut self) -> Result<Option<usize>> {
        let Some(first) = self.next_content(0) else {
            return Ok(None);
        };
        let start = self.content_start(first);
        let (root, next) = self.node(first, start, -1, Place::Fresh, start)?;
        if let Some(extra) = self.next_content(next) {
            bail!("line {}: unexpected content", self.number(extra));
        }
        Ok(Some(root))
    }

    fn node(&mut self, line: usize, pos: usize, parent: isize, place: Place, head: usize) -> Result<(usize, usize)> {
        let (props, pos) = self.properties(line, pos);
        let rest = self.rest(line, pos);
        if rest.is_empty() || rest.starts_with('#') {
            return self.below(line, parent, place, head, props);
        }
        let fresh = place == Place::Fresh;
        let (id, next) = if fresh && self.dash(line, pos) {
            self.sequence(line, pos)?
        } else if fresh && (rest == "?" || rest.starts_with("? ")) {
            bail!("line {}: explicit keys (?) are not supported", self.number(line))
        } else if fresh && self.key_at(line, pos).is_some() {
            self.mapping(line, pos)?
        } else {
            match rest.as_bytes()[0] {
                b'*' => self.alias(line, pos)?,
                b'"' | b'\'' => self.quoted(line, pos)?,
                b'|' | b'>' => self.block_scalar(line, pos, parent)?,
                b'{' | b'[' => self.flow_root(pos)?,
                _ => self.plain(line, pos, parent),
            }
        };
        self.attach(id, props);
        Ok((id, next))
    }

    fn properties(&self, line: usize, pos: usize) -> (Props, usize) {
        let end = self.lines[line].1;
        let mut props = Props::default();
        let mut cursor = pos;
        loop {
            let rest = &self.text[cursor..end];
            let token = &rest[..rest.find([' ', '\t']).unwrap_or(rest.len())];
            if let Some(name) = token.strip_prefix('&').filter(|name| !name.is_empty()) {
                props.anchor = Some((name.to_string(), cursor, cursor + token.len()));
            } else if token.starts_with('!') && token != "!!merge" {
                props.tagged = true;
            } else {
                break;
            }
            props.start.get_or_insert(cursor);
            props.end = cursor + token.len();
            cursor = self.skip_blank(line, cursor + token.len());
        }
        (props, cursor)
    }

    fn below(&mut self, line: usize, parent: isize, place: Place, head: usize, props: Props) -> Result<(usize, usize)> {
        if let Some(next) = self.next_content(line + 1) {
            let column = self.indent(next);
            let start = self.content_start(next);
            let nested = column as isize > parent || (place == Place::Value && column as isize == parent && self.dash(next, start));
            if nested {
                let (id, after) = self.node(next, start, parent, Place::Fresh, head)?;
                self.attach(id, props);
                return Ok((id, after));
            }
        }
        let id = self.push(Kind::Empty, head, head, 0, false);
        self.attach(id, props);
        Ok((id, line + 1))
    }

    fn mapping(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let column = pos - self.lines[line].0;
        let mut entries = Vec::new();
        let (mut line, mut pos) = (line, pos);
        loop {
            let key = self.key_at(line, pos).ok_or_else(|| anyhow!("line {}: expected a key", self.number(line)))?;
            let value_start = self.skip_blank(line, key.colon_end);
            let (value, after) = self.node(line, value_start, column as isize, Place::Value, key.colon_end)?;
            entries.push(Entry { key: key.text, merge: key.merge, column, key_start: key.start, key_end: key.end, colon_end: key.colon_end, value });
            match self.next_content(after) {
                Some(next) if self.indent(next) == column => {
                    let start = self.content_start(next);
                    if self.dash(next, start) {
                        bail!("line {}: a list item where a key was expected", self.number(next));
                    }
                    line = next;
                    pos = start;
                }
                Some(next) if self.indent(next) > column => bail!("line {}: unexpected indentation", self.number(next)),
                _ => {
                    let start = entries.first().map(|entry| entry.key_start).unwrap_or(pos);
                    let end = entries.last().map(|entry| self.nodes[entry.value].end.max(entry.colon_end)).unwrap_or(pos);
                    return Ok((self.push(Kind::Map(entries), start, end, column, false), after));
                }
            }
        }
    }

    fn key_at(&self, line: usize, pos: usize) -> Option<KeyInfo> {
        let end = self.lines[line].1;
        let mut start = pos;
        let mut merge_tag = false;
        if let Some(after) = self.text[pos..end].strip_prefix("!!merge")
            && after.starts_with([' ', '\t'])
        {
            merge_tag = true;
            start = self.skip_blank(line, pos + "!!merge".len());
        }
        let rest = &self.text[start..end];
        let (text, plain, key_end) = match rest.as_bytes().first()? {
            b'"' => {
                let close = closing_on_line(rest, b'"')?;
                (decode_double(&rest[1..close]), false, start + close + 1)
            }
            b'\'' => {
                let close = closing_on_line(rest, b'\'')?;
                (decode_single(&rest[1..close]), false, start + close + 1)
            }
            byte if b"[]{}#&*!|>%@`,".contains(byte) => return None,
            _ => {
                let colon = plain_key_end(rest)?;
                let key = rest[..colon].trim_end();
                (key.to_string(), true, start + key.len())
            }
        };
        let after = &self.text[key_end..end];
        let spaces = after.len() - after.trim_start_matches([' ', '\t']).len();
        let tail = after[spaces..].strip_prefix(':')?;
        if !(tail.is_empty() || tail.starts_with([' ', '\t'])) {
            return None;
        }
        let merge = merge_tag || (plain && text == "<<");
        Some(KeyInfo { text, merge, start, end: key_end, colon_end: key_end + spaces + 1 })
    }

    fn sequence(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let column = pos - self.lines[line].0;
        let start = pos;
        let mut items = Vec::new();
        let (mut line, mut pos) = (line, pos);
        loop {
            let dash_end = pos + 1;
            let content = self.skip_blank(line, dash_end);
            let (value, after) = self.node(line, content, column as isize, Place::Fresh, dash_end)?;
            items.push(Item { column, dash_end, value });
            match self.next_content(after) {
                Some(next) if self.indent(next) == column && self.dash(next, self.content_start(next)) => {
                    line = next;
                    pos = self.content_start(next);
                }
                Some(next) if self.indent(next) > column => bail!("line {}: unexpected indentation", self.number(next)),
                _ => {
                    let end = items.last().map(|item| self.nodes[item.value].end.max(item.dash_end)).unwrap_or(pos);
                    return Ok((self.push(Kind::Seq(items), start, end, column, false), after));
                }
            }
        }
    }

    fn alias(&mut self, line: usize, pos: usize) -> Result<(usize, usize)> {
        let rest = self.rest(line, pos);
        let length = rest.find([' ', '\t']).unwrap_or(rest.len());
        let target = self.anchors.get(&rest[1..length]).copied();
        self.expect_end(line, pos + length)?;
        Ok((self.push(Kind::Alias(target), pos, pos + length, 0, false), line + 1))
    }

    fn quoted(&mut self, _line: usize, pos: usize) -> Result<(usize, usize)> {
        let quote = self.text.as_bytes()[pos];
        let close = self.closing(pos, quote)?;
        let last = self.line_of(close);
        self.expect_end(last, close + 1)?;
        let style = if quote == b'"' { Style::Double } else { Style::Single };
        Ok((self.push(Kind::Scalar(style), pos, close + 1, 0, false), last + 1))
    }

    fn block_scalar(&mut self, line: usize, pos: usize, parent: isize) -> Result<(usize, usize)> {
        let header = self.rest(line, pos).as_bytes();
        let mut length = 1;
        while length < header.len() && length <= 2 && matches!(header[length], b'+' | b'-' | b'1'..=b'9') {
            length += 1;
        }
        self.expect_end(line, pos + length)?;
        let mut content_indent = None;
        let mut last = None;
        let mut index = line + 1;
        while index < self.lines.len() {
            if self.blank(index) {
                index += 1;
                continue;
            }
            let indent = self.indent(index);
            if indent as isize <= parent || indent < *content_indent.get_or_insert(indent) {
                break;
            }
            last = Some(index);
            index += 1;
        }
        let style = if header[0] == b'|' { Style::Literal } else { Style::Folded };
        let end = last.map(|last| self.lines[last].1).unwrap_or(pos + length);
        let next = last.map(|last| last + 1).unwrap_or(line + 1);
        Ok((self.push(Kind::Scalar(style), pos, end, 0, false), next))
    }

    fn plain(&mut self, line: usize, pos: usize, parent: isize) -> (usize, usize) {
        let (mut end, mut commented) = self.plain_end(line, pos);
        let mut last = line;
        let mut index = line + 1;
        while !commented && index < self.lines.len() {
            if self.blank(index) {
                index += 1;
                continue;
            }
            if self.line(index).trim_start().starts_with('#') || self.indent(index) as isize <= parent {
                break;
            }
            (end, commented) = self.plain_end(index, self.content_start(index));
            last = index;
            index += 1;
        }
        (self.push(Kind::Scalar(Style::Plain), pos, end, 0, false), last + 1)
    }

    fn plain_end(&self, line: usize, pos: usize) -> (usize, bool) {
        let rest = self.rest(line, pos);
        let bytes = rest.as_bytes();
        let cut = (1..bytes.len()).find(|&index| bytes[index] == b'#' && matches!(bytes[index - 1], b' ' | b'\t'));
        let kept = &rest[..cut.unwrap_or(rest.len())];
        (pos + kept.trim_end().len(), cut.is_some())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Value,
    Fresh,
}

struct KeyInfo {
    text: String,
    merge: bool,
    start: usize,
    end: usize,
    colon_end: usize,
}

fn closing_on_line(rest: &str, quote: u8) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if quote == b'"' => index += 2,
            byte if byte == quote => {
                if quote == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                    index += 2;
                    continue;
                }
                return Some(index);
            }
            _ => index += 1,
        }
    }
    None
}

fn plain_key_end(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'#' if index > 0 && matches!(bytes[index - 1], b' ' | b'\t') => return None,
            b':' if matches!(bytes.get(index + 1), None | Some(b' ') | Some(b'\t')) => return (index > 0).then_some(index),
            _ => {}
        }
    }
    None
}
