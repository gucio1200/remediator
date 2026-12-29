use std::collections::HashMap;

use anyhow::{Result, bail};

pub type Lines = Vec<(usize, usize)>;

pub struct Document<'a> {
    pub text: &'a str,
    pub lines: Lines,
    pub first_line: usize,
    pub newline: &'static str,
    pub nodes: Vec<Node>,
    pub anchors: HashMap<String, usize>,
    pub root: Option<usize>,
}

#[derive(Debug)]
pub struct Node {
    pub kind: Kind,
    pub anchor: Option<(usize, usize)>,
    pub tagged: bool,
    pub flow: bool,
    pub props: usize,
    pub props_end: Option<usize>,
    pub start: usize,
    pub end: usize,
    pub indent: usize,
}

#[derive(Debug)]
pub enum Kind {
    Map(Vec<Entry>),
    Seq(Vec<Item>),
    Scalar(Style),
    Alias(Option<usize>),
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Plain,
    Single,
    Double,
    Literal,
    Folded,
}

#[derive(Debug)]
pub struct Entry {
    pub key: String,
    pub merge: bool,
    pub column: usize,
    pub key_start: usize,
    pub key_end: usize,
    pub colon_end: usize,
    pub value: usize,
}

#[derive(Debug)]
pub struct Item {
    pub column: usize,
    pub dash_end: usize,
    pub value: usize,
}

#[derive(Default)]
pub struct Props {
    pub start: Option<usize>,
    pub end: usize,
    pub anchor: Option<(String, usize, usize)>,
    pub tagged: bool,
}

impl<'a> Document<'a> {
    pub fn push(&mut self, kind: Kind, start: usize, end: usize, indent: usize, flow: bool) -> usize {
        self.nodes.push(Node { kind, anchor: None, tagged: false, flow, props: start, props_end: None, start, end, indent });
        self.nodes.len() - 1
    }

    pub fn attach(&mut self, id: usize, props: Props) {
        let node = &mut self.nodes[id];
        if let Some(start) = props.start {
            node.props = node.props.min(start);
            node.props_end = Some(props.end);
        }
        node.tagged |= props.tagged;
        if let Some((name, start, end)) = props.anchor {
            node.anchor = Some((start, end));
            self.anchors.insert(name, id);
        }
    }

    pub fn span(&self) -> (usize, usize) {
        (self.lines.first().map_or(0, |line| line.0), self.lines.last().map_or(0, |line| line.1))
    }

    pub fn limit(&self) -> usize {
        self.lines.last().map(|line| line.1).unwrap_or(0)
    }

    pub fn line(&self, index: usize) -> &'a str {
        &self.text[self.lines[index].0..self.lines[index].1]
    }

    pub fn rest(&self, line: usize, offset: usize) -> &'a str {
        &self.text[offset..self.lines[line].1]
    }

    pub fn number(&self, index: usize) -> usize {
        self.first_line + index + 1
    }

    pub fn line_of(&self, offset: usize) -> usize {
        match self.lines.binary_search_by(|line| line.0.cmp(&offset)) {
            Ok(index) => index,
            Err(index) => index.saturating_sub(1),
        }
    }

    pub fn indent(&self, index: usize) -> usize {
        let line = self.line(index);
        line.len() - line.trim_start_matches(' ').len()
    }

    pub fn content_start(&self, index: usize) -> usize {
        self.lines[index].0 + self.indent(index)
    }

    pub fn blank(&self, index: usize) -> bool {
        self.line(index).trim().is_empty()
    }

    fn skippable(&self, index: usize) -> bool {
        let trimmed = self.line(index).trim_start();
        trimmed.is_empty() || trimmed.starts_with('#')
    }

    pub fn next_content(&self, from: usize) -> Option<usize> {
        (from..self.lines.len()).find(|&index| !self.skippable(index))
    }

    pub fn skip_blank(&self, line: usize, offset: usize) -> usize {
        let rest = self.rest(line, offset);
        offset + rest.len() - rest.trim_start_matches([' ', '\t']).len()
    }

    pub fn dash(&self, line: usize, offset: usize) -> bool {
        let rest = self.rest(line, offset);
        rest == "-" || rest.starts_with("- ") || rest.starts_with("-\t")
    }

    pub fn expect_end(&self, line: usize, offset: usize) -> Result<()> {
        let tail = self.rest(line, offset).trim_start();
        if tail.is_empty() || tail.starts_with('#') {
            return Ok(());
        }
        bail!("line {}: unexpected text after a value", self.number(line))
    }

    pub fn closing(&self, pos: usize, quote: u8) -> Result<usize> {
        let bytes = self.text.as_bytes();
        let limit = self.limit();
        let mut index = pos + 1;
        while index < limit {
            match bytes[index] {
                b'\\' if quote == b'"' => index += 2,
                byte if byte == quote => {
                    if quote == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                        index += 2;
                        continue;
                    }
                    return Ok(index);
                }
                _ => index += 1,
            }
        }
        bail!("line {}: unterminated quoted value", self.number(self.line_of(pos)))
    }
}
