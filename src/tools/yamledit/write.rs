use anyhow::{Result, anyhow, bail};

use super::document::{Document, Kind};
use super::path::Segment;
use super::tree::Holder;
use super::value::{Block, Layout, emit_lines, inline};

pub enum Plan {
    Expand(Vec<Edit>),
    Local(Vec<Edit>, Vec<Segment>),
    Done(Vec<Edit>),
}

pub struct Edit {
    start: usize,
    end: usize,
    text: String,
}

impl Edit {
    pub fn new(start: usize, end: usize, text: impl Into<String>) -> Edit {
        Edit { start, end, text: text.into() }
    }
}

pub fn apply(text: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by(|a, b| b.start.cmp(&a.start).then(b.end.cmp(&a.end)));
    let mut updated = text.to_string();
    for edit in edits {
        updated.replace_range(edit.start..edit.end, &edit.text);
    }
    updated
}

#[derive(Clone, Copy)]
pub struct Spot {
    pub node: usize,
    pub holder: Holder,
    pub parent_flow: bool,
    pub flow_root: Option<(usize, Holder)>,
    pub layout: Layout,
}

impl Document<'_> {
    pub fn expand(&self, here: Spot) -> Result<Plan> {
        let (id, holder) = here.flow_root.ok_or_else(|| anyhow!("no flow collection to expand"))?;
        let block = self.block_of(id)?;
        if inline(&block).is_some() {
            bail!("an empty flow collection cannot be expanded");
        }
        Ok(Plan::Expand(self.replace_with_block(Spot { node: id, holder, ..here }, &block)))
    }

    pub fn replace_with_block(&self, here: Spot, replacement: &Block) -> Vec<Edit> {
        self.replace_with_lines(here, &emit_lines(replacement, 0, here.layout), matches!(replacement, Block::Seq(_)))
    }

    pub fn replace_with_lines(&self, here: Spot, lines: &[String], seq: bool) -> Vec<Edit> {
        let node = &self.nodes[here.node];
        let block = !node.flow && matches!(node.kind, Kind::Map(_) | Kind::Seq(_));
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        let text = |indent: usize| indented(lines, indent).join(self.newline);
        match here.holder {
            Holder::Entry { colon_end, column } => {
                let indent = match &node.kind {
                    Kind::Map(_) if block && !seq => node.indent,
                    Kind::Seq(_) if block && seq => node.indent,
                    _ if seq => column + here.layout.sequence,
                    _ => column + here.layout.step,
                };
                if block {
                    return vec![Edit::new(self.lines[first].0, self.lines[last].1, text(indent))];
                }
                let end = node.end.max(colon_end);
                let line_end = self.lines[self.line_of(end)].1;
                vec![Edit::new(self.after_props(here.node, colon_end), end, String::new()), Edit::new(line_end, line_end, format!("{}{}", self.newline, text(indent)))]
            }
            Holder::Item { dash_end, column } => {
                let end = if block { self.lines[last].1 } else { node.end.max(dash_end) };
                let kept = self.after_props(here.node, dash_end);
                if kept > dash_end {
                    return vec![Edit::new(kept, end, format!("{}{}", self.newline, text(column + 2)))];
                }
                let pad = " ".repeat(column + 2);
                let compact: Vec<String> =
                    lines.iter().enumerate().map(|(index, line)| if index == 0 || line.is_empty() { line.clone() } else { format!("{pad}{line}") }).collect();
                vec![Edit::new(dash_end, end, format!(" {}", compact.join(self.newline)))]
            }
            Holder::Root => {
                let column = node.start - self.lines[first].0;
                vec![Edit::new(self.lines[first].0, self.lines[last].1, text(column))]
            }
        }
    }

    pub fn replace_with_token(&self, here: Spot, token: String) -> Vec<Edit> {
        let node = &self.nodes[here.node];
        let block = !node.flow && matches!(node.kind, Kind::Map(_) | Kind::Seq(_));
        if matches!(node.kind, Kind::Empty) {
            let at = node.props_end.unwrap_or(node.start).max(node.start);
            return vec![Edit::new(at, at, format!(" {token}"))];
        }
        if !block {
            return vec![Edit::new(node.start, node.end, token)];
        }
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        match Self::indicator(here.holder) {
            Some(at) if self.line_of(at) < first => {
                let at = self.after_props(here.node, at);
                vec![Edit::new(at, at, format!(" {token}")), Edit::new(self.lines[first - 1].1, self.lines[last].1, String::new())]
            }
            _ => vec![Edit::new(node.start, self.lines[last].1, token)],
        }
    }

    fn after_props(&self, id: usize, indicator: usize) -> usize {
        match self.nodes[id].props_end {
            Some(end) if end > indicator && self.line_of(end) == self.line_of(indicator) => end,
            _ => indicator,
        }
    }

    pub fn indicator(holder: Holder) -> Option<usize> {
        match holder {
            Holder::Entry { colon_end, .. } => Some(colon_end),
            Holder::Item { dash_end, .. } => Some(dash_end),
            Holder::Root => None,
        }
    }
}

pub fn indented(lines: &[String], indent: usize) -> Vec<String> {
    let pad = " ".repeat(indent);
    lines.iter().map(|line| if line.is_empty() { String::new() } else { format!("{pad}{line}") }).collect()
}
