use anyhow::{Result, anyhow, bail};

use super::decode::fold;
use super::document::{Document, Kind, Style};
use super::file::{line_spans, marker};
use super::path::{Segment, display};
use super::quote::{double, format_key, format_scalar};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewValue {
    Scalar { text: String, explicit: bool },
    Raw(String),
    Block(Block),
}

impl NewValue {
    pub fn parse(value: &str) -> Result<NewValue> {
        if value.trim().is_empty() {
            bail!("the value is empty");
        }
        let lines = line_spans(value);
        if lines.iter().any(|&(start, end)| marker(&value[start..end]).is_some()) {
            bail!("the value must be a single YAML document");
        }
        let parsed = Document::parse(value, lines, 0)?;
        let root = parsed.root.ok_or_else(|| anyhow!("the value is empty"))?;
        if parsed.nodes.iter().any(|node| node.anchor.is_some() || node.tagged || matches!(node.kind, Kind::Alias(_))) {
            bail!("anchors, aliases and tags are not supported in values");
        }
        let node = &parsed.nodes[root];
        Ok(match &node.kind {
            Kind::Map(entries) if entries.is_empty() => NewValue::Raw("{}".into()),
            Kind::Seq(items) if items.is_empty() => NewValue::Raw("[]".into()),
            Kind::Map(_) | Kind::Seq(_) => NewValue::Block(parsed.block_of(root)?),
            Kind::Scalar(Style::Plain) => NewValue::Scalar { text: fold(&value[node.start..node.end]), explicit: false },
            Kind::Scalar(Style::Single | Style::Double) => NewValue::Scalar { text: parsed.scalar(root).unwrap_or_default(), explicit: true },
            Kind::Scalar(_) => bail!("block scalars (| or >) are not supported in values"),
            Kind::Empty | Kind::Alias(_) => bail!("the value is empty"),
        })
    }

    pub fn token(&self, flow: bool) -> Option<String> {
        match self {
            NewValue::Scalar { text, explicit } => Some(format_scalar(text, *explicit, None, flow)),
            NewValue::Raw(raw) => Some(raw.clone()),
            NewValue::Block(_) => None,
        }
    }

    pub fn leaf(&self) -> Block {
        match self {
            NewValue::Block(block) => block.clone(),
            other => Block::Leaf(other.token(false).unwrap_or_default()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Map(Vec<(String, Block)>),
    Seq(Vec<Block>),
    Leaf(String),
}

pub fn nest(segments: &[Segment], leaf: Block) -> Result<Block> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(leaf);
    };
    let child = nest(rest, leaf)?;
    match first {
        Segment::Key(name) => Ok(Block::Map(vec![(format_key(name), child)])),
        Segment::Append => Ok(Block::Seq(vec![child])),
        other => bail!("cannot create {} because the list does not exist", display(std::slice::from_ref(other))),
    }
}

#[derive(Clone, Copy)]
pub struct Layout {
    pub step: usize,
    pub sequence: usize,
}

impl Document<'_> {
    pub fn layout(&self) -> Layout {
        let mut step = None;
        let mut sequence = None;
        for node in self.nodes.iter().filter(|node| !node.flow) {
            let Kind::Map(entries) = &node.kind else { continue };
            for entry in entries {
                let value = &self.nodes[entry.value];
                match value.kind {
                    _ if value.flow => {}
                    Kind::Map(_) if step.is_none() => step = value.indent.checked_sub(entry.column).filter(|offset| *offset > 0),
                    Kind::Seq(_) if sequence.is_none() => sequence = value.indent.checked_sub(entry.column),
                    _ => {}
                }
            }
        }
        let step = step.unwrap_or(2);
        Layout { step, sequence: sequence.unwrap_or(step) }
    }

    pub fn block_of(&self, id: usize) -> Result<Block> {
        let node = &self.nodes[id];
        let member = |child: usize| -> Result<Block> {
            if self.nodes[child].anchor.is_some() {
                bail!("a value inside is shared through a YAML anchor");
            }
            self.block_of(child)
        };
        Ok(match &node.kind {
            Kind::Map(entries) => Block::Map(
                entries
                    .iter()
                    .map(|entry| Ok((self.text[entry.key_start..entry.key_end].to_string(), member(entry.value)?)))
                    .collect::<Result<_>>()?,
            ),
            Kind::Seq(items) => Block::Seq(items.iter().map(|item| member(item.value)).collect::<Result<_>>()?),
            Kind::Empty => Block::Leaf(String::new()),
            Kind::Alias(_) => Block::Leaf(self.text[node.props..node.end].to_string()),
            Kind::Scalar(Style::Literal | Style::Folded) => bail!("block scalars (| or >) cannot be moved"),
            Kind::Scalar(_) => {
                let raw = &self.text[node.props..node.end];
                if raw.contains('\n') { Block::Leaf(double(&self.scalar(id).unwrap_or_default())) } else { Block::Leaf(raw.to_string()) }
            }
        })
    }
}

pub fn emit_lines(block: &Block, indent: usize, layout: Layout) -> Vec<String> {
    let mut lines = Vec::new();
    emit(block, indent, layout, &mut lines);
    lines
}

fn emit(block: &Block, indent: usize, layout: Layout, lines: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    match block {
        Block::Map(entries) => {
            for (key, child) in entries {
                match inline(child) {
                    Some(text) if text.is_empty() => lines.push(format!("{pad}{key}:")),
                    Some(text) => lines.push(format!("{pad}{key}: {text}")),
                    None => {
                        lines.push(format!("{pad}{key}:"));
                        let offset = if matches!(child, Block::Seq(_)) { layout.sequence } else { layout.step };
                        emit(child, indent + offset, layout, lines);
                    }
                }
            }
        }
        Block::Seq(items) => {
            for item in items {
                match inline(item) {
                    Some(text) if text.is_empty() => lines.push(format!("{pad}-")),
                    Some(text) => lines.push(format!("{pad}- {text}")),
                    None => {
                        for (index, line) in emit_lines(item, 0, layout).into_iter().enumerate() {
                            lines.push(if index == 0 { format!("{pad}- {line}") } else { format!("{pad}  {line}") });
                        }
                    }
                }
            }
        }
        Block::Leaf(text) => lines.push(format!("{pad}{text}")),
    }
}

pub fn inline(block: &Block) -> Option<String> {
    match block {
        Block::Leaf(text) => Some(text.clone()),
        Block::Map(entries) if entries.is_empty() => Some("{}".into()),
        Block::Seq(items) if items.is_empty() => Some("[]".into()),
        _ => None,
    }
}
