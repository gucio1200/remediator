use anyhow::{Result, anyhow, bail};

use super::document::{Document, Kind};
use super::path::{Segment, display};
use super::quote::format_scalar;
use super::tree::Holder;
use super::value::{Block, NewValue, emit_lines, nest};
use super::write::{Edit, Plan, Spot};

impl Document<'_> {
    pub fn plan(&self, path: &[Segment], value: &NewValue) -> Result<Plan> {
        let mut node = self.root.ok_or_else(|| anyhow!("the document is empty"))?;
        let layout = self.layout();
        let mut holder = Holder::Root;
        let mut flow_root = None;
        let mut parent_flow = false;
        for (index, segment) in path.iter().enumerate() {
            let current = &self.nodes[node];
            if current.flow && flow_root.is_none() {
                flow_root = Some((node, holder));
            }
            let here = Spot { node, holder, parent_flow, flow_root, layout };
            let remaining = &path[index..];
            if let Some(plan) = self.unshare(here, &path[..index], remaining)? {
                return Ok(plan);
            }
            let next = match (segment, &current.kind) {
                (Segment::Key(name), Kind::Map(entries)) => match entries.iter().find(|entry| !entry.merge && entry.key == *name) {
                    Some(entry) => (entry.value, Holder::Entry { colon_end: entry.colon_end, column: entry.column }),
                    None if self.lookup(node, name, 0).is_some() => return self.inherit(here, &path[..=index], name),
                    None => return self.extend(here, remaining, value),
                },
                (Segment::Index(position), Kind::Seq(items)) => {
                    let item = items.get(*position).ok_or_else(|| anyhow!("{} has no item {position}", display(&path[..index])))?;
                    (item.value, Holder::Item { dash_end: item.dash_end, column: item.column })
                }
                (Segment::Select(field, wanted), Kind::Seq(items)) => {
                    let item = items
                        .iter()
                        .find(|item| self.field(item.value, field).as_deref() == Some(wanted.as_str()))
                        .ok_or_else(|| anyhow!("{} has no item with {field}={wanted}", display(&path[..index])))?;
                    (item.value, Holder::Item { dash_end: item.dash_end, column: item.column })
                }
                (Segment::Append, Kind::Seq(_)) => return self.append(here, value),
                (Segment::Key(_) | Segment::Append, _) if self.null(node) => return self.create(here, remaining, value),
                _ => bail!("{} is {}, so {} cannot be set", display(&path[..index]), self.describe(node), display(remaining)),
            };
            parent_flow = current.flow;
            (node, holder) = next;
        }
        let here = Spot { node, holder, parent_flow, flow_root, layout };
        if let Some(plan) = self.unshare(here, path, &[])? {
            return Ok(plan);
        }
        self.replace(here, value)
    }

    fn extend(&self, here: Spot, remaining: &[Segment], value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        if node.flow {
            if self.children(here.node).is_empty() && !here.parent_flow {
                return self.create(here, remaining, value);
            }
            return self.expand(here);
        }
        let block = nest(remaining, value.leaf())?;
        let lines = emit_lines(&block, node.indent, here.layout);
        let last = self.line_of(node.end);
        Ok(Plan::Done(vec![Edit::new(self.lines[last].1, self.lines[last].1, format!("{}{}", self.newline, lines.join(self.newline)))]))
    }

    fn create(&self, here: Spot, remaining: &[Segment], value: &NewValue) -> Result<Plan> {
        if here.parent_flow {
            return self.expand(here);
        }
        if self.nodes[here.node].tagged {
            bail!("{} has an explicit YAML tag; edit it by hand", display(remaining));
        }
        let block = nest(remaining, value.leaf())?;
        Ok(Plan::Done(self.replace_with_block(here, &block)))
    }

    fn append(&self, here: Spot, value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        let Kind::Seq(items) = &node.kind else {
            bail!("only lists can be appended to");
        };
        if node.flow {
            if let Some(token) = value.token(true) {
                let edit = match items.last() {
                    Some(item) => Edit::new(self.nodes[item.value].end, self.nodes[item.value].end, format!(", {token}")),
                    None => Edit::new(node.start + 1, node.start + 1, token),
                };
                return Ok(Plan::Done(vec![edit]));
            }
            if items.is_empty() && !here.parent_flow {
                return self.create(here, &[Segment::Append], value);
            }
            return self.expand(here);
        }
        let lines = emit_lines(&Block::Seq(vec![value.leaf()]), node.indent, here.layout);
        let last = self.line_of(node.end);
        Ok(Plan::Done(vec![Edit::new(self.lines[last].1, self.lines[last].1, format!("{}{}", self.newline, lines.join(self.newline)))]))
    }

    fn replace(&self, here: Spot, value: &NewValue) -> Result<Plan> {
        let node = &self.nodes[here.node];
        let scalar = matches!(node.kind, Kind::Scalar(_));
        if node.tagged && !(scalar && !matches!(value, NewValue::Block(_))) {
            bail!("the value has an explicit YAML tag; edit it by hand");
        }
        match value {
            NewValue::Block(_) if here.parent_flow => self.expand(here),
            NewValue::Block(block) => Ok(Plan::Done(self.replace_with_block(here, block))),
            _ => {
                let token = match (value, &node.kind) {
                    (NewValue::Scalar { text, explicit }, Kind::Scalar(style)) => {
                        format_scalar(text, *explicit, Some((*style, &self.text[node.start..node.end])), here.parent_flow)
                    }
                    _ => value.token(here.parent_flow).unwrap_or_default(),
                };
                Ok(Plan::Done(self.replace_with_token(here, token)))
            }
        }
    }
}
