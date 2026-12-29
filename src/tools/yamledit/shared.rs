use anyhow::{Context, Result, anyhow, bail};

use super::document::{Document, Entry, Kind};
use super::path::{Segment, display};
use super::quote::double;
use super::tree::Parent;
use super::value::{Block, Layout, emit_lines};
use super::write::{Edit, Plan, Spot, indented};

impl Document<'_> {
    pub fn unshare(&self, here: Spot, at: &[Segment], remaining: &[Segment]) -> Result<Option<Plan>> {
        let shared = || format!("{} is shared through a YAML anchor", display(at));
        if let Kind::Alias(target) = self.nodes[here.node].kind {
            let target = target.ok_or_else(|| anyhow!("{} is an alias of an unknown anchor", display(at)))?;
            return self.unalias(here, target, at).map(Some).with_context(shared);
        }
        let anchored: Vec<usize> = if remaining.is_empty() {
            self.subtree(here.node).into_iter().filter(|&id| self.nodes[id].anchor.is_some()).collect()
        } else {
            self.nodes[here.node].anchor.map(|_| here.node).into_iter().collect()
        };
        if anchored.is_empty() {
            return Ok(None);
        }
        let parents = self.parents();
        for anchor in anchored {
            for user in self.users(anchor) {
                if remaining.is_empty() && self.inside(user, here.node, &parents) {
                    continue;
                }
                if let Some(plan) = self.keep(user, anchor, remaining, &parents, here.layout).with_context(shared)? {
                    return Ok(Some(plan));
                }
            }
        }
        Ok(None)
    }

    fn unalias(&self, here: Spot, target: usize, at: &[Segment]) -> Result<Plan> {
        if here.parent_flow {
            return self.expand(here);
        }
        let node = &self.nodes[here.node];
        let edits = match self.nodes[target].kind {
            Kind::Map(_) => self.replace_with_lines(here, &[format!("<<: {}", &self.text[node.start..node.end])], false),
            _ => self.copy_into(here, target)?,
        };
        Ok(Plan::Local(edits, at.to_vec()))
    }

    fn keep(&self, user: usize, anchor: usize, remaining: &[Segment], parents: &[Option<Parent>], layout: Layout) -> Result<Option<Plan>> {
        let Some(parent) = parents[user].clone() else {
            return Ok(None);
        };
        if parent.merge {
            return self.keep_merged(parent.node, anchor, remaining, parents, layout);
        }
        if let Some(grand) = parents[parent.node].as_ref().filter(|grand| grand.merge && matches!(self.nodes[parent.node].kind, Kind::Seq(_))) {
            return self.keep_merged(grand.node, anchor, remaining, parents, layout);
        }
        let here = Spot { node: user, holder: parent.holder, parent_flow: self.nodes[parent.node].flow, flow_root: self.flow_root_of(parent.node, parents), layout };
        if here.parent_flow {
            return self.expand(here).map(Some);
        }
        let merge = matches!(self.nodes[anchor].kind, Kind::Map(_)) && matches!(remaining.first(), Some(Segment::Key(key)) if self.lookup(anchor, key, 0).is_some());
        let edits = if merge {
            let node = &self.nodes[user];
            self.replace_with_lines(here, &[format!("<<: {}", &self.text[node.start..node.end])], false)
        } else {
            self.copy_into(here, anchor)?
        };
        Ok(Some(Plan::Local(edits, self.path_of(user, parents))))
    }

    fn keep_merged(&self, mapping: usize, anchor: usize, remaining: &[Segment], parents: &[Option<Parent>], layout: Layout) -> Result<Option<Plan>> {
        let at = self.path_of(mapping, parents);
        if let Some(Segment::Key(key)) = remaining.first() {
            if self.explicit(mapping, key) {
                return Ok(None);
            }
            let sources = self.merged(mapping);
            if sources.iter().take_while(|&&source| source != anchor).any(|&source| self.lookup(source, key, 0).is_some()) {
                return Ok(None);
            }
            if let Some((source, index)) = self.source(mapping, key, 0) {
                if let Some(root) = self.flow_root_of(mapping, parents) {
                    return self.expand(Spot { node: root.0, holder: root.1, parent_flow: false, flow_root: Some(root), layout }).map(Some);
                }
                let at = [at, vec![Segment::Key(key.clone())]].concat();
                return Ok(Some(Plan::Local(vec![self.add_entry(mapping, source, index, layout)?], at)));
            }
        }
        self.unmerge(mapping, anchor, &at, parents, layout).map(Some)
    }

    fn unmerge(&self, mapping: usize, anchor: usize, at: &[Segment], parents: &[Option<Parent>], layout: Layout) -> Result<Plan> {
        let refused = |reason: &str| anyhow!("{} {reason}, so it cannot keep its current values; edit it by hand", display(at));
        let Kind::Map(entries) = &self.nodes[mapping].kind else {
            return Err(refused("is not a mapping"));
        };
        let merges: Vec<&Entry> = entries.iter().filter(|entry| entry.merge).collect();
        let [merge] = merges.as_slice() else {
            return Err(refused("has more than one merge key"));
        };
        if !matches!(self.nodes[merge.value].kind, Kind::Alias(Some(target)) if target == anchor) {
            return Err(refused("merges a list of anchors"));
        }
        let Kind::Map(sources) = &self.nodes[anchor].kind else {
            return Err(refused("merges a value that is not a mapping"));
        };
        if let Some(root) = self.flow_root_of(mapping, parents) {
            return self.expand(Spot { node: root.0, holder: root.1, parent_flow: false, flow_root: Some(root), layout });
        }
        let column = self.nodes[mapping].indent;
        let mut lines = Vec::new();
        for (index, entry) in sources.iter().enumerate() {
            if entry.merge || !self.explicit(mapping, &entry.key) {
                lines.extend(self.entry_lines(anchor, index, column, layout)?);
            }
        }
        let line = self.line_of(merge.key_start);
        let start = self.lines[line].0 + merge.column;
        let last = self.line_of(self.nodes[merge.value].end);
        let Some(first) = lines.first_mut() else {
            let whole = match (self.lines.get(last + 1), line.checked_sub(1)) {
                (Some(next), _) => Some((self.lines[line].0, next.0)),
                (None, Some(previous)) => Some((self.lines[previous].1, self.lines[last].1)),
                _ => None,
            };
            return match whole {
                Some((from, to)) if entries.len() > 1 && start == self.content_start(line) => Ok(Plan::Local(vec![Edit::new(from, to, String::new())], at.to_vec())),
                _ => Err(refused("would be left without its merge key")),
            };
        };
        *first = first.trim_start().to_string();
        Ok(Plan::Local(vec![Edit::new(start, self.lines[last].1, lines.join(self.newline))], at.to_vec()))
    }

    pub fn inherit(&self, here: Spot, at: &[Segment], name: &str) -> Result<Plan> {
        if self.nodes[here.node].flow {
            return self.expand(here);
        }
        let (source, index) = self.source(here.node, name, 0).ok_or_else(|| anyhow!("{} has no value to copy", display(at)))?;
        Ok(Plan::Local(vec![self.add_entry(here.node, source, index, here.layout)?], at.to_vec()))
    }

    fn add_entry(&self, mapping: usize, source: usize, index: usize, layout: Layout) -> Result<Edit> {
        let node = &self.nodes[mapping];
        let lines = self.entry_lines(source, index, node.indent, layout)?;
        let end = self.lines[self.line_of(node.end)].1;
        Ok(Edit::new(end, end, format!("{}{}", self.newline, lines.join(self.newline))))
    }

    fn entry_lines(&self, map: usize, index: usize, column: usize, layout: Layout) -> Result<Vec<String>> {
        let Kind::Map(entries) = &self.nodes[map].kind else {
            bail!("only mapping entries can be copied");
        };
        let entry = &entries[index];
        let value = &self.nodes[entry.value];
        let cuts = self.cuts(entry.value);
        if !self.nodes[map].flow {
            let start = self.lines[self.line_of(entry.key_start)].0 + entry.column;
            let lines = self.relative_lines(start, value.end.max(entry.colon_end), entry.column, &cuts);
            return Ok(indented(&lines, column));
        }
        let key = &self.text[entry.key_start..entry.key_end];
        let text = strip(self.text, value.props, value.end, &cuts);
        if text.trim().is_empty() {
            return Ok(vec![format!("{}{key}:", " ".repeat(column))]);
        }
        if !text.contains('\n') {
            return Ok(vec![format!("{}{key}: {}", " ".repeat(column), text.trim())]);
        }
        if value.tagged {
            bail!("{key} has an explicit YAML tag; edit it by hand");
        }
        Ok(emit_lines(&Block::Map(vec![(key.to_string(), self.block_of(entry.value)?)]), column, layout))
    }

    fn copy_into(&self, here: Spot, source: usize) -> Result<Vec<Edit>> {
        let node = &self.nodes[source];
        if node.tagged {
            bail!("the shared value has an explicit YAML tag; edit it by hand");
        }
        let cuts = self.cuts(source);
        Ok(match &node.kind {
            Kind::Map(_) | Kind::Seq(_) if !node.flow => {
                let start = self.lines[self.line_of(node.start)].0 + node.indent;
                let lines = self.relative_lines(start, node.end, node.indent, &cuts);
                self.replace_with_lines(here, &lines, matches!(node.kind, Kind::Seq(_)))
            }
            Kind::Empty => {
                let alias = &self.nodes[here.node];
                vec![Edit::new(Self::indicator(here.holder).unwrap_or(alias.start), alias.end, String::new())]
            }
            _ => {
                let text = strip(self.text, node.start, node.end, &cuts);
                if !text.contains('\n') {
                    self.replace_with_token(here, text)
                } else if let Kind::Scalar(_) = node.kind {
                    self.replace_with_token(here, double(&self.scalar(source).unwrap_or_default()))
                } else {
                    let block = self.block_of(source)?;
                    self.replace_with_lines(here, &emit_lines(&block, 0, here.layout), matches!(block, Block::Seq(_)))
                }
            }
        })
    }

    fn relative_lines(&self, start: usize, end: usize, base: usize, cuts: &[(usize, usize)]) -> Vec<String> {
        let first = self.line_of(start);
        (first..=self.line_of(end))
            .map(|index| {
                let (line_start, line_end) = self.lines[index];
                if index == first {
                    return strip(self.text, start, line_end, cuts);
                }
                let line = strip(self.text, line_start, line_end, cuts);
                let spaces = line.len() - line.trim_start_matches(' ').len();
                format!("{}{}", " ".repeat(spaces.saturating_sub(base)), &line[spaces..])
            })
            .collect()
    }

    fn cuts(&self, id: usize) -> Vec<(usize, usize)> {
        let mut cuts: Vec<(usize, usize)> = self.subtree(id).into_iter().filter_map(|node| self.nodes[node].anchor).map(|span| self.cut(span)).collect();
        cuts.sort_unstable();
        cuts
    }

    fn cut(&self, (start, end): (usize, usize)) -> (usize, usize) {
        let (line_start, line_end) = self.lines[self.line_of(start)];
        let bytes = self.text.as_bytes();
        let blank = |offset: usize| matches!(bytes[offset], b' ' | b'\t');
        let stop = (end..line_end).find(|&offset| !blank(offset)).unwrap_or(line_end);
        if stop < line_end {
            return (start, stop);
        }
        let begin = (line_start..start).rev().take_while(|&offset| blank(offset)).last().unwrap_or(start);
        (begin, line_end)
    }
}

fn strip(text: &str, from: usize, to: usize, cuts: &[(usize, usize)]) -> String {
    let mut kept = String::new();
    let mut cursor = from;
    for &(start, end) in cuts.iter().filter(|(start, end)| *start >= from && *end <= to) {
        if start >= cursor {
            kept.push_str(&text[cursor..start]);
        }
        cursor = cursor.max(end);
    }
    kept.push_str(&text[cursor..to]);
    kept
}
