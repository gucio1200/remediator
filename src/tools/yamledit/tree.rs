use super::document::{Document, Kind};
use super::path::Segment;

#[derive(Clone, Copy)]
pub enum Holder {
    Root,
    Entry { colon_end: usize, column: usize },
    Item { dash_end: usize, column: usize },
}

#[derive(Clone)]
pub struct Parent {
    pub node: usize,
    pub holder: Holder,
    pub segment: Segment,
    pub merge: bool,
}

impl Document<'_> {
    pub fn children(&self, id: usize) -> Vec<usize> {
        match &self.nodes[id].kind {
            Kind::Map(entries) => entries.iter().map(|entry| entry.value).collect(),
            Kind::Seq(items) => items.iter().map(|item| item.value).collect(),
            _ => Vec::new(),
        }
    }

    pub fn subtree(&self, id: usize) -> Vec<usize> {
        let mut found = vec![id];
        let mut index = 0;
        while index < found.len() {
            found.extend(self.children(found[index]));
            index += 1;
        }
        found
    }

    pub fn parents(&self) -> Vec<Option<Parent>> {
        let mut parents = vec![None; self.nodes.len()];
        for (id, node) in self.nodes.iter().enumerate() {
            match &node.kind {
                Kind::Map(entries) => {
                    for entry in entries {
                        let holder = Holder::Entry { colon_end: entry.colon_end, column: entry.column };
                        parents[entry.value] = Some(Parent { node: id, holder, segment: Segment::Key(entry.key.clone()), merge: entry.merge });
                    }
                }
                Kind::Seq(items) => {
                    for (index, item) in items.iter().enumerate() {
                        let holder = Holder::Item { dash_end: item.dash_end, column: item.column };
                        parents[item.value] = Some(Parent { node: id, holder, segment: Segment::Index(index), merge: false });
                    }
                }
                _ => {}
            }
        }
        parents
    }

    pub fn path_of(&self, mut id: usize, parents: &[Option<Parent>]) -> Vec<Segment> {
        let mut path = Vec::new();
        while let Some(parent) = &parents[id] {
            path.push(parent.segment.clone());
            id = parent.node;
        }
        path.reverse();
        path
    }

    pub fn inside(&self, mut id: usize, root: usize, parents: &[Option<Parent>]) -> bool {
        loop {
            if id == root {
                return true;
            }
            match &parents[id] {
                Some(parent) => id = parent.node,
                None => return false,
            }
        }
    }

    pub fn flow_root_of(&self, mut id: usize, parents: &[Option<Parent>]) -> Option<(usize, Holder)> {
        let mut found = None;
        loop {
            let parent = parents[id].as_ref();
            if self.nodes[id].flow {
                found = Some((id, parent.map_or(Holder::Root, |parent| parent.holder)));
            }
            match parent {
                Some(parent) => id = parent.node,
                None => return found,
            }
        }
    }
}
