use super::document::{Document, Kind};
use super::path::Segment;

impl Document<'_> {
    pub fn find(&self, path: &[Segment]) -> Option<usize> {
        let mut node = self.root?;
        for segment in path {
            node = self.resolve(node)?;
            node = match (segment, &self.nodes[node].kind) {
                (Segment::Key(key), Kind::Map(_)) => self.lookup(node, key, 0)?,
                (Segment::Index(index), Kind::Seq(items)) => items.get(*index)?.value,
                (Segment::Select(field, wanted), Kind::Seq(items)) => {
                    items.iter().map(|item| item.value).find(|&item| self.field(item, field).as_deref() == Some(wanted.as_str()))?
                }
                _ => return None,
            };
        }
        self.resolve(node)
    }

    pub fn field(&self, item: usize, field: &str) -> Option<String> {
        let item = self.resolve(item)?;
        let value = self.resolve(self.lookup(item, field, 0)?)?;
        self.scalar(value)
    }

    pub fn text_at(&self, path: &[Segment]) -> Option<String> {
        self.find(path).and_then(|node| self.scalar(node))
    }

    pub fn concrete(&self, path: &[Segment]) -> Vec<Segment> {
        let mut node = self.root;
        path.iter()
            .map(|segment| {
                let current = node.and_then(|id| self.resolve(id));
                let items = match current.map(|id| &self.nodes[id].kind) {
                    Some(Kind::Seq(items)) => Some(items),
                    _ => None,
                };
                let (next, concrete) = match segment {
                    Segment::Key(key) => (current.and_then(|id| self.lookup(id, key, 0)), segment.clone()),
                    Segment::Index(index) => (items.and_then(|items| items.get(*index)).map(|item| item.value), segment.clone()),
                    Segment::Select(field, wanted) => {
                        match items.and_then(|items| items.iter().position(|item| self.field(item.value, field).as_deref() == Some(wanted.as_str()))) {
                            Some(index) => (items.map(|items| items[index].value), Segment::Index(index)),
                            None => (None, segment.clone()),
                        }
                    }
                    Segment::Append => (None, segment.clone()),
                };
                node = next;
                concrete
            })
            .collect()
    }
}
