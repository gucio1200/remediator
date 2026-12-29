use super::document::{Document, Kind};

impl Document<'_> {
    pub fn resolve(&self, mut id: usize) -> Option<usize> {
        for _ in 0..32 {
            match self.nodes[id].kind {
                Kind::Alias(Some(target)) => id = target,
                Kind::Alias(None) => return None,
                _ => return Some(id),
            }
        }
        None
    }

    pub fn lookup(&self, map: usize, key: &str, depth: usize) -> Option<usize> {
        let (map, index) = self.source(map, key, depth)?;
        match &self.nodes[map].kind {
            Kind::Map(entries) => Some(entries[index].value),
            _ => None,
        }
    }

    pub fn source(&self, map: usize, key: &str, depth: usize) -> Option<(usize, usize)> {
        let Kind::Map(entries) = &self.nodes[map].kind else {
            return None;
        };
        if let Some(index) = entries.iter().position(|entry| !entry.merge && entry.key == key) {
            return Some((map, index));
        }
        if depth > 16 {
            return None;
        }
        entries
            .iter()
            .filter(|entry| entry.merge)
            .flat_map(|entry| self.merge_sources(entry.value))
            .find_map(|source| self.source(source, key, depth + 1))
    }

    pub fn explicit(&self, map: usize, key: &str) -> bool {
        matches!(&self.nodes[map].kind, Kind::Map(entries) if entries.iter().any(|entry| !entry.merge && entry.key == key))
    }

    pub fn merged(&self, map: usize) -> Vec<usize> {
        match &self.nodes[map].kind {
            Kind::Map(entries) => entries.iter().filter(|entry| entry.merge).flat_map(|entry| self.merge_sources(entry.value)).collect(),
            _ => Vec::new(),
        }
    }

    fn merge_sources(&self, id: usize) -> Vec<usize> {
        let Some(id) = self.resolve(id) else {
            return Vec::new();
        };
        match &self.nodes[id].kind {
            Kind::Map(_) => vec![id],
            Kind::Seq(items) => items
                .iter()
                .filter_map(|item| self.resolve(item.value))
                .filter(|&source| matches!(self.nodes[source].kind, Kind::Map(_)))
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn users(&self, anchor: usize) -> Vec<usize> {
        self.nodes.iter().enumerate().filter(|(_, node)| matches!(node.kind, Kind::Alias(Some(target)) if target == anchor)).map(|(id, _)| id).collect()
    }
}
