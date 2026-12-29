use anyhow::anyhow;
use serde_saphyr::granit_parser::{Event, Parser};

#[derive(Clone, Debug, PartialEq)]
enum Content {
    Scalar(String),
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Alias,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    shared: bool,
    content: Content,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Segment {
    Key(String),
    Index(usize),
    Match(String, String),
    Append,
}

impl Node {
    fn empty() -> Node {
        Node { shared: false, content: Content::Scalar(String::new()) }
    }

    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries().iter().find(|(name, _)| name == key).map(|(_, node)| node)
    }

    fn entries(&self) -> &[(String, Node)] {
        match &self.content {
            Content::Map(entries) => entries,
            _ => &[],
        }
    }

    pub fn items(&self) -> &[Node] {
        match &self.content {
            Content::Seq(items) => items,
            _ => &[],
        }
    }

    pub fn text(&self) -> Option<&str> {
        match &self.content {
            Content::Scalar(text) => Some(text),
            _ => None,
        }
    }

    fn child(&self, segment: &Segment) -> Option<&Node> {
        match segment {
            Segment::Key(key) => self.get(key),
            Segment::Index(index) => self.items().get(*index),
            Segment::Match(field, value) => self.items().iter().find(|item| item.get(field).and_then(Node::text) == Some(value.as_str())),
            Segment::Append => None,
        }
    }

    pub fn at(&self, key: &str) -> Option<&Node> {
        segments(key).iter().try_fold(self, |node, segment| node.child(segment))
    }

    pub fn shared_along(&self, key: &str) -> bool {
        let mut node = self;
        for segment in segments(key) {
            if node.shared {
                return true;
            }
            match node.child(&segment) {
                Some(child) => node = child,
                None => return false,
            }
        }
        node.shared
    }
}

pub fn segments(key: &str) -> Vec<Segment> {
    let mut found = Vec::new();
    for part in key.split('.').filter(|part| !part.is_empty()) {
        let mut pieces = part.split('[');
        if let Some(name) = pieces.next().filter(|name| !name.is_empty()) {
            found.push(Segment::Key(name.to_string()));
        }
        for piece in pieces {
            let inner = piece.trim_end_matches(']');
            found.push(match inner.split_once('=') {
                Some((field, value)) => Segment::Match(field.to_string(), value.to_string()),
                None if inner == "+" => Segment::Append,
                None => inner.parse::<usize>().map_or_else(|_| Segment::Key(inner.to_string()), Segment::Index),
            });
        }
    }
    found
}

pub fn parse_documents(text: &str) -> anyhow::Result<Vec<Node>> {
    let events: Vec<Event> = Parser::new_from_str(text)
        .map(|item| item.map(|(event, _)| event))
        .collect::<Result<_, _>>()
        .map_err(|error| anyhow!("invalid YAML: {error}"))?;
    let mut cursor = 0;
    let mut documents = Vec::new();
    while let Some(event) = events.get(cursor) {
        cursor += 1;
        if matches!(event, Event::DocumentStart { .. }) {
            documents.push(read_node(&events, &mut cursor));
        }
    }
    Ok(documents)
}

fn starts_node(event: &Event) -> bool {
    matches!(event, Event::Scalar { .. } | Event::Alias { .. } | Event::SequenceStart { .. } | Event::MappingStart { .. })
}

fn structural(event: &Event) -> bool {
    starts_node(event)
        || matches!(
            event,
            Event::SequenceEnd { .. }
                | Event::MappingEnd { .. }
                | Event::DocumentStart { .. }
                | Event::DocumentEnd { .. }
                | Event::StreamStart { .. }
                | Event::StreamEnd { .. }
        )
}

fn peek<'e, 'i>(events: &'e [Event<'i>], cursor: &mut usize) -> Option<&'e Event<'i>> {
    while events.get(*cursor).is_some_and(|event| !structural(event)) {
        *cursor += 1;
    }
    events.get(*cursor)
}

fn read_node(events: &[Event], cursor: &mut usize) -> Node {
    let Some(event) = peek(events, cursor).filter(|event| starts_node(event)) else {
        return Node::empty();
    };
    *cursor += 1;
    match event {
        Event::Scalar { value, anchor_id, .. } => Node { shared: *anchor_id != 0, content: Content::Scalar(value.to_string()) },
        Event::SequenceStart { anchor_id, .. } => read_sequence(events, cursor, *anchor_id != 0),
        Event::MappingStart { anchor_id, .. } => read_mapping(events, cursor, *anchor_id != 0),
        _ => Node { shared: true, content: Content::Alias },
    }
}

fn read_sequence(events: &[Event], cursor: &mut usize, shared: bool) -> Node {
    let mut items = Vec::new();
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::SequenceEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        items.push(read_node(events, cursor));
    }
    Node { shared, content: Content::Seq(items) }
}

fn read_mapping(events: &[Event], cursor: &mut usize, anchored: bool) -> Node {
    let mut entries = Vec::new();
    let mut shared = anchored;
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::MappingEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        let key = read_node(events, cursor);
        let value = read_node(events, cursor);
        let name = key.text().unwrap_or_default().to_string();
        shared |= name == "<<";
        entries.push((name, value));
    }
    Node { shared, content: Content::Map(entries) }
}
