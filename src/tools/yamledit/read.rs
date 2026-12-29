use super::decode::{decode_double, decode_single, fold, fold_block};
use super::document::{Document, Kind, Node, Style};
use super::quote::is_null;

impl Document<'_> {
    pub fn value(&self, id: usize) -> Option<String> {
        let id = self.resolve(id)?;
        let node = &self.nodes[id];
        match &node.kind {
            Kind::Scalar(_) => self.scalar(id),
            Kind::Map(_) | Kind::Seq(_) if node.flow => Some(self.text[node.start..node.end].to_string()),
            Kind::Map(_) | Kind::Seq(_) => Some(self.block_text(node)),
            Kind::Empty | Kind::Alias(_) => None,
        }
    }

    pub fn scalar(&self, id: usize) -> Option<String> {
        let node = &self.nodes[id];
        let Kind::Scalar(style) = node.kind else {
            return None;
        };
        let raw = &self.text[node.start..node.end];
        match style {
            Style::Plain => Some(fold(raw)).filter(|text| !is_null(text)),
            Style::Single => Some(decode_single(&raw[1..raw.len() - 1])),
            Style::Double => Some(decode_double(&raw[1..raw.len() - 1])),
            Style::Literal | Style::Folded => Some(self.block_value(node, style)),
        }
    }

    fn block_value(&self, node: &Node, style: Style) -> String {
        let header_line = self.line_of(node.start);
        let header = self.rest(header_line, node.start);
        let indicators: String = header.chars().skip(1).take_while(|character| matches!(character, '+' | '-' | '1'..='9')).collect();
        let last = self.line_of(node.end);
        let lines: Vec<&str> = (header_line + 1..=last).filter(|&index| index > header_line).map(|index| self.line(index)).collect();
        let indent = lines.iter().find(|line| !line.trim().is_empty()).map(|line| line.len() - line.trim_start_matches(' ').len()).unwrap_or(0);
        let content: Vec<&str> = lines.iter().map(|line| line.get(indent..).unwrap_or("")).collect();
        if content.iter().all(|line| line.is_empty()) {
            return String::new();
        }
        let text = if style == Style::Literal { content.join("\n") } else { fold_block(&content) };
        if indicators.contains('-') { text } else { format!("{text}\n") }
    }

    fn block_text(&self, node: &Node) -> String {
        let first = self.line_of(node.start);
        let last = self.line_of(node.end);
        let column = node.start - self.lines[first].0;
        let mut lines = vec![self.text[node.start..self.lines[first].1].to_string()];
        for index in first + 1..=last {
            let line = self.line(index);
            let strip = column.min(line.len() - line.trim_start_matches(' ').len());
            lines.push(line[strip..].to_string());
        }
        lines.join("\n")
    }

    pub fn null(&self, id: usize) -> bool {
        match self.nodes[id].kind {
            Kind::Empty => true,
            Kind::Scalar(Style::Plain) => self.scalar(id).is_none(),
            _ => false,
        }
    }

    pub fn describe(&self, id: usize) -> &'static str {
        match self.nodes[id].kind {
            Kind::Map(_) => "a mapping",
            Kind::Seq(_) => "a list",
            Kind::Scalar(_) => "a single value",
            Kind::Alias(_) => "an alias",
            Kind::Empty => "empty",
        }
    }
}
