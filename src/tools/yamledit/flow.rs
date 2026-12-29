use anyhow::{Result, bail};

use super::decode::{decode_double, decode_single, fold};
use super::document::{Document, Entry, Item, Kind, Props, Style};

impl Document<'_> {
    pub fn flow_root(&mut self, pos: usize) -> Result<(usize, usize)> {
        let (id, end) = self.flow_node(pos)?;
        let last = self.line_of(end.saturating_sub(1));
        self.expect_end(last, end)?;
        Ok((id, last + 1))
    }

    fn flow_node(&mut self, start: usize) -> Result<(usize, usize)> {
        let (props, start) = self.flow_properties(start);
        let (id, end) = match self.flow_byte(start) {
            b'{' => self.flow_map(start)?,
            b'[' => self.flow_seq(start)?,
            quote @ (b'"' | b'\'') => {
                let close = self.closing(start, quote)?;
                let style = if quote == b'"' { Style::Double } else { Style::Single };
                (self.push(Kind::Scalar(style), start, close + 1, 0, true), close + 1)
            }
            b'*' => {
                let end = self.flow_token_end(start);
                let target = self.anchors.get(&self.text[start + 1..end]).copied();
                (self.push(Kind::Alias(target), start, end, 0, true), end)
            }
            _ => {
                let end = self.flow_plain_end(start);
                let kind = if end == start { Kind::Empty } else { Kind::Scalar(Style::Plain) };
                (self.push(kind, start, end, 0, true), end)
            }
        };
        self.attach(id, props);
        Ok((id, end))
    }

    fn flow_properties(&self, mut offset: usize) -> (Props, usize) {
        let mut props = Props::default();
        loop {
            offset = self.flow_space(offset);
            let byte = self.flow_byte(offset);
            if byte != b'&' && byte != b'!' {
                return (props, offset);
            }
            let end = self.flow_token_end(offset);
            if byte == b'&' {
                props.anchor = Some((self.text[offset + 1..end].to_string(), offset, end));
            } else {
                props.tagged = true;
            }
            props.start.get_or_insert(offset);
            props.end = end;
            offset = end;
        }
    }

    fn flow_map(&mut self, open: usize) -> Result<(usize, usize)> {
        let mut entries = Vec::new();
        let mut cursor = self.flow_space(open + 1);
        loop {
            match self.flow_byte(cursor) {
                b'}' => break,
                0 => bail!("line {}: unterminated flow mapping", self.number(self.line_of(open))),
                _ => {}
            }
            let (key, key_end, merge) = self.flow_key(cursor)?;
            let after_key = self.flow_space(key_end);
            let (value, value_end, colon_end) = if self.flow_byte(after_key) == b':' {
                let colon_end = after_key + 1;
                let next = self.flow_space(colon_end);
                if matches!(self.flow_byte(next), b',' | b'}') {
                    (self.push(Kind::Empty, colon_end, colon_end, 0, true), colon_end, colon_end)
                } else {
                    let (value, end) = self.flow_node(next)?;
                    (value, end, colon_end)
                }
            } else {
                (self.push(Kind::Empty, key_end, key_end, 0, true), key_end, key_end)
            };
            entries.push(Entry { key, merge, column: 0, key_start: cursor, key_end, colon_end, value });
            cursor = self.flow_space(value_end);
            match self.flow_byte(cursor) {
                b',' => cursor = self.flow_space(cursor + 1),
                b'}' => break,
                _ => bail!("line {}: expected , or }} in a flow mapping", self.number(self.line_of(cursor))),
            }
        }
        Ok((self.push(Kind::Map(entries), open, cursor + 1, 0, true), cursor + 1))
    }

    fn flow_key(&self, start: usize) -> Result<(String, usize, bool)> {
        match self.flow_byte(start) {
            quote @ (b'"' | b'\'') => {
                let close = self.closing(start, quote)?;
                let inner = &self.text[start + 1..close];
                let text = if quote == b'"' { decode_double(inner) } else { decode_single(inner) };
                Ok((text, close + 1, false))
            }
            _ => {
                let end = self.flow_plain_end(start);
                if end == start {
                    bail!("line {}: expected a key in a flow mapping", self.number(self.line_of(start)));
                }
                let raw = &self.text[start..end];
                Ok((fold(raw), end, raw == "<<"))
            }
        }
    }

    fn flow_seq(&mut self, open: usize) -> Result<(usize, usize)> {
        let mut items = Vec::new();
        let mut cursor = self.flow_space(open + 1);
        loop {
            match self.flow_byte(cursor) {
                b']' => break,
                0 => bail!("line {}: unterminated flow list", self.number(self.line_of(open))),
                _ => {}
            }
            let (value, end) = self.flow_node(cursor)?;
            let after = self.flow_space(end);
            if self.flow_byte(after) == b':' {
                bail!("line {}: key: value pairs inside flow lists are not supported", self.number(self.line_of(after)));
            }
            items.push(Item { column: 0, dash_end: cursor, value });
            cursor = after;
            match self.flow_byte(cursor) {
                b',' => cursor = self.flow_space(cursor + 1),
                b']' => break,
                _ => bail!("line {}: expected , or ] in a flow list", self.number(self.line_of(cursor))),
            }
        }
        Ok((self.push(Kind::Seq(items), open, cursor + 1, 0, true), cursor + 1))
    }

    fn flow_plain_end(&self, start: usize) -> usize {
        let mut offset = start;
        let mut end = start;
        loop {
            match self.flow_byte(offset) {
                0 | b',' | b'[' | b']' | b'{' | b'}' | b'\n' | b'\r' => break,
                b':' if matches!(self.flow_byte(offset + 1), 0 | b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') => break,
                b'#' if offset > start && matches!(self.flow_byte(offset - 1), b' ' | b'\t') => break,
                b' ' | b'\t' => offset += 1,
                _ => {
                    offset += 1;
                    end = offset;
                }
            }
        }
        end
    }

    fn flow_token_end(&self, mut offset: usize) -> usize {
        while !matches!(self.flow_byte(offset), 0 | b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}') {
            offset += 1;
        }
        offset
    }

    fn flow_space(&self, mut offset: usize) -> usize {
        let bytes = self.text.as_bytes();
        let limit = self.limit();
        while offset < limit {
            match bytes[offset] {
                b' ' | b'\t' | b'\r' | b'\n' => offset += 1,
                b'#' => {
                    while offset < limit && bytes[offset] != b'\n' {
                        offset += 1;
                    }
                }
                _ => break,
            }
        }
        offset
    }

    fn flow_byte(&self, offset: usize) -> u8 {
        if offset < self.limit() { self.text.as_bytes()[offset] } else { 0 }
    }
}
