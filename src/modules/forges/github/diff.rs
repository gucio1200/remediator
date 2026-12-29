pub fn unpatch(after: &str, patch: &str) -> Option<String> {
    let lines: Vec<&str> = after.lines().collect();
    let mut before: Vec<&str> = Vec::new();
    let mut next = 0;
    let mut rows = patch.lines().peekable();
    while let Some(header) = rows.next() {
        let ((old_start, old_count), (new_start, new_count)) = hunk(header)?;
        let at = if new_count == 0 { new_start } else { new_start.checked_sub(1)? };
        if at < next || at > lines.len() {
            return None;
        }
        before.extend_from_slice(&lines[next..at]);
        next = at;
        let starts = if old_count == 0 { old_start } else { old_start.checked_sub(1)? };
        if before.len() != starts {
            return None;
        }
        let (mut old_seen, mut new_seen) = (0, 0);
        while let Some(row) = rows.next_if(|row| !row.starts_with("@@")) {
            let mut characters = row.chars();
            let mark = characters.next();
            let text = characters.as_str();
            match mark {
                Some(' ') | None => {
                    if lines.get(next) != Some(&text) {
                        return None;
                    }
                    before.push(text);
                    next += 1;
                    old_seen += 1;
                    new_seen += 1;
                }
                Some('+') => {
                    if lines.get(next) != Some(&text) {
                        return None;
                    }
                    next += 1;
                    new_seen += 1;
                }
                Some('-') => {
                    before.push(text);
                    old_seen += 1;
                }
                Some('\\') => {}
                Some(_) => return None,
            }
        }
        if old_seen != old_count || new_seen != new_count {
            return None;
        }
    }
    before.extend_from_slice(&lines[next..]);
    Some(if before.is_empty() { String::new() } else { format!("{}\n", before.join("\n")) })
}

fn hunk(header: &str) -> Option<((usize, usize), (usize, usize))> {
    let (ranges, _) = header.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    Some((span(old)?, span(new)?))
}

fn span(text: &str) -> Option<(usize, usize)> {
    match text.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((text.parse().ok()?, 1)),
    }
}
