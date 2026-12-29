
use crate::tools::repo::Files;

pub const DIFF_LIMIT: usize = 8 * 1024;
pub const DIFF_NOTE: &str = "... the diff is cut at 8 KB\n";
const DIFF_CELLS: usize = 1_000_000;
const CONTEXT_LINES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

fn edits<'a>(before: &'a str, after: &'a str) -> Vec<Edit<'a>> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let head = old.iter().zip(&new).take_while(|(left, right)| left == right).count();
    let tail = old[head..].iter().rev().zip(new[head..].iter().rev()).take_while(|(left, right)| left == right).count();
    let mut result: Vec<Edit> = old[..head].iter().copied().map(Edit::Same).collect();
    result.extend(middle(&old[head..old.len() - tail], &new[head..new.len() - tail]));
    result.extend(old[old.len() - tail..].iter().copied().map(Edit::Same));
    result
}

fn middle<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Edit<'a>> {
    if old.len().saturating_mul(new.len()) > DIFF_CELLS {
        return old.iter().copied().map(Edit::Removed).chain(new.iter().copied().map(Edit::Added)).collect();
    }
    let width = new.len() + 1;
    let mut common = vec![0u32; (old.len() + 1) * width];
    for row in (0..old.len()).rev() {
        for column in (0..new.len()).rev() {
            common[row * width + column] = if old[row] == new[column] {
                common[(row + 1) * width + column + 1] + 1
            } else {
                common[(row + 1) * width + column].max(common[row * width + column + 1])
            };
        }
    }
    let (mut row, mut column) = (0, 0);
    let mut result = Vec::new();
    while row < old.len() && column < new.len() {
        if old[row] == new[column] {
            result.push(Edit::Same(old[row]));
            row += 1;
            column += 1;
        } else if common[(row + 1) * width + column] >= common[row * width + column + 1] {
            result.push(Edit::Removed(old[row]));
            row += 1;
        } else {
            result.push(Edit::Added(new[column]));
            column += 1;
        }
    }
    result.extend(old[row..].iter().copied().map(Edit::Removed));
    result.extend(new[column..].iter().copied().map(Edit::Added));
    result
}

pub fn added_lines(before: &str, after: &str) -> String {
    edits(before, after)
        .into_iter()
        .filter_map(|edit| match edit {
            Edit::Added(line) => Some(line),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn diff(base: &Files, changed: &Files) -> String {
    let text: String = changed.iter().map(|(path, content)| unified(path, base.get(path).map(String::as_str), content)).collect();
    cap(text, DIFF_LIMIT)
}

pub fn unified(path: &str, before: Option<&str>, after: &str) -> String {
    let edits = edits(before.unwrap_or_default(), after);
    let source = if before.is_some() { format!("a/{path}") } else { "/dev/null".to_string() };
    let mut text = format!("--- {source}\n+++ b/{path}\n");
    for (start, end) in hunks(&edits) {
        text.push_str(&hunk(&edits[..start], &edits[start..end]));
    }
    text
}

fn hunks(edits: &[Edit]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (index, _) in edits.iter().enumerate().filter(|(_, edit)| !matches!(edit, Edit::Same(_))) {
        match groups.last_mut() {
            Some((_, last)) if index - *last <= 2 * CONTEXT_LINES + 1 => *last = index,
            _ => groups.push((index, index)),
        }
    }
    groups.into_iter().map(|(first, last)| (first.saturating_sub(CONTEXT_LINES), (last + CONTEXT_LINES + 1).min(edits.len()))).collect()
}

fn hunk(earlier: &[Edit], lines: &[Edit]) -> String {
    let old = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Added(_))).count();
    let new = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Removed(_))).count();
    let mut text = format!("@@ -{} +{} @@\n", span(old(earlier), old(lines)), span(new(earlier), new(lines)));
    for edit in lines {
        let (mark, line) = match edit {
            Edit::Same(line) => (' ', line),
            Edit::Removed(line) => ('-', line),
            Edit::Added(line) => ('+', line),
        };
        text.push(mark);
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn span(before: usize, length: usize) -> String {
    match length {
        0 => format!("{before},0"),
        1 => format!("{}", before + 1),
        _ => format!("{},{length}", before + 1),
    }
}

pub fn cap(text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let room = limit.saturating_sub(DIFF_NOTE.len());
    let keep = text.as_bytes()[..room].iter().rposition(|byte| *byte == b'\n').map_or(0, |index| index + 1);
    format!("{}{DIFF_NOTE}", &text[..keep])
}

pub fn tail(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let length = flat.chars().count();
    if length <= limit { flat } else { format!("...{}", flat.chars().skip(length - limit).collect::<String>()) }
}
