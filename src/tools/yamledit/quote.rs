use std::sync::LazyLock;

use regex::Regex;

use super::document::Style;

static NON_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)^(?:
        ~|null|Null|NULL
        |y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF
        |[-+]?[0-9][0-9_]*
        |0o[0-7_]+|[-+]?0b[01_]+|[-+]?0x[0-9a-fA-F_]+
        |[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?
        |[-+]?(?:[0-9][0-9_]*)?\.[0-9_]*(?:[eE][-+]?[0-9]+)?
        |[-+]?[0-9][0-9_]*[eE][-+]?[0-9]+
        |[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)
        |[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt\ ].*)?
        |=|<<
        )$",
    )
    .expect("valid regex")
});

pub fn format_scalar(text: &str, explicit: bool, old: Option<(Style, &str)>, flow: bool) -> String {
    let old_string = match old {
        Some((Style::Plain, raw)) => raw.contains('\n') || !non_string(raw.trim()),
        Some(_) => true,
        None => false,
    };
    let string = explicit || old_string;
    match old.map(|(style, _)| style) {
        Some(Style::Single) if !text.chars().any(|character| character.is_control()) => single(text),
        Some(Style::Single | Style::Double) => double(text),
        _ if plain_ok(text, flow) && !(string && non_string(text)) => text.to_string(),
        _ => double(text),
    }
}

pub fn format_key(name: &str) -> String {
    if plain_ok(name, false) && !non_string(name) { name.to_string() } else { double(name) }
}

fn plain_ok(text: &str, flow: bool) -> bool {
    let Some(first) = text.chars().next() else {
        return false;
    };
    let second = text.chars().nth(1);
    let indicator_start = "-?:,[]{}#&*!|>'\"%@`".contains(first);
    let safe_indicator = matches!(first, '-' | '?' | ':') && second.is_some_and(|next| !next.is_whitespace() && !(flow && ",[]{}".contains(next)));
    text.trim() == text
        && !text.chars().any(|character| character.is_control())
        && (!indicator_start || safe_indicator)
        && !text.contains(": ")
        && !text.contains(" #")
        && !text.ends_with(':')
        && !text.starts_with("---")
        && !text.starts_with("...")
        && !(flow && text.contains([',', '[', ']', '{', '}']))
}

fn non_string(text: &str) -> bool {
    text.is_empty() || NON_STRING.is_match(text)
}

pub fn is_null(text: &str) -> bool {
    matches!(text, "" | "~" | "null" | "Null" | "NULL")
}

pub fn double(text: &str) -> String {
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            '\r' => quoted.push_str("\\r"),
            other if other.is_control() => quoted.push_str(&format!("\\u{:04X}", other as u32)),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn single(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}
