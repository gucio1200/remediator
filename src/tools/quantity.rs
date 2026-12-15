use std::sync::LazyLock;

use regex::Regex;

const SUFFIXES: [(&str, f64); 13] = [
    ("Ki", 1024.0),
    ("Mi", 1_048_576.0),
    ("Gi", 1_073_741_824.0),
    ("Ti", 1_099_511_627_776.0),
    ("Pi", 1_125_899_906_842_624.0),
    ("Ei", 1_152_921_504_606_846_976.0),
    ("m", 0.001),
    ("k", 1e3),
    ("M", 1e6),
    ("G", 1e9),
    ("T", 1e12),
    ("P", 1e15),
    ("E", 1e18),
];

static NUMBER: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?").ok());

pub fn parse(text: &str) -> Option<f64> {
    let text = text.trim();
    let digits = NUMBER.as_ref()?.find(text)?;
    let base: f64 = digits.as_str().parse().ok()?;
    let suffix = &text[digits.end()..];
    if suffix.is_empty() {
        return Some(base);
    }
    SUFFIXES.iter().find(|(name, _)| *name == suffix).map(|(_, factor)| base * factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_are_read_with_their_suffix() {
        for (text, expected) in [("2Gi", 2_147_483_648.0), (" 500Mi ", 524_288_000.0), ("1e3", 1000.0), ("100m", 0.1), ("10", 10.0), ("1.5G", 1.5e9)] {
            assert_eq!(parse(text), Some(expected), "{text}");
        }
        for text in ["", "Gi", "2Xi", "two"] {
            assert_eq!(parse(text), None, "{text}");
        }
    }
}
