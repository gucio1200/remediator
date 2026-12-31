use sha2::{Digest, Sha256};

use crate::tools::process;

pub const TEXT_LIMIT: usize = 4_000;
const LIST_LIMIT: usize = 25;
const HASH_LENGTH: usize = 12;

pub fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(limit.saturating_sub(3)).collect();
    clipped.push_str("...");
    clipped
}

pub fn clean(value: &str, limit: usize) -> String {
    clip(&process::redact(value.trim()), limit)
}

pub fn list<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.as_ref().trim().to_string()).filter(|item| !item.is_empty()).collect();
    let mut shown: Vec<String> = items.iter().take(LIST_LIMIT).cloned().collect();
    if items.len() > LIST_LIMIT {
        shown.push(format!("and {} more", items.len() - LIST_LIMIT));
    }
    clean(&shown.join("; "), TEXT_LIMIT)
}

pub fn enumerated<S: AsRef<str>>(items: &[S], more: usize) -> String {
    let items: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
    match (items.as_slice(), more) {
        ([rest @ .., last], 0) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        (items, 0) => items.concat(),
        (items, more) => format!("{} and {more} more", items.join(", ")),
    }
}

pub fn fingerprint(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes())).chars().take(HASH_LENGTH).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lists_and_texts_are_capped() {
        let items: Vec<String> = (0..40).map(|index| format!("item-{index}")).collect();
        let joined = list(&items);
        assert!(joined.starts_with("item-0; item-1;") && joined.ends_with("item-24; and 15 more"), "{joined}");
        assert_eq!(list(["", " ", "kept"]), "kept");
        assert_eq!(clean(&"y".repeat(TEXT_LIMIT * 2), TEXT_LIMIT).chars().count(), TEXT_LIMIT);
        assert_eq!(clean("password=hunter2hunter2", TEXT_LIMIT), "password=[redacted]");
    }

    #[test]
    fn names_are_enumerated_like_in_a_sentence() {
        let names = |count: usize, more: usize| enumerated(&["a", "b", "c"][..count], more);
        assert_eq!([names(0, 0), names(1, 0), names(2, 0), names(3, 0)], ["", "a", "a and b", "a, b and c"]);
        assert_eq!([names(1, 2), names(3, 1)], ["a and 2 more", "a, b, c and 1 more"]);
    }
}
