pub mod baseline;
pub mod exposure;
pub mod locations;
pub mod pages;
pub mod releases;
pub mod runtime;
pub mod workload;

use std::collections::BTreeSet;

const LIST_LIMIT: usize = 30;
pub const ENTRY_LENGTH: usize = 160;

pub fn optional<T: Default>(result: kube::Result<T>) -> kube::Result<T> {
    match result {
        Err(kube::Error::Api(status)) if status.is_not_found() || status.is_forbidden() => Ok(T::default()),
        other => other,
    }
}

pub fn limited(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let unique: BTreeSet<String> = items.into_iter().map(|item| shorten(&item, ENTRY_LENGTH)).filter(|item| !item.is_empty()).collect();
    unique.into_iter().take(LIST_LIMIT).collect()
}

pub fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut short: String = text.chars().take(limit.saturating_sub(1)).collect::<String>().trim_end().to_string();
    short.push('…');
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_sorted_unique_and_capped() {
        let items = (0..50).map(|index| format!("/data/{:02}", index % 40)).chain([String::new(), format!("!{}", "y".repeat(400))]);
        let limited = limited(items);
        assert_eq!(limited.len(), LIST_LIMIT);
        assert_eq!(limited[0].chars().count(), ENTRY_LENGTH);
        assert_eq!(limited[1], "/data/00");
        assert_eq!(limited[29], "/data/28");
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(shorten("abc", 4), "abc");
    }
}
