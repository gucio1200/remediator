use serde_json::Value;
use serde_saphyr::Options;

use crate::tools::yamledit;

pub fn value(text: &str) -> Option<Value> {
    serde_saphyr::from_str_with_options(text, options()).ok()
}

pub fn objects(text: &str) -> Vec<Value> {
    let documents = intact(text).unwrap_or_else(|| yamledit::documents(text).into_iter().filter_map(value).collect());
    documents.into_iter().filter(Value::is_object).collect()
}

pub fn intact(text: &str) -> Option<Vec<Value>> {
    serde_saphyr::from_multiple_with_options(text, options()).ok()
}

fn options() -> Options {
    serde_saphyr::options! { legacy_octal_numbers: true }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_read_the_way_kubernetes_reads_them() {
        let text = "mode: 0775\nnewer: 0o644\nquoted: '0775'\nplain: 775\nzero: 0\n";
        let expected = json!({"mode": 0o775, "newer": 0o644, "quoted": "0775", "plain": 775, "zero": 0});
        assert_eq!(value(text), Some(expected.clone()));
        assert_eq!(objects(&format!("{text}---\n---\n- list\n---\nmode: 0400\n")), [expected, json!({"mode": 0o400})]);
    }

    #[test]
    fn a_broken_document_hides_only_itself() {
        let text = "kind: One\n---\nkind: [\n---\nkind: Two\nmode: 0755\n";
        assert_eq!(objects(text), [json!({"kind": "One"}), json!({"kind": "Two", "mode": 0o755})]);
        assert_eq!((value("kind: ["), intact(text)), (None, None));
    }
}
