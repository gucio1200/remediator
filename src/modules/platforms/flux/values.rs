use serde_json::Value;

use crate::modules::platforms::release::{Place, Source, normalize, text};
use crate::tools::repo::Files;

const KUSTOMIZATION_FILES: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];

pub fn values_from(files: &Files, path: &str, document: &Value) -> Vec<Source> {
    let Some(entries) = document.pointer("/spec/valuesFrom").and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| text(entry, "/kind") == Some("ConfigMap") && entry.get("targetPath").is_none())
        .filter_map(|entry| {
            let key = text(entry, "/valuesKey").unwrap_or("values.yaml");
            let values_path = generated_values(files, parent(path), text(entry, "/name")?, key)?;
            let values = serde_saphyr::from_str::<Value>(files.get(&values_path)?).ok().filter(Value::is_object)?;
            Some(Source { place: Place::whole(&values_path), values })
        })
        .collect()
}

pub fn reads_config_maps(release: &Value) -> bool {
    release.pointer("/spec/valuesFrom").and_then(Value::as_array).is_some_and(|entries| entries.iter().any(|entry| text(entry, "/kind") == Some("ConfigMap") && entry.get("targetPath").is_none()))
}

pub fn generated_values(files: &Files, directory: &str, name: &str, key: &str) -> Option<String> {
    let mut current = Some(directory.to_string());
    while let Some(directory) = current {
        for file in KUSTOMIZATION_FILES {
            let path = if directory.is_empty() { file.to_string() } else { format!("{directory}/{file}") };
            if let Some(found) = files.get(&path).and_then(|content| generator_file(content, &directory, name, key)) {
                return Some(found);
            }
        }
        current = (!directory.is_empty()).then(|| parent(&directory).to_string());
    }
    None
}

fn generator_file(content: &str, directory: &str, name: &str, key: &str) -> Option<String> {
    let kustomization: Value = serde_saphyr::from_str(content).ok()?;
    kustomization
        .get("configMapGenerator")?
        .as_array()?
        .iter()
        .filter(|generator| text(generator, "/name") == Some(name))
        .flat_map(|generator| generator.get("files").and_then(Value::as_array).into_iter().flatten())
        .filter_map(Value::as_str)
        .find_map(|entry| {
            let (file_key, file_path) = match entry.split_once('=') {
                Some((file_key, file_path)) => (file_key.trim(), file_path.trim()),
                None => (entry.trim().rsplit('/').next().unwrap_or_default(), entry.trim()),
            };
            (file_key == key).then(|| join(directory, file_path)).flatten()
        })
}

pub fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn join(directory: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') {
        return None;
    }
    normalize(&format!("{directory}/{relative}"))
}
