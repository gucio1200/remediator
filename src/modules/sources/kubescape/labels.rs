use std::collections::BTreeMap;

use crate::api::WorkloadRef;
use crate::tools::image::ImageRef;
use crate::tools::workload::{BUILTIN, Builtin};

const IMAGE_TAG: &str = "kubescape.io/image-tag";
const IMAGE_ID: &str = "kubescape.io/image-id";
pub const API_GROUP: &str = "kubescape.io/workload-api-group";
pub const API_VERSION: &str = "kubescape.io/workload-api-version";
pub const KIND: &str = "kubescape.io/workload-kind";
pub const NAME: &str = "kubescape.io/workload-name";
pub const NAMESPACE: &str = "kubescape.io/workload-namespace";
pub const CONTAINER: &str = "kubescape.io/workload-container-name";

pub fn workload_selector() -> String {
    let kinds: Vec<&str> = BUILTIN.iter().map(|known| known.kind).collect();
    format!("{KIND} in ({})", kinds.join(","))
}

pub fn workload_of(labels: &BTreeMap<String, String>) -> Option<WorkloadRef> {
    let label = |key: &str| labels.get(key).filter(|value| !value.is_empty()).cloned();
    let kind = label(KIND)?;
    let known = Builtin::named(&kind);
    let api_version = match (label(API_GROUP), label(API_VERSION)) {
        (Some(group), Some(version)) => format!("{group}/{version}"),
        (None, Some(version)) => version,
        (_, None) => known.map(|known| known.api_version.to_string()).unwrap_or_default(),
    };
    Some(WorkloadRef {
        api_version,
        kind: known.map(|known| known.kind.to_string()).unwrap_or(kind),
        namespace: label(NAMESPACE).unwrap_or_default(),
        name: label(NAME)?,
        container: label(CONTAINER),
    })
}

pub fn image_of(annotations: &BTreeMap<String, String>) -> Option<ImageRef> {
    let tagged = annotations.get(IMAGE_TAG).and_then(|text| ImageRef::parse(text));
    let pinned = annotations.get(IMAGE_ID).and_then(|text| ImageRef::parse(text));
    match tagged {
        Some(tagged) => {
            let digest = pinned.and_then(|pinned| pinned.digest).or_else(|| tagged.digest.clone());
            Some(ImageRef { digest, ..tagged })
        }
        None => pinned,
    }
}
