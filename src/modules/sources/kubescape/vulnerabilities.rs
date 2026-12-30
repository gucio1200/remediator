use std::collections::{BTreeMap, BTreeSet};

use kube::api::DynamicObject;
use serde::Deserialize;

use super::SOURCE;
use super::labels::{image_of, workload_of};
use super::storage::{reference, spec};
use crate::api::{Finding, FindingType, ImageTarget, ObjectRef, Severities, Target, WorkloadRef, slug};
use crate::modules::sources::Observed;
use crate::tools::engine::PATCHED_SUFFIX;
use crate::tools::image::ImageRef;

pub const SUMMARY_KIND: &str = "VulnerabilityManifestSummary";
pub const SUMMARIES: &str = "vulnerabilitymanifestsummaries";

pub fn vulnerabilities(objects: &[DynamicObject], patched_prefix: Option<&str>) -> Vec<Observed> {
    let mut images: BTreeMap<ImageTarget, Vec<Summary>> = BTreeMap::new();
    for summary in objects.iter().filter_map(summary_of) {
        images.entry(image_target(&summary.image)).or_default().push(summary);
    }
    images.into_iter().filter_map(|(image, summaries)| vulnerability_finding(image, &summaries, patched_prefix)).collect()
}

struct Summary {
    image: ImageRef,
    workload: WorkloadRef,
    severities: Severities,
    reference: ObjectRef,
}

fn summary_of(object: &DynamicObject) -> Option<Summary> {
    let image = image_of(object.metadata.annotations.as_ref()?)?;
    let workload = workload_of(object.metadata.labels.as_ref()?)?;
    let found = spec::<SummarySpec>(object)?;
    let relevancy = !found.vulnerabilities_ref.relevant.name.is_empty();
    let counters = found.severities;
    Some(Summary {
        image,
        workload,
        severities: Severities {
            critical: counters.critical.all,
            high: counters.high.all,
            medium: counters.medium.all,
            low: counters.low.all,
            relevant_critical: relevancy.then_some(counters.critical.relevant),
            relevant_high: relevancy.then_some(counters.high.relevant),
        },
        reference: reference(object, SUMMARY_KIND),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SummarySpec {
    severities: SeverityCounters,
    pub vulnerabilities_ref: References,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct References {
    pub all: Reference,
    relevant: Reference,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Reference {
    pub name: String,
    pub namespace: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SeverityCounters {
    critical: Counter,
    high: Counter,
    medium: Counter,
    low: Counter,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Counter {
    all: u32,
    relevant: u32,
}

fn image_target(image: &ImageRef) -> ImageTarget {
    ImageTarget { name: image.name(), tag: image.tag.clone(), digest: image.digest.clone() }
}

fn vulnerability_finding(image: ImageTarget, summaries: &[Summary], patched_prefix: Option<&str>) -> Option<Observed> {
    let first = summaries.first()?;
    let severities = summaries.iter().map(|summary| summary.severities.clone()).reduce(|found, next| highest(found, &next)).unwrap_or_default();
    let patched = upstream(&first.image, patched_prefix).is_some();
    if severities.critical == 0 && severities.high == 0 && !patched {
        return None;
    }
    let repository = repository(&first.image, patched_prefix);
    let workloads: BTreeSet<WorkloadRef> = summaries.iter().map(|summary| summary.workload.clone()).collect();
    let references: BTreeSet<ObjectRef> = summaries.iter().map(|summary| summary.reference.clone()).collect();
    Some(Observed {
        target: Target::image(&repository),
        finding: Finding {
            name: image_finding_name(&image),
            source: SOURCE.into(),
            kind: FindingType::Vulnerability,
            image: Some(image),
            workloads: workloads.into_iter().collect(),
            severities,
            controls: Vec::new(),
            source_refs: references.into_iter().collect(),
        },
    })
}

fn highest(found: Severities, next: &Severities) -> Severities {
    Severities {
        critical: found.critical.max(next.critical),
        high: found.high.max(next.high),
        medium: found.medium.max(next.medium),
        low: found.low.max(next.low),
        relevant_critical: found.relevant_critical.zip(next.relevant_critical).map(|(left, right)| left.max(right)),
        relevant_high: found.relevant_high.zip(next.relevant_high).map(|(left, right)| left.max(right)),
    }
}

fn repository(image: &ImageRef, patched_prefix: Option<&str>) -> String {
    upstream(image, patched_prefix).map(|upstream| upstream.name()).unwrap_or_else(|| image.name())
}

fn upstream(image: &ImageRef, patched_prefix: Option<&str>) -> Option<ImageRef> {
    let prefix = format!("{}/", patched_prefix?.trim_end_matches('/'));
    if image.tag.as_deref().is_some_and(|tag| !tag.ends_with(PATCHED_SUFFIX)) {
        return None;
    }
    ImageRef::parse(image.name().strip_prefix(&prefix)?)
}

pub fn image_finding_name(image: &ImageTarget) -> String {
    let short = image.name.rsplit('/').next().unwrap_or(&image.name);
    let base = match &image.tag {
        Some(tag) => format!("{short}:{tag}"),
        None => short.to_string(),
    };
    format!("kubescape-{}", slug(&base, &image.to_string()))
}
