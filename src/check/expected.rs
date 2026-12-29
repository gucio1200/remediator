use std::collections::BTreeSet;

use anyhow::bail;
use tracing::warn;

use super::signals::template::{self, FIELD_LIMIT, PATH_LIMIT};
use super::{label, unique};
use crate::api::{Baseline, ExpectedField, Proposal, ProposalSpec, RemediationPolicy, TemplateLeaves, VerificationSpec, WorkloadRef};
use crate::context::Context;
use crate::r#try::proposal;
use crate::r#try::proposal::trials::{self as rendering, Comparison, Templates};
use crate::tools::text::{clean, fingerprint};
use crate::tools::work;

pub const NOT_RENDERED: &str = "not rendered";

pub async fn expect(ctx: &Context, policy: &RemediationPolicy, spec: &VerificationSpec, earlier: Option<&Baseline>) -> (String, Expected) {
    let delivered = delivered(ctx, policy, &spec.proposal).await;
    let change = delivered.as_ref().map(content).or_else(|| earlier.map(|earlier| earlier.change.clone())).unwrap_or_default();
    let reusable = earlier.filter(|earlier| earlier.change == change && !earlier.leaves.is_empty() && earlier.complete);
    let expected = match (reusable, &delivered) {
        (Some(earlier), _) => Expected::recorded(earlier),
        (None, _) if !spec.merged_sha.is_empty() => Expected::missing("the merge came before the baseline"),
        (None, Some(change)) => render(ctx, policy, &spec.remediation, change).await,
        (None, None) => Expected::missing("the change in the pull request is not known"),
    };
    (change, expected)
}

pub async fn delivered(ctx: &Context, policy: &RemediationPolicy, name: &str) -> Option<ProposalSpec> {
    match ctx.api::<Proposal>().get_opt(name).await {
        Ok(found) => found.and_then(|found| proposal::delivered(&found, &policy.spec)),
        Err(error) => {
            warn!(proposal = name, error = %format!("{error:#}"), "the proposal could not be read");
            None
        }
    }
}

pub fn content(spec: &ProposalSpec) -> String {
    fingerprint(&serde_json::to_string(&(&spec.replacements, &spec.changes)).unwrap_or_default())
}

pub fn matching(baseline: Baseline, change: Option<&str>) -> Baseline {
    let Some(change) = change.filter(|change| !baseline.change.is_empty() && baseline.change != *change) else {
        return baseline;
    };
    let leaves = baseline.leaves.into_iter().map(|entry| TemplateLeaves { rendered: false, ..entry }).collect();
    let rendered = format!("{NOT_RENDERED}: the change was replaced after the baseline");
    Baseline { change: change.to_string(), fields: Vec::new(), leaves, rendered, complete: false, ..baseline }
}

pub fn checked_fields<'a>(fields: &'a [ExpectedField], label: &str) -> Vec<&'a ExpectedField> {
    fields.iter().filter(|field| field.workload == label && field.value.is_some()).collect()
}

pub fn checked_workloads(spec: &VerificationSpec, baseline: &Baseline) -> Vec<WorkloadRef> {
    let mut all = spec.workloads.clone();
    all.extend(baseline.workloads.iter().cloned());
    unique(&all)
}

#[derive(Debug, Default)]
pub struct Expected {
    pub fields: Vec<ExpectedField>,
    pub workloads: Vec<WorkloadRef>,
    pub known: BTreeSet<String>,
    pub summary: String,
    pub complete: bool,
}

impl Expected {
    fn missing(reason: &str) -> Expected {
        Expected { summary: clean(&format!("{NOT_RENDERED}: {reason}"), 300), ..Expected::default() }
    }

    fn recorded(baseline: &Baseline) -> Expected {
        Expected {
            fields: baseline.fields.clone(),
            workloads: baseline.workloads.clone(),
            known: baseline.leaves.iter().filter(|entry| entry.rendered).map(|entry| entry.workload.clone()).collect(),
            summary: baseline.rendered.clone(),
            complete: true,
        }
    }

    pub fn of(compared: Comparison) -> Expected {
        let mut fields: Vec<ExpectedField> = compared.pairs.iter().flat_map(|pair| template::changed_fields(&label(&pair.workload), &pair.control, &pair.candidate)).collect();
        let total = fields.len();
        for field in fields.iter_mut().skip(FIELD_LIMIT) {
            field.value = None;
        }
        fields.extend(compared.metadata.iter().map(|change| ExpectedField { workload: label(&change.workload), path: template::metadata_path(change.field, &change.key), value: None }));
        let mut known: BTreeSet<String> = compared.workloads.iter().map(label).collect();
        if fields.len() > PATH_LIMIT {
            fields.truncate(FIELD_LIMIT);
            known.clear();
        }
        let workloads: Vec<WorkloadRef> = compared.pairs.into_iter().map(|pair| pair.workload).collect();
        let checked = if total > FIELD_LIMIT { format!(", the first {FIELD_LIMIT} are checked") } else { String::new() };
        let summary = format!("{total} changed pod template fields in {} workloads{checked}", workloads.len());
        Expected { fields, workloads, known, summary, complete: true }
    }
}

async fn render(ctx: &Context, policy: &RemediationPolicy, remediation: &str, spec: &ProposalSpec) -> Expected {
    let expected = async {
        let snapshot = ctx.snapshot(policy).await?;
        let changed = proposal::gate::changed_files(spec, &snapshot.files);
        if changed.is_empty() {
            bail!("the base branch already has the change");
        }
        let mut files = snapshot.files.clone();
        files.extend(changed.iter().map(|(path, text)| (path.clone(), text.clone())));
        let templates = rendering::Cluster::new(ctx, remediation).await?;
        let renderings = templates.renderings(&snapshot.files, &files, &changed).await?;
        work::heavy(move || Expected::of(rendering::compare(&renderings))).await
    };
    expected.await.unwrap_or_else(|error| Expected::missing(&format!("{error:#}")))
}
