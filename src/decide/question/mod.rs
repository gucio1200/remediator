mod answer;
mod facts;
mod rules;
mod schema;

use crate::api::{RemediationOption, RemediationPolicy, Research, rejected};
use crate::modules::analysts::Request;

use facts::prompt;
use rules::system;
use schema::schema;

pub use answer::{parse, validate};

pub const PROMPT_LIMIT: usize = 24_000;
pub const MAX_CHANGES: usize = 10;

pub fn request(research: &Research, policy: &RemediationPolicy) -> Request {
    let options = options(research);
    Request { system: system(policy), prompt: prompt(research, &options), schema: schema(&options) }
}

pub fn options(research: &Research) -> Vec<&RemediationOption> {
    let mut options: Vec<&RemediationOption> = research
        .status
        .iter()
        .flat_map(|status| &status.options)
        .filter(|option| !rejected(&option.id, &research.spec.rejected))
        .collect();
    options.sort_by_key(|option| option.rank);
    options
}

#[cfg(test)]
mod tests;
