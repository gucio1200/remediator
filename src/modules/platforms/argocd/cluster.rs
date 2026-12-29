use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::Value;

use super::owner::tracked_by;
use super::resources::{kept, workload_of};
use crate::modules::platforms::release::text;
use crate::tools::workload::{self, Live};

const IN_CLUSTER: &str = "in-cluster";
const IN_CLUSTER_SERVER: &str = "https://kubernetes.default.svc";
const PROBES: usize = 3;

#[derive(Default)]
struct Known {
    here: Option<bool>,
    probes: usize,
}

#[derive(Default)]
pub(super) struct Clusters {
    known: BTreeMap<String, Known>,
}

pub(super) fn destination(application: &Value) -> &str {
    ["/spec/destination/server", "/spec/destination/name"].iter().find_map(|field| text(application, field).filter(|value| !value.is_empty())).unwrap_or_default()
}

impl Clusters {
    pub async fn here(&mut self, client: &kube::Client, application: &Value) -> Result<bool> {
        let destination = destination(application);
        if [IN_CLUSTER, IN_CLUSTER_SERVER].contains(&destination) {
            return Ok(true);
        }
        let known = self.known.entry(destination.to_string()).or_default();
        for workload in kept(application).filter(|resource| text(resource, "/status") == Some("Synced")).filter_map(workload_of) {
            if known.here.is_some() || known.probes == PROBES {
                break;
            }
            known.probes += 1;
            known.here = match workload::live(client, &workload).await? {
                Live::Found(live) if tracked_by(application, &live) => Some(true),
                Live::Missing => Some(false),
                _ => None,
            };
        }
        Ok(known.here == Some(true))
    }
}
