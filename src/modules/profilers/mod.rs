pub(crate) mod kubescape;

use std::collections::BTreeSet;

use async_trait::async_trait;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;

use crate::api::WorkloadRef;

#[derive(Debug, Default)]
pub struct Profile {
    pub container: String,
    pub complete: bool,
    pub capabilities: Vec<String>,
    pub execs: Vec<String>,
    pub opens: Vec<String>,
    pub writes: Vec<String>,
    pub syscalls: Vec<String>,
    pub ingress: Vec<Neighbor>,
    pub egress: Vec<Neighbor>,
}

#[derive(Debug)]
pub struct Neighbor {
    pub identifier: String,
    pub dns_names: Vec<String>,
    pub service: Option<Service>,
    pub pods: Option<LabelSelector>,
    pub namespaces: Option<LabelSelector>,
    pub entity: String,
    pub address: String,
    pub ranges: Vec<String>,
    pub ports: Vec<Port>,
}

#[derive(Debug)]
pub struct Service {
    pub namespace: String,
    pub name: String,
    pub selector: Option<LabelSelector>,
}

#[derive(Debug)]
pub struct Port {
    pub name: String,
    pub protocol: String,
    pub number: Option<i32>,
}

#[async_trait]
pub trait Profiler: Send + Sync {
    async fn profiles(&self, client: &kube::Client, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> anyhow::Result<Vec<Profile>>;
}

pub fn all() -> Vec<Box<dyn Profiler>> {
    vec![Box::new(kubescape::Kubescape)]
}

pub async fn profiles(client: &kube::Client, workload: &WorkloadRef, containers: Option<&BTreeSet<String>>) -> anyhow::Result<Vec<Profile>> {
    for profiler in all() {
        let found = profiler.profiles(client, workload, containers).await?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}
