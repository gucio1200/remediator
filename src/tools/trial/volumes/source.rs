use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    EphemeralVolumeSource, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimTemplate, TypedLocalObjectReference, Volume,
    VolumeResourceRequirements,
};
use k8s_openapi::api::storage::v1::StorageClass;
use kube::ResourceExt;

use crate::tools::quantity;

pub const PROVISIONERS: [&str; 2] = ["volume.kubernetes.io/storage-provisioner", "volume.beta.kubernetes.io/storage-provisioner"];
const CLAIM: &str = "PersistentVolumeClaim";
const STORAGE: &str = "storage";
pub const DELETE: &str = "Delete";
const GIB: f64 = 1_073_741_824.0;

pub struct Source {
    pub claim: String,
    pub class: String,
    pub driver: String,
    pub copy: PersistentVolumeClaimSpec,
}

pub fn source(claim: &PersistentVolumeClaim, limit_gi: u32, exceptions: &BTreeMap<String, u32>) -> Result<Source, String> {
    let name = claim.name_any();
    let status = claim.status.clone().unwrap_or_default();
    if status.phase.as_deref() != Some("Bound") || claim.metadata.deletion_timestamp.is_some() {
        return Err(format!("the claim {name} is not bound"));
    }
    let spec = claim.spec.clone().unwrap_or_default();
    let Some(class) = spec.storage_class_name.filter(|class| !class.is_empty()) else {
        return Err(format!("the claim {name} names no storage class"));
    };
    let requested = spec.resources.and_then(|resources| resources.requests);
    let sizes = [requested, status.capacity].into_iter().flatten().filter_map(|sizes| sizes.get(STORAGE).cloned());
    let Some((bytes, size)) = sizes.filter_map(|size| Some((quantity::parse(&size.0)?, size))).max_by(|one, other| one.0.total_cmp(&other.0)) else {
        return Err(format!("the size of the claim {name} is not known"));
    };
    if let Some(reason) = too_large(&name, &class, (bytes, &size.0), limit_gi, exceptions) {
        return Err(reason);
    }
    let Some(driver) = PROVISIONERS.iter().find_map(|key| claim.annotations().get(*key)).cloned() else {
        return Err(format!("the claim {name} names no storage driver"));
    };
    let copy = PersistentVolumeClaimSpec {
        access_modes: spec.access_modes,
        data_source: Some(TypedLocalObjectReference { api_group: None, kind: CLAIM.into(), name: name.clone() }),
        resources: Some(VolumeResourceRequirements { requests: Some(BTreeMap::from([(STORAGE.to_string(), size)])), limits: None }),
        storage_class_name: Some(class.clone()),
        volume_mode: spec.volume_mode,
        ..PersistentVolumeClaimSpec::default()
    };
    Ok(Source { claim: name, class, driver, copy })
}

fn too_large(claim: &str, class: &str, (bytes, size): (f64, &str), limit_gi: u32, exceptions: &BTreeMap<String, u32>) -> Option<String> {
    let own = exceptions.get(class);
    let limit = own.copied().unwrap_or(limit_gi);
    let claims = if own.is_some() { format!("claims of the storage class {class}") } else { "claims".to_string() };
    match limit {
        _ if bytes <= f64::from(limit) * GIB => None,
        0 => Some(format!("trials copy no {claims}")),
        _ => Some(format!("the claim {claim} has {size} and trials copy {claims} up to {limit}Gi")),
    }
}

impl Source {
    pub fn unfit(&self, class: &StorageClass) -> Option<String> {
        let Source { claim, class: name, driver, .. } = self;
        if class.provisioner != *driver {
            return Some(format!("the storage class {name} belongs to {}, but {driver} made the claim {claim}", class.provisioner));
        }
        let kept = class.reclaim_policy.as_deref().is_some_and(|policy| policy != DELETE);
        kept.then(|| format!("the storage class {name} keeps the volumes of deleted claims, so a copy would outlive its trial"))
    }

    pub fn diverted(&self, volumes: &[PersistentVolume]) -> Option<String> {
        let Source { claim, class, .. } = self;
        let unclaimed = |volume: &&PersistentVolume| volume.spec.as_ref().is_some_and(|spec| spec.claim_ref.is_none() && spec.storage_class_name.as_ref() == Some(class));
        let volume = volumes.iter().find(unclaimed)?.name_any();
        Some(format!("the cluster would give the unclaimed volume {volume} of the storage class {class} to a copy of the claim {claim}"))
    }

    pub fn copy(&self, name: &str) -> Volume {
        let template = PersistentVolumeClaimTemplate { metadata: None, spec: self.copy.clone() };
        Volume { name: name.to_string(), ephemeral: Some(EphemeralVolumeSource { volume_claim_template: Some(template) }), ..Volume::default() }
    }
}
