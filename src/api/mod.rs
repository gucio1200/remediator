mod analysis;
mod common;
mod finding;
mod patch;
mod policy;
mod proposal;
mod remediation;
mod research;
mod trial;
mod verification;

pub use analysis::*;
pub use common::*;
pub use finding::*;
pub use patch::*;
pub use policy::*;
pub use proposal::*;
pub use remediation::*;
pub use research::*;
pub use trial::*;
pub use verification::*;

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::CustomResourceExt;

pub const MANAGER: &str = "remediator";
pub const LABEL_REMEDIATION: &str = "remediation.gucio1200.github.io/remediation";
pub const LABEL_TARGET: &str = "remediation.gucio1200.github.io/target";
pub const LABEL_SOURCE: &str = "remediation.gucio1200.github.io/source";
pub const LABEL_TRIAL: &str = "remediation.gucio1200.github.io/trial";
pub const LABEL_TRIAL_ROLE: &str = "remediation.gucio1200.github.io/trial-role";

pub fn crds() -> Vec<CustomResourceDefinition> {
    vec![
        RemediationPolicy::crd(),
        Finding::crd(),
        Remediation::crd(),
        Research::crd(),
        Analysis::crd(),
        Patch::crd(),
        Proposal::crd(),
        Trial::crd(),
        Verification::crd(),
    ]
    .into_iter()
    .map(portable)
    .collect()
}

fn portable(crd: CustomResourceDefinition) -> CustomResourceDefinition {
    let Ok(mut value) = serde_json::to_value(&crd) else {
        return crd;
    };
    strip_unsigned_formats(&mut value);
    serde_json::from_value(value).unwrap_or(crd)
}

fn strip_unsigned_formats(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("format").and_then(|format| format.as_str()).is_some_and(|format| format.starts_with("uint")) {
                map.remove("format");
            }
            map.values_mut().for_each(strip_unsigned_formats);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_unsigned_formats),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crds_have_no_unsigned_formats() {
        let text = serde_json::to_string(&crds()).unwrap();
        assert!(!text.contains("\"uint"));
        assert_eq!(crds().len(), 9);
        assert!(crds().iter().all(|crd| crd.spec.group == "remediation.gucio1200.github.io"));
    }

    #[test]
    fn every_target_has_a_readable_name() {
        let release = |namespace: Option<&str>| ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: namespace.map(String::from), name: "web".into() };
        let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "shop".into(), name: "web".into(), container: Some("app".into()) };
        assert_eq!(Target::release(release(Some("shop"))).to_string(), "HelmRelease shop/web");
        assert_eq!(Target::release(release(None)).to_string(), "HelmRelease web");
        assert_eq!(Target::workload(workload).to_string(), "Deployment shop/web");
        assert_eq!(Target::image("ghcr.io/example/web").to_string(), "ghcr.io/example/web");
        assert_eq!(Target::default().to_string(), "unknown target");
    }
}
