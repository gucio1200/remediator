use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;

use crate::tools::trial::seal::Seal;

type Lookup = dyn Fn(&str) -> Option<String> + Send + Sync;

#[derive(Clone)]
pub struct Variables(Arc<Lookup>);

impl Variables {
    pub fn new(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Variables {
        Variables(Arc::new(lookup))
    }

    pub fn get(&self, name: &str) -> Option<String> {
        (self.0)(name).map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
    }
}

impl std::fmt::Debug for Variables {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Variables")
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub namespace: String,
    pub policy: String,
    pub instance: Option<String>,
    pub kustomize: PathBuf,
    pub workdir: PathBuf,
    pub resync: Duration,
    pub metrics_port: u16,
    pub controllers: Vec<String>,
    pub build: Option<String>,
    pub volume_copies: bool,
    pub trial_looks: Option<String>,
    pub trial_policies: bool,
    pub seal: Option<Seal>,
    pub variables: Variables,
}

const MIN_RESYNC_SECONDS: u64 = 60;

impl Settings {
    pub fn from_env() -> anyhow::Result<Settings> {
        Settings::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> anyhow::Result<Settings> {
        let variables = Variables::new(lookup);
        let var = |name: &str| variables.get(name);
        let resync = match var("RESYNC_SECONDS") {
            Some(value) => value
                .parse::<u64>()
                .ok()
                .filter(|seconds| *seconds >= MIN_RESYNC_SECONDS)
                .ok_or_else(|| anyhow!("RESYNC_SECONDS must be a whole number of seconds, at least {MIN_RESYNC_SECONDS}, not {value:?}"))?,
            None => 900,
        };
        let metrics_port = match var("METRICS_PORT") {
            Some(value) => value
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| anyhow!("METRICS_PORT must be a port from 1 to 65535, not {value:?}"))?,
            None => 8080,
        };
        let enabled = |name: &str| var(name).is_some_and(|value| value == "true");
        let trial_policies = enabled("TRIAL_NETWORK_POLICY");
        let address = var("TRIAL_PEER_ADDRESS").and_then(|address| address.parse().ok()).filter(|_| trial_policies);
        let seal = var("BUILD").zip(address).map(|(image, address)| Seal { image, peer: SocketAddr::new(address, metrics_port) });
        Ok(Settings {
            namespace: var("POD_NAMESPACE").unwrap_or_else(|| "remediator".into()),
            policy: var("POLICY").unwrap_or_else(|| "default".into()),
            instance: var("POD_NAME"),
            kustomize: var("KUSTOMIZE_PATH").unwrap_or_else(|| "kustomize".into()).into(),
            workdir: var("WORK_DIR").unwrap_or_else(|| "/tmp/remediator".into()).into(),
            resync: Duration::from_secs(resync),
            metrics_port,
            controllers: var("CONTROLLERS")
                .map(|value| value.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect())
                .unwrap_or_default(),
            build: var("BUILD"),
            trial_looks: var("BUILD").filter(|_| enabled("TRIAL_LOOKS")),
            volume_copies: enabled("TRIAL_VOLUME_COPIES") && (seal.is_some() || !trial_policies),
            trial_policies,
            seal,
            variables,
        })
    }

    pub fn enabled(&self, controller: &str) -> bool {
        self.controllers.is_empty() || self.controllers.iter().any(|name| name == controller)
    }

    pub fn scratch(&self) -> PathBuf {
        self.workdir.join("scans")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn settings(pairs: &[(&str, &str)]) -> anyhow::Result<Settings> {
        let values: HashMap<String, String> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
        Settings::from_lookup(move |name| values.get(name).cloned())
    }

    #[test]
    fn settings_reject_ports_and_resync_periods_out_of_range() {
        let defaults = settings(&[]).unwrap();
        assert_eq!(defaults.metrics_port, 8080);
        assert_eq!(defaults.resync, Duration::from_secs(900));
        assert_eq!((defaults.build, defaults.trial_looks, defaults.volume_copies, defaults.trial_policies, defaults.seal), (None, None, false, false, None));
        assert_eq!(defaults.kustomize, PathBuf::from("kustomize"));
        let set = settings(&[("METRICS_PORT", " 9090 "), ("RESYNC_SECONDS", "60"), ("BUILD", "ghcr.io/example/remediator:abc1234"), ("KUSTOMIZE_PATH", "/opt/kustomize")]).unwrap();
        assert_eq!(set.kustomize, PathBuf::from("/opt/kustomize"));
        assert_eq!(set.metrics_port, 9090);
        assert_eq!(set.resync, Duration::from_secs(60));
        assert_eq!(set.build.as_deref(), Some("ghcr.io/example/remediator:abc1234"));
        for port in ["65536", "0", "-1", "http"] {
            let error = settings(&[("METRICS_PORT", port)]).unwrap_err();
            assert!(error.to_string().starts_with("METRICS_PORT must be a port from 1 to 65535"), "{error}");
        }
        for seconds in ["0", "59", "1.5", "soon"] {
            let error = settings(&[("RESYNC_SECONDS", seconds)]).unwrap_err();
            assert!(error.to_string().starts_with("RESYNC_SECONDS must be a whole number of seconds, at least 60"), "{error}");
        }
    }

    #[test]
    fn trials_look_into_their_pods_with_the_image_of_the_operator() {
        let (build, looks) = (("BUILD", "ghcr.io/example/remediator:abc1234"), ("TRIAL_LOOKS", "true"));
        for (pairs, image) in [(vec![build, looks], Some(build.1)), (vec![build], None), (vec![looks], None), (vec![build, ("TRIAL_LOOKS", "false")], None)] {
            assert_eq!(settings(&pairs).unwrap().trial_looks.as_deref(), image, "{pairs:?}");
        }
    }

    #[test]
    fn volumes_are_copied_only_where_trial_pods_can_prove_that_they_are_cut_off() {
        let build = ("BUILD", "ghcr.io/example/remediator:abc1234");
        let (copies, policy, peer) = (("TRIAL_VOLUME_COPIES", "true"), ("TRIAL_NETWORK_POLICY", "true"), ("TRIAL_PEER_ADDRESS", "fd00::7"));
        let cases = [
            (vec![copies, build], true, false),
            (vec![copies, build, peer], true, false),
            (vec![copies, build, policy], false, false),
            (vec![copies, policy, peer], false, false),
            (vec![policy, build, peer], false, true),
            (vec![copies, policy, build, peer], true, true),
        ];
        for (pairs, copied, sealed) in cases {
            let set = settings(&pairs).unwrap();
            assert_eq!((set.volume_copies, set.seal.is_some()), (copied, sealed), "{pairs:?}");
            assert!(set.seal.is_none_or(|seal| seal.image == build.1 && seal.peer.to_string() == "[fd00::7]:8080"), "{pairs:?}");
        }
    }
}
