use std::time::Duration;

pub const WAITING: &str = "Waiting for ";

#[derive(Debug)]
pub struct Unavailable {
    what: &'static str,
    cause: String,
    pub wait: Option<Duration>,
}

impl Unavailable {
    pub fn new(what: &'static str, cause: impl Into<String>, wait: Option<Duration>) -> Unavailable {
        Unavailable { what, cause: cause.into(), wait }
    }

    pub fn database(cause: impl Into<String>) -> Unavailable {
        Unavailable::new("the vulnerability database", cause, None)
    }
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{WAITING}{}: {}", self.what, self.cause)
    }
}

impl std::error::Error for Unavailable {}

pub fn unavailable(error: &anyhow::Error) -> Option<&Unavailable> {
    error.chain().find_map(|cause| cause.downcast_ref::<Unavailable>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cause_is_found_behind_context() {
        let error = anyhow::Error::new(Unavailable::database("network down")).context("scanning ghcr.io/example/app:1").context("ImageBump options");
        assert_eq!(unavailable(&error).map(ToString::to_string).as_deref(), Some("Waiting for the vulnerability database: network down"));
        assert!(unavailable(&anyhow::anyhow!("grype failed on ghcr.io/example/app:1: manifest unknown")).is_none());
    }
}
