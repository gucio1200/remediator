pub mod copies;
mod errors;
mod fit;
pub mod network;
mod observe;
mod pod;
pub mod ports;
pub mod seal;
mod status;
mod verdict;
pub mod volumes;
mod wait;

pub use errors::{anonymous, denied, excerpts, new_lines, permission_lines, phrases, signature};
pub use fit::{added_problems, untrialable};
pub use observe::observe;
pub use pod::{HASH_LENGTH, Role, is_trial_pod, pod_name, pod_spec, trial_pod};
pub use status::{Clock, PULLING};
pub use verdict::{start_only, verdict};
pub use wait::{Wait, changed_images, launched, lifetime, waited_out, waiting};

pub const STARTUP_CAPABILITIES: [&str; 5] = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"];

#[cfg(test)]
mod tests;
