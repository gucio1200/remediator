use k8s_openapi::api::core::v1::{ContainerStatus, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

pub const STUCK: [&str; 4] = ["InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "RunContainerError"];
pub const PULLING: [&str; 2] = ["ErrImagePull", "ImagePullBackOff"];

pub struct Clock {
    pub now: i64,
    pub deadline: i64,
    pub ready_seconds: u32,
    pub copied: Option<i64>,
}

pub fn statuses(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub user: i64,
    pub group: i64,
}

pub fn identity(pod: &Pod, container: &str) -> Option<Identity> {
    let linux = statuses(pod).find(|status| status.name == container)?.user.as_ref()?.linux.as_ref()?;
    Some(Identity { user: linux.uid, group: linux.gid })
}

pub fn seconds(time: &Time) -> i64 {
    time.0.as_second()
}

pub fn ready_since(pod: &Pod) -> Option<i64> {
    let ready = pod.status.as_ref()?.conditions.iter().flatten().find(|condition| condition.type_ == "Ready" && condition.status == "True")?;
    ready.last_transition_time.as_ref().map(seconds)
}
