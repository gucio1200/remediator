use chrono::{DateTime, Utc};
use k8s_openapi::api::events::v1::Event;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub kind: String,
    pub name: String,
    pub uid: String,
    pub container: String,
    pub reason: String,
    pub note: String,
    pub count: i32,
    pub at: Option<DateTime<Utc>>,
}

pub fn seen(event: &Event) -> Option<Seen> {
    if event.type_.as_deref() != Some("Warning") {
        return None;
    }
    let regarding = event.regarding.as_ref()?;
    let at = event
        .series
        .as_ref()
        .map(|series| series.last_observed_time.0.as_second())
        .or_else(|| event.event_time.as_ref().map(|time| time.0.as_second()))
        .or_else(|| event.deprecated_last_timestamp.as_ref().map(|time| time.0.as_second()))
        .or_else(|| event.metadata.creation_timestamp.as_ref().map(|time| time.0.as_second()))
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0));
    let count = event.series.as_ref().map(|series| series.count).or(event.deprecated_count).unwrap_or(1).max(1);
    let container = regarding.field_path.as_deref().and_then(|path| path.split_once('{')?.1.strip_suffix('}')).unwrap_or_default();
    Some(Seen {
        kind: regarding.kind.clone().unwrap_or_default(),
        name: regarding.name.clone().unwrap_or_default(),
        uid: regarding.uid.clone().unwrap_or_default(),
        container: container.to_string(),
        reason: event.reason.clone().unwrap_or_default(),
        note: event.note.clone().unwrap_or_default(),
        count,
        at,
    })
}
