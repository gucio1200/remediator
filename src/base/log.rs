use std::time::Duration;

use crate::api::{GateCheck, ImageTarget};

pub fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

pub fn phase_name<P: std::fmt::Debug>(phase: Option<P>) -> String {
    phase.map(|phase| format!("{phase:?}")).unwrap_or_else(|| "New".into())
}

pub fn image_label(image: &ImageTarget) -> String {
    match &image.tag {
        Some(tag) => format!("{}:{tag}", image.name),
        None => image.to_string(),
    }
}

pub fn check_line(check: &GateCheck) -> String {
    let result = if check.passed { "passed" } else { "failed" };
    if check.passed || check.message.is_empty() { format!("{} {result}", check.name) } else { format!("{} {result}: {}", check.name, check.message) }
}

#[cfg(test)]
pub mod tests {
    use std::future::Future;
    use std::io;
    use std::sync::{Arc, Mutex, Once};

    use serde_json::Value;
    use tracing::instrument::WithSubscriber;

    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn recorder() -> (Arc<Mutex<Vec<u8>>>, impl tracing::Subscriber + Send + Sync + 'static) {
        static GLOBAL: Once = Once::new();
        GLOBAL.call_once(|| {
            let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        });
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = buffer.clone();
        (buffer, tracing_subscriber::fmt().json().with_writer(move || Sink(sink.clone())).finish())
    }

    fn recorded(buffer: &Mutex<Vec<u8>>) -> Vec<Value> {
        let output = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        output.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    pub fn capture(emit: impl FnOnce()) -> Vec<Value> {
        let (buffer, subscriber) = recorder();
        tracing::subscriber::with_default(subscriber, emit);
        recorded(&buffer)
    }

    pub async fn captured<F: Future>(future: F) -> (F::Output, Vec<Value>) {
        let (buffer, subscriber) = recorder();
        let output = future.with_subscriber(subscriber).await;
        (output, recorded(&buffer))
    }

    pub fn named<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
        events.iter().filter(|event| event["fields"]["event"] == name).collect()
    }
}
