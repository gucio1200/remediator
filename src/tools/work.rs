use std::sync::LazyLock;
use std::thread::available_parallelism;

use anyhow::{Context as _, Result};
use tokio::sync::Semaphore;

static THREADS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(share(available_parallelism().map_or(1, usize::from))));

fn share(cores: usize) -> usize {
    (cores / 2).max(1)
}

pub async fn heavy<T, F>(work: F) -> Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let thread = THREADS.acquire().await.context("wait for a background thread")?;
    let task = tokio::task::spawn_blocking(move || {
        let _thread = thread;
        work()
    });
    task.await.context("the background work stopped")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn half_of_the_cores_stay_free() {
        assert_eq!([1, 2, 3, 4, 20].map(share), [1, 1, 1, 2, 10]);
    }

    #[tokio::test]
    async fn heavy_work_leaves_the_runtime_free_and_reports_a_panic() {
        let work = tokio::spawn(heavy(|| {
            std::thread::sleep(Duration::from_millis(200));
            7
        }));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!work.is_finished());
        assert_eq!(work.await.unwrap().unwrap(), 7);
        let stopped = heavy(|| panic!("broken")).await;
        assert!(format!("{:#}", stopped.unwrap_err()).starts_with("the background work stopped"));
    }
}
