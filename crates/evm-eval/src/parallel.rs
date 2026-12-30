//! Runs independent pieces of work on several threads.

use serde::de::DeserializeOwned;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The result of `work` for each of `items`, in no particular order, on `jobs` threads.
pub(crate) fn on_threads<T: Sync, R: Send>(
    items: &[T],
    jobs: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let run = || {
        let mut done = Vec::new();
        while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            done.push(work(item));
        }
        done
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs.max(1)).map(|_| scope.spawn(run)).collect();
        workers
            .into_iter()
            .flat_map(|worker| match worker.join() {
                Ok(done) => done,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect()
    })
}

/// The report about the contract in each JSON line of `input`, ordered by `codehash`, on `jobs` threads.
pub(crate) fn score_lines<T: DeserializeOwned, R: Send>(
    input: &str,
    jobs: usize,
    score: impl Fn(&T) -> Result<R, String> + Sync,
    codehash: impl Fn(&R) -> &str,
) -> Result<Vec<R>, String> {
    let lines: Vec<&str> = input.lines().filter(|l| !l.trim().is_empty()).collect();
    let read = |line: &&str| score(&serde_json::from_str(line).map_err(|err| err.to_string())?);
    let reports: Result<Vec<_>, String> = on_threads(&lines, jobs, read).into_iter().collect();
    let mut reports = reports?;
    reports.sort_by(|a, b| codehash(a).cmp(codehash(b)));
    Ok(reports)
}
