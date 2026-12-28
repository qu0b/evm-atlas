//! How long something takes on a machine that other processes use as well.

use std::time::{Duration, Instant};

/// CPU time used by this thread.
fn cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stat.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

/// The result of `run`, and the CPU time that it took on this thread. Where the system does not tell that, all
/// of the time that passed.
pub fn timed<T>(run: impl FnOnce() -> T) -> (T, Duration) {
    let (start, before) = (Instant::now(), cpu_time());
    let result = run();
    let spent = match (before, cpu_time()) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => start.elapsed(),
    };
    (result, spent)
}
