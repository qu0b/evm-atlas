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

/// A limit in seconds for an engine without optimizations, which is what `cargo test` builds unless a profile says
/// something else.
///
/// An optimized engine needs about a third of the time or less wherever a limit is tight, so the limit is a third, too.
/// Otherwise it would leave three times as much room for a fault. This is not for tests that mostly hash: that is done by
/// another crate, which has a level of its own.
#[allow(dead_code, reason = "not every test with a clock has a limit")]
pub const fn seconds(limit: u64) -> Duration {
    match env!("EVM_RE_OPT_LEVEL").as_bytes() {
        b"0" => Duration::from_secs(limit),
        _ => Duration::from_millis(limit * 1_000 / 3),
    }
}
