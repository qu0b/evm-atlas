//! How much memory something takes at most, counted in requested bytes, so it holds on a busy machine and in any build.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// More than this is refused, which ends the process, before a fault takes all memory of the machine.
const REFUSED: usize = 1 << 30;

struct Counting;

thread_local! {
    /// Bytes in use and their maximum. Per thread, because the tests of this file run in parallel.
    static NOW: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn count(change: impl Fn(usize) -> usize) {
    // The allocator also runs while a thread shuts down, when the counters are gone.
    let _ = NOW.try_with(|now| {
        now.set(change(now.get()));
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now.get())));
    });
}

// SAFETY: every call goes to the system allocator unchanged or is refused, which null stands for. `realloc` uses these two
// by default.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.try_with(Cell::get).unwrap_or(0);
        if now.saturating_add(layout.size()) > REFUSED {
            return std::ptr::null_mut();
        }
        count(|now| now + layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        // A thread may free what another one allocated.
        count(|now| now.saturating_sub(layout.size()));
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most MiB in use at any time during `run`, on top of those in use before, and its result.
pub fn peak_mib<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = NOW.get();
    PEAK.set(before);
    let result = run();
    (result, (PEAK.get() - before) >> 20)
}
