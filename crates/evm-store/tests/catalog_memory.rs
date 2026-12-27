//! What a report over a catalog keeps in memory. Mainnet has about 70 million contracts, so 100
//! bytes for each of them are 7 GB.

use evm_store::AtlasStore;
use rusqlite::Connection;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static NOW: Cell<usize> = const { Cell::new(0) };
    static MOST: Cell<usize> = const { Cell::new(0) };
}

/// Counts what each thread has allocated. That leaves out SQLite, whose cache has a fixed size.
struct Counting;

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        NOW.set(NOW.get().wrapping_add(layout.size()));
        MOST.set(MOST.get().max(NOW.get()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        NOW.set(NOW.get().wrapping_sub(layout.size()));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn a_progress_report_keeps_nothing_for_each_address_of_a_catalog() {
    const ADDRESSES: u64 = 100_000;
    let path = std::env::temp_dir().join(format!("evm-atlas-memory-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    AtlasStore::open(&path)
        .unwrap()
        .upsert_bytecode(&[0x60, 0x01, 0x00], None, None, "", None)
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO addresses (address, codehash, block_number) \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
         SELECT printf('0x%040x', i), codehash, i % 10 FROM n, bytecodes",
        [ADDRESSES as i64],
    )
    .unwrap();
    let store = AtlasStore::open_existing(&path).unwrap();

    let before = NOW.get();
    MOST.set(before);
    let report = store.progress_report().unwrap();
    let bytes = MOST.get() - before;

    drop((store, conn));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(report.totals.total_addresses, ADDRESSES);
    assert_eq!(report.tiers.unresolved.addresses, ADDRESSES);
    assert_eq!(report.by_bytecode_source["rpc"], ADDRESSES);
    assert_eq!(report.indexed_blocks.ranges, [[0, 9]]);
    assert!(bytes < 50_000, "{bytes} bytes for {ADDRESSES} addresses");
}
