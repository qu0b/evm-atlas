//! The walk that finds what can run must not take much memory, whatever the code is. This is the only test in
//! its binary, because it counts what the whole process allocates.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::runnable_cfg;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system allocator unchanged. `realloc` uses these two by default.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        PEAK.fetch_max(
            NOW.fetch_add(layout.size(), Relaxed) + layout.size(),
            Relaxed,
        );
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// `callers` blocks push their own address and jump through a table to any of 1000 entries. All of these lead to C, which
/// leaves 100 values. The next block takes them, one of 1000 values below, and then one of `callers`.
fn many_stacks_below_many_stacks(callers: usize) -> Vec<u8> {
    const ENTRIES: usize = 1000;
    let hex = |code: String| hex::decode(code).unwrap();
    // C: JUMPDEST; 100 DUP1; JUMPDEST; 104 POPs; PUSH2 0xffff; JUMPDEST; JUMP; STOP
    let c = [
        &[0x5b][..],
        &[0x80; 100],
        &[0x5b],
        &[0x50; 104],
        &[0x61, 0xff, 0xff, 0x5b, 0x56, 0x00],
    ]
    .concat();
    let entries = 4 + c.len();
    let jump = entries + 6 * ENTRIES;
    let first = jump + 23;
    let dispatch = first + 8 * callers;
    let table = dispatch + 2 + 5 * callers;

    // The walk goes from the back of the code to the front, so it comes to C when all stacks are known.
    let mut code = hex(format!("61{dispatch:04x}56"));
    code.extend(c);
    // JUMPDEST; PUSH0; PUSH2 C; JUMP
    code.extend(hex("5b5f61000456".repeat(ENTRIES)));
    // JUMPDEST; CALLVALUE; CODECOPY(30, table + 2 * (CALLDATALOAD(0) & 1023), 2); JUMP(MLOAD(0))
    code.extend(hex(format!(
        "5b3460025f356103ff1660011b61{table:04x}01601e395f5156"
    )));
    for caller in (0..callers).map(|i| first + 8 * i) {
        code.extend(hex(format!("5b61{caller:04x}61{jump:04x}56")));
    }
    code.push(0x5b);
    for caller in (0..callers).map(|i| first + 8 * i) {
        code.extend(hex(format!("3461{caller:04x}57")));
    }
    code.push(0x00);
    assert_eq!(code.len(), table);
    for entry in (0..1025).map(|i| entries + 6 * (i % ENTRIES)) {
        code.extend((entry as u16).to_be_bytes());
    }
    // A JUMPDEST that nothing names.
    code.extend([0x00, 0x5b, 0x00]);
    assert!(code.len() <= 24_576);
    code
}

#[test]
fn paths_are_counted_before_they_are_copied() {
    for callers in [1, 300, 400] {
        let insns = disassemble(&many_stacks_below_many_stacks(callers));
        let cfg = ControlFlowGraph::build(&insns);
        let before = NOW.load(Relaxed);
        PEAK.store(before, Relaxed);
        let runnable = runnable_cfg(&insns, &cfg);
        let peak = PEAK.load(Relaxed) - before;
        // With one caller, the walk gets to the end. Otherwise it gives up, and everything counts as code.
        let all = runnable.valid_jumpdests.len() == cfg.valid_jumpdests.len();
        assert_eq!(all, callers > 1, "{callers}");
        // 400 callers took 650 MB when the copies were counted afterwards.
        assert!(peak < 64 << 20, "{callers}: {peak} bytes");
    }
}
