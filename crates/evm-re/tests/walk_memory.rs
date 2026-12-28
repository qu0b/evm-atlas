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

/// A block that takes `pops` values. The walk enters it last, when a loop has found all of the 1024 stacks below the
/// top one, and below each of them are the same 1024 again.
fn a_block_behind_a_loop(pops: usize, size: usize) -> Vec<u8> {
    const ENTRIES: usize = 1024;
    let hex = |code: String| hex::decode(code).unwrap();
    let (again, push) = (1, 28);
    let entries = push + 6;
    let last = entries + 8 * ENTRIES;
    let table = last + pops + 3;
    // PUSH0; again: JUMPDEST; CALLVALUE; PUSH2 last; JUMPI
    let mut code = hex(format!("5f5b3461{last:04x}57"));
    // CODECOPY(30, table + 2 * (CALLDATALOAD(0) & 1023), 2); JUMP(MLOAD(0))
    code.extend(hex(format!(
        "60025f356103ff1660011b61{table:04x}01601e395f5156"
    )));
    // push: JUMPDEST; CALLVALUE; PUSH2 again; JUMP
    assert_eq!(code.len(), push);
    code.extend(hex(format!("5b3461{again:04x}56")));
    for entry in (0..ENTRIES).map(|i| entries + 8 * i) {
        code.extend(hex(format!("5b61{entry:04x}61{push:04x}56")));
    }
    assert_eq!(code.len(), last);
    code.push(0x5b);
    code.resize(code.len() + pops, 0x50);
    code.extend([0x56, 0x00]);
    assert_eq!(code.len(), table);
    for entry in (0..ENTRIES).map(|i| entries + 8 * i) {
        code.extend((entry as u16).to_be_bytes());
    }
    end_with_a_jumpdest_that_nothing_names(code, size)
}

/// A block that takes `pops` values, and that the walk enters before the loop behind it has found the stacks below. Each
/// round of the loop leaves one of the addresses of `entries` blocks and an unknown value on top. The unknown one is
/// the same for all of them. So a block that takes three values has come to it on as many ways as there are addresses,
/// and each stack that is found later sends all of these ways on.
fn a_block_before_a_loop(entries: usize, pops: usize, size: usize) -> Vec<u8> {
    let hex = |code: String| hex::decode(code).unwrap();
    let again = 1;
    let next = again + 7 + pops;
    let push = next + 22;
    let first = push + 6;
    let table = first + 8 * entries;
    let mask = entries - 1;
    assert!(entries.is_power_of_two());
    // PUSH0; again: JUMPDEST; CALLVALUE; PUSH2 next; JUMPI; the POPs; STOP
    let mut code = hex(format!("5f5b3461{next:04x}57"));
    code.resize(code.len() + pops, 0x50);
    code.push(0x00);
    // next: JUMPDEST; CODECOPY(30, table + 2 * (CALLDATALOAD(0) & mask), 2); JUMP(MLOAD(0))
    assert_eq!(code.len(), next);
    code.extend(hex(format!(
        "5b60025f3561{mask:04x}1660011b61{table:04x}01601e395f5156"
    )));
    // push: JUMPDEST; CALLVALUE; PUSH2 again; JUMP
    assert_eq!(code.len(), push);
    code.extend(hex(format!("5b3461{again:04x}56")));
    for entry in (0..entries).map(|i| first + 8 * i) {
        code.extend(hex(format!("5b61{entry:04x}61{push:04x}56")));
    }
    assert_eq!(code.len(), table);
    for entry in (0..entries).map(|i| first + 8 * i) {
        code.extend((entry as u16).to_be_bytes());
    }
    end_with_a_jumpdest_that_nothing_names(code, size)
}

/// Each of `forks` branches pushes an address or does not. Then a block takes half as many values.
fn many_depths(forks: usize, size: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..forks {
        // CALLVALUE; PUSH2 next; JUMPI; PUSH2 next; next: JUMPDEST
        let next = code.len() + 8;
        code.extend(hex::decode(format!("3461{next:04x}5761{next:04x}5b")).unwrap());
    }
    code.resize(code.len() + forks / 2, 0x50);
    code.push(0x56);
    end_with_a_jumpdest_that_nothing_names(code, size)
}

fn end_with_a_jumpdest_that_nothing_names(mut code: Vec<u8>, size: usize) -> Vec<u8> {
    assert!(code.len() + 3 <= size);
    code.resize(size - 3, 0x00);
    code.extend([0x00, 0x5b, 0x00]);
    code
}

#[test]
fn paths_are_counted_before_they_are_copied() {
    let shapes = [
        // With one caller, the walk gets to the end. Otherwise it gives up, and everything counts as code.
        (many_stacks_below_many_stacks(1), false),
        (many_stacks_below_many_stacks(300), true),
        // 650 MB when the copies were counted afterwards.
        (many_stacks_below_many_stacks(400), true),
        // Its last block takes few enough values to jump back into the loop.
        (a_block_behind_a_loop(39, 24_576), true),
        // 4 GiB if nobody pays for a copy for each stack below.
        (a_block_behind_a_loop(899, 24_576), true),
        (a_block_behind_a_loop(899, 65_536), true),
        // 83 and 99 MiB if nobody pays for a copy for each new stack below.
        (a_block_before_a_loop(1024, 3, 24_576), true),
        (a_block_before_a_loop(4096, 5, 65_536), true),
        // 280 MiB if nobody pays for the values that a block has taken.
        (many_depths(100, 24_576), true),
        (many_depths(100, 65_536), true),
    ];
    for (i, (code, gives_up)) in shapes.into_iter().enumerate() {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let before = NOW.load(Relaxed);
        PEAK.store(before, Relaxed);
        let runnable = runnable_cfg(&insns, &cfg);
        let peak = PEAK.load(Relaxed) - before;
        let all = runnable.valid_jumpdests.len() == cfg.valid_jumpdests.len();
        assert_eq!(all, gives_up, "{i}");
        assert!(peak < 64 << 20, "{i}: {peak} bytes");
    }
}
