//! One analysis, and the skeleton made from it, may only hold a bounded amount of memory, whatever the code contains, because a batch
//! runs one per core. The limit counts requested bytes, so it holds on a busy machine and in any build.

mod hostile;

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use hostile::{
    MAX_CODE_LEN, dispatcher_behind_itself, one_type_behind_many_slots, push2, shifting_stacks,
    tables_behind_a_table,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

const MAX_PEAK_BYTES: usize = 256 << 20;
/// Report and skeleton together. Reports are kept for every contract, and a skeleton may go into a prompt.
const MAX_OUTPUT_BYTES: usize = 8 << 20;
/// More than this is refused, which ends the process. A walk that never ends would otherwise take all
/// memory of the machine before anything is measured.
const REFUSED_BYTES: usize = 4 * MAX_PEAK_BYTES;

struct TrackingAllocator;

thread_local! {
    /// Bytes in use and their maximum. Per thread, because the tests of this file run in parallel.
    static IN_USE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

/// Count `bytes`, or return `false` if that is too much.
fn grow(bytes: usize) -> bool {
    let count = |in_use: &Cell<usize>| {
        let sum = in_use.get().saturating_add(bytes);
        if sum > REFUSED_BYTES {
            return false;
        }
        in_use.set(sum);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(sum)));
        true
    };
    // The allocator also runs while a thread shuts down, when the counters are gone.
    IN_USE.try_with(count).unwrap_or(true)
}

fn shrink(bytes: usize) {
    // A thread may free what another one allocated, before it has allocated as much itself.
    let _ = IN_USE.try_with(|in_use| in_use.set(in_use.get().saturating_sub(bytes)));
}

// SAFETY: every call is forwarded unchanged to `System` or refused, which null stands for. Counting does
// not allocate.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !grow(layout.size()) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrink(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Old and new block exist at the same time while the contents move.
        if !grow(new_size) {
            return std::ptr::null_mut();
        }
        shrink(layout.size());
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

/// The most bytes in use at any time during `run`, on top of those in use before.
fn peak_bytes<T>(run: impl FnOnce() -> T) -> usize {
    let before = IN_USE.get();
    PEAK.set(before);
    drop(run());
    PEAK.get() - before
}

/// Returns the number of bytes that are printed.
fn assert_bounded(code: &[u8]) -> usize {
    assert!(code.len() <= MAX_CODE_LEN, "{} bytes of code", code.len());
    let mut output = 0;
    let peak = peak_bytes(|| {
        let names = BTreeMap::new();
        let analysis = analyze_bytecode(code).0;
        let skeleton = emit_solidity_skeleton_with_code(code, &analysis, &names, &names);
        let report = serde_json::to_string(&analysis).expect("a report is valid JSON");
        output = report.len() + skeleton.len();
    });
    let (held, printed) = (peak >> 10, output >> 10);
    println!(
        "{} bytes of code: held {held} KiB, printed {printed} KiB",
        code.len()
    );
    assert!(peak <= MAX_PEAK_BYTES, "held {} MiB", peak >> 20);
    assert!(output <= MAX_OUTPUT_BYTES, "printed {} MiB", output >> 20);
    output
}

/// `snippet(0)`, `snippet(1)`, ... behind `prefix`, as many as a contract has room for.
fn fill(prefix: &[u8], snippet: impl Fn(u16) -> Vec<u8>) -> Vec<u8> {
    let mut code = prefix.to_vec();
    for i in 0.. {
        let next = snippet(i);
        if code.len() + next.len() > MAX_CODE_LEN {
            break;
        }
        code.extend(next);
    }
    code
}

/// A different memory word for every `i` below 512, all of them below `0x4000`.
fn word_offset(i: u16) -> [u8; 3] {
    push2(usize::from(i % 512) * 32)
}

#[test]
fn peak_counts_what_is_held_at_the_same_time() {
    let one = peak_bytes(|| vec![1u8; 1 << 20]);
    assert!((1 << 20..1 << 21).contains(&one), "{one}");
    let in_turn = peak_bytes(|| (0..8).map(|_| vec![1u8; 1 << 20].len()).sum::<usize>());
    assert!((1 << 20..1 << 21).contains(&in_turn), "{in_turn}");
    let together = peak_bytes(|| (0..8).map(|_| vec![1u8; 1 << 20]).collect::<Vec<_>>());
    assert!((8 << 20..9 << 20).contains(&together), "{together}");
}

/// What a walk without an end does, for [`growth_without_end_is_stopped`].
#[test]
#[ignore = "ends the process"]
fn grow_without_end() {
    let mut lines = String::new();
    loop {
        lines.push_str("        uint256 __gap;\n");
    }
}

#[test]
fn growth_without_end_is_stopped() {
    let this = std::env::current_exe().expect("path of the tests");
    let run = std::process::Command::new(this)
        .args(["grow_without_end", "--exact", "--ignored", "--nocapture"])
        .output()
        .expect("runs");
    let message = String::from_utf8_lossy(&run.stderr);
    assert!(!run.status.success());
    assert!(message.contains("memory allocation of"), "{message}");
}

/// Every block adds a constant to memory, so no two states are equal.
#[test]
fn blocks_that_store_constants() {
    assert_bounded(&fill(&[], |i| {
        [&[0x5b, 0x60, 0x01][..], &word_offset(i), &[0x52]].concat()
    }));
}

/// The same with values that are only known by where they come from.
#[test]
fn blocks_that_store_loaded_values() {
    assert_bounded(&fill(&[], |i| {
        let slot = push2(usize::from(i));
        [&[0x5b][..], &slot, &[0x54], &word_offset(i), &[0x52]].concat()
    }));
}

/// `x + x`, doubled again and again, and a memory word that is loaded, changed, and stored back.
#[test]
fn values_that_contain_themselves() {
    assert_bounded(&fill(&[0x34], |_| vec![0x80, 0x01]));
    assert_bounded(&fill(&[], |_| {
        vec![0x5f, 0x51, 0x60, 0x01, 0x01, 0x5f, 0x52]
    }));
}

/// A helper of many blocks that is called from many places with a full stack and full memory. Each
/// call is a context of its own.
///
/// It is in the code twice. Only a jump to an unknown target leads to the second one, so an engine that
/// also reads code it did not reach has to go through as many states again.
#[test]
fn helpers_with_many_callers() {
    let mut code = Vec::new();
    for _ in 0..2 {
        code.push(0x5b); // JUMPDEST
        for i in 0..128 {
            // PUSH1 1; offset; MSTORE
            code.extend([&[0x60, 0x01][..], &word_offset(i), &[0x52]].concat());
        }
        code.extend([0x34; 100]); // CALLVALUE
        const CALL_LEN: usize = 8;
        let callers = 400;
        let helper = code.len() + callers * CALL_LEN + 3;
        for _ in 0..callers {
            let back = code.len() + CALL_LEN - 1;
            // return address; helper; JUMP; JUMPDEST
            code.extend([&push2(back)[..], &push2(helper), &[0x56, 0x5b]].concat());
        }
        code.extend([0x5f, 0x35, 0x56]); // PUSH0; CALLDATALOAD; JUMP
        for i in 0..200 {
            // JUMPDEST; PUSH1 2; offset; MSTORE
            code.extend([&[0x5b, 0x60, 0x02][..], &word_offset(i % 128), &[0x52]].concat());
        }
        code.push(0x56); // JUMP to the return address
    }
    assert_bounded(&code);
}

/// Every turn of a loop makes new sets of addresses, one per word of a deep stack.
#[test]
fn stacks_that_shift_by_one_address_per_turn() {
    assert_bounded(&shifting_stacks());
}

/// Two kinds of memory at once. 15,000 blocks are entered with a full stack and 128 constant words in memory. And
/// one block takes seven words from an empty stack with each of its 8,000 `CALL`s, in a loop that never gets
/// back what it lost. Each kind alone stays below the limit.
#[test]
fn many_known_words_next_to_many_unknown_ones() {
    const CALLS: usize = 8_000;
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x34]; // mstore(64, 128); CALLVALUE
    code.extend([0x80; 199]); // DUP1
    for i in 0..128 {
        // PUSH1 1; offset; MSTORE
        code.extend([&[0x60, 0x01][..], &push2(0x80 + 32 * i), &[0x52]].concat());
    }
    // if calldata[0]: go to the blocks
    let start = code.len() + 6;
    let blocks = start + 1 + CALLS + 9;
    code.extend([&[0x5f, 0x35][..], &push2(blocks), &[0x57]].concat());
    // JUMPDEST; the calls; the selector of an error, which a trace of errors follows; start; JUMP
    assert_eq!(code.len(), start);
    code.push(0x5b);
    code.extend([0xf1; CALLS]);
    code.extend([&[0x63, 0x12, 0x34, 0x56, 0x78][..], &push2(start), &[0x56]].concat());
    assert_eq!(code.len(), blocks);
    code.resize(MAX_CODE_LEN - 1, 0x5b);
    code.push(0x00);
    assert_bounded(&code);
}

/// Up to 0.2.12, Vyper keeps a struct in a struct behind a hash of its own, so the next member is in the
/// word where solc would put the second member of the inner struct. Declaring both had no end.
#[test]
fn structs_in_structs() {
    let matrix = include_str!("fixtures/nested_structs/matrix.txt");
    let rows = matrix.lines().filter(|line| !line.starts_with('#'));
    let codes = rows.map(|line| line.split_once('|').expect("compiler|runtime").1);
    assert_eq!(codes.clone().count(), 4);
    for code in codes {
        assert_bounded(&hex::decode(code).expect("hex runtime"));
    }
}

/// Each entry of a jump table is entered with a stack of its own.
#[test]
fn jump_tables_that_lead_to_jump_tables() {
    for goes_back in [false, true] {
        assert_bounded(&tables_behind_a_table(&[], goes_back));
    }
    assert_bounded(&dispatcher_behind_itself());
}

/// The type of one mapping, a thousand structs, is that of 64 slots, and each of them is printed.
#[test]
fn one_type_that_many_slots_have() {
    assert_bounded(&one_type_behind_many_slots());
}

/// `x` is on the stack, and each turn of a loop adds 1 to it and does `turn`. There is a `REVERT` of four bytes at 3.
fn counting_loop(x: &str, turn: &str) -> Vec<u8> {
    let start = format!("600856 5b60045ffd 5b {x}").replace(' ', "");
    let top = start.len() / 2;
    let code = format!("{start} 5b 600101 {turn} 60{top:02x} 56");
    hex::decode(code.replace(' ', "")).expect("hex")
}

/// For each list that a report has, a loop that gets to another entry on every turn. Such a contract costs next to
/// nothing, so it must not print much.
#[test]
fn a_loop_of_a_few_bytes_does_not_fill_a_report() {
    let address = "7311223344556677889900aabbccddeeff00112233";
    let programs = [
        ("functions", "6310203040", "5f3560e01c 8114 600357"),
        ("events", "6001", "80 5f5fa1"),
        ("errors", "6310203040", "8060e01b 5f52 36 600357"),
        ("offsets in the calldata", "6001", "803550"),
        ("slots that are read", "6001", "805450"),
        ("slots that are written", "6001", "808055"),
        ("mappings", "6001", "80602052 335f52 60405f20 5450"),
        ("arrays", "6001", "805f52 60205f20 5450"),
        (
            "contracts that are delegated to",
            address,
            "5f5f5f5f845af4 50",
        ),
        ("with CALLCODE", address, "5f5f5f5f5f855af2 50"),
        ("by their slot", "6001", "5f5f5f5f84545af4 50"),
        (
            "by an answer",
            address,
            "60205f5f5f845afa50 5f5f5f5f5f515af4 50",
        ),
    ];
    for (list, x, turn) in programs {
        let code = counting_loop(x, turn);
        assert!(code.len() < 64, "{list}");
        let printed = assert_bounded(&code);
        assert!(printed <= 32 << 10, "{list}: {} KiB", printed >> 10);
    }
}
