//! What the trace of errors keeps for later, and what it is told about each block, must not take much memory.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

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

// SAFETY: every call goes to the system allocator unchanged. `realloc` uses these two by default.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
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

/// Largest code of a deployed contract with EIP-7954, which comes with Amsterdam. Before, it is 24,576 bytes (EIP-170).
const MAX_CODE_LEN: usize = 65_536;

/// Return addresses that one caller pushes.
const RETURNS: usize = 39;

/// Block A stores 40 words that look like selectors and returns to one of `callers * RETURNS` blocks. Each of these jumps
/// to A again, which takes the next return address.
fn returns_to_returns(callers: usize) -> Vec<u8> {
    let hex = |code: String| hex::decode(code).unwrap();
    let stores: String = (0..40)
        .map(|i| format!("63112233{i:02x}60{i:02x}52"))
        .collect();
    let a = 4;
    let first_caller = a + 2 + stores.len() / 2;
    let caller = |i: usize| first_caller + i * (3 * RETURNS + 8);
    let first_return = caller(callers);

    let mut code = hex(format!("61{first_caller:04x}56"));
    // A: JUMPDEST; 40 MSTOREs; JUMP
    code.extend(hex(format!("5b{stores}56")));
    for i in 0..callers {
        // JUMPDEST; PUSH2 next caller; PUSH2 for each return address; PUSH2 A; JUMP
        let next = if i + 1 < callers { caller(i + 1) } else { 0 };
        let returns = (0..RETURNS).map(|k| first_return + 5 * (i * RETURNS + k));
        let returns: String = returns.map(|pc| format!("61{pc:04x}")).collect();
        code.extend(hex(format!("5b61{next:04x}{returns}61{a:04x}56")));
    }
    assert_eq!(code.len(), first_return);
    // JUMPDEST; PUSH2 A; JUMP
    code.extend(hex(format!("5b61{a:04x}56").repeat(callers * RETURNS)));
    code
}

/// The most that is in use at any time during the analysis.
fn peak_mib(code: &[u8]) -> usize {
    assert!(code.len() <= MAX_CODE_LEN);
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let before = NOW.get();
    PEAK.set(before);
    drop(analyze_symbolic(&insns, &cfg));
    (PEAK.get() - before) >> 20
}

#[test]
fn a_block_with_thousands_of_callers_does_not_copy_the_path_for_each() {
    let peak = peak_mib(&returns_to_returns(70));
    assert!(peak < 64, "{peak} MiB");
}

/// `mstore(64, first)` and the question for a selector, as solc begins. With variables of via-IR in front of `first`,
/// the contract is explored twice.
fn prologue(first: u16) -> Vec<u8> {
    let [high, low] = first.to_be_bytes();
    // PUSH2 first; PUSH1 64; MSTORE; if calldatasize() < 4: go on right here
    let mut code = vec![0x61, high, low, 0x60, 0x40, 0x52, 0x60, 4, 0x36, 0x10];
    code.extend([0x60, 14, 0x57, 0x00, 0x5b]);
    assert_eq!(code.len(), 15);
    code
}

/// Every block is entered with a full stack and 128 constant words in memory. What is known about each has to be kept, so
/// this takes as much more memory as there are more blocks: 37 MiB with 24,576 bytes of code.
fn blocks_that_know_much(first: u16) -> Vec<u8> {
    let mut code = prologue(first);
    code.push(0x34); // CALLVALUE
    code.extend([0x80; 999]); // DUP1
    for i in 0..128u16 {
        let [high, low] = (0x80 + 32 * i).to_be_bytes();
        code.extend([0x50, 0x60, 1, 0x61, high, low, 0x52, 0x34]); // POP; mstore(at, 1); CALLVALUE
    }
    code.resize(MAX_CODE_LEN - 1, 0x5b);
    code.push(0x00);
    code
}

#[test]
fn what_is_known_about_a_block_is_written_out_when_it_is_needed() {
    for first in [0x80, 0x1080] {
        let peak = peak_mib(&blocks_that_know_much(first));
        assert!(peak < 128, "{peak} MiB with a heap at {first:#x}");
    }
}

/// A loop that takes seven words from an empty stack with each of its calls, with the selector of an error at its end.
fn calls_on_an_empty_stack(first: u16) -> Vec<u8> {
    let mut code = prologue(first);
    let start = u8::try_from(code.len()).unwrap();
    code.push(0x5b);
    code.resize(MAX_CODE_LEN - 8, 0xf1);
    code.extend([0x63, 0x12, 0x34, 0x56, 0x78, 0x60, start, 0x56]);
    code
}

#[test]
fn a_trace_keeps_a_limited_number_of_unknown_words() {
    for first in [0x80, 0x1080] {
        let peak = peak_mib(&calls_on_an_empty_stack(first));
        assert!(peak < 64, "{peak} MiB with a heap at {first:#x}");
    }
}
