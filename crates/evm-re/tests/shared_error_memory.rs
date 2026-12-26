//! What the trace of errors keeps for later must not take much memory. This is the only test in its binary, because it
//! counts what the whole process allocates.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system allocator unchanged. `realloc` uses these two by default.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(now, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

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
    assert!(code.len() <= 24_576);
    code
}

#[test]
fn a_block_with_thousands_of_callers_does_not_copy_the_path_for_each() {
    let insns = disassemble(&returns_to_returns(70));
    let cfg = ControlFlowGraph::build(&insns);
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    analyze_symbolic(&insns, &cfg);
    let peak = PEAK.load(Relaxed) - before;
    assert!(peak < 64 << 20, "{} MiB", peak >> 20);
}
