//! Two walks that share no code say where execution can go. [`runnable_cfg`] tells code from data, and `cfa` follows jumps
//! with what it knows about their targets. If a block that `cfa` gets to counts as data, every finding in it is lost.
//!
//! Calls of a contract show this only for the blocks that they get to. This compares all blocks.

use evm_re::cfa::CfaResult;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::{runnable_cfg, split_executable};

/// Solidity and Vyper, with and without the optimizer and the IR: internal functions, modifiers, loops, recursion,
/// errors, strings, and tables of jumps.
const MATRICES: [&str; 9] = [
    include_str!("fixtures/conditions/matrix.txt"),
    include_str!("fixtures/const_prop/matrix.txt"),
    include_str!("fixtures/internal_functions/matrix.txt"),
    include_str!("fixtures/list_lengths/matrix.txt"),
    include_str!("fixtures/recursive_functions/matrix.txt"),
    include_str!("fixtures/revert_errors/matrix.txt"),
    include_str!("fixtures/shared_errors/matrix.txt"),
    include_str!("fixtures/storage/matrix.txt"),
    include_str!("fixtures/strings_in_storage/matrix.txt"),
];
const MAX_STATES: usize = 24_000;

#[test]
fn what_cfa_gets_to_counts_as_code() {
    let rows = MATRICES.iter().flat_map(|matrix| matrix.lines());
    let (mut contracts, mut compared, mut blocks) = (0, 0, 0);
    for row in rows.filter(|row| !row.starts_with('#')) {
        let (name, code) = row.rsplit_once(' ').expect("<label> <hex>");
        let code = hex::decode(code).expect("runtime hex");
        // If the code names each `JUMPDEST`, nothing counts as data without a walk. So there is one behind it that
        // nothing names, and enough zeros for the operand of a last `PUSH`.
        let code = [
            split_executable(&code).0,
            &[0; 32],
            &[0x00, 0xfe, 0x5b, 0x00],
        ]
        .concat();
        let unnamed = code.len() - 2;
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        contracts += 1;

        let runnable = runnable_cfg(&insns, &cfg).blocks;
        let reached =
            |max_states| CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, max_states);
        let is_lost = |pc: &&usize| !runnable.contains_key(*pc);
        let (mut found, mut is_open) = reached(MAX_STATES);
        // Without enough states, `cfa` adds the rest without contexts, also what follows a call that never returns.
        if !is_open && found.iter().any(|pc| is_lost(&pc)) {
            (found, is_open) = reached(16 * MAX_STATES);
        }
        // One of the two does not know where some jump goes.
        if is_open || found.contains(&unnamed) || runnable.contains_key(&unnamed) {
            continue;
        }
        let lost: Vec<_> = found.iter().filter(is_lost).collect();
        assert!(lost.is_empty(), "{name} loses the blocks at {lost:#x?}");
        compared += 1;
        blocks += found.len();
    }
    println!("{contracts} contracts, {compared} compared, {blocks} blocks");
    assert!(compared > contracts * 3 / 4, "{compared} of {contracts}");
}
