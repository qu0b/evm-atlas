//! Recognizes code that Solar compiled when no metadata names the compiler.

use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;

/// Whether the habits of Solar's code generator show in code that does not set the free memory pointer
/// where it starts, as solc always does.
///
/// Two of three have to show, since others have one of them:
/// - Each label is as short as its address allows. solc and Vyper push all labels of a contract with the same
///   width. Fe and some assemblers shorten them too.
/// - A panic is built in scratch memory. Code written by hand may do that as well.
/// - The free memory pointer is set only where a function needs memory. Vyper has variables at that address,
///   which may start with such a number.
pub(super) fn built(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let signs = [
        has_short_and_long_labels(insns, cfg),
        panics_from_scratch_memory(insns),
        sets_free_pointer(insns),
    ];
    signs.into_iter().filter(|&sign| sign).count() >= 2
}

fn has_short_and_long_labels(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let is_pushed_with = |op| {
        insns.windows(2).any(|pair| {
            pair[0].opcode.byte == op
                && matches!(pair[1].opcode.byte, 0x56 | 0x57)
                && number(&pair[0]).is_some_and(|to| cfg.valid_jumpdests.contains(&(to as usize)))
        })
    };
    is_pushed_with(0x60) && is_pushed_with(0x61)
}

/// `Panic(uint256)` is stored as a number, so the call data of the error starts at 0x1c. solc shifts the
/// selector to the front of the word.
fn panics_from_scratch_memory(insns: &[Instruction]) -> bool {
    let has_selector = (insns.iter())
        .any(|insn| insn.opcode.byte == 0x63 && insn.immediate == [0x4e, 0x48, 0x7b, 0x71]);
    let reverts = |w: &[Instruction]| {
        (number(&w[0]), number(&w[1]), w[2].opcode.byte) == (Some(0x24), Some(0x1c), 0xfd)
    };
    has_selector && insns.windows(3).any(reverts)
}

fn sets_free_pointer(insns: &[Instruction]) -> bool {
    insns.windows(3).any(|w| {
        number(&w[0]).is_some_and(|start| (0x80..=0xffff).contains(&start))
            && number(&w[1]) == Some(0x40)
            && w[2].opcode.byte == 0x52
    })
}

/// What `insn` pushes.
fn number(insn: &Instruction) -> Option<u64> {
    matches!(insn.opcode.byte, 0x5f..=0x7f)
        .then(|| insn.imm_as_u64())
        .flatten()
}
