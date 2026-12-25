use crate::cfa::{CfaResult, run_rc_cfa};
use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod dispatcher;
mod events;
mod word;

use dispatcher::Entry;

/// CFA states explored per function. A contract's functions share one budget, so a contract with
/// few functions can afford larger ones, while one with many still gets the minimum for each.
const MIN_FUNCTION_STATES: usize = 2_048;
const MAX_FUNCTION_STATES: usize = 16_384;
const MAX_CONTRACT_STATES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mutability {
    Pure,
    View,
    Nonpayable,
    Payable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionEntry {
    /// 4-byte function selector formatted as lowercase `0x` + 8 hex chars.
    pub selector: String,
    /// Byte offset (`JUMPDEST` or fallthrough PC) of the function's entry block.
    pub entry_pc: usize,
    /// Inferred state mutability from reachable CFG blocks.
    pub mutability: Mutability,
    /// True if a `CALLVALUE` non-zero revert guard was detected at the function prologue.
    pub has_nonpayable_guard: bool,
    /// Number of statically reachable basic blocks from `entry_pc`.
    pub reachable_blocks: usize,
    /// True if reachable body hits an unresolved dynamic jump (e.g. internal function return).
    pub has_dynamic_jumps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTopic {
    /// 32-byte topic0 formatted as lowercase `0x` + 64 hex chars.
    pub topic0: String,
    /// Number of indexed+non-indexed log opcode variant (LOG1..LOG4 -> 1..4).
    pub log_arity: u8,
    /// PC of the LOG instruction.
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchAnalysis {
    pub functions: Vec<FunctionEntry>,
    pub events: Vec<EventTopic>,
    /// True if a call matching no recovered selector can do something other than revert.
    pub has_fallback_or_receive: bool,
    /// Blocks whose outgoing edge depends on the selector.
    pub dispatcher_blocks: Vec<usize>,
    #[serde(default)]
    pub resolved_dynamic_jump_blocks: usize,
    #[serde(default)]
    pub cfa_states_explored: usize,
}

/// Evaluate the dispatcher from PC 0 to recover function selectors, entry PCs, and mutability, and
/// collect the constant topic0 of every `LOG1`..`LOG4` the contract may execute.
pub fn analyze_dispatch_and_events(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> DispatchAnalysis {
    let code = dispatcher::assemble(insns);
    let dispatcher = dispatcher::walk(&code, insns, cfg);

    // Run Stage 3A RC-CFA to resolve dynamic jumps, global/dominating CALLVALUE guards,
    // and cross-block LOG1..LOG4 topic0 values!
    let entry_pcs: Vec<usize> = dispatcher.entries.values().map(|e| e.pc).collect();
    let runnable = events::runnable_blocks(insns, cfg, &entry_pcs);
    let roots: Vec<usize> = entry_pcs.iter().chain(&runnable).copied().collect();
    let cfa = run_rc_cfa(insns, cfg, &roots);

    // Build FunctionEntry list with RC-CFA-backed mutability inference.
    let traits = Traits {
        code: &code,
        vyper: compares_selectors_like_vyper(insns, cfg, &dispatcher.blocks),
        library: dispatcher::is_solidity_library(insns, cfg),
        max_states: (MAX_CONTRACT_STATES / dispatcher.entries.len().max(1))
            .clamp(MIN_FUNCTION_STATES, MAX_FUNCTION_STATES),
    };
    let mut functions = Vec::with_capacity(dispatcher.entries.len());
    for (sel, entry) in dispatcher.entries {
        let (mutability, has_nonpayable_guard, reachable_blocks, has_dynamic_jumps) =
            infer_function_mutability(insns, cfg, &cfa, entry, &traits);
        functions.push(FunctionEntry {
            selector: format!("0x{}", hex::encode(sel)),
            entry_pc: entry.pc,
            mutability,
            has_nonpayable_guard,
            reachable_blocks,
            has_dynamic_jumps,
        });
    }

    // RC-CFA follows topics across blocks. If it ran out of states, the rest is read block by block.
    let mut seen_topics = BTreeSet::new();
    let mut events = Vec::new();
    for ev in &cfa.resolved_log_topics {
        if seen_topics.insert(ev.topic0.clone()) {
            events.push(EventTopic {
                topic0: ev.topic0.clone(),
                log_arity: ev.log_arity,
                pc: ev.pc,
            });
        }
    }
    for ev in events::topics_within_blocks(insns, cfg, &runnable) {
        if seen_topics.insert(ev.topic0.clone()) {
            events.push(ev);
        }
    }

    DispatchAnalysis {
        functions,
        events,
        has_fallback_or_receive: dispatcher.accepts_unmatched_calls,
        dispatcher_blocks: (dispatcher.blocks.union(&dispatcher.source_blocks))
            .copied()
            .collect(),
        resolved_dynamic_jump_blocks: cfa.resolved_dynamic_edges.len(),
        cfa_states_explored: cfa.states_explored,
    }
}

/// Properties of the whole runtime that function mutability depends on.
struct Traits<'a> {
    code: &'a [u8],
    vyper: bool,
    library: bool,
    /// CFA states to explore per function.
    max_states: usize,
}

/// Infer mutability for a function entrypoint using the call-value check seen while dispatching
/// (decisive for jump tables), RC-CFA global/dominating `CALLVALUE == 0` guards, evaluation of the
/// function with a nonzero call value, and resolved-CFG reachability across dynamic return `JUMP`s.
fn infer_function_mutability(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    cfa: &CfaResult,
    entry: Entry,
    traits: &Traits,
) -> (Mutability, bool, usize, bool) {
    let entry_pc = entry.pc;
    let has_nonpayable_guard = entry.value_rejected
        || !entry.from_table
            && (cfa.callvalue_guarded_blocks.contains(&entry_pc)
                || dispatcher::rejects_value(traits.code, insns, cfg, entry_pc));
    let access = |blocks: &BTreeSet<usize>, builtin_calls: &BTreeSet<usize>| {
        let (mut writes, mut reads) = (false, false);
        for blk in blocks.iter().filter_map(|pc| cfg.blocks.get(pc)) {
            let block = &insns[blk.insn_start..blk.insn_end];
            let (block_writes, block_reads) = dispatcher::state_access(block, builtin_calls);
            writes |= block_writes;
            reads |= block_reads || reads_immutable(block, traits.code.len(), traits.vyper);
        }
        (writes, reads)
    };

    let (writes, reads, reachable_blocks, has_unresolved_jumps);
    if let Some(body) = dispatcher::follow_all_paths(insns, cfg, entry_pc) {
        (writes, reads) = access(&body.blocks, &body.builtin_calls);
        reachable_blocks = body.blocks.len();
        has_unresolved_jumps = false;
    } else {
        let (reachable, unresolved) =
            CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, traits.max_states);
        let mut blocks = unentered_blocks(insns, cfg, &reachable);
        blocks.extend(&reachable);
        let accesses = access(&blocks, &BTreeSet::new());
        // Unexplored code may write, so `view` would be a claim without evidence.
        let gave_up = reachable.len() >= traits.max_states
            || stopped_early(cfg, &reachable)
            || entry.in_source && unresolved;
        writes = accesses.0 || gave_up;
        reads = accesses.1 || unresolved;
        reachable_blocks = reachable.len();
        has_unresolved_jumps = unresolved;
    }

    // A library cannot declare `payable`, so solc emits no call-value check for it.
    let mutability = if !has_nonpayable_guard && !traits.library {
        Mutability::Payable
    } else if writes {
        Mutability::Nonpayable
    } else if reads {
        Mutability::View
    } else {
        Mutability::Pure
    };

    (
        mutability,
        has_nonpayable_guard,
        reachable_blocks,
        has_unresolved_jumps,
    )
}

/// Blocks that exploration did not enter although the function may run them: the side of a branch or
/// the target of a jump that was dropped when the states ran out, and everything behind a jump with
/// an unknown target.
///
/// A computed jump can only land where some code pointed it. Compilers write a return address in the
/// caller, as a literal as wide as code addresses are, in the low bytes of a solc function pointer,
/// or as `n + PC` in Vyper before 0.3. A pointer that was read from storage is not found.
fn unentered_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let address_width = if insns.last().is_some_and(|i| i.pc > 0xff) {
        2
    } else {
        1
    };
    let mut unentered = BTreeSet::new();
    let mut work: Vec<usize> = reachable.iter().copied().collect();
    while let Some(blk) = work.pop().and_then(|pc| cfg.blocks.get(&pc)) {
        let mut next: Vec<usize> = blk.edges.iter().map(|e| e.target_pc).collect();
        let written = written_addresses(&insns[blk.insn_start..blk.insn_end], address_width);
        next.extend(written.filter(|pc| cfg.valid_jumpdests.contains(pc)));
        next.retain(|pc| !reachable.contains(pc) && unentered.insert(*pc));
        work.extend(next);
    }
    unentered
}

/// Constants in `block` that can be the target of a later jump.
fn written_addresses(
    block: &[Instruction],
    address_width: usize,
) -> impl Iterator<Item = usize> + '_ {
    let low_bytes = |i: &Instruction| {
        let low = &i.immediate[i.immediate.len().saturating_sub(4)..];
        low.iter().fold(0, |n, b| n << 8 | usize::from(*b))
    };
    // The next instruction uses these up, as an address in calldata, memory, or storage.
    let used_up = |next: &Instruction| matches!(next.opcode.byte, 0x35 | 0x50..=0x55);
    let literals = (0..block.len())
        .filter(move |&at| block[at].immediate.len() >= address_width)
        .filter(move |&at| !block.get(at + 1).is_some_and(used_up))
        .map(move |at| low_bytes(&block[at]));
    // PUSH n; PC; ADD
    let relative = block
        .windows(3)
        .filter(|w| w[0].opcode.is_push() && w[1].opcode.byte == 0x58 && w[2].opcode.byte == 0x01)
        .map(move |w| low_bytes(&w[0]) + w[1].pc);
    literals.chain(relative)
}

/// Whether exploration ran out of states: it entered a block but none of its successors, although
/// one of them must run next.
fn stopped_early(cfg: &ControlFlowGraph, reachable: &BTreeSet<usize>) -> bool {
    reachable
        .iter()
        .filter_map(|pc| cfg.blocks.get(pc))
        .any(|block| {
            // A `JUMPI` left with only its fallthrough edge jumps to an invalid destination, which
            // halts. A dynamic jump is reported as unresolved instead.
            let must_continue = !block.has_dynamic_jump
                && (block.edges.iter()).any(|e| e.kind != EdgeKind::ConditionalJumpFalse);
            must_continue && !(block.edges.iter()).any(|e| reachable.contains(&e.target_pc))
        })
}

/// Whether a function body reads a value fixed at deployment. solc and Vyper >=0.4 require `view` for
/// that. solc exempts immutables declared with a number literal, which look the same here, and older
/// Vyper accepted `@pure`.
///
/// - solc patches immutables into the code. Literals are pushed at their minimal width, so a
///   `PUSH32` with a leading zero byte is one. An immutable that fills the word is missed.
/// - Vyper appends immutables to the runtime, behind any metadata, and reads them with `CODECOPY`.
///   Its function bodies copy nothing else from code, while solc also keeps long constants there.
fn reads_immutable(block: &[Instruction], code_len: usize, vyper: bool) -> bool {
    let past_the_code = |src: &Instruction| {
        let offset = src.imm_as_u64().and_then(|n| usize::try_from(n).ok());
        src.opcode.is_push() && offset.is_some_and(|n| n >= code_len)
    };
    block.iter().any(dispatcher::is_patched_immutable)
        || vyper && block.iter().any(|i| i.opcode.byte == 0x39)
        || block.windows(3).any(|w| {
            // PUSH source; PUSH or DUP destination; CODECOPY
            w[2].opcode.byte == 0x39
                && (w[1].opcode.is_push() || w[1].opcode.is_dup())
                && past_the_code(&w[0])
        })
}

/// Vyper tests `selector ^ constant`, unless its optimizer is off; solc uses `EQ` or `SUB`.
fn compares_selectors_like_vyper(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatcher: &BTreeSet<usize>,
) -> bool {
    dispatcher.iter().any(|pc| {
        cfg.blocks.get(pc).is_some_and(|blk| {
            insns[blk.insn_start..blk.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x18)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn extracts_selector_and_nonpayable_guard() {
        // Minimal hand-crafted Solidity-style dispatcher:
        // 00: CALLDATASIZE
        // 01: PUSH1 0x04
        // 03: LT
        // 04: PUSH1 0x2a (revert)
        // 06: JUMPI
        // 07: PUSH0
        // 08: CALLDATALOAD
        // 09: PUSH1 0xe0
        // 0b: SHR
        // 0c: DUP1
        // 0d: PUSH4 0x18160ddd (totalSupply())
        // 12: EQ
        // 13: PUSH1 0x18
        // 15: JUMPI
        // 16: PUSH1 0x2a
        // 18: JUMP  <-- wait let's compute exact offsets!
        let mut code = Vec::new();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0..7
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 7..12
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x18, 0x57, // 12..22 (0x0c..0x16)
            0x60, 0x26, // 22..24 (0x16..0x18) -> wait, 22=0x16, 23=0x17, 24=0x18
        ]);
        // Fix jump target to 0x19 (25) and revert at 0x27 (39)
        code.clear();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0x00..0x07
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 0x07..0x0c
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x19, 0x57, // 0x0c..0x16
            0x60, 0x26, 0x56, // 0x16..0x19
            // 0x19: JUMPDEST, CALLVALUE, ISZERO, PUSH1 0x22, JUMPI, PUSH0, PUSH0, REVERT
            0x5b, 0x34, 0x15, 0x60, 0x22, 0x57, 0x5f, 0x5f, 0xfd, // 0x19..0x22
            // 0x22: JUMPDEST, PUSH0, SLOAD, STOP
            0x5b, 0x5f, 0x54, 0x00, // 0x22..0x26
            // 0x26: JUMPDEST, PUSH0, PUSH0, REVERT
            0x5b, 0x5f, 0x5f, 0xfd, // 0x26..0x2a
        ]);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let dispatch = analyze_dispatch_and_events(&insns, &cfg);

        assert_eq!(dispatch.functions.len(), 1);
        assert_eq!(dispatch.functions[0].selector, "0x18160ddd");
        assert_eq!(dispatch.functions[0].entry_pc, 0x19);
        assert!(dispatch.functions[0].has_nonpayable_guard);
        assert_eq!(dispatch.functions[0].mutability, Mutability::View);
    }
}
