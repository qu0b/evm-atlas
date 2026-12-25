use crate::cfa::{CfaResult, run_rc_cfa};
use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};

mod dispatcher;
mod word;

use dispatcher::Entry;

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
/// scan all blocks for static `LOG1`..`LOG4` event topic0 hashes.
pub fn analyze_dispatch_and_events(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> DispatchAnalysis {
    let dispatcher = dispatcher::walk(insns, cfg);

    // Run Stage 3A RC-CFA to resolve dynamic jumps, global/dominating CALLVALUE guards,
    // and cross-block LOG1..LOG4 topic0 values!
    let entry_pcs: Vec<usize> = dispatcher.entries.values().map(|e| e.pc).collect();
    let cfa = run_rc_cfa(insns, cfg, &entry_pcs);

    // Build FunctionEntry list with RC-CFA-backed mutability inference.
    let vyper = compares_selectors_like_vyper(insns, cfg, &dispatcher.blocks);
    let mut functions = Vec::with_capacity(dispatcher.entries.len());
    for (sel, entry) in dispatcher.entries {
        let (mutability, has_nonpayable_guard, reachable_blocks, has_dynamic_jumps) =
            infer_function_mutability(insns, cfg, &cfa, entry, vyper);
        functions.push(FunctionEntry {
            selector: format!("0x{}", hex::encode(sel)),
            entry_pc: entry.pc,
            mutability,
            has_nonpayable_guard,
            reachable_blocks,
            has_dynamic_jumps,
        });
    }

    // Merge RC-CFA inter-block LOG topic0s (primary) with local window fallback.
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
    for ev in extract_event_topics(insns) {
        if seen_topics.insert(ev.topic0.clone()) {
            events.push(ev);
        }
    }

    DispatchAnalysis {
        functions,
        events,
        has_fallback_or_receive: dispatcher.accepts_unmatched_calls,
        dispatcher_blocks: dispatcher.blocks.into_iter().collect(),
        resolved_dynamic_jump_blocks: cfa.resolved_dynamic_edges.len(),
        cfa_states_explored: cfa.states_explored,
    }
}

/// Infer mutability for a function entrypoint using the call-value check seen while dispatching
/// (decisive for jump tables), RC-CFA global/dominating `CALLVALUE == 0` guards, bounded prologue
/// guard scanning (handling Vyper `@nonreentrant` decorators), and resolved-CFG reachability
/// across dynamic return `JUMP`s.
fn infer_function_mutability(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    cfa: &CfaResult,
    entry: Entry,
    vyper: bool,
) -> (Mutability, bool, usize, bool) {
    let entry_pc = entry.pc;
    let has_nonpayable_guard = entry.value_rejected
        || !entry.from_table
            && (cfa.callvalue_guarded_blocks.contains(&entry_pc)
                || detect_nonpayable_guard(insns, cfg, entry_pc));
    let (reachable, has_unresolved_dynamic_jumps) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048);
    let code_len = insns.last().map_or(0, |i| i.pc + 1 + i.immediate.len());
    let mut modifies_state = false;
    let mut reads_state = false;

    for &pc in &reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let block = &insns[blk.insn_start..blk.insn_end];
        for insn in block {
            if insn.opcode.is_state_modifying {
                modifies_state = true;
            }
            if insn.opcode.is_state_reading {
                reads_state = true;
            }
        }
        reads_state |= reads_immutable(block, code_len, vyper);
    }

    let mutability = if !has_nonpayable_guard {
        Mutability::Payable
    } else if modifies_state {
        Mutability::Nonpayable
    } else if reads_state || has_unresolved_dynamic_jumps {
        Mutability::View
    } else {
        Mutability::Pure
    };

    (
        mutability,
        has_nonpayable_guard,
        reachable.len(),
        has_unresolved_dynamic_jumps,
    )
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
    let patched =
        |i: &Instruction| i.opcode.byte == 0x7f && i.immediate.len() == 32 && i.immediate[0] == 0;
    let past_the_code = |src: &Instruction| {
        let offset = src.imm_as_u64().and_then(|n| usize::try_from(n).ok());
        src.opcode.is_push() && offset.is_some_and(|n| n >= code_len)
    };
    block.iter().any(patched)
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

/// Check whether the function prologue (up to 4 non-reverting hops from `entry_pc`, handling
/// trampolines and Vyper `@nonreentrant` pre-checks) enforces a `CALLVALUE` revert guard.
fn detect_nonpayable_guard(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back((entry_pc, 0usize));

    while let Some((pc, depth)) = queue.pop_front() {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if block_has_callvalue_guard(insns, cfg, blk) {
            return true;
        }
        if depth >= 4 {
            continue;
        }
        // Only follow straight-line/guard-pass edges (not into state writes or revert sinks).
        let writes_state = insns[blk.insn_start..blk.insn_end]
            .iter()
            .any(|i| matches!(i.opcode.byte, 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xff));
        if writes_state {
            continue;
        }
        for edge in &blk.edges {
            if let Some(next_blk) = cfg.blocks.get(&edge.target_pc)
                && !next_blk.ends_with_revert
                && visited.insert(edge.target_pc)
            {
                queue.push_back((edge.target_pc, depth + 1));
            }
        }
    }
    false
}

fn block_has_callvalue_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blk: &crate::cfg::BasicBlock,
) -> bool {
    let slice = &insns[blk.insn_start..blk.insn_end];
    dispatcher::branches_on_call_value(slice)
        && (jumps_to_invalid_destination(slice, cfg)
            || blk
                .edges
                .iter()
                .any(|e| always_aborts(insns, cfg, e.target_pc)))
}

/// Check if the block at `pc` reverts (directly or via 1-hop jump).
fn always_aborts(insns: &[Instruction], cfg: &ControlFlowGraph, pc: usize) -> bool {
    let reverts = |pc: usize| cfg.blocks.get(&pc).is_some_and(|b| b.ends_with_revert);
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    let slice = &insns[blk.insn_start..blk.insn_end];
    reverts(pc)
        || matches!(blk.edges.as_slice(), [e] if e.kind == EdgeKind::Jump && reverts(e.target_pc))
        || slice.last().is_some_and(|i| i.opcode.byte == 0x56)
            && jumps_to_invalid_destination(slice, cfg)
}

/// solc before 0.4.10 compiled `throw` to a jump to a constant that is not a `JUMPDEST`.
fn jumps_to_invalid_destination(block: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let [.., push, jump] = block else {
        return false;
    };
    matches!(jump.opcode.byte, 0x56 | 0x57)
        && push.opcode.is_push()
        && push
            .imm_as_u64()
            .and_then(|pc| usize::try_from(pc).ok())
            .is_none_or(|pc| !cfg.valid_jumpdests.contains(&pc))
}

/// Extract static 32-byte event topic0 constants feeding `LOG1`..`LOG4`.
fn extract_event_topics(insns: &[Instruction]) -> Vec<EventTopic> {
    let mut seen = BTreeSet::new();
    let mut events = Vec::new();

    for (idx, insn) in insns.iter().enumerate() {
        let byte = insn.opcode.byte;
        if !(0xa1..=0xa4).contains(&byte) {
            continue;
        }
        let log_arity = byte - 0xa0;
        // Scan backward within a small local window for PUSH32 topic0 constants.
        // In Solidity, topic0 is typically pushed within ~20 instructions before LOGn.
        let window_start = idx.saturating_sub(24);
        for prev in insns[window_start..idx].iter().rev() {
            // Stop at basic-block boundary
            if prev.opcode.is_terminator || prev.opcode.byte == 0x5b {
                break;
            }
            if prev.opcode.byte == 0x7f && prev.immediate.len() == 32 {
                // Skip obvious bitmasks (e.g. 0x0000...ffff or 0xffff...0000) and EIP-1967 slots
                if is_likely_bitmask(&prev.immediate) {
                    continue;
                }
                let topic0 = format!("0x{}", hex::encode(&prev.immediate));
                if seen.insert(topic0.clone()) {
                    events.push(EventTopic {
                        topic0,
                        log_arity,
                        pc: insn.pc,
                    });
                }
                break;
            }
        }
    }

    events
}

fn is_likely_bitmask(bytes: &[u8]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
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
