use crate::cfa::{CfaResult, run_rc_cfa};
use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    pub has_fallback_or_receive: bool,
    pub dispatcher_blocks: Vec<usize>,
    #[serde(default)]
    pub resolved_dynamic_jump_blocks: usize,
    #[serde(default)]
    pub cfa_states_explored: usize,
}

/// Walk the dispatcher subgraph from PC 0 to recover function selectors, entry PCs, and mutability,
/// and scan all blocks for static `LOG1`..`LOG4` event topic0 hashes.
pub fn analyze_dispatch_and_events(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> DispatchAnalysis {
    let mut selector_entries: BTreeMap<[u8; 4], usize> = BTreeMap::new();
    let mut visited_dispatch = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut has_fallback_or_receive = false;

    if cfg.blocks.contains_key(&0) {
        visited_dispatch.insert(0usize);
        queue.push_back(0usize);
    }

    // Track whether we have seen calldata selector extraction (CALLDATALOAD / SHR 0xe0 / DIV 2**224).
    let mut saw_selector_extract = false;

    while let Some(block_pc) = queue.pop_front() {
        if visited_dispatch.len() > 2048 {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let b_insns = &insns[block.insn_start..block.insn_end];

        // Detect selector extraction (`CALLDATALOAD` followed by `SHR` or `DIV` or `AND`).
        if b_insns.iter().any(|i| i.opcode.byte == 0x35) {
            saw_selector_extract = true;
        }

        // Detect CALLDATASIZE < 4 branch -> fallback / receive candidate.
        if b_insns.iter().any(|i| i.opcode.byte == 0x36)
            && b_insns
                .iter()
                .any(|i| i.opcode.byte == 0x10 || i.opcode.byte == 0x15)
        {
            for edge in &block.edges {
                if edge.kind == EdgeKind::ConditionalJumpTrue
                    && let Some(target_blk) = cfg.blocks.get(&edge.target_pc)
                    && !target_blk.ends_with_revert
                {
                    has_fallback_or_receive = true;
                }
            }
        }

        // Classify this block's terminal comparison if it ends with JUMPI.
        let last = b_insns.last();
        if let Some(last_insn) = last {
            if last_insn.opcode.byte == 0x57 {
                // Constant-true Vyper skip-over-internal-functions jump:
                // `PUSH1 0x00 / PUSH0; ISZERO; PUSH <target>; JUMPI`
                if is_const_true_jumpi(b_insns) {
                    if let Some(edge) = block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        && cfg.blocks.contains_key(&edge.target_pc)
                        && visited_dispatch.insert(edge.target_pc)
                    {
                        queue.push_back(edge.target_pc);
                    }
                    continue;
                }

                // JUMPI
                if let Some(match_info) =
                    classify_dispatcher_jumpi(b_insns, block, saw_selector_extract)
                {
                    match match_info {
                        DispatcherBranch::SelectorEq {
                            selector,
                            body_pc,
                            next_dispatch_pc,
                        } => {
                            selector_entries.entry(selector).or_insert(body_pc);
                            if let Some(next_pc) = next_dispatch_pc
                                && cfg.blocks.contains_key(&next_pc)
                                && visited_dispatch.insert(next_pc)
                            {
                                queue.push_back(next_pc);
                            }
                            continue;
                        }
                        DispatcherBranch::BinaryPivot {
                            true_pc,
                            false_pc,
                        } => {
                            for pc in [true_pc, false_pc].into_iter().flatten() {
                                if cfg.blocks.contains_key(&pc) && visited_dispatch.insert(pc) {
                                    queue.push_back(pc);
                                }
                            }
                            continue;
                        }
                    }
                }

                // Non-selector guard in preamble (e.g., CALLDATASIZE < 4):
                // Follow false (fallthrough) branch into the selector table, and also follow
                // jump target only if we haven't seen selector extraction yet (e.g. JUMPI to dispatch table).
                for edge in &block.edges {
                    match edge.kind {
                        EdgeKind::ConditionalJumpFalse => {
                            if cfg.blocks.contains_key(&edge.target_pc)
                                && visited_dispatch.insert(edge.target_pc)
                            {
                                queue.push_back(edge.target_pc);
                            }
                        }
                        EdgeKind::ConditionalJumpTrue if !saw_selector_extract => {
                            if let Some(target_blk) = cfg.blocks.get(&edge.target_pc)
                                && !target_blk.ends_with_revert
                                && visited_dispatch.insert(edge.target_pc)
                            {
                                queue.push_back(edge.target_pc);
                            }
                        }
                        _ => {}
                    }
                }
            } else if last_insn.opcode.byte == 0x56 || !last_insn.opcode.is_terminator {
                // Unconditional JUMP or Fallthrough within dispatcher preamble
                for edge in &block.edges {
                    if cfg.blocks.contains_key(&edge.target_pc)
                        && visited_dispatch.insert(edge.target_pc)
                    {
                        queue.push_back(edge.target_pc);
                    }
                }
            }
        }
    }

    // Run Stage 3A RC-CFA to resolve dynamic jumps, global/dominating CALLVALUE guards,
    // and cross-block LOG1..LOG4 topic0 values!
    let entry_pcs: Vec<usize> = selector_entries.values().copied().collect();
    let cfa = run_rc_cfa(insns, cfg, &entry_pcs);

    // Build FunctionEntry list with RC-CFA-backed mutability inference.
    let mut functions = Vec::with_capacity(selector_entries.len());
    for (sel, entry_pc) in selector_entries {
        let (mutability, has_nonpayable_guard, reachable_blocks, has_dynamic_jumps) =
            infer_function_mutability(insns, cfg, &cfa, entry_pc);
        functions.push(FunctionEntry {
            selector: format!("0x{}", hex::encode(sel)),
            entry_pc,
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
        has_fallback_or_receive,
        dispatcher_blocks: visited_dispatch.into_iter().collect(),
        resolved_dynamic_jump_blocks: cfa.resolved_dynamic_edges.len(),
        cfa_states_explored: cfa.states_explored,
    }
}

enum DispatcherBranch {
    SelectorEq {
        selector: [u8; 4],
        body_pc: usize,
        next_dispatch_pc: Option<usize>,
    },
    BinaryPivot {
        true_pc: Option<usize>,
        false_pc: Option<usize>,
    },
}

/// Detect `PUSH0 / PUSH1 0x00; ISZERO; PUSH <dst>; JUMPI` (Vyper 0.2.x constant-true jump over helpers).
fn is_const_true_jumpi(b_insns: &[Instruction]) -> bool {
    let n = b_insns.len();
    if n < 4 {
        return false;
    }
    b_insns[n - 1].opcode.byte == 0x57
        && b_insns[n - 2].opcode.is_push()
        && b_insns[n - 3].opcode.byte == 0x15
        && b_insns[n - 4].opcode.is_push()
        && b_insns[n - 4].imm_as_u64() == Some(0)
}

/// Inspect the tail of a basic block ending in `JUMPI` to see if it is:
/// - `PUSH1..4 <sel>`, `EQ` (or `XOR`/`SUB` + optional `ISZERO`), [`ISZERO`], `PUSH <dst>`, `JUMPI`
/// - `DUP1`, `ISZERO`, `PUSH <dst>`, `JUMPI` (mined `0x00000000` zero-selector optimization)
/// - `PUSH1..4 <pivot>`, `GT`/`LT`, `PUSH <dst>`, `JUMPI`
fn classify_dispatcher_jumpi(
    b_insns: &[Instruction],
    block: &crate::cfg::BasicBlock,
    saw_selector_extract: bool,
) -> Option<DispatcherBranch> {
    if b_insns.len() < 4 {
        return None;
    }
    let true_pc = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    let false_pc = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);

    // Last instruction is JUMPI (idx = len - 1), preceded by PUSH <target> (idx = len - 2).
    let n = b_insns.len();
    if !b_insns[n - 2].opcode.is_push() {
        return None;
    }

    // Mined zero selector (`0x00000000`): `DUP1; ISZERO; PUSH <body_pc>; JUMPI` after selector extraction.
    if saw_selector_extract
        && b_insns[n - 3].opcode.byte == 0x15
        && b_insns[n - 4].opcode.byte == 0x80
        && let Some(body_pc) = true_pc
    {
        return Some(DispatcherBranch::SelectorEq {
            selector: [0, 0, 0, 0],
            body_pc,
            next_dispatch_pc: false_pc,
        });
    }

    let mut cmp_idx = n - 3;
    let mut inverted = false;
    // Handle `EQ; ISZERO; PUSH <next>; JUMPI` (via-ir / Vyper / inverted branch)
    if b_insns[cmp_idx].opcode.byte == 0x15 {
        inverted = true;
        if cmp_idx == 0 {
            return None;
        }
        cmp_idx -= 1;
    }

    let cmp_byte = b_insns[cmp_idx].opcode.byte;
    let sel_opt = find_nearby_selector_push(b_insns, cmp_idx);

    match cmp_byte {
        0x14 => {
            // EQ
            let selector = sel_opt?;
            if inverted {
                // If selector != target, jump to next_dispatch; else fall through to body
                let body_pc = false_pc?;
                Some(DispatcherBranch::SelectorEq {
                    selector,
                    body_pc,
                    next_dispatch_pc: true_pc,
                })
            } else {
                // If selector == target, jump to body; else fall through to next_dispatch
                let body_pc = true_pc?;
                Some(DispatcherBranch::SelectorEq {
                    selector,
                    body_pc,
                    next_dispatch_pc: false_pc,
                })
            }
        }
        0x18 | 0x03 => {
            // XOR/SUB:
            // - With ISZERO (`inverted == true`): zero => equal => jump to `true_pc` (body)
            // - Without ISZERO (`inverted == false`): non-zero => not equal => jump to `true_pc` (next/revert), fall through to `false_pc` (body)
            let selector = sel_opt?;
            if inverted {
                let body_pc = true_pc?;
                Some(DispatcherBranch::SelectorEq {
                    selector,
                    body_pc,
                    next_dispatch_pc: false_pc,
                })
            } else {
                let body_pc = false_pc?;
                Some(DispatcherBranch::SelectorEq {
                    selector,
                    body_pc,
                    next_dispatch_pc: true_pc,
                })
            }
        }
        0x10 | 0x11 => {
            // LT or GT binary-search pivot in dispatcher
            if sel_opt.is_some() {
                Some(DispatcherBranch::BinaryPivot { true_pc, false_pc })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn find_nearby_selector_push(b_insns: &[Instruction], cmp_idx: usize) -> Option<[u8; 4]> {
    let start = cmp_idx.saturating_sub(4);
    // Avoid mistaking `CALLDATASIZE < 4` (`PUSH1 0x04; CALLDATASIZE; LT`) for a selector pivot.
    if b_insns[start..cmp_idx]
        .iter()
        .any(|i| i.opcode.byte == 0x36)
    {
        return None;
    }

    let mut idx = cmp_idx;
    while idx > start {
        idx -= 1;
        let insn = &b_insns[idx];
        // Skip Vyper's `PUSH1 0x00 / PUSH0; MLOAD` (loads the 4-byte selector from scratch memory 0x00).
        if insn.opcode.byte == 0x51 && idx > start && b_insns[idx - 1].opcode.is_push() {
            idx -= 1;
            continue;
        }
        if (0x60..=0x63).contains(&insn.opcode.byte) {
            return insn.imm_as_selector4();
        }
        if insn.opcode.byte == 0x5f {
            return Some([0, 0, 0, 0]);
        }
    }
    None
}

/// Infer mutability for a function entrypoint using RC-CFA global/dominating `CALLVALUE == 0`
/// guards, bounded prologue guard scanning (handling Vyper `@nonreentrant` decorators),
/// and resolved-CFG reachability across dynamic return `JUMP`s.
fn infer_function_mutability(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    cfa: &CfaResult,
    entry_pc: usize,
) -> (Mutability, bool, usize, bool) {
    let has_nonpayable_guard = cfa.callvalue_guarded_blocks.contains(&entry_pc)
        || detect_nonpayable_guard(insns, cfg, entry_pc);
    let (reachable, has_unresolved_dynamic_jumps) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048);
    let mut modifies_state = false;
    let mut reads_state = false;

    for &pc in &reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for insn in &insns[blk.insn_start..blk.insn_end] {
            if insn.opcode.is_state_modifying {
                modifies_state = true;
            }
            if insn.opcode.is_state_reading {
                reads_state = true;
            }
        }
    }

    let mutability = if !has_nonpayable_guard {
        Mutability::Payable
    } else if modifies_state {
        Mutability::Nonpayable
    } else if reads_state {
        Mutability::View
    } else if has_unresolved_dynamic_jumps {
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

/// Check whether the function prologue (up to 4 non-reverting hops from `entry_pc`, handling
/// trampolines and Vyper `@nonreentrant` pre-checks) enforces a `CALLVALUE` revert guard.
fn detect_nonpayable_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> bool {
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
    let has_callvalue = slice.iter().any(|i| i.opcode.byte == 0x34);
    if !has_callvalue {
        return false;
    }
    let has_jumpi = slice.last().is_some_and(|i| i.opcode.byte == 0x57);
    if !has_jumpi {
        return false;
    }
    // Check if either branch goes straight to a reverting block (directly or via 1-hop jump).
    blk.edges.iter().any(|e| {
        cfg.blocks.get(&e.target_pc).is_some_and(|t| {
            t.ends_with_revert
                || (t.edges.len() == 1
                    && t.edges[0].kind == EdgeKind::Jump
                    && cfg
                        .blocks
                        .get(&t.edges[0].target_pc)
                        .is_some_and(|tt| tt.ends_with_revert))
        })
    })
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
