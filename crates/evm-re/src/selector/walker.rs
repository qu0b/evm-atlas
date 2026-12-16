//! The dispatcher walk from PC 0: follows preamble guards and dispatcher idioms to collect
//! selector entry points, then infers mutability and merges event topics.

use super::events::extract_event_topics;
use super::idioms::{self, DispatcherBranch};
use super::mutability::infer_function_mutability;
use super::types::{DispatchAnalysis, EventTopic, FunctionEntry};
use crate::cfa::run_rc_cfa;
use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
                if let Some(match_info) = idioms::classify(b_insns, block, saw_selector_extract) {
                    match match_info {
                        DispatcherBranch::ConstTrueSkip { target } => {
                            if let Some(pc) = target
                                && cfg.blocks.contains_key(&pc)
                                && visited_dispatch.insert(pc)
                            {
                                queue.push_back(pc);
                            }
                            continue;
                        }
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
                        DispatcherBranch::BinaryPivot { true_pc, false_pc } => {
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
