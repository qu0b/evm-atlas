use super::domain::{AbsState, AbsVal, CfaResult, EntryConstants, Frontier};
use super::step::step_insn;
use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_STATES_TOTAL: usize = 24_000;
const PRECISE_VISITS_PER_KEY: usize = 3;
const PRECISE_VISITS_PER_FUNCTION_KEY: usize = 2;

impl CfaResult {
    /// Context-sensitive reachability starting from a single function `entry_pc`.
    /// Because return-PC continuations are tracked strictly along `entry_pc`'s own stack and
    /// static memory frame, shared ABI/math helpers return ONLY to `entry_pc`'s caller sites
    /// (zero cross-function bleeding into other selectors' `SSTORE` bodies!).
    pub fn reachable_from_context_sensitive(
        insns: &[Instruction],
        cfg: &ControlFlowGraph,
        entry_pc: usize,
        max_states: usize,
    ) -> (BTreeSet<usize>, bool) {
        let mut blocks = BTreeSet::new();
        let mut has_unresolved_dyn = false;
        if !cfg.blocks.contains_key(&entry_pc) {
            return (blocks, false);
        }

        let mut frontier = Frontier::new(PRECISE_VISITS_PER_FUNCTION_KEY, &cfg.valid_jumpdests);
        frontier.push(entry_pc, AbsState::new());
        let mut steps = 0usize;

        while let Some((block_pc, mut state)) = frontier.pop() {
            if steps >= max_states {
                break;
            }
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };
            steps += 1;
            blocks.insert(block_pc);

            let b_insns = &insns[blk.insn_start..blk.insn_end];
            let mut jump_target_val: Option<AbsVal> = None;
            let mut jump_cond_val: Option<AbsVal> = None;

            for insn in b_insns {
                step_insn(
                    &mut state,
                    insn,
                    &cfg.valid_jumpdests,
                    &mut jump_target_val,
                    &mut jump_cond_val,
                    None,
                );
            }

            let Some(last_insn) = b_insns.last() else {
                continue;
            };
            match last_insn.opcode.byte {
                0x56 => {
                    if let Some(target_pc) = jump_target_val
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(|pc| cfg.valid_jumpdests.contains(pc))
                    {
                        frontier.push(target_pc, state);
                    } else if blk.has_dynamic_jump {
                        has_unresolved_dyn = true;
                    } else {
                        for e in &blk.edges {
                            frontier.push(e.target_pc, state.clone());
                        }
                    }
                }
                0x57 => {
                    let resolved_true = jump_target_val
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(|pc| cfg.valid_jumpdests.contains(pc));
                    let true_pc = resolved_true.or_else(|| {
                        blk.edges
                            .iter()
                            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                            .map(|e| e.target_pc)
                    });
                    let false_pc = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);
                    let const_cond = jump_cond_val.as_ref().and_then(AbsVal::as_branch_cond);
                    if blk.has_dynamic_jump && resolved_true.is_none() && const_cond != Some(false)
                    {
                        has_unresolved_dyn = true;
                    }
                    if const_cond != Some(false)
                        && let Some(tpc) = true_pc
                    {
                        frontier.push(tpc, state.clone());
                    }
                    if const_cond != Some(true)
                        && let Some(fpc) = false_pc
                    {
                        frontier.push(fpc, state);
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    for e in &blk.edges {
                        frontier.push(e.target_pc, state.clone());
                    }
                }
            }
        }
        (blocks, has_unresolved_dyn)
    }
}

/// Run bounded Return-Continuation CFA (`RC-CFA`) over the bytecode CFG.
pub fn run_rc_cfa(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    extra_roots: &[usize],
) -> CfaResult {
    explore(insns, cfg, extra_roots).0
}

/// Stack words that hold the same constant whenever a block is entered from PC 0. Empty when the
/// exploration was cut short, because a missed path could disagree.
pub(crate) fn entry_constants(insns: &[Instruction], cfg: &ControlFlowGraph) -> EntryConstants {
    let (result, frontier) = explore(insns, cfg, &[]);
    if result.hit_state_cap {
        return EntryConstants::new();
    }
    frontier.entry_constants()
}

fn explore<'a>(
    insns: &[Instruction],
    cfg: &'a ControlFlowGraph,
    extra_roots: &[usize],
) -> (CfaResult, Frontier<'a>) {
    let mut result = CfaResult::default();
    let mut frontier = Frontier::new(PRECISE_VISITS_PER_KEY, &cfg.valid_jumpdests);
    if !cfg.blocks.contains_key(&0) {
        return (result, frontier);
    }

    // Track per-block guard intersection: `Some(true)` means every path seen so far is guarded,
    // `Some(false)` means at least one unguarded path reached this block.
    let mut block_guard_status: BTreeMap<usize, bool> = BTreeMap::new();
    let mut seen_log_topics: BTreeSet<(String, u8)> = BTreeSet::new();

    // Seed PC 0 (captures global pre-dispatch CALLVALUE guards & full dispatcher -> body flow).
    frontier.push(0usize, AbsState::new());

    // Also seed recovered external entrypoints with an empty stack so functions behind complex
    // dispatchers still get their internal ABI-decoder dynamic jumps & LOG topics resolved.
    // (Guard status is only tracked accurately from PC=0 reachability.)
    let mut seeded_from_zero = true;
    let mut pending_extra: VecDeque<usize> = extra_roots.iter().copied().collect();

    loop {
        while let Some((block_pc, mut state)) = frontier.pop() {
            if result.states_explored >= MAX_STATES_TOTAL {
                result.hit_state_cap = true;
                break;
            }
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };

            result.states_explored += 1;

            if seeded_from_zero {
                block_guard_status
                    .entry(block_pc)
                    .and_modify(|g| *g = *g && state.callvalue_guarded)
                    .or_insert(state.callvalue_guarded);
            }

            let b_insns = &insns[blk.insn_start..blk.insn_end];
            let mut jump_target_val: Option<AbsVal> = None;
            let mut jump_cond_val: Option<AbsVal> = None;

            for insn in b_insns {
                step_insn(
                    &mut state,
                    insn,
                    &cfg.valid_jumpdests,
                    &mut jump_target_val,
                    &mut jump_cond_val,
                    Some((&mut seen_log_topics, &mut result.resolved_log_topics)),
                );
            }

            // Enqueue successor states
            let Some(last_insn) = b_insns.last() else {
                continue;
            };
            match last_insn.opcode.byte {
                0x56 => {
                    // JUMP
                    if let Some(target_pc) = jump_target_val
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(|pc| cfg.valid_jumpdests.contains(pc))
                    {
                        if blk.has_dynamic_jump {
                            result
                                .resolved_dynamic_edges
                                .entry(block_pc)
                                .or_default()
                                .insert(target_pc);
                        }
                        frontier.push(target_pc, state);
                    } else {
                        for e in &blk.edges {
                            frontier.push(e.target_pc, state.clone());
                        }
                    }
                }
                0x57 => {
                    // JUMPI: propagate CALLVALUE == 0 guard onto the non-reverting branch!
                    let true_pc = jump_target_val
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(|pc| cfg.valid_jumpdests.contains(pc))
                        .or_else(|| {
                            blk.edges
                                .iter()
                                .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                                .map(|e| e.target_pc)
                        });
                    let false_pc = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);

                    if blk.has_dynamic_jump
                        && let Some(tpc) = true_pc
                    {
                        result
                            .resolved_dynamic_edges
                            .entry(block_pc)
                            .or_default()
                            .insert(tpc);
                    }

                    // Constant-fold condition if known!
                    let const_cond = jump_cond_val.as_ref().and_then(AbsVal::as_branch_cond);
                    let take_true = const_cond != Some(false);
                    let take_false = const_cond != Some(true);

                    let mut true_state = state.clone();
                    let mut false_state = state;

                    match jump_cond_val {
                        Some(AbsVal::CallValueIsZero) => {
                            // `CALLVALUE; ISZERO; PUSH <ok>; JUMPI` -> true branch has msg.value == 0!
                            true_state.callvalue_guarded = true;
                        }
                        Some(AbsVal::CallValue) => {
                            // `CALLVALUE; PUSH <revert>; JUMPI` (Vyper style!) -> false (fallthrough) has msg.value == 0!
                            false_state.callvalue_guarded = true;
                        }
                        _ => {}
                    }

                    if take_true && let Some(tpc) = true_pc {
                        frontier.push(tpc, true_state);
                    }
                    if take_false && let Some(fpc) = false_pc {
                        frontier.push(fpc, false_state);
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    for e in &blk.edges {
                        frontier.push(e.target_pc, state.clone());
                    }
                }
            }
        }

        // After PC=0 phase completes, seed any unvisited external entrypoints (for LOG/dyn-jump recovery).
        if seeded_from_zero {
            seeded_from_zero = false;
        }
        let mut pushed_any = false;
        while let Some(root) = pending_extra.pop_front() {
            if !block_guard_status.contains_key(&root) && cfg.blocks.contains_key(&root) {
                frontier.push(root, AbsState::new());
                pushed_any = true;
                break;
            }
        }
        if !pushed_any || result.hit_state_cap {
            break;
        }
    }

    for (pc, guarded) in block_guard_status {
        if guarded {
            result.callvalue_guarded_blocks.insert(pc);
        }
    }

    (result, frontier)
}
