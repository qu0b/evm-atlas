use super::domain::{AbsState, AbsVal, CfaResult, EntryConstants, Frontier, is_likely_bitmask};
use super::step::{Program, step_insn};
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
    ///
    /// The flag tells that an explored jump has an unknown target. When `max_states` cuts the
    /// exploration short, the remaining blocks are added without regard to contexts, but never more
    /// than `max_states` blocks in total.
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

        let mut frontier = Frontier::new(
            PRECISE_VISITS_PER_FUNCTION_KEY,
            &cfg.valid_jumpdests,
            BTreeSet::new(),
        );
        frontier.push(entry_pc, AbsState::new());
        let program = Program::new(insns, &cfg.valid_jumpdests);
        let mut steps = 0usize;

        while let Some((block_pc, mut state)) = frontier.pop() {
            if steps >= max_states {
                let waiting = std::iter::from_fn(|| frontier.pop()).map(|(pc, _)| pc);
                let waiting = std::iter::once(block_pc).chain(waiting).collect();
                close_over_written_targets(insns, cfg, &mut blocks, waiting, max_states);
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
                    &program,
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

/// Add the `waiting` blocks and every block that they or the `reached` ones can lead to, until there
/// are `max_blocks`. Takes time linear in the code size.
///
/// A return address is written by the caller, so a helper can only come back to an address that
/// occurs in reached code. Compilers write them in three ways: as a literal, which has the width that
/// the largest code address needs (narrower ones are data); in the low 32 bits of a solc function
/// pointer, next to the one for creation code; and as `n + PC` in Vyper before 0.3.
fn close_over_written_targets(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reached: &mut BTreeSet<usize>,
    waiting: Vec<usize>,
    max_blocks: usize,
) {
    let code_len = insns.last().map_or(0, |insn| insn.pc);
    let address_width = if code_len > 0xff { 2 } else { 1 };
    let low_bits = |insn: &Instruction| {
        let low = *insn.imm_as_word32()?.last_chunk()?;
        usize::try_from(u32::from_be_bytes(low)).ok()
    };
    let mut work: Vec<usize> = reached.iter().copied().collect();
    let mut found = waiting;
    loop {
        for pc in found.drain(..) {
            if reached.len() < max_blocks && reached.insert(pc) {
                work.push(pc);
            }
        }
        let Some(blk) = work.pop().and_then(|pc| cfg.blocks.get(&pc)) else {
            return;
        };
        let body = &insns[blk.insn_start..blk.insn_end];
        let literals = body.iter().filter(|i| i.immediate.len() >= address_width);
        let relative = body.windows(3).filter_map(|w| match w {
            [n, pc, add] if (pc.opcode.byte, add.opcode.byte) == (0x58, 0x01) => {
                low_bits(n)?.checked_add(pc.pc)
            }
            _ => None,
        });
        let written = literals.filter_map(low_bits).chain(relative);
        found.extend(written.filter(|pc| cfg.valid_jumpdests.contains(pc)));
        found.extend(blk.edges.iter().map(|e| e.target_pc));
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

/// Stack and memory words that hold the same constant whenever a block is entered from PC 0. Empty when the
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
    let program = Program::new(insns, &cfg.valid_jumpdests);
    // solc merges the `LOG` of several events into one block, which they enter with different topics.
    // There are only as many contexts as literals in the code, so loops cannot add any.
    let topics = insns
        .iter()
        .filter(|insn| insn.opcode.byte == 0x7f)
        .filter_map(Instruction::imm_as_word32)
        .filter(|word| !is_likely_bitmask(word))
        .collect();
    let mut frontier = Frontier::new(PRECISE_VISITS_PER_KEY, &cfg.valid_jumpdests, topics);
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
                    &program,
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
