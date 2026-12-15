//! Stage 3A: Return-Continuation Control-Flow Analysis (`RC-CFA`).
//!
//! Resolves dynamic `JUMP` targets (Solidity legacy/via-ir stack-passed return PCs and
//! Vyper 0.2/0.3 static-memory return PCs), tracks 256-bit constants across basic blocks
//! for exact `LOG1..LOG4` `topic0` extraction, and identifies global/dominating
//! `CALLVALUE == 0` revert guards.

use crate::cfg::{ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_CALL_STRING: usize = 8;
const MAX_MEM_RETS: usize = 4;
const MAX_STATES_TOTAL: usize = 24_000;
const MAX_VISITS_PER_KEY: usize = 3;

/// Abstract value tracked on the operand stack and constant-offset static memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AbsVal {
    /// Exact 256-bit constant (big-endian 32 bytes). Also carries whether it is a valid JUMPDEST.
    Const([u8; 32]),
    /// Symbolic `CALLVALUE` value (for tracking `CALLVALUE == 0` guards across ops).
    CallValue,
    /// Logical negation `ISZERO(CALLVALUE)` (true iff `msg.value == 0`).
    CallValueIsZero,
    /// Unknown / widened value.
    Top,
}

impl AbsVal {
    fn from_u64(v: u64) -> Self {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&v.to_be_bytes());
        AbsVal::Const(b)
    }

    fn as_u64(&self) -> Option<u64> {
        let AbsVal::Const(b) = self else {
            return None;
        };
        if b[..24].iter().any(|&x| x != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&b[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }

    fn as_word32(&self) -> Option<[u8; 32]> {
        match self {
            AbsVal::Const(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CfaContextKey {
    block_pc: usize,
    /// Active return-PC `JUMPDEST` constants currently on the operand stack (top-most first).
    call_string: Vec<usize>,
    /// Active return-PC `JUMPDEST` constants stored in Vyper static memory slots `(slot, target_pc)`.
    mem_rets: Vec<(u64, usize)>,
}

#[derive(Debug, Clone)]
struct AbsState {
    stack: Vec<AbsVal>,
    const_mem: BTreeMap<u64, AbsVal>,
    /// True if all paths reaching this state have already enforced `CALLVALUE == 0`.
    callvalue_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLogTopic {
    pub topic0: String,
    pub log_arity: u8,
    pub pc: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfaResult {
    /// Dynamic `JUMP`/`JUMPI` edges resolved by `RC-CFA`: `from_block_pc -> {target_pc, ...}`.
    pub resolved_dynamic_edges: BTreeMap<usize, BTreeSet<usize>>,
    /// Block PCs where EVERY reaching path from PC 0 has enforced `CALLVALUE == 0`.
    pub callvalue_guarded_blocks: BTreeSet<usize>,
    /// Exact `LOG1..LOG4` `topic0` values recovered from `stack[top - 2]` across basic blocks.
    pub resolved_log_topics: Vec<ResolvedLogTopic>,
    /// Number of abstract states explored.
    pub states_explored: usize,
    /// True if the per-contract exploration cap was reached (partial degradation).
    pub hit_state_cap: bool,
}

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

        let mut visits: HashMap<CfaContextKey, usize> = HashMap::new();
        let mut queue: VecDeque<(usize, AbsState)> = VecDeque::new();
        queue.push_back((
            entry_pc,
            AbsState {
                stack: Vec::with_capacity(32),
                const_mem: BTreeMap::new(),
                callvalue_guarded: false,
            },
        ));
        let mut steps = 0usize;

        while let Some((block_pc, mut state)) = queue.pop_front() {
            if steps >= max_states {
                break;
            }
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };
            let key = build_context_key(block_pc, &state, &cfg.valid_jumpdests);
            let cnt = visits.entry(key).or_insert(0);
            if *cnt >= 2 {
                continue;
            }
            *cnt += 1;
            steps += 1;
            blocks.insert(block_pc);

            let b_insns = &insns[blk.insn_start..blk.insn_end];
            let mut jump_target_val: Option<AbsVal> = None;
            let mut jump_cond_val: Option<AbsVal> = None;

            for insn in b_insns {
                step_insn(
                    &mut state,
                    insn,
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
                        queue.push_back((target_pc, state));
                    } else if blk.has_dynamic_jump {
                        has_unresolved_dyn = true;
                    } else {
                        for e in &blk.edges {
                            queue.push_back((e.target_pc, state.clone()));
                        }
                    }
                }
                0x57 => {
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
                    let const_cond = jump_cond_val.as_ref().and_then(AbsVal::as_u64);
                    if const_cond != Some(0)
                        && let Some(tpc) = true_pc
                    {
                        queue.push_back((tpc, state.clone()));
                    }
                    if (const_cond.is_none() || const_cond == Some(0))
                        && let Some(fpc) = false_pc
                    {
                        queue.push_back((fpc, state));
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    for e in &blk.edges {
                        queue.push_back((e.target_pc, state.clone()));
                    }
                }
            }
        }
        (blocks, has_unresolved_dyn)
    }
}

type LogSink<'a> = Option<(
    &'a mut BTreeSet<(String, u8)>,
    &'a mut Vec<ResolvedLogTopic>,
)>;

fn step_insn(
    state: &mut AbsState,
    insn: &Instruction,
    jump_target_val: &mut Option<AbsVal>,
    jump_cond_val: &mut Option<AbsVal>,
    log_sink: LogSink<'_>,
) {
    let b = insn.opcode.byte;
    match b {
        0x5f => state.stack.push(AbsVal::from_u64(0)),
        0x60..=0x7f => {
            if let Some(w) = insn.imm_as_word32() {
                state.stack.push(AbsVal::Const(w));
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            if state.stack.len() > depth {
                let v = state.stack[state.stack.len() - 1 - depth].clone();
                state.stack.push(v);
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            state.stack.pop();
        }
        0x34 => state.stack.push(AbsVal::CallValue),
        0x15 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            match a {
                AbsVal::CallValue => state.stack.push(AbsVal::CallValueIsZero),
                AbsVal::CallValueIsZero => state.stack.push(AbsVal::CallValue),
                AbsVal::Const(w) => {
                    let is_z = w.iter().all(|&x| x == 0);
                    state.stack.push(AbsVal::from_u64(if is_z { 1 } else { 0 }));
                }
                AbsVal::Top => state.stack.push(AbsVal::Top),
            }
        }
        0x14 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            match (&a, &c) {
                (AbsVal::CallValue, AbsVal::Const(w)) | (AbsVal::Const(w), AbsVal::CallValue)
                    if w.iter().all(|&x| x == 0) =>
                {
                    state.stack.push(AbsVal::CallValueIsZero);
                }
                (AbsVal::Const(x), AbsVal::Const(y)) => {
                    state
                        .stack
                        .push(AbsVal::from_u64(if x == y { 1 } else { 0 }));
                }
                _ => state.stack.push(AbsVal::Top),
            }
        }
        0x01 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            if let (Some(x), Some(y)) = (a.as_u64(), c.as_u64()) {
                state.stack.push(AbsVal::from_u64(x.wrapping_add(y)));
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x58 => state.stack.push(AbsVal::from_u64(insn.pc as u64)),
        0x52 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let val = state.stack.pop().unwrap_or(AbsVal::Top);
            if let Some(o) = off.as_u64() {
                if o <= 0x4000 {
                    state.const_mem.insert(o, val);
                }
            } else {
                state.const_mem.clear();
            }
        }
        0x51 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            if let Some(o) = off.as_u64()
                && let Some(v) = state.const_mem.get(&o)
            {
                state.stack.push(v.clone());
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0xa1..=0xa4 => {
            let arity = b - 0xa0;
            let _off = state.stack.pop();
            let _sz = state.stack.pop();
            let topic0_val = state.stack.pop().unwrap_or(AbsVal::Top);
            for _ in 1..arity {
                state.stack.pop();
            }
            if let Some((seen, out)) = log_sink
                && let Some(w) = topic0_val.as_word32()
                && !is_likely_bitmask(&w)
            {
                let topic0 = format!("0x{}", hex::encode(w));
                if seen.insert((topic0.clone(), arity)) {
                    out.push(ResolvedLogTopic {
                        topic0,
                        log_arity: arity,
                        pc: insn.pc,
                    });
                }
            }
        }
        0x56 => *jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top)),
        0x57 => {
            *jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
            *jump_cond_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.stack.push(AbsVal::Top);
            }
        }
    }
    if state.stack.len() > 128 {
        let drop_n = state.stack.len() - 128;
        state.stack.drain(0..drop_n);
    }
}

/// Run bounded Return-Continuation CFA (`RC-CFA`) over the bytecode CFG.
pub fn run_rc_cfa(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    extra_roots: &[usize],
) -> CfaResult {
    let mut result = CfaResult::default();
    if !cfg.blocks.contains_key(&0) {
        return result;
    }

    // Track per-block guard intersection: `Some(true)` means every path seen so far is guarded,
    // `Some(false)` means at least one unguarded path reached this block.
    let mut block_guard_status: BTreeMap<usize, bool> = BTreeMap::new();
    let mut seen_log_topics: BTreeSet<(String, u8)> = BTreeSet::new();
    let mut visits: HashMap<CfaContextKey, usize> = HashMap::new();
    let mut queue: VecDeque<(usize, AbsState)> = VecDeque::new();

    // Seed PC 0 (captures global pre-dispatch CALLVALUE guards & full dispatcher -> body flow).
    queue.push_back((
        0usize,
        AbsState {
            stack: Vec::with_capacity(32),
            const_mem: BTreeMap::new(),
            callvalue_guarded: false,
        },
    ));

    // Also seed recovered external entrypoints with an empty stack so functions behind complex
    // dispatchers still get their internal ABI-decoder dynamic jumps & LOG topics resolved.
    // (Guard status is only tracked accurately from PC=0 reachability.)
    let mut seeded_from_zero = true;
    let mut pending_extra: VecDeque<usize> = extra_roots.iter().copied().collect();

    loop {
        while let Some((block_pc, mut state)) = queue.pop_front() {
            if result.states_explored >= MAX_STATES_TOTAL {
                result.hit_state_cap = true;
                break;
            }
            let Some(blk) = cfg.blocks.get(&block_pc) else {
                continue;
            };

            let key = build_context_key(block_pc, &state, &cfg.valid_jumpdests);
            let cnt = visits.entry(key).or_insert(0);
            if *cnt >= MAX_VISITS_PER_KEY {
                continue;
            }
            *cnt += 1;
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
                let b = insn.opcode.byte;
                match b {
                    0x5f => state.stack.push(AbsVal::from_u64(0)),
                    0x60..=0x7f => {
                        if let Some(w) = insn.imm_as_word32() {
                            state.stack.push(AbsVal::Const(w));
                        } else {
                            state.stack.push(AbsVal::Top);
                        }
                    }
                    0x80..=0x8f => {
                        let depth = (b - 0x80) as usize;
                        if state.stack.len() > depth {
                            let v = state.stack[state.stack.len() - 1 - depth].clone();
                            state.stack.push(v);
                        } else {
                            state.stack.push(AbsVal::Top);
                        }
                    }
                    0x90..=0x9f => {
                        let depth = (b - 0x90 + 1) as usize;
                        if state.stack.len() > depth {
                            let top = state.stack.len() - 1;
                            state.stack.swap(top, top - depth);
                        }
                    }
                    0x50 => {
                        state.stack.pop();
                    }
                    0x34 => {
                        // CALLVALUE
                        state.stack.push(AbsVal::CallValue);
                    }
                    0x15 => {
                        // ISZERO
                        let a = state.stack.pop().unwrap_or(AbsVal::Top);
                        match a {
                            AbsVal::CallValue => state.stack.push(AbsVal::CallValueIsZero),
                            AbsVal::CallValueIsZero => state.stack.push(AbsVal::CallValue),
                            AbsVal::Const(w) => {
                                let is_z = w.iter().all(|&x| x == 0);
                                state.stack.push(AbsVal::from_u64(if is_z { 1 } else { 0 }));
                            }
                            AbsVal::Top => state.stack.push(AbsVal::Top),
                        }
                    }
                    0x14 => {
                        // EQ (preserve `EQ(CALLVALUE, 0)` as CallValueIsZero!)
                        let a = state.stack.pop().unwrap_or(AbsVal::Top);
                        let c = state.stack.pop().unwrap_or(AbsVal::Top);
                        match (&a, &c) {
                            (AbsVal::CallValue, AbsVal::Const(w))
                            | (AbsVal::Const(w), AbsVal::CallValue)
                                if w.iter().all(|&x| x == 0) =>
                            {
                                state.stack.push(AbsVal::CallValueIsZero);
                            }
                            (AbsVal::Const(x), AbsVal::Const(y)) => {
                                state
                                    .stack
                                    .push(AbsVal::from_u64(if x == y { 1 } else { 0 }));
                            }
                            _ => state.stack.push(AbsVal::Top),
                        }
                    }
                    0x01 => {
                        // ADD (handles Vyper `PUSH1 0x06; PC; ADD` return-PC calculation!)
                        let a = state.stack.pop().unwrap_or(AbsVal::Top);
                        let c = state.stack.pop().unwrap_or(AbsVal::Top);
                        if let (Some(x), Some(y)) = (a.as_u64(), c.as_u64()) {
                            state.stack.push(AbsVal::from_u64(x.wrapping_add(y)));
                        } else {
                            state.stack.push(AbsVal::Top);
                        }
                    }
                    0x58 => {
                        // PC (essential for Vyper 0.2.x `PUSH1 0x06; PC; ADD; PUSH2 callee; JUMP`!)
                        state.stack.push(AbsVal::from_u64(insn.pc as u64));
                    }
                    0x52 => {
                        // MSTORE(off, val)
                        let off = state.stack.pop().unwrap_or(AbsVal::Top);
                        let val = state.stack.pop().unwrap_or(AbsVal::Top);
                        if let Some(o) = off.as_u64() {
                            if o <= 0x4000 {
                                state.const_mem.insert(o, val);
                            }
                        } else {
                            // Unknown offset write: keep only CodePtrs/constants conservatively capped
                            state.const_mem.clear();
                        }
                    }
                    0x51 => {
                        // MLOAD(off)
                        let off = state.stack.pop().unwrap_or(AbsVal::Top);
                        if let Some(o) = off.as_u64()
                            && let Some(v) = state.const_mem.get(&o)
                        {
                            state.stack.push(v.clone());
                        } else {
                            state.stack.push(AbsVal::Top);
                        }
                    }
                    0xa1..=0xa4 => {
                        // LOG1..LOG4(offset, size, topic0, [topic1..])
                        let arity = b - 0xa0;
                        let _off = state.stack.pop();
                        let _sz = state.stack.pop();
                        let topic0_val = state.stack.pop().unwrap_or(AbsVal::Top);
                        for _ in 1..arity {
                            state.stack.pop();
                        }
                        if let Some(w) = topic0_val.as_word32()
                            && !is_likely_bitmask(&w)
                        {
                            let topic0 = format!("0x{}", hex::encode(w));
                            if seen_log_topics.insert((topic0.clone(), arity)) {
                                result.resolved_log_topics.push(ResolvedLogTopic {
                                    topic0,
                                    log_arity: arity,
                                    pc: insn.pc,
                                });
                            }
                        }
                    }
                    0x56 => {
                        // JUMP(target)
                        jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
                    }
                    0x57 => {
                        // JUMPI(target, cond)
                        jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
                        jump_cond_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
                    }
                    _ => {
                        for _ in 0..insn.opcode.inputs {
                            state.stack.pop();
                        }
                        for _ in 0..insn.opcode.outputs {
                            state.stack.push(AbsVal::Top);
                        }
                    }
                }
                // Cap stack length defensively against malformed loops
                if state.stack.len() > 128 {
                    let drop_n = state.stack.len() - 128;
                    state.stack.drain(0..drop_n);
                }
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
                        queue.push_back((target_pc, state));
                    } else {
                        for e in &blk.edges {
                            queue.push_back((e.target_pc, state.clone()));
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
                    let const_cond = jump_cond_val.as_ref().and_then(AbsVal::as_u64);
                    let take_true = const_cond != Some(0);
                    let take_false = const_cond.is_none() || const_cond == Some(0);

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
                        queue.push_back((tpc, true_state));
                    }
                    if take_false && let Some(fpc) = false_pc {
                        queue.push_back((fpc, false_state));
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    for e in &blk.edges {
                        queue.push_back((e.target_pc, state.clone()));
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
                queue.push_back((
                    root,
                    AbsState {
                        stack: Vec::with_capacity(32),
                        const_mem: BTreeMap::new(),
                        callvalue_guarded: false,
                    },
                ));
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

    result
}

fn build_context_key(
    block_pc: usize,
    state: &AbsState,
    valid_jumpdests: &BTreeSet<usize>,
) -> CfaContextKey {
    let mut call_string = Vec::with_capacity(MAX_CALL_STRING);
    // Collect top-most valid JUMPDEST constants on stack (skipping tiny 0x00/0x20/0x40/0x60/0x80
    // constants that are overwhelmingly memory offsets rather than return continuations).
    for val in state.stack.iter().rev() {
        if let Some(pc) = val.as_usize()
            && pc > 0x04
            && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80)
            && valid_jumpdests.contains(&pc)
        {
            // Collapse recursive cycles cleanly
            if !call_string.contains(&pc) {
                call_string.push(pc);
                if call_string.len() >= MAX_CALL_STRING {
                    break;
                }
            }
        }
    }

    let mut mem_rets = Vec::with_capacity(MAX_MEM_RETS);
    for (&slot, val) in &state.const_mem {
        if let Some(pc) = val.as_usize()
            && pc > 0x04
            && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80)
            && valid_jumpdests.contains(&pc)
        {
            mem_rets.push((slot, pc));
            if mem_rets.len() >= MAX_MEM_RETS {
                break;
            }
        }
    }

    CfaContextKey {
        block_pc,
        call_string,
        mem_rets,
    }
}

fn is_likely_bitmask(bytes: &[u8; 32]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn resolves_stack_return_jump_and_cross_block_log() {
        // 0x00: PUSH1 0x0e (ret_pc), PUSH1 0x06 (helper), JUMP
        // 0x06: JUMPDEST, PUSH32 <topic>, SWAP1, JUMP  <-- dynamic return jump!
        // 0x0e: JUMPDEST (stack has <topic>), PUSH0, PUSH0, LOG1, STOP
        let mut code = vec![0x60, 0x2b, 0x60, 0x05, 0x56]; // 0x00..0x05
        // 0x05: JUMPDEST (1) + PUSH32 (33) + SWAP1 (1) + JUMP (1) = 36 bytes -> ends at 0x29 -> wait 5+36=41=0x29
        code[1] = 0x29;
        code.push(0x5b); // 0x05
        code.push(0x7f); // 0x06
        code.extend_from_slice(&[0xaa; 32]); // 0x07..0x27
        code.push(0x90); // 0x27 SWAP1
        code.push(0x56); // 0x28 JUMP
        // 0x29: JUMPDEST, PUSH0, PUSH0, LOG1, STOP
        code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xa1, 0x00]);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(
            cfa.resolved_dynamic_edges
                .get(&0x05)
                .is_some_and(|s| s.contains(&0x29)),
            "dynamic return jump 0x05 -> 0x29 should resolve"
        );
        assert_eq!(cfa.resolved_log_topics.len(), 1);
        assert_eq!(cfa.resolved_log_topics[0].log_arity, 1);
    }
}
