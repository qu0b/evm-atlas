//! Standalone, deterministic, offline Stage-3 security research analyzer for MasterChef and
//! Synthetix `StakingRewards` yield-farm bytecode.
//!
//! The file intentionally does not call `evm_re::analyze_bytecode` (its symbolic lifter can build
//! unbounded expression trees on adversarial `DUP1/ADD` chains). It reuses only the cheap linear
//! disassembler / CFG / metadata helpers and keeps its own flat, allocation-bounded symbolic state.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (Keccak-f[1600], legacy Keccak padding 0x01..0x80).
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

#[allow(clippy::needless_range_loop)]
fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[x + 5 * y].rotate_left(KECCAK_ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let nx1 = (x + 1) % 5;
                let nx2 = (x + 2) % 5;
                state[idx] = b[idx] ^ ((!b[nx1 + 5 * y]) & b[nx2 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0x00);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for chunk in padded.chunks_exact(RATE) {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn selector_u32(signature: &str) -> u32 {
    u32::from_be_bytes(selector_of(signature))
}

fn known_selector_table() -> BTreeMap<u32, &'static str> {
    let entries = [
        ("stake(uint256)", "stake"),
        ("withdraw(uint256)", "withdraw"),
        ("getReward()", "getReward"),
        ("exit()", "exit"),
        ("rewardPerToken()", "rewardPerToken"),
        ("earned(address)", "earned"),
        ("notifyRewardAmount(uint256)", "notifyRewardAmount"),
        ("recoverERC20(address,uint256)", "recoverERC20"),
        ("updatePool(uint256)", "updatePool"),
        ("deposit(uint256,uint256)", "deposit"),
        ("transfer(address,uint256)", "transfer"),
        ("transferFrom(address,address,uint256)", "transferFrom"),
        ("setRewardRate(uint256)", "setRewardRate"),
        ("set(uint256,uint256,bool)", "set"),
        ("add(uint256,address,bool)", "add"),
        ("sweepToken(address,uint256)", "sweepToken"),
        ("rescueTokens(address,uint256)", "rescueTokens"),
    ];
    let mut map = BTreeMap::new();
    for (signature, name) in entries {
        map.insert(selector_u32(signature), name);
    }
    map
}

// ---------------------------------------------------------------------------
// Flat symbolic values (no recursive expression trees => adversarial DUP/ADD safe).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pred {
    CallerEqAuthority { valid: bool },
    CallerRoleMapping,
    OriginAuth,
    TokenEqStaking,
    StorageEqZero,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Expr {
    const_val: Option<u128>,
    is_const_addr: bool,
    is_caller: bool,
    is_origin: bool,
    time_derived: bool,
    calldata_arg4: bool,
    calldata_any: bool,
    calldata_offset: Option<u128>,
    is_sload: bool,
    sload_fp: Option<String>,
    is_transfer_selector: bool,
    mapping_base: Option<u128>,
    keyed_by_caller: bool,
    role_mapping: bool,
    reward_tainted: bool,
    scale_ge_1e12: bool,
    pred: Option<Pred>,
    negated: bool,
}

impl Expr {
    fn constant(val: Option<u128>, immediate_len: usize, nonzero: bool) -> Self {
        let mut out = Expr {
            const_val: val,
            ..Expr::default()
        };
        if (15..=20).contains(&immediate_len) && nonzero {
            out.is_const_addr = true;
        }
        if immediate_len == 4 && val == Some(0xa905_9cbb) {
            out.is_transfer_selector = true;
        }
        out
    }

    fn authority_like(&self) -> bool {
        self.is_const_addr || (self.is_sload && !self.role_mapping)
    }

    fn staking_like(&self) -> bool {
        (self.is_sload && !self.role_mapping) || self.is_const_addr
    }
}

fn slot_fingerprint(expr: &Expr) -> String {
    if expr.keyed_by_caller
        && let Some(base) = expr.mapping_base
    {
        return format!("map:{base:x}:caller");
    }
    if let Some(value) = expr.const_val {
        return format!("slot:{value:x}");
    }
    if expr.is_sload {
        return "sload_dynamic".to_string();
    }
    "dynamic".to_string()
}

fn fold_const(opcode: u8, a: Option<u128>, b: Option<u128>) -> Option<u128> {
    let (x, y) = (a?, b?);
    let value = match opcode {
        0x01 => x.wrapping_add(y),
        0x02 => x.wrapping_mul(y),
        0x03 => x.wrapping_sub(y),
        0x04 => x.checked_div(y).unwrap_or(0),
        0x06 => x.checked_rem(y).unwrap_or(0),
        0x10 => u128::from(x < y),
        0x11 => u128::from(x > y),
        0x16 => x & y,
        0x17 => x | y,
        0x18 => x ^ y,
        0x1b => {
            let shift = u32::try_from(x).ok()?;
            if shift >= 128 { Some(0)? } else { y << shift }
        }
        0x1c => {
            let shift = u32::try_from(x).ok()?;
            if shift >= 128 { Some(0)? } else { y >> shift }
        }
        0x1d => {
            let shift = u32::try_from(x).ok()?;
            if shift >= 128 {
                if y & (1u128 << 127) != 0 {
                    u128::MAX
                } else {
                    0
                }
            } else {
                (y as i128 >> shift) as u128
            }
        }
        _ => return None,
    };
    Some(value)
}

fn structured_guard_pred(a: &Expr, b: &Expr) -> Option<Pred> {
    let caller_auth = (a.is_caller && b.authority_like()) || (b.is_caller && a.authority_like());
    let caller_origin = (a.is_caller && b.is_origin) || (b.is_caller && a.is_origin);
    let origin_auth = (a.is_origin && b.authority_like()) || (b.is_origin && a.authority_like());
    let token_guard =
        (a.calldata_arg4 && b.staking_like()) || (b.calldata_arg4 && a.staking_like());
    if caller_auth {
        Some(Pred::CallerEqAuthority { valid: true })
    } else if caller_origin || origin_auth {
        Some(Pred::OriginAuth)
    } else if token_guard {
        Some(Pred::TokenEqStaking)
    } else {
        None
    }
}

fn binary_expr(opcode: u8, a: Expr, b: Expr) -> Expr {
    let mut out = Expr {
        const_val: fold_const(opcode, a.const_val, b.const_val),
        time_derived: a.time_derived || b.time_derived,
        calldata_any: a.calldata_any || b.calldata_any,
        calldata_arg4: a.calldata_arg4 || b.calldata_arg4,
        calldata_offset: a.calldata_offset.or(b.calldata_offset),
        sload_fp: a.sload_fp.clone().or_else(|| b.sload_fp.clone()),
        reward_tainted: a.reward_tainted || b.reward_tainted,
        is_transfer_selector: a.is_transfer_selector || b.is_transfer_selector,
        scale_ge_1e12: a.scale_ge_1e12 || b.scale_ge_1e12,
        ..Expr::default()
    };
    if opcode == 0x02 {
        let squared = |v: Option<u128>| v.is_some_and(|n| n >= 1_000_000_000_000);
        if squared(a.const_val) || squared(b.const_val) {
            out.scale_ge_1e12 = true;
        }
    }
    if matches!(opcode, 0x03 | 0x18) {
        // SUB/XOR are zero iff the operands are equal, so truthiness is the inverted
        // equality predicate.  This catches compiler-emitted equality guards that avoid EQ.
        if let Some(pred) = structured_guard_pred(&a, &b) {
            out.pred = Some(pred);
            out.negated = true;
        }
    }
    out
}

fn equality_expr(a: Expr, b: Expr) -> Expr {
    let mut out = Expr {
        const_val: match (a.const_val, b.const_val) {
            (Some(x), Some(y)) => Some(u128::from(x == y)),
            _ => None,
        },
        time_derived: a.time_derived || b.time_derived,
        calldata_any: a.calldata_any || b.calldata_any,
        calldata_arg4: a.calldata_arg4 || b.calldata_arg4,
        calldata_offset: a.calldata_offset.or(b.calldata_offset),
        sload_fp: a.sload_fp.clone().or_else(|| b.sload_fp.clone()),
        reward_tainted: a.reward_tainted || b.reward_tainted,
        ..Expr::default()
    };

    if let Some(pred) = structured_guard_pred(&a, &b) {
        out.pred = Some(pred);
    } else if a.role_mapping || b.role_mapping {
        out.pred = Some(Pred::CallerRoleMapping);
    } else if (a.is_sload && b.const_val == Some(0)) || (b.is_sload && a.const_val == Some(0)) {
        out.pred = Some(Pred::StorageEqZero);
    }
    out
}

fn is_zero_expr(a: Expr) -> Expr {
    let mut out = Expr {
        const_val: a.const_val.map(|v| u128::from(v == 0)),
        time_derived: a.time_derived,
        calldata_any: a.calldata_any,
        calldata_arg4: a.calldata_arg4,
        calldata_offset: a.calldata_offset,
        sload_fp: a.sload_fp.clone(),
        reward_tainted: a.reward_tainted,
        ..Expr::default()
    };
    if let Some(pred) = a.pred {
        out.pred = Some(pred);
        out.negated = !a.negated;
    } else if a.is_sload {
        out.pred = Some(Pred::StorageEqZero);
        out.negated = false;
    }
    out
}

// ---------------------------------------------------------------------------
// CFG path exploration & detector report.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct GuardDecision {
    pc: usize,
    block: usize,
    pred: Pred,
    pred_true: bool,
    sload_fp: Option<String>,
}

#[derive(Clone, Debug)]
struct SStoreEvent {
    pc: usize,
    reward_write: bool,
    value_calldata: bool,
    value_sload: bool,
    value_const: Option<u128>,
    value_time_derived: bool,
    slot_fp: String,
}

#[derive(Clone, Debug)]
struct TStoreEvent {
    pc: usize,
    reward_write: bool,
}

#[derive(Clone, Debug)]
struct DivEvent {
    pc: usize,
    dividend_scale: bool,
    divisor_sload: bool,
    divisor_fp: Option<String>,
}

#[derive(Clone, Debug)]
struct CallEvent {
    pc: usize,
    to_token_arg: bool,
    to_calldata: bool,
    to_calldata_offset: Option<u128>,
    has_transfer_selector: bool,
}

#[derive(Clone, Debug)]
enum TraceEvent {
    Guard(GuardDecision),
    SStore(SStoreEvent),
    TStore(TStoreEvent),
    Div(DivEvent),
    Call(CallEvent),
}

#[derive(Clone, Debug, Default)]
struct ExecState {
    pc: usize,
    stack: Vec<Expr>,
    memory: BTreeMap<u128, Expr>,
    tainted_slots: BTreeSet<String>,
    trace: Vec<TraceEvent>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct Finding {
    detector: String,
    severity: String,
    function: String,
    selector: String,
    pc: usize,
    reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct FunctionInfo {
    selector: String,
    name: String,
    entry_pc: usize,
    reachable_blocks: usize,
}

#[derive(Debug, Clone, Serialize)]
struct ContractReport {
    contract_label: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    functions: Vec<FunctionInfo>,
    findings: Vec<Finding>,
}

fn pc_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or_default()
}

fn current_block(pc: usize, block_of_pc: &BTreeMap<usize, usize>) -> Option<usize> {
    block_of_pc.get(&pc).copied()
}

fn guard_dominates(
    guard: &GuardDecision,
    event_pc: usize,
    block_of_pc: &BTreeMap<usize, usize>,
    doms: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    let Some(event_block) = current_block(event_pc, block_of_pc) else {
        return false;
    };
    if guard.block == event_block {
        return guard.pc < event_pc;
    }
    doms.get(&event_block)
        .is_some_and(|dominators| dominators.contains(&guard.block))
}

fn compute_dominators(
    cfg: &ControlFlowGraph,
    blocks: &BTreeSet<usize>,
    entry: usize,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &block_pc in blocks {
        preds.entry(block_pc).or_default();
    }
    for &block_pc in blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for edge in &block.edges {
                if blocks.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().push(block_pc);
                }
            }
        }
    }
    for list in preds.values_mut() {
        list.sort_unstable();
        list.dedup();
    }

    let all: BTreeSet<usize> = blocks.iter().copied().collect();
    let mut doms: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &block_pc in blocks {
        if block_pc == entry {
            let mut set = BTreeSet::new();
            set.insert(entry);
            doms.insert(block_pc, set);
        } else {
            doms.insert(block_pc, all.clone());
        }
    }

    loop {
        let mut changed = false;
        for &block_pc in blocks {
            if block_pc == entry {
                continue;
            }
            let incoming = preds.get(&block_pc).cloned().unwrap_or_default();
            let mut new_set: Option<BTreeSet<usize>> = None;
            for pred in incoming {
                let Some(pred_dom) = doms.get(&pred) else {
                    continue;
                };
                new_set = Some(match new_set {
                    None => pred_dom.clone(),
                    Some(current) => current.intersection(pred_dom).copied().collect(),
                });
            }
            let mut merged = new_set.unwrap_or_default();
            merged.insert(block_pc);
            if doms.get(&block_pc) != Some(&merged) {
                doms.insert(block_pc, merged);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    doms
}

#[allow(clippy::needless_range_loop)]
fn extract_selectors(
    insns: &[Instruction],
    reachable_pcs: &BTreeSet<usize>,
    cfg: &ControlFlowGraph,
) -> Vec<(u32, usize)> {
    let mut found = Vec::new();
    for i in 0..insns.len() {
        let insn = &insns[i];
        if !reachable_pcs.contains(&insn.pc) {
            continue;
        }
        // Dispatch selectors are always emitted as 4-byte PUSH4 comparisons.
        if insn.opcode.byte != 0x63 {
            continue;
        }
        let Some(sel) = insn.imm_as_selector4() else {
            continue;
        };
        let selector = u32::from_be_bytes(sel);
        let mut eq_idx = None;
        for j in (i + 1)..(i + 4).min(insns.len()) {
            if !reachable_pcs.contains(&insns[j].pc) {
                break;
            }
            if insns[j].opcode.byte == 0x14 {
                eq_idx = Some(j);
                break;
            }
        }
        let Some(eq_idx) = eq_idx else {
            continue;
        };
        let mut target = None;
        for j in (eq_idx + 1)..(eq_idx + 5).min(insns.len()) {
            if insns[j].opcode.byte == 0x57 {
                if j > 0
                    && insns[j - 1].opcode.is_push()
                    && let Some(value) = insns[j - 1].imm_as_u64()
                    && let Ok(pc) = usize::try_from(value)
                    && cfg.valid_jumpdests.contains(&pc)
                {
                    target = Some(pc);
                }
                break;
            }
        }
        if let Some(target_pc) = target {
            found.push((selector, target_pc));
        }
    }
    found.sort_by_key(|(_, pc)| *pc);
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for (selector, target_pc) in found {
        if seen.insert(selector) {
            unique.push((selector, target_pc));
        }
    }
    unique
}

fn execute_paths(
    entry_pc: usize,
    insns: &[Instruction],
    pc_to_idx: &BTreeMap<usize, usize>,
    block_of_pc: &BTreeMap<usize, usize>,
    function_blocks: &BTreeSet<usize>,
) -> Vec<Vec<TraceEvent>> {
    const MAX_STEPS_PER_PATH: usize = 300_000;
    const MAX_PATHS: usize = 4096;
    const MAX_TOTAL_STEPS: usize = 2_000_000;

    let mut paths = vec![ExecState {
        pc: entry_pc,
        ..ExecState::default()
    }];
    let mut traces = Vec::new();
    let mut total_steps = 0usize;

    while let Some(mut state) = paths.pop() {
        if traces.len() >= MAX_PATHS || total_steps >= MAX_TOTAL_STEPS {
            traces.push(state.trace);
            break;
        }
        let mut steps = 0usize;
        loop {
            steps += 1;
            total_steps += 1;
            if steps > MAX_STEPS_PER_PATH || total_steps > MAX_TOTAL_STEPS {
                traces.push(state.trace);
                break;
            }
            let in_function = current_block(state.pc, block_of_pc)
                .is_some_and(|block| function_blocks.contains(&block));
            if !in_function {
                traces.push(state.trace);
                break;
            }
            let Some(&idx) = pc_to_idx.get(&state.pc) else {
                traces.push(state.trace);
                break;
            };
            let insn = &insns[idx];
            let opcode = insn.opcode.byte;
            let next_pc = insn.pc + insn.byte_len();

            match opcode {
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                    traces.push(state.trace);
                    break;
                }
                0x56 => {
                    let dest = pop_expr(&mut state.stack);
                    if let Some(target) = dest.const_val.and_then(|v| usize::try_from(v).ok())
                        && current_block(target, block_of_pc)
                            .is_some_and(|block| function_blocks.contains(&block))
                    {
                        state.pc = target;
                        continue;
                    }
                    traces.push(state.trace);
                    break;
                }
                0x57 => {
                    let dest = pop_expr(&mut state.stack);
                    let cond = pop_expr(&mut state.stack);
                    let guard_pc = insn.pc;
                    let guard_block = current_block(guard_pc, block_of_pc).unwrap_or(guard_pc);
                    let target =
                        dest.const_val
                            .and_then(|v| usize::try_from(v).ok())
                            .filter(|pc| {
                                current_block(*pc, block_of_pc)
                                    .is_some_and(|block| function_blocks.contains(&block))
                            });

                    let mut branches = Vec::new();
                    if let Some(target_pc) = target {
                        let mut taken = state.clone();
                        if let Some(pred) = cond.pred.clone() {
                            let pred_true = !cond.negated;
                            taken.trace.push(TraceEvent::Guard(GuardDecision {
                                pc: guard_pc,
                                block: guard_block,
                                pred,
                                pred_true,
                                sload_fp: cond.sload_fp.clone(),
                            }));
                        }
                        taken.pc = target_pc;
                        branches.push(taken);
                    }
                    {
                        let mut fallthrough = state.clone();
                        if let Some(pred) = cond.pred.clone() {
                            let pred_true = cond.negated;
                            fallthrough.trace.push(TraceEvent::Guard(GuardDecision {
                                pc: guard_pc,
                                block: guard_block,
                                pred,
                                pred_true,
                                sload_fp: cond.sload_fp.clone(),
                            }));
                        }
                        fallthrough.pc = next_pc;
                        branches.push(fallthrough);
                    }
                    for branch in branches.into_iter().rev() {
                        paths.push(branch);
                    }
                    break;
                }
                0x5f..=0x7f => {
                    let immediate = &insn.immediate;
                    let nonzero = immediate.iter().any(|&b| b != 0);
                    let val = if immediate.len() <= 16 {
                        let mut acc = 0u128;
                        for &b in immediate {
                            acc = (acc << 8) | u128::from(b);
                        }
                        Some(acc)
                    } else {
                        None
                    };
                    let imm_len = if opcode == 0x5f { 0 } else { immediate.len() };
                    state.stack.push(Expr::constant(val, imm_len, nonzero));
                }
                0x80..=0x8f => {
                    let depth = usize::from(opcode - 0x80);
                    if state.stack.len() > depth {
                        let value = state.stack[state.stack.len() - 1 - depth].clone();
                        state.stack.push(value);
                    } else {
                        state.stack.push(Expr::default());
                    }
                }
                0x90..=0x9f => {
                    let depth = usize::from(opcode - 0x90) + 1;
                    if state.stack.len() > depth {
                        let top = state.stack.len() - 1;
                        state.stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    let _ = pop_expr(&mut state.stack);
                }
                0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x16 | 0x17 | 0x18 | 0x1b
                | 0x1c | 0x1d => {
                    let a = pop_expr(&mut state.stack);
                    let b = pop_expr(&mut state.stack);
                    if opcode == 0x04 {
                        let dividend_scale = a.scale_ge_1e12;
                        let divisor_sload = b.is_sload;
                        state.trace.push(TraceEvent::Div(DivEvent {
                            pc: insn.pc,
                            dividend_scale,
                            divisor_sload,
                            divisor_fp: b.sload_fp.clone(),
                        }));
                    }
                    let result = binary_expr(opcode, a, b);
                    state.stack.push(result);
                }
                0x14 => {
                    let a = pop_expr(&mut state.stack);
                    let b = pop_expr(&mut state.stack);
                    let result = equality_expr(a, b);
                    state.stack.push(result);
                }
                0x15 => {
                    let a = pop_expr(&mut state.stack);
                    let result = is_zero_expr(a);
                    state.stack.push(result);
                }
                0x20 => {
                    let offset = pop_expr(&mut state.stack);
                    let size = pop_expr(&mut state.stack);
                    let mut result = Expr::default();
                    if let (Some(off), Some(len)) = (offset.const_val, size.const_val) {
                        let mut words = Vec::new();
                        let end = off.saturating_add(len);
                        let mut cursor = off;
                        while cursor < end {
                            if let Some(word) = state.memory.get(&cursor) {
                                words.push(word.clone());
                            }
                            cursor += 32;
                        }
                        let has_caller = words
                            .iter()
                            .any(|word| word.is_caller || word.keyed_by_caller);
                        if has_caller {
                            result.keyed_by_caller = true;
                            result.mapping_base = words
                                .iter()
                                .find_map(|word| word.const_val)
                                .or_else(|| words.iter().find_map(|word| word.mapping_base));
                        }
                    }
                    state.stack.push(result);
                }
                0x30 => state.stack.push(Expr::default()),
                0x32 => {
                    state.stack.push(Expr {
                        is_origin: true,
                        ..Expr::default()
                    });
                }
                0x33 => {
                    state.stack.push(Expr {
                        is_caller: true,
                        ..Expr::default()
                    });
                }
                0x35 => {
                    let offset = pop_expr(&mut state.stack);
                    let arg_offset = offset.const_val;
                    state.stack.push(Expr {
                        calldata_any: true,
                        calldata_arg4: arg_offset == Some(4),
                        calldata_offset: arg_offset,
                        ..Expr::default()
                    });
                }
                0x42 | 0x43 => {
                    state.stack.push(Expr {
                        time_derived: true,
                        ..Expr::default()
                    });
                }
                0x51 => {
                    let offset = pop_expr(&mut state.stack);
                    let value = offset
                        .const_val
                        .and_then(|off| state.memory.get(&off).cloned())
                        .unwrap_or_default();
                    state.stack.push(value);
                }
                0x52 => {
                    let offset = pop_expr(&mut state.stack);
                    let value = pop_expr(&mut state.stack);
                    if let Some(off) = offset.const_val {
                        state.memory.insert(off, value);
                    }
                }
                0x54 => {
                    let key = pop_expr(&mut state.stack);
                    let fp = slot_fingerprint(&key);
                    let mut result = Expr {
                        is_sload: true,
                        sload_fp: Some(fp.clone()),
                        reward_tainted: key.reward_tainted || state.tainted_slots.contains(&fp),
                        pred: Some(Pred::StorageEqZero),
                        negated: true,
                        ..Expr::default()
                    };
                    if key.keyed_by_caller {
                        result.role_mapping = true;
                        result.pred = Some(Pred::CallerRoleMapping);
                        result.negated = false;
                    }
                    state.stack.push(result);
                }
                0x55 => {
                    let key = pop_expr(&mut state.stack);
                    let value = pop_expr(&mut state.stack);
                    let reward_write = value.time_derived || value.reward_tainted;
                    let fp = slot_fingerprint(&key);
                    if reward_write {
                        state.tainted_slots.insert(fp.clone());
                    }
                    let event = SStoreEvent {
                        pc: insn.pc,
                        reward_write,
                        value_calldata: value.calldata_any,
                        value_sload: value.is_sload,
                        value_const: value.const_val,
                        value_time_derived: value.time_derived,
                        slot_fp: fp,
                    };
                    state.trace.push(TraceEvent::SStore(event));
                }
                0x5d => {
                    let _key = pop_expr(&mut state.stack);
                    let value = pop_expr(&mut state.stack);
                    let reward_write = value.time_derived || value.reward_tainted;
                    state.trace.push(TraceEvent::TStore(TStoreEvent {
                        pc: insn.pc,
                        reward_write,
                    }));
                }
                0xf1 => {
                    let _gas = pop_expr(&mut state.stack);
                    let to = pop_expr(&mut state.stack);
                    let _value = pop_expr(&mut state.stack);
                    let in_offset = pop_expr(&mut state.stack);
                    let _in_size = pop_expr(&mut state.stack);
                    let _out_offset = pop_expr(&mut state.stack);
                    let _out_size = pop_expr(&mut state.stack);
                    let has_selector = in_offset.const_val.is_some_and(|off| {
                        state
                            .memory
                            .get(&off)
                            .is_some_and(|word| word.is_transfer_selector)
                    });
                    state.trace.push(TraceEvent::Call(CallEvent {
                        pc: insn.pc,
                        to_token_arg: to.calldata_arg4,
                        to_calldata: to.calldata_any,
                        to_calldata_offset: to.calldata_offset,
                        has_transfer_selector: has_selector,
                    }));
                    state.stack.push(Expr::default());
                }
                0x5b => {}
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        let _ = pop_expr(&mut state.stack);
                    }
                    for _ in 0..insn.opcode.outputs {
                        state.stack.push(Expr::default());
                    }
                }
            }
            state.pc = next_pc;
        }
        if traces.len() >= MAX_PATHS {
            break;
        }
    }
    traces
}

fn analyze_contract(raw: &[u8], label: &str) -> ContractReport {
    let codehash = pc_hex(&keccak256(raw));
    let (exec, metadata) = strip_metadata(raw);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);

    let mut pc_to_idx = BTreeMap::new();
    for (idx, insn) in insns.iter().enumerate() {
        pc_to_idx.insert(insn.pc, idx);
    }
    let mut block_of_pc = BTreeMap::new();
    for (&start_pc, block) in &cfg.blocks {
        for idx in block.insn_start..block.insn_end {
            if let Some(insn) = insns.get(idx) {
                block_of_pc.insert(insn.pc, start_pc);
            }
        }
    }

    let reachable_entry = cfg.reachable_from(0, 1_000_000);
    let mut reachable_pcs = BTreeSet::new();
    for &block_pc in &reachable_entry {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for idx in block.insn_start..block.insn_end {
                if let Some(insn) = insns.get(idx) {
                    reachable_pcs.insert(insn.pc);
                }
            }
        }
    }

    let known = known_selector_table();
    let selector_entries = extract_selectors(&insns, &reachable_pcs, &cfg);
    let mut functions = Vec::new();
    let mut findings: BTreeMap<(String, String, usize, String), Finding> = BTreeMap::new();

    for (selector, entry_pc) in selector_entries {
        let sel_bytes = selector.to_be_bytes();
        let selector_hex = pc_hex(&sel_bytes);
        let name = known
            .get(&selector)
            .map(|n| (*n).to_string())
            .unwrap_or_else(|| format!("unknown_{selector_hex}"));

        let function_blocks = cfg.reachable_from(entry_pc, 1_000_000);
        functions.push(FunctionInfo {
            selector: selector_hex.clone(),
            name: name.clone(),
            entry_pc,
            reachable_blocks: function_blocks.len(),
        });

        if function_blocks.is_empty() {
            continue;
        }
        let doms = compute_dominators(&cfg, &function_blocks, entry_pc);
        let traces = execute_paths(entry_pc, &insns, &pc_to_idx, &block_of_pc, &function_blocks);

        let mut add_finding = |detector: &str, severity: &str, pc: usize, reason: &str| {
            let key = (
                selector_hex.clone(),
                detector.to_string(),
                pc,
                reason.to_string(),
            );
            findings.entry(key).or_insert_with(|| Finding {
                detector: detector.to_string(),
                severity: severity.to_string(),
                function: name.clone(),
                selector: selector_hex.clone(),
                pc,
                reason: reason.to_string(),
            });
        };

        if matches!(
            name.as_str(),
            "stake"
                | "withdraw"
                | "deposit"
                | "exit"
                | "getReward"
                | "rewardPerToken"
                | "updatePool"
        ) {
            for trace in &traces {
                let has_persistent_reward_write = trace
                    .iter()
                    .any(|event| matches!(event, TraceEvent::SStore(store) if store.reward_write));
                if !has_persistent_reward_write {
                    for event in trace {
                        if let TraceEvent::TStore(tstore) = event
                            && tstore.reward_write
                        {
                            add_finding(
                                "MissingRewardAccrualBeforeBalanceMutation",
                                "Critical",
                                tstore.pc,
                                "transient_only_accrual_checkpoint",
                            );
                            break;
                        }
                    }
                }
            }
        }

        if matches!(name.as_str(), "stake" | "withdraw" | "deposit" | "exit") {
            for trace in &traces {
                let has_persistent_reward_write = trace
                    .iter()
                    .any(|event| matches!(event, TraceEvent::SStore(store) if store.reward_write));
                let has_tstore_only_reward = !has_persistent_reward_write
                    && trace.iter().any(
                        |event| matches!(event, TraceEvent::TStore(tstore) if tstore.reward_write),
                    );
                if has_tstore_only_reward {
                    continue;
                }
                let mut accrued = false;
                for (idx, event) in trace.iter().enumerate() {
                    if let TraceEvent::SStore(store) = event {
                        if store.reward_write {
                            accrued = true;
                            continue;
                        }
                        let is_lock_write = store.value_const.is_some_and(|v| v == 1 || v == 2)
                            && !store.value_calldata
                            && !store.value_sload;
                        if is_lock_write {
                            continue;
                        }
                        if !accrued {
                            add_finding(
                                "MissingRewardAccrualBeforeBalanceMutation",
                                "Critical",
                                store.pc,
                                "balance_mutated_before_reward_accrual",
                            );
                            break;
                        }
                        let has_later_accrual = trace[idx + 1..].iter().any(|later| {
                            matches!(
                                later,
                                TraceEvent::SStore(s) if s.reward_write && s.value_time_derived
                            )
                        });
                        if has_later_accrual {
                            add_finding(
                                "MissingRewardAccrualBeforeBalanceMutation",
                                "Critical",
                                store.pc,
                                "balance_mutated_before_reward_accrual",
                            );
                            break;
                        }
                    }
                }
            }
        }

        if matches!(
            name.as_str(),
            "rewardPerToken" | "earned" | "updatePool" | "stake"
        ) {
            let is_mutating = traces.iter().any(|trace| {
                trace
                    .iter()
                    .any(|event| matches!(event, TraceEvent::SStore(_)))
            });
            let supply_fps: BTreeSet<String> = traces
                .iter()
                .flat_map(|trace| trace.iter())
                .filter_map(|event| match event {
                    TraceEvent::Div(div) if div.divisor_sload => div.divisor_fp.clone(),
                    _ => None,
                })
                .collect();
            let checkpoint_slots: BTreeSet<String> = traces
                .iter()
                .filter(|trace| {
                    !trace.iter().any(|event| {
                        matches!(
                            event,
                            TraceEvent::Guard(guard)
                                if guard.pred == Pred::StorageEqZero && guard.pred_true
                        )
                    })
                })
                .flat_map(|trace| trace.iter())
                .filter_map(|event| match event {
                    TraceEvent::SStore(store) if store.value_time_derived => {
                        Some(store.slot_fp.clone())
                    }
                    _ => None,
                })
                .collect();
            let mutating_context = is_mutating || matches!(name.as_str(), "updatePool" | "stake");
            for trace in &traces {
                for (idx, event) in trace.iter().enumerate() {
                    if let TraceEvent::Div(div) = event
                        && div.divisor_sload
                    {
                        let mut safe_zero_guard = false;
                        let mut zero_branch_reaches_div = false;
                        for prior in &trace[..idx] {
                            if let TraceEvent::Guard(guard) = prior
                                && guard.pred == Pred::StorageEqZero
                                && guard_dominates(guard, div.pc, &block_of_pc, &doms)
                            {
                                if let (Some(gfp), Some(dfp)) = (&guard.sload_fp, &div.divisor_fp)
                                    && gfp != dfp
                                {
                                    continue;
                                }
                                if guard.pred_true {
                                    zero_branch_reaches_div = true;
                                } else {
                                    safe_zero_guard = true;
                                }
                            }
                        }
                        if !safe_zero_guard {
                            let reason = if zero_branch_reaches_div {
                                "zero_supply_branch_reaches_div"
                            } else {
                                "div_without_zero_supply_guard"
                            };
                            add_finding(
                                "ZeroSupplyDivOrFirstStakerRewardTheft",
                                "High",
                                div.pc,
                                reason,
                            );
                        }
                        if !div.dividend_scale {
                            add_finding(
                                "ZeroSupplyDivOrFirstStakerRewardTheft",
                                "High",
                                div.pc,
                                "div_missing_scale_ge_1e12",
                            );
                        }
                    }
                }

                if mutating_context {
                    for (idx, event) in trace.iter().enumerate() {
                        if let TraceEvent::Guard(guard) = event
                            && guard.pred == Pred::StorageEqZero
                            && guard.pred_true
                        {
                            if let Some(gfp) = &guard.sload_fp
                                && !supply_fps.is_empty()
                                && !supply_fps.contains(gfp)
                            {
                                continue;
                            }
                            let has_checkpoint = trace[idx + 1..].iter().any(|later| {
                                matches!(
                                    later,
                                    TraceEvent::SStore(store)
                                        if store.value_time_derived
                                            && (checkpoint_slots.is_empty()
                                                || checkpoint_slots.contains(&store.slot_fp))
                                )
                            });
                            if !has_checkpoint {
                                add_finding(
                                    "ZeroSupplyDivOrFirstStakerRewardTheft",
                                    "High",
                                    guard.pc,
                                    "zero_supply_checkpoint_skipped",
                                );
                            }
                        }
                    }
                }
            }
        }

        if matches!(
            name.as_str(),
            "notifyRewardAmount" | "setRewardRate" | "set" | "add"
        ) {
            for trace in &traces {
                for (idx, event) in trace.iter().enumerate() {
                    let TraceEvent::SStore(store) = event else {
                        continue;
                    };
                    let is_lock_write = store.value_const.is_some_and(|v| v == 1 || v == 2)
                        && !store.value_calldata
                        && !store.value_sload;
                    if is_lock_write {
                        continue;
                    }
                    let mut protected = false;
                    let mut prior_inverted = false;
                    let mut prior_origin = false;
                    let mut later_auth = false;
                    for (j, other) in trace.iter().enumerate() {
                        let TraceEvent::Guard(guard) = other else {
                            continue;
                        };
                        let is_auth_pred = matches!(
                            guard.pred,
                            Pred::CallerEqAuthority { valid: true } | Pred::CallerRoleMapping
                        );
                        if j < idx {
                            let dominates = guard_dominates(guard, store.pc, &block_of_pc, &doms);
                            if dominates && is_auth_pred && guard.pred_true {
                                protected = true;
                            }
                            if dominates && is_auth_pred && !guard.pred_true {
                                prior_inverted = true;
                            }
                            if dominates && guard.pred == Pred::OriginAuth {
                                prior_origin = true;
                            }
                        } else if j > idx && (is_auth_pred || guard.pred == Pred::OriginAuth) {
                            later_auth = true;
                        }
                    }
                    if !protected {
                        let reason = if prior_origin {
                            "origin_auth_rejected"
                        } else if prior_inverted {
                            "inverted_auth_polarity"
                        } else if later_auth {
                            "auth_check_after_sstore"
                        } else {
                            "missing_auth_guard"
                        };
                        add_finding(
                            "UnauthenticatedRewardRateOrAllocPointInflation",
                            "Critical",
                            store.pc,
                            reason,
                        );
                        break;
                    }
                }
            }
        }

        if matches!(
            name.as_str(),
            "recoverERC20" | "sweepToken" | "rescueTokens"
        ) {
            for trace in &traces {
                for (idx, event) in trace.iter().enumerate() {
                    let TraceEvent::Call(call) = event else {
                        continue;
                    };
                    if !call.has_transfer_selector {
                        continue;
                    }
                    if !call.to_token_arg {
                        if call.to_calldata
                            && call.to_calldata_offset.is_some()
                            && call.to_calldata_offset != Some(4)
                        {
                            add_finding(
                                "RecoverErc20StakingTokenRugpull",
                                "High",
                                call.pc,
                                "wrong_token_arg_offset",
                            );
                            break;
                        }
                        continue;
                    }
                    let mut protected = false;
                    let mut inverted = false;
                    let mut later_token_guard = false;
                    for (j, other) in trace.iter().enumerate() {
                        let TraceEvent::Guard(guard) = other else {
                            continue;
                        };
                        if guard.pred != Pred::TokenEqStaking {
                            continue;
                        }
                        if j < idx && guard_dominates(guard, call.pc, &block_of_pc, &doms) {
                            if guard.pred_true {
                                inverted = true;
                            } else {
                                protected = true;
                            }
                        } else if j > idx {
                            later_token_guard = true;
                        }
                    }
                    if !protected {
                        let reason = if inverted {
                            "inverted_token_guard_polarity"
                        } else if later_token_guard {
                            "token_guard_after_transfer"
                        } else {
                            "missing_token_guard"
                        };
                        add_finding("RecoverErc20StakingTokenRugpull", "High", call.pc, reason);
                        break;
                    }
                }
            }
        }
    }

    functions.sort_by(|a, b| {
        a.selector
            .cmp(&b.selector)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
    });

    ContractReport {
        contract_label: label.to_string(),
        codehash,
        raw_len: raw.len(),
        exec_len: exec.len(),
        metadata_stripped: metadata.is_some(),
        functions,
        findings: findings.into_values().collect(),
    }
}

// ---------------------------------------------------------------------------
// Tiny EVM assembler and reusable yield-farm bytecode bodies.
// ---------------------------------------------------------------------------

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const XOR: u8 = 0x18;
const SHL: u8 = 0x1b;
const KECCAK256: u8 = 0x20;
const ORIGIN: u8 = 0x32;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const TIMESTAMP: u8 = 0x42;
const NUMBER: u8 = 0x43;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const TSTORE: u8 = 0x5d;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const RETURN: u8 = 0xf3;
const CALL: u8 = 0xf1;
const REVERT: u8 = 0xfd;

const SLOT_TOTAL_SUPPLY: u8 = 0x01;
const SLOT_REWARD_PER_TOKEN: u8 = 0x02;
const SLOT_LAST_UPDATE: u8 = 0x03;
const SLOT_REWARD_RATE: u8 = 0x04;
const SLOT_PERIOD_FINISH: u8 = 0x05;
const SLOT_STAKING_TOKEN: u8 = 0x09;
const SLOT_ADMIN: u8 = 0x0a;
const SLOT_ROLES_BASE: u8 = 0x0b;
const SLOT_TOTAL_ALLOC: u8 = 0x0c;
const SLOT_LAST_REWARD_BLOCK: u8 = 0x0d;
const SLOT_REWARD_PER_BLOCK: u8 = 0x0e;
const SLOT_ACC_REWARD_PER_SHARE: u8 = 0x0f;

const BASE_USER_REWARD_PAID: u8 = 0x06;
const BASE_BALANCES: u8 = 0x07;
const BASE_EARNED: u8 = 0x08;
const BASE_USER_AMOUNT: u8 = 0x20;
const BASE_USER_REWARD_DEBT: u8 = 0x21;

const SCALE_1E18: u128 = 1_000_000_000_000_000_000;
const SCALE_1E12: u128 = 1_000_000_000_000;

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, opcode: u8) {
        self.code.push(opcode);
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.op(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.push_slice(&[value]);
    }

    fn push2(&mut self, value: u16) {
        self.push_slice(&value.to_be_bytes());
    }

    fn push4(&mut self, value: u32) {
        self.push_slice(&value.to_be_bytes());
    }

    fn push20(&mut self) {
        self.push_slice(&[0x11; 20]);
    }

    fn push_u128(&mut self, value: u128) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let bytes = value.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        self.push_slice(&bytes[start..]);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(JUMPI);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self.labels.get(&name).expect("assembled label");
            let bytes = u16::try_from(target).expect("code fits u16").to_be_bytes();
            self.code[pos..pos + 2].copy_from_slice(&bytes);
        }
        self.code
    }
}

type BodyFn = fn(&mut Asm);
type FunctionSpec<'a> = (u32, &'a str, BodyFn);

fn build_contract(funcs: &[FunctionSpec<'_>]) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(CALLDATALOAD);
    asm.push1(0xe0);
    asm.op(0x1c);
    for (index, (selector, _, _)) in funcs.iter().enumerate() {
        asm.op(DUP1);
        asm.push4(*selector);
        asm.op(EQ);
        asm.push_label(&format!("fn_{index}"));
        asm.op(JUMPI);
    }
    asm.push1(0x00);
    asm.op(DUP1);
    asm.op(REVERT);
    for (index, (_, _, body)) in funcs.iter().enumerate() {
        asm.label(&format!("fn_{index}"));
        body(&mut asm);
        asm.op(STOP);
    }
    asm.finish()
}

fn single_contract(selector: u32, name: &str, body: BodyFn) -> Vec<u8> {
    build_contract(&[(selector, name, body)])
}

fn emit_mapping_key(asm: &mut Asm, base: u8) {
    // key on stack -> keccak256(key || base) mapping slot.
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(base);
    asm.push1(0x20);
    asm.op(MSTORE);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.op(KECCAK256);
}

fn emit_store_slot(asm: &mut Asm, slot: u8) {
    // value on stack -> SSTORE(slot, value)
    asm.push1(slot);
    asm.op(SSTORE);
}

fn emit_mapping_sstore_caller(asm: &mut Asm, base: u8) {
    // value on stack -> mapping[msg.sender] = value
    asm.op(CALLER);
    emit_mapping_key(asm, base);
    asm.op(SSTORE);
}

fn emit_sload_slot(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(SLOAD);
}

fn emit_mapping_sload_caller(asm: &mut Asm, base: u8) {
    asm.op(CALLER);
    emit_mapping_key(asm, base);
    asm.op(SLOAD);
}

fn emit_balance_increase(asm: &mut Asm, base: u8, amount_offset: u8) {
    asm.op(CALLER);
    emit_mapping_key(asm, base);
    asm.op(DUP1);
    asm.op(SLOAD);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(ADD);
    asm.op(SWAP1);
    asm.op(SSTORE);
}

fn emit_balance_decrease(asm: &mut Asm, base: u8, amount_offset: u8) {
    asm.op(CALLER);
    emit_mapping_key(asm, base);
    asm.op(DUP1);
    asm.op(SLOAD);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(SWAP1);
    asm.op(SUB);
    asm.op(SWAP1);
    asm.op(SSTORE);
}

fn emit_supply_increase(asm: &mut Asm, amount_offset: u8) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(ADD);
    emit_store_slot(asm, SLOT_TOTAL_SUPPLY);
}

fn emit_supply_decrease(asm: &mut Asm, amount_offset: u8) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(SWAP1);
    asm.op(SUB);
    emit_store_slot(asm, SLOT_TOTAL_SUPPLY);
}

fn emit_update_reward(asm: &mut Asm) {
    // rewardPerTokenStored += (block.timestamp - lastUpdateTime) * 1e18
    emit_sload_slot(asm, SLOT_LAST_UPDATE);
    asm.op(TIMESTAMP);
    asm.op(SUB);
    asm.push_u128(SCALE_1E18);
    asm.op(MUL);
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.op(ADD);
    emit_store_slot(asm, SLOT_REWARD_PER_TOKEN);

    // lastUpdateTime = block.timestamp
    asm.op(TIMESTAMP);
    emit_store_slot(asm, SLOT_LAST_UPDATE);

    // earned[msg.sender] = (rewardPerTokenStored - userRewardPerTokenPaid) * balance / 1e18
    emit_mapping_sload_caller(asm, BASE_USER_REWARD_PAID);
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.op(SUB);
    emit_mapping_sload_caller(asm, BASE_BALANCES);
    asm.op(MUL);
    asm.push_u128(SCALE_1E18);
    asm.op(SWAP1);
    asm.op(DIV);
    emit_mapping_sstore_caller(asm, BASE_EARNED);

    // userRewardPerTokenPaid[msg.sender] = rewardPerTokenStored
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    emit_mapping_sstore_caller(asm, BASE_USER_REWARD_PAID);
}

fn emit_masterchef_accrual(asm: &mut Asm) {
    // accRewardPerShare += (block.number - lastRewardBlock) * rewardPerBlock * 1e12 / totalSupply
    emit_sload_slot(asm, SLOT_LAST_REWARD_BLOCK);
    asm.op(NUMBER);
    asm.op(SUB);
    emit_sload_slot(asm, SLOT_REWARD_PER_BLOCK);
    asm.op(MUL);
    asm.push_u128(SCALE_1E12);
    asm.op(MUL);
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(SWAP1);
    asm.op(DIV);
    emit_sload_slot(asm, SLOT_ACC_REWARD_PER_SHARE);
    asm.op(ADD);
    emit_store_slot(asm, SLOT_ACC_REWARD_PER_SHARE);

    // lastRewardBlock = block.number
    asm.op(NUMBER);
    emit_store_slot(asm, SLOT_LAST_REWARD_BLOCK);
}

fn emit_masterchef_user_debt(asm: &mut Asm) {
    // user.rewardDebt[msg.sender] = user.amount * accRewardPerShare / 1e12
    emit_mapping_sload_caller(asm, BASE_USER_AMOUNT);
    emit_sload_slot(asm, SLOT_ACC_REWARD_PER_SHARE);
    asm.op(MUL);
    asm.push_u128(SCALE_1E12);
    asm.op(SWAP1);
    asm.op(DIV);
    emit_mapping_sstore_caller(asm, BASE_USER_REWARD_DEBT);
}

fn emit_masterchef_accrual_and_debt(asm: &mut Asm) {
    emit_masterchef_accrual(asm);
    emit_masterchef_user_debt(asm);
}

fn emit_reward_stored_return(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn emit_reward_per_token_compute(asm: &mut Asm, scale: u128) {
    emit_sload_slot(asm, SLOT_LAST_UPDATE);
    asm.op(TIMESTAMP);
    asm.op(SUB);
    emit_sload_slot(asm, SLOT_REWARD_RATE);
    asm.op(MUL);
    if scale > 0 {
        asm.push_u128(scale);
        asm.op(MUL);
    }
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(SWAP1);
    asm.op(DIV);
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.op(ADD);
}

fn emit_recover_transfer_call(asm: &mut Asm) {
    asm.push4(0xa905_9cbb);
    asm.push1(0xe0);
    asm.op(SHL);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x00); // out size
    asm.push1(0x00); // out offset
    asm.push1(0x44); // in size (selector + address + uint256)
    asm.push1(0x00); // in offset
    asm.push1(0x00); // value
    asm.push1(0x04);
    asm.op(CALLDATALOAD); // caller-supplied token address
    asm.push2(0xffff); // gas
    asm.op(CALL);
}

fn emit_recover_transfer_call_to_offset(asm: &mut Asm, to_offset: u8) {
    asm.push4(0xa905_9cbb);
    asm.push1(0xe0);
    asm.op(SHL);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(0x44);
    asm.push1(0x00);
    asm.push1(0x00);
    asm.push1(to_offset);
    asm.op(CALLDATALOAD);
    asm.push2(0xffff);
    asm.op(CALL);
}

fn emit_mapping_key_vyper(asm: &mut Asm, base: u8) {
    // key on stack -> keccak256(base || key) Vyper mapping slot order.
    asm.push1(0x20);
    asm.op(MSTORE);
    asm.push1(base);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.op(KECCAK256);
}

fn emit_mapping_key_nested(asm: &mut Asm, inner_base: u8, outer_base: u8) {
    // key on stack -> keccak256(keccak256(key || inner_base) || outer_base).
    emit_mapping_key(asm, inner_base);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(outer_base);
    asm.push1(0x20);
    asm.op(MSTORE);
    asm.push1(0x40);
    asm.push1(0x00);
    asm.op(KECCAK256);
}

fn emit_balance_increase_vyper(asm: &mut Asm, base: u8, amount_offset: u8) {
    asm.op(CALLER);
    emit_mapping_key_vyper(asm, base);
    asm.op(DUP1);
    asm.op(SLOAD);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(ADD);
    asm.op(SWAP1);
    asm.op(SSTORE);
}

fn emit_balance_decrease_vyper(asm: &mut Asm, base: u8, amount_offset: u8) {
    asm.op(CALLER);
    emit_mapping_key_vyper(asm, base);
    asm.op(DUP1);
    asm.op(SLOAD);
    asm.push1(amount_offset);
    asm.op(CALLDATALOAD);
    asm.op(SWAP1);
    asm.op(SUB);
    asm.op(SWAP1);
    asm.op(SSTORE);
}

fn emit_masterchef_user_debt_vyper(asm: &mut Asm) {
    asm.op(CALLER);
    emit_mapping_key_vyper(asm, BASE_USER_AMOUNT);
    asm.op(SLOAD);
    emit_sload_slot(asm, SLOT_ACC_REWARD_PER_SHARE);
    asm.op(MUL);
    asm.push_u128(SCALE_1E12);
    asm.op(SWAP1);
    asm.op(DIV);
    asm.op(CALLER);
    emit_mapping_key_vyper(asm, BASE_USER_REWARD_DEBT);
    asm.op(SSTORE);
}

fn emit_store_tstore_slot(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(TSTORE);
}

fn emit_token_not_staking_xor_require(asm: &mut Asm, fail_label: &str) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(XOR);
    asm.op(ISZERO);
    asm.jumpi(fail_label);
}

fn emit_token_not_staking_sub_immutable_require(asm: &mut Asm, fail_label: &str) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    asm.push_slice(&[0x33; 15]);
    asm.op(SUB);
    asm.op(ISZERO);
    asm.jumpi(fail_label);
}

fn emit_notify_stores(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_REWARD_RATE);
    asm.op(TIMESTAMP);
    asm.push_u128(604_800);
    asm.op(ADD);
    emit_store_slot(asm, SLOT_PERIOD_FINISH);
}

fn emit_push20_auth_require(asm: &mut Asm, fail_label: &str) {
    asm.op(CALLER);
    asm.push20();
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi(fail_label);
}

fn emit_token_not_staking_require(asm: &mut Asm, fail_label: &str) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.op(ISZERO);
    asm.jumpi(fail_label);
}

// --- Detector 1 bodies -----------------------------------------------------

fn body_stake_missing_accrual(asm: &mut Asm) {
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
}

fn body_withdraw_missing_accrual(asm: &mut Asm) {
    emit_balance_decrease(asm, BASE_BALANCES, 0x04);
    emit_supply_decrease(asm, 0x04);
}

fn body_deposit_missing_accrual(asm: &mut Asm) {
    emit_balance_increase(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_increase(asm, 0x24);
}

fn body_exit_missing_accrual(asm: &mut Asm) {
    emit_balance_decrease(asm, BASE_BALANCES, 0x04);
    emit_supply_decrease(asm, 0x04);
}

fn body_balance_then_accrual(asm: &mut Asm) {
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_update_reward(asm);
}

fn body_stake_clean(asm: &mut Asm) {
    emit_update_reward(asm);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
}

fn body_withdraw_clean(asm: &mut Asm) {
    emit_update_reward(asm);
    emit_balance_decrease(asm, BASE_BALANCES, 0x04);
    emit_supply_decrease(asm, 0x04);
}

fn body_exit_clean(asm: &mut Asm) {
    body_withdraw_clean(asm);
}

fn body_get_reward_clean(asm: &mut Asm) {
    emit_update_reward(asm);
}

fn body_deposit_masterchef_clean(asm: &mut Asm) {
    emit_masterchef_accrual_and_debt(asm);
    emit_balance_increase(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_increase(asm, 0x24);
}

fn body_withdraw_masterchef_clean(asm: &mut Asm) {
    emit_masterchef_accrual_and_debt(asm);
    emit_balance_decrease(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_decrease(asm, 0x24);
}

// --- Detector 2 bodies -----------------------------------------------------

fn body_reward_per_token_clean(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("rpt_zero_clean");
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
    asm.label("rpt_zero_clean");
    emit_reward_stored_return(asm);
}

fn body_reward_per_token_no_guard(asm: &mut Asm) {
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn body_reward_per_token_small_scale(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("rpt_zero_scale");
    emit_reward_per_token_compute(asm, 1_000_000);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
    asm.label("rpt_zero_scale");
    emit_reward_stored_return(asm);
}

fn body_updatepool_clean(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("up_zero_clean");
    emit_masterchef_accrual(asm);
    asm.op(STOP);
    asm.label("up_zero_clean");
    asm.op(NUMBER);
    emit_store_slot(asm, SLOT_LAST_REWARD_BLOCK);
    asm.op(STOP);
}

fn body_updatepool_no_guard(asm: &mut Asm) {
    emit_masterchef_accrual(asm);
}

fn body_updatepool_skip_checkpoint(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("up_zero_skip");
    emit_masterchef_accrual(asm);
    asm.op(STOP);
    asm.label("up_zero_skip");
    asm.op(STOP);
}

// --- Detector 3 bodies -----------------------------------------------------

fn body_notify_clean(asm: &mut Asm) {
    emit_push20_auth_require(asm, "notify_fail_push20");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_fail_push20");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_missing(asm: &mut Asm) {
    emit_notify_stores(asm);
}

fn body_notify_inverted(asm: &mut Asm) {
    asm.op(CALLER);
    asm.push20();
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_inv_body");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
    asm.label("notify_inv_body");
    emit_notify_stores(asm);
    asm.op(STOP);
}

fn body_notify_origin(asm: &mut Asm) {
    asm.op(ORIGIN);
    asm.push20();
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_origin_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_origin_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_post_sstore(asm: &mut Asm) {
    emit_notify_stores(asm);
    emit_push20_auth_require(asm, "notify_post_fail");
    asm.op(STOP);
    asm.label("notify_post_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_owner_storage(asm: &mut Asm) {
    asm.op(CALLER);
    emit_sload_slot(asm, SLOT_ADMIN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_slot_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_slot_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_role_mapping(asm: &mut Asm) {
    asm.op(CALLER);
    emit_mapping_key(asm, SLOT_ROLES_BASE);
    asm.op(SLOAD);
    asm.op(ISZERO);
    asm.jumpi("notify_role_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_role_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_role_mapping_jump(asm: &mut Asm) {
    asm.op(CALLER);
    emit_mapping_key(asm, SLOT_ROLES_BASE);
    asm.op(SLOAD);
    asm.jumpi("notify_role_body");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
    asm.label("notify_role_body");
    emit_notify_stores(asm);
    asm.op(STOP);
}

fn body_notify_push15_clean(asm: &mut Asm) {
    asm.op(CALLER);
    asm.push_slice(&[0x22; 15]);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_push15_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_push15_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_push14_rejected(asm: &mut Asm) {
    asm.op(CALLER);
    asm.push_slice(&[0x22; 14]);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_push14_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_push14_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_set_unauth(asm: &mut Asm) {
    asm.push1(0x24);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_TOTAL_ALLOC);
}

fn body_add_unauth(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_TOTAL_ALLOC);
}

fn body_setreward_unauth(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_REWARD_RATE);
}

fn body_set_clean_owner(asm: &mut Asm) {
    emit_push20_auth_require(asm, "set_clean_fail");
    asm.push1(0x24);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_TOTAL_ALLOC);
    asm.op(STOP);
    asm.label("set_clean_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

// --- Detector 4 bodies -----------------------------------------------------

fn body_recover_missing(asm: &mut Asm) {
    emit_recover_transfer_call(asm);
}

fn body_recover_clean(asm: &mut Asm) {
    emit_token_not_staking_require(asm, "recover_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_inverted(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("recover_inv_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_inv_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_guard_after(asm: &mut Asm) {
    emit_recover_transfer_call(asm);
    emit_token_not_staking_require(asm, "recover_after_fail");
    asm.op(STOP);
    asm.label("recover_after_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_sweep_clean_jumpstyle(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("sweep_body");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
    asm.label("sweep_body");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
}

fn body_rescue_clean(asm: &mut Asm) {
    emit_token_not_staking_require(asm, "rescue_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("rescue_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

// --- Additional red-team regression bodies --------------------------------

fn body_withdraw_balance_then_masterchef_accrual(asm: &mut Asm) {
    emit_balance_decrease(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_decrease(asm, 0x24);
    emit_masterchef_accrual_and_debt(asm);
}

fn body_partial_checkpoint_then_balance_then_accrual(asm: &mut Asm) {
    asm.op(TIMESTAMP);
    emit_store_slot(asm, SLOT_LAST_UPDATE);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    asm.op(TIMESTAMP);
    emit_store_slot(asm, SLOT_REWARD_PER_TOKEN);
}

fn body_stake_tstore_only_accrual(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_LAST_UPDATE);
    asm.op(TIMESTAMP);
    asm.op(SUB);
    asm.push_u128(SCALE_1E18);
    asm.op(MUL);
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.op(ADD);
    emit_store_tstore_slot(asm, SLOT_REWARD_PER_TOKEN);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
}

fn body_get_reward_tstore_only(asm: &mut Asm) {
    asm.op(TIMESTAMP);
    emit_store_tstore_slot(asm, SLOT_LAST_UPDATE);
}

fn body_deposit_masterchef_vyper_clean(asm: &mut Asm) {
    emit_masterchef_accrual(asm);
    emit_balance_increase_vyper(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_increase(asm, 0x24);
    emit_masterchef_user_debt_vyper(asm);
}

fn body_withdraw_masterchef_vyper_clean(asm: &mut Asm) {
    emit_masterchef_accrual(asm);
    emit_balance_decrease_vyper(asm, BASE_USER_AMOUNT, 0x24);
    emit_supply_decrease(asm, 0x24);
    emit_masterchef_user_debt_vyper(asm);
}

fn body_stake_clean_with_zero_checkpoint(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("stake_zero_ckpt");
    emit_update_reward(asm);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
    asm.op(STOP);
    asm.label("stake_zero_ckpt");
    asm.op(TIMESTAMP);
    emit_store_slot(asm, SLOT_LAST_UPDATE);
    asm.op(STOP);
}

fn body_reward_per_token_inverted_zero_guard(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("rpt_inv_div");
    emit_reward_stored_return(asm);
    asm.label("rpt_inv_div");
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn body_reward_per_token_wrong_slot_guard(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_LAST_UPDATE);
    asm.op(ISZERO);
    asm.jumpi("rpt_wrong_slot_skip");
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
    asm.label("rpt_wrong_slot_skip");
    emit_reward_stored_return(asm);
}

fn body_stake_skip_checkpoint_zero_supply(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("stake_zero_skip");
    emit_update_reward(asm);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
    asm.op(STOP);
    asm.label("stake_zero_skip");
    asm.op(STOP);
}

fn body_stake_unguarded_masterchef_accrual(asm: &mut Asm) {
    emit_masterchef_accrual_and_debt(asm);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
}

fn body_updatepool_zero_writes_unrelated_timestamp(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("up_zero_wrong_slot");
    emit_masterchef_accrual(asm);
    asm.op(STOP);
    asm.label("up_zero_wrong_slot");
    asm.op(TIMESTAMP);
    emit_store_slot(asm, SLOT_TOTAL_ALLOC);
    asm.op(STOP);
}

fn body_reward_per_token_direct_nonzero_jump(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.jumpi("rpt_direct_nonzero");
    emit_reward_stored_return(asm);
    asm.label("rpt_direct_nonzero");
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn body_stake_skip_checkpoint_direct_jump(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.jumpi("stake_direct_body");
    asm.op(STOP);
    asm.label("stake_direct_body");
    emit_update_reward(asm);
    emit_balance_increase(asm, BASE_BALANCES, 0x04);
    emit_supply_increase(asm, 0x04);
    asm.op(STOP);
}

fn body_earned_guarded_div_view(asm: &mut Asm) {
    emit_sload_slot(asm, SLOT_TOTAL_SUPPLY);
    asm.op(ISZERO);
    asm.jumpi("earned_zero");
    emit_reward_per_token_compute(asm, SCALE_1E18);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
    asm.label("earned_zero");
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn body_notify_push20_leading_zero(asm: &mut Asm) {
    asm.op(CALLER);
    asm.push_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22,
    ]);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_push20_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_push20_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_rewards_distribution_storage(asm: &mut Asm) {
    asm.op(CALLER);
    emit_sload_slot(asm, SLOT_ADMIN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("notify_rewards_dist_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_rewards_dist_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_role_mapping_vyper(asm: &mut Asm) {
    asm.op(CALLER);
    emit_mapping_key_vyper(asm, SLOT_ROLES_BASE);
    asm.op(SLOAD);
    asm.op(ISZERO);
    asm.jumpi("notify_vyper_role_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_vyper_role_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_notify_role_mapping_nested(asm: &mut Asm) {
    asm.op(CALLER);
    emit_mapping_key_nested(asm, SLOT_ROLES_BASE, SLOT_ADMIN);
    asm.op(SLOAD);
    asm.op(ISZERO);
    asm.jumpi("notify_nested_role_fail");
    emit_notify_stores(asm);
    asm.op(STOP);
    asm.label("notify_nested_role_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_setreward_origin(asm: &mut Asm) {
    asm.op(ORIGIN);
    asm.push20();
    asm.op(EQ);
    asm.op(ISZERO);
    asm.jumpi("setreward_origin_fail");
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_REWARD_RATE);
    asm.op(STOP);
    asm.label("setreward_origin_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_add_post_sstore(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_store_slot(asm, SLOT_TOTAL_ALLOC);
    emit_push20_auth_require(asm, "add_post_fail");
    asm.op(STOP);
    asm.label("add_post_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_xor_guard_clean(asm: &mut Asm) {
    emit_token_not_staking_xor_require(asm, "recover_xor_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_xor_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_sub_immutable_clean(asm: &mut Asm) {
    emit_token_not_staking_sub_immutable_require(asm, "recover_sub_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_sub_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_eq_push20_immutable_clean(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    asm.push_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x33, 0x33, 0x33, 0x33, 0x33,
    ]);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.op(ISZERO);
    asm.jumpi("recover_push20_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_push20_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_wrong_guard_arg_offset(asm: &mut Asm) {
    asm.push1(0x24);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(EQ);
    asm.op(ISZERO);
    asm.op(ISZERO);
    asm.jumpi("recover_wrong_guard_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_wrong_guard_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_wrong_call_arg_offset(asm: &mut Asm) {
    emit_token_not_staking_require(asm, "recover_wrong_call_fail");
    emit_recover_transfer_call_to_offset(asm, 0x24);
    asm.op(STOP);
    asm.label("recover_wrong_call_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

fn body_recover_inverted_xor_guard(asm: &mut Asm) {
    asm.push1(0x04);
    asm.op(CALLDATALOAD);
    emit_sload_slot(asm, SLOT_STAKING_TOKEN);
    asm.op(XOR);
    asm.jumpi("recover_xor_inv_fail");
    emit_recover_transfer_call(asm);
    asm.op(STOP);
    asm.label("recover_xor_inv_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
}

// --- Test helpers ----------------------------------------------------------

fn analyze(bytecode: &[u8]) -> ContractReport {
    analyze_contract(bytecode, "contract")
}

fn assert_clean(report: &ContractReport) {
    assert!(
        report.findings.is_empty(),
        "expected no findings, got {:#?}",
        report.findings
    );
}

fn assert_finding(report: &ContractReport, detector: &str, reason: &str) {
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == detector && f.reason == reason),
        "missing {detector}/{reason}; findings={:#?}",
        report.findings
    );
}

fn report_json(report: &ContractReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize report")
}

fn body_earned_view(asm: &mut Asm) {
    emit_mapping_sload_caller(asm, BASE_USER_REWARD_PAID);
    emit_sload_slot(asm, SLOT_REWARD_PER_TOKEN);
    asm.op(SUB);
    emit_mapping_sload_caller(asm, BASE_BALANCES);
    asm.op(MUL);
    asm.push_u128(SCALE_1E18);
    asm.op(SWAP1);
    asm.op(DIV);
    asm.push1(0x00);
    asm.op(MSTORE);
    asm.push1(0x20);
    asm.push1(0x00);
    asm.op(RETURN);
}

fn body_pop_stop(asm: &mut Asm) {
    asm.push1(0x01);
    asm.op(POP);
    asm.op(STOP);
}

// ---------------------------------------------------------------------------
// Selector / Keccak tests.
// ---------------------------------------------------------------------------

#[test]
fn keccak256_known_empty_vector() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn selector_stake_uint256() {
    assert_eq!(hex::encode(selector_of("stake(uint256)")), "a694fc3a");
}

#[test]
fn selector_withdraw_uint256() {
    assert_eq!(hex::encode(selector_of("withdraw(uint256)")), "2e1a7d4d");
}

#[test]
fn selector_get_reward() {
    assert_eq!(hex::encode(selector_of("getReward()")), "3d18b912");
}

#[test]
fn selector_exit() {
    assert_eq!(hex::encode(selector_of("exit()")), "e9fad8ee");
}

#[test]
fn selector_reward_per_token() {
    assert_eq!(hex::encode(selector_of("rewardPerToken()")), "cd3daf9d");
}

#[test]
fn selector_earned_address() {
    assert_eq!(hex::encode(selector_of("earned(address)")), "008cc262");
}

#[test]
fn selector_notify_reward_amount() {
    assert_eq!(
        hex::encode(selector_of("notifyRewardAmount(uint256)")),
        "3c6b16ab"
    );
}

#[test]
fn selector_recover_erc20() {
    assert_eq!(
        hex::encode(selector_of("recoverERC20(address,uint256)")),
        "8980f11f"
    );
}

#[test]
fn selector_update_pool() {
    assert_eq!(hex::encode(selector_of("updatePool(uint256)")), "51eb05a6");
}

#[test]
fn selector_deposit() {
    assert_eq!(
        hex::encode(selector_of("deposit(uint256,uint256)")),
        "e2bbb158"
    );
}

#[test]
fn selector_transfer() {
    assert_eq!(
        hex::encode(selector_of("transfer(address,uint256)")),
        "a9059cbb"
    );
}

#[test]
fn selector_transfer_from() {
    assert_eq!(
        hex::encode(selector_of("transferFrom(address,address,uint256)")),
        "23b872dd"
    );
}

#[test]
fn all_required_selectors_unique_and_dispatched() {
    let required = [
        "stake(uint256)",
        "withdraw(uint256)",
        "getReward()",
        "exit()",
        "rewardPerToken()",
        "earned(address)",
        "notifyRewardAmount(uint256)",
        "recoverERC20(address,uint256)",
        "updatePool(uint256)",
        "deposit(uint256,uint256)",
        "transfer(address,uint256)",
        "transferFrom(address,address,uint256)",
    ];
    let mut seen = BTreeSet::new();
    for signature in required {
        assert!(
            seen.insert(selector_u32(signature)),
            "duplicate {signature}"
        );
    }
    let code = single_contract(selector_u32("stake(uint256)"), "stake", body_pop_stop);
    let report = analyze(&code);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].name, "stake");
}

// ---------------------------------------------------------------------------
// Detector 1: MissingRewardAccrualBeforeBalanceMutation.
// ---------------------------------------------------------------------------

#[test]
fn detects_missing_accrual_on_stake() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_missing_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_missing_accrual_on_withdraw() {
    let code = single_contract(
        selector_u32("withdraw(uint256)"),
        "withdraw",
        body_withdraw_missing_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_missing_accrual_on_deposit() {
    let code = single_contract(
        selector_u32("deposit(uint256,uint256)"),
        "deposit",
        body_deposit_missing_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_missing_accrual_on_exit() {
    let code = single_contract(selector_u32("exit()"), "exit", body_exit_missing_accrual);
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_reward_update_after_balance_mutation() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_balance_then_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_withdraw_skips_accrual_when_stake_updates() {
    let code = build_contract(&[
        (selector_u32("stake(uint256)"), "stake", body_stake_clean),
        (
            selector_u32("withdraw(uint256)"),
            "withdraw",
            body_withdraw_missing_accrual,
        ),
    ]);
    let report = analyze(&code);
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector == "MissingRewardAccrualBeforeBalanceMutation")
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function, "withdraw");
}

#[test]
fn clean_stake_with_prior_reward_accrual() {
    let code = single_contract(selector_u32("stake(uint256)"), "stake", body_stake_clean);
    assert_clean(&analyze(&code));
}

#[test]
fn clean_withdraw_with_prior_reward_accrual() {
    let code = single_contract(
        selector_u32("withdraw(uint256)"),
        "withdraw",
        body_withdraw_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_masterchef_deposit() {
    let code = single_contract(
        selector_u32("deposit(uint256,uint256)"),
        "deposit",
        body_deposit_masterchef_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_masterchef_withdraw() {
    let code = single_contract(
        selector_u32("withdraw(uint256)"),
        "withdraw",
        body_withdraw_masterchef_clean,
    );
    assert_clean(&analyze(&code));
}

// ---------------------------------------------------------------------------
// Detector 2: ZeroSupplyDivOrFirstStakerRewardTheft.
// ---------------------------------------------------------------------------

#[test]
fn detects_div_without_zero_supply_guard() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_no_guard,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "div_without_zero_supply_guard",
    );
}

#[test]
fn detects_missing_scale_up_before_div() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_small_scale,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "div_missing_scale_ge_1e12",
    );
}

#[test]
fn clean_reward_per_token_view() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_masterchef_update_pool() {
    let code = single_contract(
        selector_u32("updatePool(uint256)"),
        "updatePool",
        body_updatepool_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn detects_updatepool_div_without_zero_guard() {
    let code = single_contract(
        selector_u32("updatePool(uint256)"),
        "updatePool",
        body_updatepool_no_guard,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "div_without_zero_supply_guard",
    );
}

#[test]
fn detects_updatepool_skips_checkpoint_on_zero_supply() {
    let code = single_contract(
        selector_u32("updatePool(uint256)"),
        "updatePool",
        body_updatepool_skip_checkpoint,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "zero_supply_checkpoint_skipped",
    );
}

#[test]
fn read_only_view_getters_are_clean() {
    let code = build_contract(&[
        (
            selector_u32("rewardPerToken()"),
            "rewardPerToken",
            body_reward_per_token_clean,
        ),
        (selector_u32("earned(address)"), "earned", body_earned_view),
    ]);
    assert_clean(&analyze(&code));
}

// ---------------------------------------------------------------------------
// Detector 3: UnauthenticatedRewardRateOrAllocPointInflation.
// ---------------------------------------------------------------------------

#[test]
fn detects_unauthenticated_notify_reward_amount() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_missing,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "missing_auth_guard",
    );
}

#[test]
fn detects_inverted_polarity_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_inverted,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "inverted_auth_polarity",
    );
}

#[test]
fn detects_origin_phishing_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_origin,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "origin_auth_rejected",
    );
}

#[test]
fn detects_post_sstore_guard_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_post_sstore,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "auth_check_after_sstore",
    );
}

#[test]
fn clean_only_owner_push20_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_owner_storage_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_owner_storage,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_role_mapping_require_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_role_mapping,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_role_mapping_jump_style_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_role_mapping_jump,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_push15_authority_constant_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_push15_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn rejects_push14_non_address_authority_constant() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_push14_rejected,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "missing_auth_guard",
    );
}

#[test]
fn detects_unauthenticated_set_alloc_point() {
    let code = single_contract(
        selector_u32("set(uint256,uint256,bool)"),
        "set",
        body_set_unauth,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "missing_auth_guard",
    );
}

#[test]
fn detects_unauthenticated_add_pool() {
    let code = single_contract(
        selector_u32("add(uint256,address,bool)"),
        "add",
        body_add_unauth,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "missing_auth_guard",
    );
}

#[test]
fn detects_unauthenticated_set_reward_rate() {
    let code = single_contract(
        selector_u32("setRewardRate(uint256)"),
        "setRewardRate",
        body_setreward_unauth,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "missing_auth_guard",
    );
}

#[test]
fn clean_owner_set_alloc_point() {
    let code = single_contract(
        selector_u32("set(uint256,uint256,bool)"),
        "set",
        body_set_clean_owner,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn detects_unauthenticated_set_reward_rate_inside_contract() {
    let code = build_contract(&[
        (
            selector_u32("notifyRewardAmount(uint256)"),
            "notifyRewardAmount",
            body_notify_clean,
        ),
        (
            selector_u32("setRewardRate(uint256)"),
            "setRewardRate",
            body_setreward_unauth,
        ),
    ]);
    let report = analyze(&code);
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector == "UnauthenticatedRewardRateOrAllocPointInflation")
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function, "setRewardRate");
}

// ---------------------------------------------------------------------------
// Detector 4: RecoverErc20StakingTokenRugpull.
// ---------------------------------------------------------------------------

#[test]
fn detects_recover_without_token_guard() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_missing,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "missing_token_guard",
    );
}

#[test]
fn detects_recover_inverted_guard_polarity() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_inverted,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "inverted_token_guard_polarity",
    );
}

#[test]
fn detects_recover_guard_after_transfer() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_guard_after,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "token_guard_after_transfer",
    );
}

#[test]
fn clean_recover_erc20_token_not_staking_guard() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_sweep_token_jump_style_guard() {
    let code = single_contract(
        selector_u32("sweepToken(address,uint256)"),
        "sweepToken",
        body_sweep_clean_jumpstyle,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_rescue_tokens_guard() {
    let code = single_contract(
        selector_u32("rescueTokens(address,uint256)"),
        "rescueTokens",
        body_rescue_clean,
    );
    assert_clean(&analyze(&code));
}

// ---------------------------------------------------------------------------
// Anti-spoofing, determinism, JSON, latency, and full clean controls.
// ---------------------------------------------------------------------------

fn cbor_tail(payload: &[u8]) -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64, b'i', b'p', b'f', b's'];
    if payload.len() <= 23 {
        cbor.push(0x40 + payload.len() as u8);
    } else {
        assert!(payload.len() <= 255);
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
    }
    cbor.extend_from_slice(payload);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x14]);
    let len = u16::try_from(cbor.len()).expect("small cbor");
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn vulnerable_notify_bytes() -> Vec<u8> {
    single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_missing,
    )
}

#[test]
fn cbor_metadata_selector_spoof_is_ignored() {
    let mut clean = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_clean,
    );
    let spoof = vulnerable_notify_bytes();
    let tail = cbor_tail(&spoof);
    // Make the main bytecode fall through if the tail were not stripped.
    clean.push(DUP1);
    clean.extend_from_slice(&tail);
    let report = analyze(&clean);
    assert!(report.metadata_stripped);
    assert_clean(&report);
    assert!(
        !report
            .functions
            .iter()
            .any(|f| f.name == "notifyRewardAmount")
    );
}

#[test]
fn dead_block_selector_spoof_is_ignored() {
    let mut code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_clean,
    );
    code.push(STOP);
    code.extend_from_slice(&vulnerable_notify_bytes());
    let report = analyze(&code);
    assert_clean(&report);
    assert!(
        !report
            .functions
            .iter()
            .any(|f| f.name == "notifyRewardAmount")
    );
}

#[test]
fn unreachable_balanced_sel_spoof_is_ignored() {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(CALLDATALOAD);
    asm.push1(0xe0);
    asm.op(0x1c);
    asm.op(DUP1);
    asm.push4(selector_u32("recoverERC20(address,uint256)"));
    asm.op(EQ);
    asm.push_label("real_fn");
    asm.op(JUMPI);
    asm.push1(0x00);
    asm.op(DUP1);
    asm.op(REVERT);
    asm.label("real_fn");
    emit_token_not_staking_require(&mut asm, "real_fail");
    emit_recover_transfer_call(&mut asm);
    asm.op(STOP);
    asm.label("real_fail");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(REVERT);
    // Dead code after an explicit STOP is never CFG-reachable from entry.
    let dead = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_missing,
    );
    asm.op(STOP);
    asm.code.extend_from_slice(&dead);
    let code = asm.finish();
    let report = analyze(&code);
    assert_clean(&report);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].name, "recoverERC20");
}

#[test]
fn deterministic_report_repeat() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_missing,
    );
    let first = analyze(&code);
    let second = analyze(&code);
    assert_eq!(first.findings, second.findings);
    assert_eq!(first.functions, second.functions);
    assert_eq!(first.codehash, second.codehash);
    assert_eq!(report_json(&first), report_json(&second));
}

#[test]
fn json_report_escapes_control_characters() {
    let code = single_contract(selector_u32("stake(uint256)"), "stake", body_pop_stop);
    let label = "quote\" slash\\ line\nbreak\ttab";
    let report = analyze_contract(&code, label);
    let json = report_json(&report);
    assert!(json.contains("quote\\\" slash\\\\ line\\nbreak\\ttab"));
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(value["contract_label"].as_str(), Some(label));
    assert!(value["findings"].is_array());
}

fn adversarial_24k_dup_add_code() -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push1(0x00);
    asm.op(CALLDATALOAD);
    asm.push1(0xe0);
    asm.op(0x1c);
    asm.op(DUP1);
    asm.push4(selector_u32("stake(uint256)"));
    asm.op(EQ);
    asm.push_label("adversarial");
    asm.op(JUMPI);
    asm.push1(0x00);
    asm.op(DUP1);
    asm.op(REVERT);
    asm.label("adversarial");
    asm.push1(0x01);
    // 24 KiB of repeated DUP1/ADD (exceeds the 25-step expression-tree killer).
    while asm.code.len() < 24 * 1024 {
        asm.op(DUP1);
        asm.op(ADD);
    }
    asm.op(POP);
    asm.op(STOP);
    asm.finish()
}

#[test]
fn adversarial_24k_dup_add_latency_under_one_second() {
    let code = adversarial_24k_dup_add_code();
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].name, "stake");
    // No DDOS via unbounded symbolic trees or findings on arithmetic-only body.
    assert_clean(&report);
}

#[test]
fn clean_full_synthetix_staking_rewards_zero_fp() {
    let code = build_contract(&[
        (selector_u32("stake(uint256)"), "stake", body_stake_clean),
        (
            selector_u32("withdraw(uint256)"),
            "withdraw",
            body_withdraw_clean,
        ),
        (
            selector_u32("getReward()"),
            "getReward",
            body_get_reward_clean,
        ),
        (selector_u32("exit()"), "exit", body_exit_clean),
        (
            selector_u32("rewardPerToken()"),
            "rewardPerToken",
            body_reward_per_token_clean,
        ),
        (selector_u32("earned(address)"), "earned", body_earned_view),
        (
            selector_u32("notifyRewardAmount(uint256)"),
            "notifyRewardAmount",
            body_notify_clean,
        ),
        (
            selector_u32("recoverERC20(address,uint256)"),
            "recoverERC20",
            body_recover_clean,
        ),
    ]);
    let report = analyze(&code);
    assert_eq!(report.functions.len(), 8);
    assert_clean(&report);
}

#[test]
fn clean_full_masterchef_zero_fp() {
    let code = build_contract(&[
        (
            selector_u32("deposit(uint256,uint256)"),
            "deposit",
            body_deposit_masterchef_clean,
        ),
        (
            selector_u32("withdraw(uint256)"),
            "withdraw",
            body_withdraw_masterchef_clean,
        ),
        (
            selector_u32("updatePool(uint256)"),
            "updatePool",
            body_updatepool_clean,
        ),
        (
            selector_u32("recoverERC20(address,uint256)"),
            "recoverERC20",
            body_recover_clean,
        ),
        (
            selector_u32("set(uint256,uint256,bool)"),
            "set",
            body_set_clean_owner,
        ),
    ]);
    let report = analyze(&code);
    assert_eq!(report.functions.len(), 5);
    assert_clean(&report);
}

#[test]
fn all_unknown_selector_without_pattern_is_not_reported() {
    let selector = selector_u32("totallyUnknown(uint256)");
    let code = single_contract(selector, "totallyUnknown", body_pop_stop);
    let report = analyze(&code);
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].name.starts_with("unknown_"));
    assert_clean(&report);
}

#[test]
fn empty_bytecode_is_clean_and_deterministic() {
    let report = analyze(&[]);
    assert!(report.functions.is_empty());
    assert_clean(&report);
}

// ---------------------------------------------------------------------------
// Red-team regression suite (adversarial ordering, polarity, slots, offsets).
// ---------------------------------------------------------------------------

#[test]
fn detects_masterchef_post_mutation_accrual_on_withdraw() {
    let code = single_contract(
        selector_u32("withdraw(uint256)"),
        "withdraw",
        body_withdraw_balance_then_masterchef_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_partial_checkpoint_before_balance_with_accrual_after() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_partial_checkpoint_then_balance_then_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "balance_mutated_before_reward_accrual",
    );
}

#[test]
fn detects_exit_skips_accrual_while_stake_and_withdraw_update() {
    let code = build_contract(&[
        (selector_u32("stake(uint256)"), "stake", body_stake_clean),
        (
            selector_u32("withdraw(uint256)"),
            "withdraw",
            body_withdraw_clean,
        ),
        (selector_u32("exit()"), "exit", body_exit_missing_accrual),
    ]);
    let report = analyze(&code);
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector == "MissingRewardAccrualBeforeBalanceMutation")
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function, "exit");
}

#[test]
fn detects_tstore_only_accrual_checkpoint_on_stake() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_tstore_only_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "transient_only_accrual_checkpoint",
    );
}

#[test]
fn detects_tstore_only_accrual_checkpoint_on_get_reward() {
    let code = single_contract(
        selector_u32("getReward()"),
        "getReward",
        body_get_reward_tstore_only,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "MissingRewardAccrualBeforeBalanceMutation",
        "transient_only_accrual_checkpoint",
    );
}

#[test]
fn clean_masterchef_vyper_mapping_order_with_post_balance_debt() {
    let code = build_contract(&[
        (
            selector_u32("deposit(uint256,uint256)"),
            "deposit",
            body_deposit_masterchef_vyper_clean,
        ),
        (
            selector_u32("withdraw(uint256)"),
            "withdraw",
            body_withdraw_masterchef_vyper_clean,
        ),
    ]);
    let report = analyze(&code);
    assert_eq!(report.functions.len(), 2);
    assert_clean(&report);
}

#[test]
fn clean_stake_zero_supply_guard_writes_checkpoint() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_clean_with_zero_checkpoint,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn detects_inverted_zero_supply_polarity_reaches_div() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_inverted_zero_guard,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "zero_supply_branch_reaches_div",
    );
}

#[test]
fn detects_zero_guard_on_wrong_storage_slot_does_not_protect_div() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_wrong_slot_guard,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "div_without_zero_supply_guard",
    );
}

#[test]
fn detects_stake_skips_checkpoint_on_zero_supply() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_skip_checkpoint_zero_supply,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "zero_supply_checkpoint_skipped",
    );
}

#[test]
fn detects_updatepool_zero_branch_writes_non_checkpoint_store() {
    let code = single_contract(
        selector_u32("updatePool(uint256)"),
        "updatePool",
        body_updatepool_zero_writes_unrelated_timestamp,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "zero_supply_checkpoint_skipped",
    );
}

#[test]
fn detects_stake_unguarded_masterchef_div() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_unguarded_masterchef_accrual,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "div_without_zero_supply_guard",
    );
}

#[test]
fn clean_earned_view_with_zero_guard_and_scale() {
    let code = single_contract(
        selector_u32("earned(address)"),
        "earned",
        body_earned_guarded_div_view,
    );
    let report = analyze(&code);
    assert_clean(&report);
}

#[test]
fn detects_origin_auth_on_set_reward_rate() {
    let code = single_contract(
        selector_u32("setRewardRate(uint256)"),
        "setRewardRate",
        body_setreward_origin,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "origin_auth_rejected",
    );
}

#[test]
fn detects_post_sstore_auth_check_on_add_pool() {
    let code = single_contract(
        selector_u32("add(uint256,address,bool)"),
        "add",
        body_add_post_sstore,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "UnauthenticatedRewardRateOrAllocPointInflation",
        "auth_check_after_sstore",
    );
}

#[test]
fn clean_vyper_mapping_order_role_mapping_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_role_mapping_vyper,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_nested_role_mapping_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_role_mapping_nested,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_only_rewards_distribution_storage_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_rewards_distribution_storage,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_leading_zero_push20_authority_notify() {
    let code = single_contract(
        selector_u32("notifyRewardAmount(uint256)"),
        "notifyRewardAmount",
        body_notify_push20_leading_zero,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_recover_xor_guard_against_staking_slot() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_xor_guard_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_recover_sub_guard_against_immutable_push15() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_sub_immutable_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn clean_recover_eq_guard_against_leading_zero_push20_immutable() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_eq_push20_immutable_clean,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn detects_recover_wrong_guard_arg_offset_0x24() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_wrong_guard_arg_offset,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "missing_token_guard",
    );
}

#[test]
fn detects_recover_wrong_call_arg_offset_0x24() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_wrong_call_arg_offset,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "wrong_token_arg_offset",
    );
}

#[test]
fn detects_recover_inverted_xor_guard_polarity() {
    let code = single_contract(
        selector_u32("recoverERC20(address,uint256)"),
        "recoverERC20",
        body_recover_inverted_xor_guard,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "RecoverErc20StakingTokenRugpull",
        "inverted_token_guard_polarity",
    );
}

#[test]
fn clean_reward_per_token_direct_nonzero_jump_guard() {
    let code = single_contract(
        selector_u32("rewardPerToken()"),
        "rewardPerToken",
        body_reward_per_token_direct_nonzero_jump,
    );
    assert_clean(&analyze(&code));
}

#[test]
fn detects_direct_nonzero_jump_skipping_zero_supply_checkpoint_on_stake() {
    let code = single_contract(
        selector_u32("stake(uint256)"),
        "stake",
        body_stake_skip_checkpoint_direct_jump,
    );
    let report = analyze(&code);
    assert_finding(
        &report,
        "ZeroSupplyDivOrFirstStakerRewardTheft",
        "zero_supply_checkpoint_skipped",
    );
}
