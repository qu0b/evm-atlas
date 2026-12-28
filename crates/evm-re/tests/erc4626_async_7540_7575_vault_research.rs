//! Stage-3 research prototype: ERC-7540 asynchronous tokenized vault and
//! ERC-7575 operator/claim security analyzer.
//!
//! This integration test is deliberately self-contained and does not modify
//! `crates/evm-re/src/`. It reuses `evm_re::{analyze_bytecode, disasm, cfg}` and
//! adds a bounded, reachable-only, polarity-aware abstract analyzer plus
//! Keccak-verified selector/interface-ID tests and offline synthetic fixtures.

use evm_re::analyze_bytecode;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Keccak-verified selectors and interface IDs
// ---------------------------------------------------------------------------

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn selector_u32(signature: &str) -> u32 {
    u32::from_be_bytes(selector_of(signature))
}

fn hex4(selector: u32) -> String {
    format!("0x{selector:08x}")
}

// Canonical ERC-7540 / ERC-7575 selectors (Keccak-256 verified below).
const SEL_REQUEST_DEPOSIT: u32 = 0x85b7_7f45;
const SEL_REQUEST_REDEEM: u32 = 0x7d41_c86e;
const SEL_PENDING_DEPOSIT: u32 = 0x26c6_f96c;
const SEL_CLAIMABLE_DEPOSIT: u32 = 0x995e_a21a;
const SEL_PENDING_REDEEM: u32 = 0xf5a2_3d8d;
const SEL_CLAIMABLE_REDEEM: u32 = 0xeaed_1d07;
const SEL_SET_OPERATOR: u32 = 0x558a_7297;
const SEL_IS_OPERATOR: u32 = 0xb636_3cf2;
const SEL_DEPOSIT_3: u32 = 0x2e2d_2984;
const SEL_REDEEM_3: u32 = 0xba08_7652;
const SEL_MINT_3: u32 = 0xda39_b3e7;
const SEL_WITHDRAW_3: u32 = 0xb460_af94;
const SEL_SHARE: u32 = 0xa8d5_fd65;
const SEL_SUPPORTS_INTERFACE: u32 = 0x01ff_c9a7;

// Official ERC-165 interface IDs from ERC-7540 and ERC-7575.
const ID_ERC7540_OPERATOR: u32 = 0xe3bc_4e65;
const ID_ERC7540_ASYNC_DEPOSIT: u32 = 0xce3b_be50;
const ID_ERC7540_ASYNC_REDEEM: u32 = 0x620e_e8e4;
const ID_ERC7575_VAULT: u32 = 0x2f0a_18c5;
const ID_ERC7575_SHARE: u32 = 0xf815_c03d;

const ERC4626_SIGNATURES: [&str; 16] = [
    "asset()",
    "totalAssets()",
    "convertToShares(uint256)",
    "convertToAssets(uint256)",
    "maxDeposit(address)",
    "previewDeposit(uint256)",
    "deposit(uint256,address)",
    "maxMint(address)",
    "previewMint(uint256)",
    "mint(uint256,address)",
    "maxWithdraw(address)",
    "previewWithdraw(uint256)",
    "withdraw(uint256,address,address)",
    "maxRedeem(address)",
    "previewRedeem(uint256)",
    "redeem(uint256,address,address)",
];

fn official_fulfillment_selectors() -> BTreeMap<u32, &'static str> {
    let entries: [(&str, &str); 26] = [
        ("fulfillDeposit()", "fulfillDeposit"),
        ("fulfillDeposit(uint256)", "fulfillDeposit"),
        ("fulfillDeposit(uint256,uint256)", "fulfillDeposit"),
        ("fulfillDeposit(uint256,uint256,uint256)", "fulfillDeposit"),
        ("fulfillDeposit(uint256,address)", "fulfillDeposit"),
        ("fulfillDeposit(uint256,address,uint256)", "fulfillDeposit"),
        ("fulfillDeposit(uint256,address,address)", "fulfillDeposit"),
        ("fulfillDeposit(address,uint256)", "fulfillDeposit"),
        ("fulfillDeposit(address,uint256,uint256)", "fulfillDeposit"),
        ("fulfillRedeem()", "fulfillRedeem"),
        ("fulfillRedeem(uint256)", "fulfillRedeem"),
        ("fulfillRedeem(uint256,uint256)", "fulfillRedeem"),
        ("fulfillRedeem(uint256,uint256,uint256)", "fulfillRedeem"),
        ("fulfillRedeem(uint256,address)", "fulfillRedeem"),
        ("fulfillRedeem(uint256,address,uint256)", "fulfillRedeem"),
        ("fulfillRedeem(uint256,address,address)", "fulfillRedeem"),
        ("fulfillRedeem(address,uint256)", "fulfillRedeem"),
        ("fulfillRedeem(address,uint256,uint256)", "fulfillRedeem"),
        ("settleEpoch()", "settleEpoch"),
        ("settleEpoch(uint256)", "settleEpoch"),
        ("settleEpoch(uint256,uint256)", "settleEpoch"),
        ("settleEpoch(uint256,uint256,uint256)", "settleEpoch"),
        ("settleEpoch(uint64)", "settleEpoch"),
        ("settleEpoch(address)", "settleEpoch"),
        ("settleEpoch(uint256,address)", "settleEpoch"),
        ("settleEpoch(uint256,uint256,address)", "settleEpoch"),
    ];
    let mut map = BTreeMap::new();
    for (sig, name) in entries {
        map.insert(selector_u32(sig), name);
    }
    map
}

// ---------------------------------------------------------------------------
// Deterministic report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Finding {
    detector: String,
    severity: String,
    function: String,
    selector: String,
    entry_pc: usize,
    evidence_pc: usize,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct InterfaceReport {
    has_erc7540_operator: bool,
    has_erc7540_async_deposit: bool,
    has_erc7540_async_redeem: bool,
    has_erc7575_share: bool,
    detected_interface_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ResearchReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    bounded: bool,
    instruction_budget: usize,
    interfaces: InterfaceReport,
    findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Symbolic expressions and bounded abstract interpreter
// ---------------------------------------------------------------------------

const MAX_BLOCKS: usize = 2_048;
const MAX_VISITS: usize = 4_096;
const MAX_STEPS: usize = 200_000;
const MAX_STACK: usize = 1_024;
const MAX_EXPR_DEPTH: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    ConstU64(u64),
    ConstBytes(Vec<u8>),
    Caller,
    Origin,
    Address,
    CallValue,
    CalldataLoad(Box<Expr>),
    CalldataSize,
    SLoad(Box<Expr>),
    TLoad(Box<Expr>),
    Mapping {
        key: Box<Expr>,
        slot: Box<Expr>,
    },
    BinOp {
        op: &'static str,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    UnaryOp {
        op: &'static str,
        arg: Box<Expr>,
    },
    Unknown(String),
}

impl Expr {
    fn unknown(tag: &str) -> Self {
        Expr::Unknown(tag.to_string())
    }

    fn maybe_binop(op: &'static str, lhs: Expr, rhs: Expr) -> Self {
        if expr_depth(&lhs) > MAX_EXPR_DEPTH || expr_depth(&rhs) > MAX_EXPR_DEPTH {
            return Expr::unknown(op);
        }
        if let (Expr::ConstU64(a), Expr::ConstU64(b)) = (&lhs, &rhs) {
            let folded = match op {
                "ADD" => Some(a.wrapping_add(*b)),
                "SUB" => Some(a.wrapping_sub(*b)),
                "MUL" => Some(a.wrapping_mul(*b)),
                "DIV" if *b != 0 => Some(a / b),
                "EQ" => Some(u64::from(a == b)),
                "LT" => Some(u64::from(a < b)),
                "GT" => Some(u64::from(a > b)),
                "AND" => Some(a & b),
                "OR" => Some(a | b),
                "XOR" => Some(a ^ b),
                "SHL" if *b < 64 => Some(a.wrapping_shl(*b as u32)),
                "SHR" if *b < 64 => Some(a.wrapping_shr(*b as u32)),
                _ => None,
            };
            if let Some(v) = folded {
                return Expr::ConstU64(v);
            }
        }
        if op == "EQ" && lhs == rhs {
            return Expr::ConstU64(1);
        }
        Expr::BinOp {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    fn maybe_unary(op: &'static str, arg: Expr) -> Self {
        if expr_depth(&arg) > MAX_EXPR_DEPTH {
            return Expr::unknown(op);
        }
        if let Expr::ConstU64(v) = arg {
            return match op {
                "ISZERO" => Expr::ConstU64(u64::from(v == 0)),
                "NOT" => Expr::ConstU64(!v),
                _ => Expr::UnaryOp {
                    op,
                    arg: Box::new(Expr::ConstU64(v)),
                },
            };
        }
        Expr::UnaryOp {
            op,
            arg: Box::new(arg),
        }
    }
}

fn expr_depth(expr: &Expr) -> usize {
    match expr {
        Expr::CalldataLoad(a) | Expr::SLoad(a) | Expr::TLoad(a) | Expr::UnaryOp { arg: a, .. } => {
            1 + expr_depth(a)
        }
        Expr::Mapping { key, slot } => 1 + expr_depth(key).max(expr_depth(slot)),
        Expr::BinOp { lhs, rhs, .. } => 1 + expr_depth(lhs).max(expr_depth(rhs)),
        _ => 0,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AbsState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
}

impl AbsState {
    fn pop(&mut self) -> Expr {
        self.stack.pop().unwrap_or_else(|| Expr::unknown("stack"))
    }

    fn push(&mut self, expr: Expr) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(expr);
    }
}

fn merge_states(a: &AbsState, b: &AbsState) -> AbsState {
    let len = a.stack.len().max(b.stack.len());
    let mut stack = Vec::with_capacity(len);
    for depth_from_top in (0..len).rev() {
        let av = if depth_from_top < a.stack.len() {
            a.stack[a.stack.len() - 1 - depth_from_top].clone()
        } else {
            Expr::unknown("merge")
        };
        let bv = if depth_from_top < b.stack.len() {
            b.stack[b.stack.len() - 1 - depth_from_top].clone()
        } else {
            Expr::unknown("merge")
        };
        stack.push(if av == bv { av } else { Expr::unknown("merge") });
    }
    let mut mem = BTreeMap::new();
    let keys: BTreeSet<u64> = a.mem.keys().chain(b.mem.keys()).copied().collect();
    for k in keys {
        let v = match (a.mem.get(&k), b.mem.get(&k)) {
            (Some(x), Some(y)) if x == y => x.clone(),
            _ => Expr::unknown("merge"),
        };
        mem.insert(k, v);
    }
    AbsState { stack, mem }
}

#[derive(Debug, Clone)]
struct StorageOp {
    pc: usize,
    slot: Expr,
    value: Option<Expr>,
    transient: bool,
}

#[derive(Debug, Clone, Default)]
struct BlockSummary {
    s_loads: Vec<StorageOp>,
    t_loads: Vec<StorageOp>,
    s_stores: Vec<StorageOp>,
    t_stores: Vec<StorageOp>,
    nonstatic_call_pcs: Vec<usize>,
    returns: Vec<(usize, Option<Expr>)>,
    cond: Option<Expr>,
    cond_pc: Option<usize>,
    sub_terms: Vec<Expr>,
}

impl BlockSummary {
    fn mutation_pcs(&self) -> Vec<usize> {
        let mut out = Vec::new();
        out.extend(self.s_stores.iter().map(|op| op.pc));
        out.extend(self.t_stores.iter().map(|op| op.pc));
        out.extend(self.nonstatic_call_pcs.iter().copied());
        out.sort_unstable();
        out.dedup();
        out
    }
}

struct SimResult {
    out: AbsState,
    summary: BlockSummary,
}

fn const_u64(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::ConstU64(v) => Some(*v),
        Expr::ConstBytes(bytes) if bytes.len() <= 8 => {
            let mut v = 0u64;
            for b in bytes {
                v = (v << 8) | u64::from(*b);
            }
            Some(v)
        }
        _ => None,
    }
}

fn simulate_block(
    insns: &[Instruction],
    blk: &BasicBlock,
    input: &AbsState,
    budget: &mut usize,
) -> SimResult {
    let mut state = input.clone();
    let mut summary = BlockSummary::default();

    for insn in &insns[blk.insn_start..blk.insn_end] {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let b = insn.opcode.byte;
        match b {
            0x00 => break, // STOP
            0x01 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("ADD", a, c));
            }
            0x02 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("MUL", a, c));
            }
            0x03 => {
                let a = state.pop();
                let c = state.pop();
                let expr = Expr::maybe_binop("SUB", a, c);
                summary.sub_terms.push(expr.clone());
                state.push(expr);
            }
            0x04 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("DIV", a, c));
            }
            0x06 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("MOD", a, c));
            }
            0x10 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("LT", a, c));
            }
            0x11 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("GT", a, c));
            }
            0x14 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("EQ", a, c));
            }
            0x15 => {
                let a = state.pop();
                state.push(Expr::maybe_unary("ISZERO", a));
            }
            0x16 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("AND", a, c));
            }
            0x17 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("OR", a, c));
            }
            0x18 => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("XOR", a, c));
            }
            0x19 => {
                let a = state.pop();
                state.push(Expr::maybe_unary("NOT", a));
            }
            0x1b => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("SHL", a, c));
            }
            0x1c => {
                let a = state.pop();
                let c = state.pop();
                state.push(Expr::maybe_binop("SHR", a, c));
            }
            0x20 => {
                // KECCAK256 pops offset then size.
                let off = state.pop();
                let size = state.pop();
                let expr = if const_u64(&off) == Some(0)
                    && const_u64(&size) == Some(0x40)
                    && state.mem.contains_key(&0x00)
                    && state.mem.contains_key(&0x20)
                {
                    Expr::Mapping {
                        key: Box::new(
                            state
                                .mem
                                .get(&0x00)
                                .cloned()
                                .unwrap_or_else(|| Expr::unknown("mapping-key")),
                        ),
                        slot: Box::new(
                            state
                                .mem
                                .get(&0x20)
                                .cloned()
                                .unwrap_or_else(|| Expr::unknown("mapping-slot")),
                        ),
                    }
                } else {
                    Expr::unknown("keccak")
                };
                state.push(expr);
            }
            0x30 => state.push(Expr::Address),
            0x32 => state.push(Expr::Origin),
            0x33 => state.push(Expr::Caller),
            0x34 => state.push(Expr::CallValue),
            0x35 => {
                let off = state.pop();
                state.push(Expr::CalldataLoad(Box::new(off)));
            }
            0x36 => state.push(Expr::CalldataSize),
            0x50 => {
                let _ = state.pop();
            }
            0x51 => {
                let off = state.pop();
                let expr = if let Some(o) = const_u64(&off)
                    && let Some(v) = state.mem.get(&o)
                {
                    v.clone()
                } else {
                    Expr::unknown("mload")
                };
                state.push(expr);
            }
            0x52 => {
                // MSTORE pops offset then value.
                let off = state.pop();
                let val = state.pop();
                if let Some(o) = const_u64(&off) {
                    state.mem.insert(o, val);
                }
            }
            0x54 => {
                let slot = state.pop();
                let pc = insn.pc;
                summary.s_loads.push(StorageOp {
                    pc,
                    slot: slot.clone(),
                    value: None,
                    transient: false,
                });
                state.push(Expr::SLoad(Box::new(slot)));
            }
            0x55 => {
                let key = state.pop();
                let val = state.pop();
                summary.s_stores.push(StorageOp {
                    pc: insn.pc,
                    slot: key,
                    value: Some(val),
                    transient: false,
                });
            }
            0x56 => {
                let _ = state.pop();
                break;
            }
            0x57 => {
                let _ = state.pop();
                let cond = state.pop();
                summary.cond = Some(cond);
                summary.cond_pc = Some(insn.pc);
                break;
            }
            0x5c => {
                let slot = state.pop();
                summary.t_loads.push(StorageOp {
                    pc: insn.pc,
                    slot: slot.clone(),
                    value: None,
                    transient: true,
                });
                state.push(Expr::TLoad(Box::new(slot)));
            }
            0x5d => {
                let key = state.pop();
                let val = state.pop();
                summary.t_stores.push(StorageOp {
                    pc: insn.pc,
                    slot: key,
                    value: Some(val),
                    transient: true,
                });
            }
            0x5f => state.push(Expr::ConstU64(0)),
            0x60..=0x7f => {
                if let Some(v) = insn.imm_as_u64() {
                    state.push(Expr::ConstU64(v));
                } else {
                    state.push(Expr::ConstBytes(insn.immediate.clone()));
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let expr = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Expr::unknown("dup")
                };
                state.push(expr);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let top = state.stack.len().saturating_sub(1);
                if depth < state.stack.len() {
                    state.stack.swap(top, top - depth);
                }
            }
            0xf0 | 0xf1 | 0xf4 | 0xf5 | 0xff => {
                if b != 0xff {
                    summary.nonstatic_call_pcs.push(insn.pc);
                }
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = state.pop();
                }
                for _ in 0..outputs {
                    state.push(Expr::unknown("call-ret"));
                }
            }
            0xf3 => {
                // RETURN pops offset then size; capture the returned word when static.
                let off = state.pop();
                let _size = state.pop();
                let value = const_u64(&off).and_then(|o| state.mem.get(&o).cloned());
                summary.returns.push((insn.pc, value));
                break;
            }
            0xfd | 0xfe => break,
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = state.pop();
                }
                for _ in 0..outputs {
                    state.push(Expr::unknown("op"));
                }
            }
        }
    }

    SimResult {
        out: state,
        summary,
    }
}

fn summarize_reachable(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> BTreeMap<usize, BlockSummary> {
    if !cfg.blocks.contains_key(&entry_pc) {
        return BTreeMap::new();
    }
    let mut states: BTreeMap<usize, AbsState> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut in_queue = BTreeSet::new();
    states.insert(entry_pc, AbsState::default());
    queue.push_back(entry_pc);
    in_queue.insert(entry_pc);

    let mut visits = 0usize;
    let mut steps = MAX_STEPS;
    while let Some(pc) = queue.pop_front() {
        in_queue.remove(&pc);
        if visits >= MAX_VISITS || steps == 0 {
            break;
        }
        visits += 1;
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let Some(input) = states.get(&pc).cloned() else {
            continue;
        };
        let sim = simulate_block(insns, blk, &input, &mut steps);
        for edge in &blk.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            let changed = if let Some(existing) = states.get(&target).cloned() {
                let merged = merge_states(&existing, &sim.out);
                if merged != existing {
                    states.insert(target, merged);
                    true
                } else {
                    false
                }
            } else {
                states.insert(target, sim.out.clone());
                true
            };
            if changed && in_queue.insert(target) {
                queue.push_back(target);
            }
        }
    }

    let mut summaries = BTreeMap::new();
    for (&pc, input) in &states {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let mut local_budget = 16_384usize;
        let sim = simulate_block(insns, blk, input, &mut local_budget);
        summaries.insert(pc, sim.summary);
    }
    summaries
}

// ---------------------------------------------------------------------------
// Expression predicates: polarity-aware auth, self-operator, non-zero amount
// ---------------------------------------------------------------------------

fn unwrap_addr_mask(expr: &Expr) -> &Expr {
    if let Expr::BinOp {
        op: "AND",
        lhs,
        rhs,
    } = expr
    {
        if is_addr_mask(rhs) {
            return unwrap_addr_mask(lhs);
        }
        if is_addr_mask(lhs) {
            return unwrap_addr_mask(rhs);
        }
    }
    expr
}

fn is_addr_mask(expr: &Expr) -> bool {
    match expr {
        Expr::ConstBytes(bytes) => {
            bytes.len() >= 20 && bytes[bytes.len() - 20..].iter().all(|&b| b == 0xff)
        }
        _ => false,
    }
}

fn is_caller(expr: &Expr) -> bool {
    matches!(unwrap_addr_mask(expr), Expr::Caller)
}

fn calldata_arg_offset(expr: &Expr) -> Option<u64> {
    if let Expr::CalldataLoad(inner) = unwrap_addr_mask(expr) {
        return const_u64(inner);
    }
    None
}

fn expr_contains_caller(expr: &Expr) -> bool {
    match expr {
        Expr::Caller => true,
        Expr::CalldataLoad(a) | Expr::SLoad(a) | Expr::TLoad(a) | Expr::UnaryOp { arg: a, .. } => {
            expr_contains_caller(a)
        }
        Expr::Mapping { key, slot } => expr_contains_caller(key) || expr_contains_caller(slot),
        Expr::BinOp { lhs, rhs, .. } => expr_contains_caller(lhs) || expr_contains_caller(rhs),
        _ => false,
    }
}

fn expr_contains_arg(expr: &Expr, offsets: &[u64]) -> bool {
    if let Some(off) = calldata_arg_offset(expr)
        && offsets.contains(&off)
    {
        return true;
    }
    match expr {
        Expr::CalldataLoad(a) | Expr::SLoad(a) | Expr::TLoad(a) | Expr::UnaryOp { arg: a, .. } => {
            expr_contains_arg(a, offsets)
        }
        Expr::Mapping { key, slot } => {
            expr_contains_arg(key, offsets) || expr_contains_arg(slot, offsets)
        }
        Expr::BinOp { lhs, rhs, .. } => {
            expr_contains_arg(lhs, offsets) || expr_contains_arg(rhs, offsets)
        }
        _ => false,
    }
}

fn expr_contains_mapping(expr: &Expr) -> bool {
    match expr {
        Expr::Mapping { .. } => true,
        Expr::CalldataLoad(a) | Expr::SLoad(a) | Expr::TLoad(a) | Expr::UnaryOp { arg: a, .. } => {
            expr_contains_mapping(a)
        }
        Expr::BinOp { lhs, rhs, .. } => expr_contains_mapping(lhs) || expr_contains_mapping(rhs),
        _ => false,
    }
}

fn expr_contains_sload_of(expr: &Expr, slot: &Expr) -> bool {
    match expr {
        Expr::SLoad(inner) => inner.as_ref() == slot || expr_contains_sload_of(inner, slot),
        Expr::CalldataLoad(a) | Expr::TLoad(a) | Expr::UnaryOp { arg: a, .. } => {
            expr_contains_sload_of(a, slot)
        }
        Expr::Mapping { key, slot: base } => {
            expr_contains_sload_of(key, slot) || expr_contains_sload_of(base, slot)
        }
        Expr::BinOp { lhs, rhs, .. } => {
            expr_contains_sload_of(lhs, slot) || expr_contains_sload_of(rhs, slot)
        }
        _ => false,
    }
}

fn is_operator_sload(expr: &Expr, arg_offsets: &[u64]) -> bool {
    match expr {
        Expr::SLoad(slot) => {
            expr_contains_mapping(slot)
                && expr_contains_caller(slot)
                && expr_contains_arg(slot, arg_offsets)
        }
        _ => false,
    }
}

fn is_role_sload(expr: &Expr) -> bool {
    match expr {
        Expr::SLoad(slot) => expr_contains_mapping(slot) && expr_contains_caller(slot),
        _ => false,
    }
}

fn const_is_zero(expr: &Expr) -> bool {
    match expr {
        Expr::ConstU64(v) => *v == 0,
        Expr::ConstBytes(bytes) => bytes.iter().all(|&b| b == 0),
        _ => false,
    }
}

fn const_is_nonzero_addr(expr: &Expr) -> bool {
    match expr {
        Expr::ConstU64(v) => *v != 0,
        Expr::ConstBytes(bytes) => bytes.iter().any(|&b| b != 0),
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum AuthMode<'a> {
    AsyncController { offsets: &'a [u64] },
    Admin,
}

fn eq_implies_auth(a: &Expr, b: &Expr, polarity: bool, mode: AuthMode<'_>) -> Option<bool> {
    match mode {
        AuthMode::AsyncController { offsets } => {
            let caller_arg = (is_caller(a)
                && calldata_arg_offset(b).is_some_and(|o| offsets.contains(&o)))
                || (is_caller(b) && calldata_arg_offset(a).is_some_and(|o| offsets.contains(&o)));
            if caller_arg {
                return Some(polarity);
            }
            let check_operator = |load: &Expr, c: &Expr| -> Option<bool> {
                if !is_operator_sload(load, offsets) {
                    return None;
                }
                if const_is_zero(c) {
                    return Some(!polarity);
                }
                if let Some(v) = const_u64(c) {
                    return Some(if v == 0 { !polarity } else { polarity });
                }
                if matches!(c, Expr::ConstBytes(_)) {
                    return Some(!const_is_zero(c) && polarity);
                }
                None
            };
            if let Some(r) = check_operator(a, b) {
                return Some(r);
            }
            if let Some(r) = check_operator(b, a) {
                return Some(r);
            }
            None
        }
        AuthMode::Admin => {
            let caller_storage = (is_caller(a) && matches!(unwrap_addr_mask(b), Expr::SLoad(_)))
                || (is_caller(b) && matches!(unwrap_addr_mask(a), Expr::SLoad(_)));
            if caller_storage {
                return Some(polarity);
            }
            let caller_const = (is_caller(a) && const_is_nonzero_addr(b))
                || (is_caller(b) && const_is_nonzero_addr(a));
            if caller_const {
                return Some(polarity);
            }
            let check_role = |load: &Expr, c: &Expr| -> Option<bool> {
                if !is_role_sload(load) {
                    return None;
                }
                if const_is_zero(c) {
                    return Some(!polarity);
                }
                if matches!(c, Expr::ConstU64(_) | Expr::ConstBytes(_)) {
                    return Some(!const_is_zero(c) && polarity);
                }
                None
            };
            if let Some(r) = check_role(a, b) {
                return Some(r);
            }
            if let Some(r) = check_role(b, a) {
                return Some(r);
            }
            None
        }
    }
}

fn expr_implies_auth(expr: &Expr, polarity: bool, mode: AuthMode<'_>) -> bool {
    match expr {
        Expr::UnaryOp {
            op: "ISZERO" | "NOT",
            arg,
        } => expr_implies_auth(arg, !polarity, mode),
        Expr::BinOp { op: "OR", lhs, rhs } => {
            if polarity {
                expr_implies_auth(lhs, true, mode) && expr_implies_auth(rhs, true, mode)
            } else {
                expr_implies_auth(lhs, false, mode) || expr_implies_auth(rhs, false, mode)
            }
        }
        Expr::BinOp {
            op: "AND",
            lhs,
            rhs,
        } => {
            if polarity {
                expr_implies_auth(lhs, true, mode) || expr_implies_auth(rhs, true, mode)
            } else {
                expr_implies_auth(lhs, false, mode) && expr_implies_auth(rhs, false, mode)
            }
        }
        Expr::BinOp { op: "EQ", lhs, rhs } => {
            eq_implies_auth(lhs, rhs, polarity, mode).unwrap_or(false)
        }
        Expr::SLoad(_) => {
            if !polarity {
                return false;
            }
            match mode {
                AuthMode::AsyncController { offsets } => is_operator_sload(expr, offsets),
                AuthMode::Admin => is_role_sload(expr),
            }
        }
        _ => false,
    }
}

fn expr_implies_not_self_operator(expr: &Expr, polarity: bool) -> bool {
    match expr {
        Expr::UnaryOp {
            op: "ISZERO" | "NOT",
            arg,
        } => expr_implies_not_self_operator(arg, !polarity),
        Expr::BinOp { op: "OR", lhs, rhs } => {
            if polarity {
                expr_implies_not_self_operator(lhs, true)
                    && expr_implies_not_self_operator(rhs, true)
            } else {
                expr_implies_not_self_operator(lhs, false)
                    || expr_implies_not_self_operator(rhs, false)
            }
        }
        Expr::BinOp {
            op: "AND",
            lhs,
            rhs,
        } => {
            if polarity {
                expr_implies_not_self_operator(lhs, true)
                    || expr_implies_not_self_operator(rhs, true)
            } else {
                expr_implies_not_self_operator(lhs, false)
                    && expr_implies_not_self_operator(rhs, false)
            }
        }
        Expr::BinOp { op: "EQ", lhs, rhs } => {
            let self_eq = (is_caller(lhs) && calldata_arg_offset(rhs) == Some(4))
                || (is_caller(rhs) && calldata_arg_offset(lhs) == Some(4));
            self_eq && !polarity
        }
        _ => false,
    }
}

fn expr_implies_nonzero_arg(expr: &Expr, polarity: bool, offset: u64) -> bool {
    match expr {
        Expr::UnaryOp {
            op: "ISZERO" | "NOT",
            arg,
        } => expr_implies_nonzero_arg(arg, !polarity, offset),
        Expr::BinOp { op: "OR", lhs, rhs } => {
            if polarity {
                expr_implies_nonzero_arg(lhs, true, offset)
                    && expr_implies_nonzero_arg(rhs, true, offset)
            } else {
                expr_implies_nonzero_arg(lhs, false, offset)
                    || expr_implies_nonzero_arg(rhs, false, offset)
            }
        }
        Expr::BinOp {
            op: "AND",
            lhs,
            rhs,
        } => {
            if polarity {
                expr_implies_nonzero_arg(lhs, true, offset)
                    || expr_implies_nonzero_arg(rhs, true, offset)
            } else {
                expr_implies_nonzero_arg(lhs, false, offset)
                    && expr_implies_nonzero_arg(rhs, false, offset)
            }
        }
        Expr::CalldataLoad(_) => calldata_arg_offset(expr) == Some(offset) && polarity,
        Expr::BinOp { op: "EQ", lhs, rhs } => {
            let eq_arg = |a: &Expr, b: &Expr| {
                calldata_arg_offset(a) == Some(offset)
                    && matches!(b, Expr::ConstU64(_) | Expr::ConstBytes(_))
            };
            if eq_arg(lhs, rhs) || eq_arg(rhs, lhs) {
                let c = if calldata_arg_offset(lhs) == Some(offset) {
                    rhs
                } else {
                    lhs
                };
                if const_is_zero(c) {
                    return !polarity;
                }
                return polarity && !const_is_zero(c);
            }
            false
        }
        _ => false,
    }
}

fn unguarded_effect_pcs<F>(
    summaries: &BTreeMap<usize, BlockSummary>,
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    effects: impl Fn(&BlockSummary) -> Vec<usize>,
    edge_is_guard: F,
) -> Vec<usize>
where
    F: Fn(&Expr, EdgeKind) -> bool,
{
    let mut out = Vec::new();
    let mut visited: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut queue = VecDeque::new();
    if !summaries.contains_key(&entry_pc) {
        return out;
    }
    visited.insert((entry_pc, false));
    queue.push_back((entry_pc, false));
    while let Some((pc, guarded)) = queue.pop_front() {
        let Some(summary) = summaries.get(&pc) else {
            continue;
        };
        if !guarded {
            out.extend(effects(summary));
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &blk.edges {
            let edge_guard = match &summary.cond {
                Some(cond)
                    if matches!(
                        edge.kind,
                        EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
                    ) =>
                {
                    edge_is_guard(cond, edge.kind.clone())
                }
                _ => false,
            };
            let next_guarded = guarded || edge_guard;
            if visited.insert((edge.target_pc, next_guarded)) {
                queue.push_back((edge.target_pc, next_guarded));
            }
        }
        if visited.len() > MAX_BLOCKS * 2 {
            break;
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn async_guard_edge(cond: &Expr, kind: EdgeKind, offsets: &[u64]) -> bool {
    let polarity = match kind {
        EdgeKind::ConditionalJumpTrue => true,
        EdgeKind::ConditionalJumpFalse => false,
        _ => return false,
    };
    expr_implies_auth(cond, polarity, AuthMode::AsyncController { offsets })
}

fn admin_guard_edge(cond: &Expr, kind: EdgeKind) -> bool {
    let polarity = match kind {
        EdgeKind::ConditionalJumpTrue => true,
        EdgeKind::ConditionalJumpFalse => false,
        _ => return false,
    };
    expr_implies_auth(cond, polarity, AuthMode::Admin)
}

fn self_operator_guard_edge(cond: &Expr, kind: EdgeKind) -> bool {
    let polarity = match kind {
        EdgeKind::ConditionalJumpTrue => true,
        EdgeKind::ConditionalJumpFalse => false,
        _ => return false,
    };
    expr_implies_not_self_operator(cond, polarity)
}

fn nonzero_arg_guard_edge(cond: &Expr, kind: EdgeKind) -> bool {
    let polarity = match kind {
        EdgeKind::ConditionalJumpTrue => true,
        EdgeKind::ConditionalJumpFalse => false,
        _ => return false,
    };
    expr_implies_nonzero_arg(cond, polarity, 4)
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

fn is_async_vault_contract(selectors: &BTreeSet<u32>) -> bool {
    const MARKERS: [u32; 6] = [
        SEL_REQUEST_DEPOSIT,
        SEL_REQUEST_REDEEM,
        SEL_PENDING_DEPOSIT,
        SEL_CLAIMABLE_DEPOSIT,
        SEL_PENDING_REDEEM,
        SEL_CLAIMABLE_REDEEM,
    ];
    MARKERS.iter().any(|s| selectors.contains(s))
}

fn function_name_for(selector: u32, fulfillment: &BTreeMap<u32, &'static str>) -> String {
    match selector {
        SEL_REQUEST_DEPOSIT => "requestDeposit".to_string(),
        SEL_REQUEST_REDEEM => "requestRedeem".to_string(),
        SEL_PENDING_DEPOSIT => "pendingDepositRequest".to_string(),
        SEL_CLAIMABLE_DEPOSIT => "claimableDepositRequest".to_string(),
        SEL_PENDING_REDEEM => "pendingRedeemRequest".to_string(),
        SEL_CLAIMABLE_REDEEM => "claimableRedeemRequest".to_string(),
        SEL_SET_OPERATOR => "setOperator".to_string(),
        SEL_IS_OPERATOR => "isOperator".to_string(),
        SEL_DEPOSIT_3 => "deposit(uint256,address,address)".to_string(),
        SEL_REDEEM_3 => "redeem(uint256,address,address)".to_string(),
        SEL_MINT_3 => "mint(uint256,address,address)".to_string(),
        SEL_WITHDRAW_3 => "withdraw(uint256,address,address)".to_string(),
        SEL_SHARE => "share".to_string(),
        SEL_SUPPORTS_INTERFACE => "supportsInterface".to_string(),
        other => fulfillment
            .get(&other)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| "unknown".to_string()),
    }
}

fn is_persistent_writeback_valid(slot: &Expr, write: &StorageOp) -> bool {
    if write.transient || write.slot != *slot {
        return false;
    }
    let Some(value) = &write.value else {
        return false;
    };
    if const_is_zero(value) {
        return true;
    }
    match value {
        Expr::BinOp {
            op: "SUB",
            lhs,
            rhs,
        } => expr_contains_sload_of(lhs, slot) || expr_contains_sload_of(rhs, slot),
        _ => false,
    }
}

fn detect_double_claim(
    selector: u32,
    name: &str,
    entry_pc: usize,
    summaries: &BTreeMap<usize, BlockSummary>,
) -> Option<Finding> {
    let mut s_loads: Vec<StorageOp> = Vec::new();
    let mut s_stores: Vec<StorageOp> = Vec::new();
    let mut sub_terms: Vec<Expr> = Vec::new();
    let mut has_payout = false;
    for summary in summaries.values() {
        s_loads.extend(summary.s_loads.iter().cloned());
        s_stores.extend(summary.s_stores.iter().cloned());
        sub_terms.extend(summary.sub_terms.iter().cloned());
        if !summary.nonstatic_call_pcs.is_empty() {
            has_payout = true;
        }
    }
    if s_loads.is_empty() || s_stores.is_empty() {
        return None;
    }
    if s_stores
        .iter()
        .any(|store| !s_loads.iter().any(|load| load.slot == store.slot))
    {
        has_payout = true;
    }
    if !has_payout {
        return None;
    }

    let arg_offsets = [0x04, 0x24, 0x44];
    let mut candidate_slots: Vec<Expr> = Vec::new();
    for load in &s_loads {
        let slot = &load.slot;
        // Operator-approval checks read a mapping keyed by CALLER, not a claimable request slot.
        if expr_contains_arg(slot, &arg_offsets)
            && !expr_contains_caller(slot)
            && !candidate_slots.contains(slot)
        {
            candidate_slots.push(slot.clone());
        }
    }
    if candidate_slots.is_empty() {
        for load in &s_loads {
            let used_in_sub = sub_terms
                .iter()
                .any(|term| expr_contains_sload_of(term, &load.slot));
            if used_in_sub && !candidate_slots.contains(&load.slot) {
                candidate_slots.push(load.slot.clone());
            }
        }
    }

    for slot in candidate_slots {
        let has_valid_writeback = s_stores
            .iter()
            .any(|write| is_persistent_writeback_valid(&slot, write));
        if !has_valid_writeback {
            let evidence_pc = s_loads
                .iter()
                .find(|load| load.slot == slot)
                .map(|load| load.pc)
                .unwrap_or(entry_pc);
            return Some(Finding {
                detector: "AsyncVaultRequestDoubleClaim".to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: hex4(selector),
                entry_pc,
                evidence_pc,
                message: "claim entrypoint reads a claimable request slot without a persistent same-slot zero/decrement writeback".to_string(),
            });
        }
    }
    None
}

fn is_calldata_word4(expr: &Expr) -> bool {
    match expr {
        Expr::CalldataLoad(inner) => const_u64(inner) == Some(4),
        _ => false,
    }
}

/// Bounded evaluator for supportInterface control flow under a concrete
/// `bytes4` argument value. Unknown operations conservatively return `None`.
fn eval_expr_with_arg4(expr: &Expr, arg4: u64) -> Option<u64> {
    match expr {
        Expr::ConstU64(v) => Some(*v),
        Expr::ConstBytes(bytes) if bytes.len() <= 8 => {
            let mut v = 0u64;
            for b in bytes {
                v = (v << 8) | u64::from(*b);
            }
            Some(v)
        }
        Expr::CalldataLoad(inner) if const_u64(inner) == Some(4) => Some(arg4),
        Expr::UnaryOp { op: "ISZERO", arg } => {
            Some(u64::from(eval_expr_with_arg4(arg, arg4)? == 0))
        }
        Expr::UnaryOp { op: "NOT", arg } => Some(!eval_expr_with_arg4(arg, arg4)?),
        Expr::BinOp { op, lhs, rhs } => {
            // Real Solidity ABI decoders right-shift the left-aligned bytes4
            // word. Model that shape without requiring 256-bit constants.
            if *op == "SHR" && is_calldata_word4(lhs) && const_u64(rhs).is_some_and(|s| s >= 192) {
                return Some(arg4);
            }
            if *op == "SHR" && is_calldata_word4(rhs) && const_u64(lhs).is_some_and(|s| s >= 192) {
                return Some(arg4);
            }
            let a = eval_expr_with_arg4(lhs, arg4)?;
            let b = eval_expr_with_arg4(rhs, arg4)?;
            match *op {
                "ADD" => Some(a.wrapping_add(b)),
                "SUB" => Some(a.wrapping_sub(b)),
                "MUL" => Some(a.wrapping_mul(b)),
                "DIV" if b != 0 => Some(a / b),
                "MOD" if b != 0 => Some(a % b),
                "EQ" => Some(u64::from(a == b)),
                "LT" => Some(u64::from(a < b)),
                "GT" => Some(u64::from(a > b)),
                "AND" => Some(a & b),
                "OR" => Some(a | b),
                "XOR" => Some(a ^ b),
                "SHL" if b < 64 => Some(a.wrapping_shl(b as u32)),
                "SHR" if b < 64 => Some(a.wrapping_shr(b as u32)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// ERC-165 requires `supportsInterface(0xffffffff) == false`. A function that
/// returns true for the wildcard ID (including unconditional `return true`)
/// spoofs interface support.
fn supports_interface_wildcard_true(
    entry_pc: usize,
    summaries: &BTreeMap<usize, BlockSummary>,
    cfg: &ControlFlowGraph,
) -> Option<usize> {
    if !summaries.contains_key(&entry_pc) || !cfg.blocks.contains_key(&entry_pc) {
        return None;
    }
    for arg4 in [0xffff_ffffu64] {
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        visited.insert(entry_pc);
        queue.push_back(entry_pc);
        while let Some(pc) = queue.pop_front() {
            let Some(summary) = summaries.get(&pc) else {
                continue;
            };
            for (return_pc, value) in &summary.returns {
                if let Some(expr) = value
                    && eval_expr_with_arg4(expr, arg4).is_some_and(|v| v != 0)
                {
                    return Some(*return_pc);
                }
            }
            let Some(blk) = cfg.blocks.get(&pc) else {
                continue;
            };
            for edge in &blk.edges {
                let feasible = match edge.kind {
                    EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse => match summary
                        .cond
                        .as_ref()
                        .and_then(|c| eval_expr_with_arg4(c, arg4))
                    {
                        Some(v) => {
                            if matches!(edge.kind, EdgeKind::ConditionalJumpTrue) {
                                v != 0
                            } else {
                                v == 0
                            }
                        }
                        None => true,
                    },
                    _ => true,
                };
                if feasible && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    None
}

fn detect_contract(raw_bytecode: &[u8]) -> ResearchReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let fulfillment = official_fulfillment_selectors();
    let mut entries: BTreeMap<u32, usize> = BTreeMap::new();
    for f in &analysis.dispatch.functions {
        if let Ok(sel) = u32::from_str_radix(f.selector.trim_start_matches("0x"), 16) {
            entries.insert(sel, f.entry_pc);
        }
    }
    let selectors: BTreeSet<u32> = entries.keys().copied().collect();
    let async_context = is_async_vault_contract(&selectors);

    let mut findings: Vec<Finding> = Vec::new();
    let mut summaries_cache: BTreeMap<usize, BTreeMap<usize, BlockSummary>> = BTreeMap::new();
    let mut summaries_for = |pc: usize| -> BTreeMap<usize, BlockSummary> {
        summaries_cache
            .entry(pc)
            .or_insert_with(|| summarize_reachable(&insns, &cfg, pc))
            .clone()
    };

    for (&selector, &entry_pc) in &entries {
        let name = function_name_for(selector, &fulfillment);
        let summaries = summaries_for(entry_pc);

        // Detector 1: unprotected async controller/operator spoof.
        if [SEL_REQUEST_DEPOSIT, SEL_REQUEST_REDEEM].contains(&selector)
            || (async_context && [SEL_DEPOSIT_3, SEL_REDEEM_3].contains(&selector))
        {
            // All four entrypoints authorize the owner/controller in arg2
            // (CALLDATALOAD(68) == 0x44), never the receiver/controller in arg1 (36).
            let offsets: &[u64] = &[0x44];
            let effects = |summary: &BlockSummary| {
                let mut pcs = summary
                    .s_stores
                    .iter()
                    .map(|op| op.pc)
                    .chain(summary.t_stores.iter().map(|op| op.pc))
                    .chain(summary.nonstatic_call_pcs.iter().copied())
                    .collect::<Vec<_>>();
                pcs.sort_unstable();
                pcs.dedup();
                pcs
            };
            let unguarded =
                unguarded_effect_pcs(&summaries, &cfg, entry_pc, effects, |cond, kind| {
                    async_guard_edge(cond, kind, offsets)
                });
            if let Some(&pc) = unguarded.first() {
                findings.push(Finding {
                    detector: "UnprotectedAsyncControllerOrOperatorSpoof".to_string(),
                    severity: "Critical".to_string(),
                    function: name.clone(),
                    selector: hex4(selector),
                    entry_pc,
                    evidence_pc: pc,
                    message: "async request/claim mutates state without a dominating polarity-checked CALLER==controller/owner or isOperator mapping guard".to_string(),
                });
            }
        }

        // Detector 2: async request double-claim.
        if async_context
            && [SEL_DEPOSIT_3, SEL_REDEEM_3].contains(&selector)
            && let Some(finding) = detect_double_claim(selector, &name, entry_pc, &summaries)
        {
            findings.push(finding);
        }

        // Detector 3: unprotected curator/keeper request fulfillment.
        if fulfillment.contains_key(&selector) {
            let effects = |summary: &BlockSummary| summary.mutation_pcs();
            let unguarded =
                unguarded_effect_pcs(&summaries, &cfg, entry_pc, effects, admin_guard_edge);
            if let Some(&pc) = unguarded.first() {
                findings.push(Finding {
                    detector: "UnprotectedAsyncRequestFulfillment".to_string(),
                    severity: "Critical".to_string(),
                    function: name.clone(),
                    selector: hex4(selector),
                    entry_pc,
                    evidence_pc: pc,
                    message: "fulfillment/settlement mutates request or rate state without a dominating polarity-checked curator/owner/keeper CALLER guard".to_string(),
                });
            }
        }

        // Detector 5: ERC-165 wildcard-true supportsInterface spoof.
        if selector == SEL_SUPPORTS_INTERFACE
            && let Some(pc) = supports_interface_wildcard_true(entry_pc, &summaries, &cfg)
        {
            findings.push(Finding {
                detector: "WildcardSupportsInterfaceSpoof".to_string(),
                severity: "Medium".to_string(),
                function: name.clone(),
                selector: hex4(selector),
                entry_pc,
                evidence_pc: pc,
                message:
                    "supportsInterface returns true for wildcard 0xffffffff instead of rejecting it"
                        .to_string(),
            });
        }

        // Detector 4a: setOperator missing self-operator revert.
        if selector == SEL_SET_OPERATOR {
            let effects = |summary: &BlockSummary| summary.mutation_pcs();
            let unguarded = unguarded_effect_pcs(
                &summaries,
                &cfg,
                entry_pc,
                effects,
                self_operator_guard_edge,
            );
            if let Some(&pc) = unguarded.first() {
                findings.push(Finding {
                    detector: "MissingAsyncVaultZeroShareOrSelfOperatorCheck".to_string(),
                    severity: "Medium".to_string(),
                    function: name.clone(),
                    selector: hex4(selector),
                    entry_pc,
                    evidence_pc: pc,
                    message: "setOperator mutates operator state without a dominating operator != CALLER revert guard".to_string(),
                });
            }
        }

        // Detector 4b: async deposit/redeem missing zero share/asset guard.
        if async_context && [SEL_DEPOSIT_3, SEL_REDEEM_3].contains(&selector) {
            let effects = |summary: &BlockSummary| summary.mutation_pcs();
            let unguarded =
                unguarded_effect_pcs(&summaries, &cfg, entry_pc, effects, nonzero_arg_guard_edge);
            if let Some(&pc) = unguarded.first() {
                findings.push(Finding {
                    detector: "MissingAsyncVaultZeroShareOrSelfOperatorCheck".to_string(),
                    severity: "Medium".to_string(),
                    function: name.clone(),
                    selector: hex4(selector),
                    entry_pc,
                    evidence_pc: pc,
                    message: "async deposit/redeem mutates state without a dominating non-zero amount/shares guard".to_string(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        (
            &a.detector,
            &a.selector,
            a.entry_pc,
            a.evidence_pc,
            &a.message,
        )
            .cmp(&(
                &b.detector,
                &b.selector,
                b.entry_pc,
                b.evidence_pc,
                &b.message,
            ))
    });
    findings.dedup();

    let has_operator =
        selectors.contains(&SEL_SET_OPERATOR) && selectors.contains(&SEL_IS_OPERATOR);
    let has_async_deposit = [
        SEL_REQUEST_DEPOSIT,
        SEL_PENDING_DEPOSIT,
        SEL_CLAIMABLE_DEPOSIT,
        SEL_DEPOSIT_3,
        SEL_MINT_3,
    ]
    .iter()
    .all(|s| selectors.contains(s));
    let has_async_redeem = [SEL_REQUEST_REDEEM, SEL_PENDING_REDEEM, SEL_CLAIMABLE_REDEEM]
        .iter()
        .all(|s| selectors.contains(s));
    let has_erc7575 = selectors.contains(&SEL_SHARE)
        && ERC4626_SIGNATURES
            .iter()
            .all(|sig| selectors.contains(&selector_u32(sig)));
    let mut detected_interface_ids = Vec::new();
    if has_operator {
        detected_interface_ids.push(hex4(ID_ERC7540_OPERATOR));
    }
    if has_async_deposit {
        detected_interface_ids.push(hex4(ID_ERC7540_ASYNC_DEPOSIT));
    }
    if has_async_redeem {
        detected_interface_ids.push(hex4(ID_ERC7540_ASYNC_REDEEM));
    }
    if has_erc7575 {
        detected_interface_ids.push(hex4(ID_ERC7575_VAULT));
    }
    detected_interface_ids.sort();

    ResearchReport {
        schema_version: 1,
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        bounded: true,
        instruction_budget: MAX_STEPS,
        interfaces: InterfaceReport {
            has_erc7540_operator: has_operator,
            has_erc7540_async_deposit: has_async_deposit,
            has_erc7540_async_redeem: has_async_redeem,
            has_erc7575_share: selectors.contains(&SEL_SHARE),
            detected_interface_ids,
        },
        findings,
    }
}

fn report_json(report: &ResearchReport) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

// ---------------------------------------------------------------------------
// Minimal deterministic EVM assembler for offline fixtures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum AsmItem {
    Op(u8),
    Push(Vec<u8>),
    PushLabel(String),
    Label(String),
}

#[derive(Debug, Default)]
struct Asm {
    items: Vec<AsmItem>,
}

impl Asm {
    fn op(&mut self, byte: u8) {
        self.items.push(AsmItem::Op(byte));
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.items.push(AsmItem::Op(0x5f)); // PUSH0
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let trimmed = &bytes[first..];
        self.push_bytes(trimmed);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.items.push(AsmItem::Push(bytes.to_vec()));
    }

    fn push_selector(&mut self, selector: u32) {
        self.push_bytes(&selector.to_be_bytes());
    }

    fn push_label(&mut self, label: &str) {
        self.items.push(AsmItem::PushLabel(label.to_string()));
    }

    fn label(&mut self, label: &str) {
        self.items.push(AsmItem::Label(label.to_string()));
    }

    fn jump_to(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56); // JUMP
    }

    fn assemble(self) -> Vec<u8> {
        let mut labels: BTreeMap<String, usize> = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Op(_) => pc += 1,
                AsmItem::Push(bytes) => pc += 1 + bytes.len(),
                AsmItem::PushLabel(_) => pc += 3, // PUSH2 + 2 bytes
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                    pc += 1;
                }
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in self.items {
            match item {
                AsmItem::Op(byte) => out.push(byte),
                AsmItem::Push(bytes) => {
                    out.push(0x5f + bytes.len() as u8);
                    out.extend_from_slice(&bytes);
                }
                AsmItem::PushLabel(name) => {
                    let target = *labels.get(&name).expect("label defined");
                    assert!(target <= 0xffff, "fixture exceeds PUSH2 label range");
                    out.push(0x61); // PUSH2
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                }
                AsmItem::Label(_) => out.push(0x5b), // JUMPDEST
            }
        }
        out
    }
}

fn emit_dispatcher(asm: &mut Asm, functions: &[(u32, &str)]) {
    // Standard selector-table preamble recognized by evm-re's dispatcher analysis.
    asm.op(0x36); // CALLDATASIZE
    asm.push_u64(4);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    asm.push_u64(0);
    asm.op(0x35); // CALLDATALOAD
    asm.push_u64(0xe0);
    asm.op(0x1c); // SHR
    for (selector, body) in functions {
        asm.op(0x80); // DUP1
        asm.push_selector(*selector);
        asm.op(0x14); // EQ
        asm.push_label(body);
        asm.op(0x57); // JUMPI
    }
    asm.push_label("revert");
    asm.op(0x56); // JUMP
    asm.label("revert");
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd); // REVERT
}

fn emit_mstore_const(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(0x52); // MSTORE
}

/// Push `keccak256(key || slot)` mapping slot onto the stack. Key is a calldata word.
fn emit_mapping_slot_for_calldata_key(asm: &mut Asm, key_offset: u64, base_slot: u64) {
    asm.push_u64(key_offset);
    asm.op(0x35); // CALLDATALOAD
    emit_mstore_const(asm, 0);
    asm.push_u64(base_slot);
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256
}

/// Nested mapping slot `keccak256(CALLER || keccak256(calldata[key_offset] || base_slot))`.
fn emit_operator_mapping_slot(asm: &mut Asm, key_offset: u64, base_slot: u64) {
    asm.push_u64(key_offset);
    asm.op(0x35); // CALLDATALOAD (controller/owner)
    emit_mstore_const(asm, 0);
    asm.push_u64(base_slot);
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // outer mapping base
    emit_mstore_const(asm, 0x20);
    asm.op(0x33); // CALLER
    emit_mstore_const(asm, 0);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // inner mapping slot
}

/// Vyper-style nested mapping slot `keccak256(keccak256(slot || key) || CALLER)`.
fn emit_vyper_operator_mapping_slot(asm: &mut Asm, key_offset: u64, base_slot: u64) {
    // inner = keccak256(slot || key)
    asm.push_u64(base_slot);
    emit_mstore_const(asm, 0);
    asm.push_u64(key_offset);
    asm.op(0x35); // CALLDATALOAD (owner/controller)
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256 -> inner
    // outer = keccak256(inner || CALLER)
    asm.push_u64(0);
    asm.op(0x52); // MSTORE mem[0] = inner
    asm.op(0x33); // CALLER
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256 -> outer
}

/// `keccak256(CALLER || slot)` mapping slot (`curators[CALLER]`, Solidity order).
fn emit_caller_mapping_slot_solidity(asm: &mut Asm, base_slot: u64) {
    asm.op(0x33); // CALLER
    emit_mstore_const(asm, 0);
    asm.push_u64(base_slot);
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256
}

/// `keccak256(slot || CALLER)` mapping slot (`curators[CALLER]`, Vyper order).
fn emit_caller_mapping_slot_vyper(asm: &mut Asm, base_slot: u64) {
    asm.push_u64(base_slot);
    emit_mstore_const(asm, 0);
    asm.op(0x33); // CALLER
    emit_mstore_const(asm, 0x20);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256
}

fn emit_require_nonzero_arg(asm: &mut Asm, arg_offset: u64, revert: &str) {
    asm.push_u64(arg_offset);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x15); // ISZERO
    asm.push_label(revert);
    asm.op(0x57); // JUMPI
}

/// `require(CALLER == arg(offset) || isOperator[arg(offset)][CALLER])`.
fn emit_require_controller_or_operator(
    asm: &mut Asm,
    arg_offset: u64,
    pass: &str,
    revert: &str,
    operator_slot: u64,
) {
    asm.op(0x33); // CALLER
    asm.push_u64(arg_offset);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x14); // EQ
    asm.push_label(pass);
    asm.op(0x57); // JUMPI
    emit_operator_mapping_slot(asm, arg_offset, operator_slot);
    asm.op(0x54); // SLOAD
    asm.push_label(pass);
    asm.op(0x57); // JUMPI
    asm.jump_to(revert);
}

/// `require(CALLER == SLOAD(curator_slot))` (curator/owner/keeper admin guard).
fn emit_require_storage_caller(asm: &mut Asm, slot: u64, revert: &str) {
    asm.push_u64(slot);
    asm.op(0x54); // SLOAD
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label(revert);
    asm.op(0x57); // JUMPI
}

/// `require(operator != CALLER)`; reverts when calldata arg(4) == CALLER.
fn emit_require_not_self_operator(asm: &mut Asm, revert: &str) {
    asm.op(0x33); // CALLER
    asm.push_u64(4);
    asm.op(0x35); // operator
    asm.op(0x14); // EQ
    asm.push_label(revert);
    asm.op(0x57); // JUMPI
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

const OPERATOR_SLOT: u64 = 6;
const CURATOR_SLOT: u64 = 0;
const CLAIMABLE_SLOT: u64 = 5;
const SHARE_BALANCE_SLOT: u64 = 7;

fn emit_store_const(asm: &mut Asm, slot: u64, value: u64) {
    asm.push_u64(value);
    asm.push_u64(slot);
    asm.op(0x55); // SSTORE
}

fn build_clean_async_vault() -> Vec<u8> {
    let mut asm = Asm::default();
    let funcs: Vec<(u32, &str)> = vec![
        (SEL_REQUEST_DEPOSIT, "requestDeposit"),
        (SEL_REQUEST_REDEEM, "requestRedeem"),
        (SEL_PENDING_DEPOSIT, "pendingDepositRequest"),
        (SEL_CLAIMABLE_DEPOSIT, "claimableDepositRequest"),
        (SEL_PENDING_REDEEM, "pendingRedeemRequest"),
        (SEL_CLAIMABLE_REDEEM, "claimableRedeemRequest"),
        (SEL_SET_OPERATOR, "setOperator"),
        (SEL_IS_OPERATOR, "isOperator"),
        (SEL_DEPOSIT_3, "deposit3"),
        (SEL_REDEEM_3, "redeem3"),
        (SEL_MINT_3, "mint3"),
        (SEL_WITHDRAW_3, "withdraw3"),
        (SEL_SHARE, "share"),
        (SEL_SUPPORTS_INTERFACE, "supportsInterface"),
        (selector_u32("asset()"), "asset"),
        (selector_u32("totalAssets()"), "totalAssets"),
        (selector_u32("convertToShares(uint256)"), "convertToShares"),
        (selector_u32("convertToAssets(uint256)"), "convertToAssets"),
        (selector_u32("maxDeposit(address)"), "maxDeposit"),
        (selector_u32("previewDeposit(uint256)"), "previewDeposit"),
        (selector_u32("deposit(uint256,address)"), "deposit2"),
        (selector_u32("maxMint(address)"), "maxMint"),
        (selector_u32("previewMint(uint256)"), "previewMint"),
        (selector_u32("mint(uint256,address)"), "mint2"),
        (selector_u32("maxWithdraw(address)"), "maxWithdraw"),
        (selector_u32("previewWithdraw(uint256)"), "previewWithdraw"),
        (selector_u32("maxRedeem(address)"), "maxRedeem"),
        (selector_u32("previewRedeem(uint256)"), "previewRedeem"),
    ];
    emit_dispatcher(&mut asm, &funcs);

    asm.label("requestDeposit");
    emit_require_nonzero_arg(&mut asm, 4, "revert");
    emit_require_controller_or_operator(&mut asm, 0x44, "req_dep_ok", "revert", OPERATOR_SLOT);
    asm.label("req_dep_ok");
    emit_mapping_slot_for_calldata_key(&mut asm, 0x24, 3); // [S]
    asm.op(0x80); // DUP1
    asm.op(0x54); // SLOAD pending
    asm.push_u64(4);
    asm.op(0x35); // assets
    asm.op(0x01); // ADD
    asm.op(0x90); // SWAP1 -> key on top
    asm.op(0x55); // SSTORE
    asm.op(0x00);

    asm.label("requestRedeem");
    emit_require_nonzero_arg(&mut asm, 4, "revert");
    emit_require_controller_or_operator(&mut asm, 0x44, "req_red_ok", "revert", OPERATOR_SLOT);
    asm.label("req_red_ok");
    emit_mapping_slot_for_calldata_key(&mut asm, 0x24, 4);
    asm.op(0x80);
    asm.op(0x54);
    asm.push_u64(4);
    asm.op(0x35);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("deposit3");
    emit_require_nonzero_arg(&mut asm, 4, "revert");
    emit_require_controller_or_operator(&mut asm, 0x44, "dep_ok", "revert", OPERATOR_SLOT);
    asm.label("dep_ok");
    emit_mapping_slot_for_calldata_key(&mut asm, 0x44, CLAIMABLE_SLOT);
    asm.op(0x80);
    asm.op(0x54); // claimable
    asm.push_u64(4);
    asm.op(0x35); // assets
    asm.op(0x90); // SWAP1 => claimable top
    asm.op(0x03); // SUB
    asm.op(0x90); // key on top
    asm.op(0x55); // SSTORE same claimable slot
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 1);
    asm.op(0x00);

    asm.label("redeem3");
    emit_require_nonzero_arg(&mut asm, 4, "revert");
    emit_require_controller_or_operator(&mut asm, 0x44, "red_ok", "revert", OPERATOR_SLOT);
    asm.label("red_ok");
    emit_mapping_slot_for_calldata_key(&mut asm, 0x44, CLAIMABLE_SLOT);
    asm.op(0x80);
    asm.op(0x54);
    asm.push_u64(4);
    asm.op(0x35);
    asm.op(0x90);
    asm.op(0x03);
    asm.op(0x90);
    asm.op(0x55);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 2);
    asm.op(0x00);

    asm.label("setOperator");
    emit_require_not_self_operator(&mut asm, "revert");
    asm.push_u64(1);
    asm.push_u64(OPERATOR_SLOT);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("isOperator");
    asm.op(0x00);

    for stub in [
        "pendingDepositRequest",
        "claimableDepositRequest",
        "pendingRedeemRequest",
        "claimableRedeemRequest",
        "mint3",
        "withdraw3",
        "share",
        "supportsInterface",
        "asset",
        "totalAssets",
        "convertToShares",
        "convertToAssets",
        "maxDeposit",
        "previewDeposit",
        "deposit2",
        "maxMint",
        "previewMint",
        "mint2",
        "maxWithdraw",
        "previewWithdraw",
        "maxRedeem",
        "previewRedeem",
    ] {
        asm.label(stub);
        asm.op(0x00);
    }
    asm.assemble()
}

fn build_single_function_contract(selector: u32, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, &[(selector, "entry")]);
    asm.label("entry");
    body(&mut asm);
    asm.assemble()
}

fn build_async_context_with_claim(claim_selector: u32, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let marker = if claim_selector == SEL_DEPOSIT_3 {
        SEL_REQUEST_DEPOSIT
    } else {
        SEL_REQUEST_REDEEM
    };
    let mut asm = Asm::default();
    emit_dispatcher(
        &mut asm,
        &[(marker, "marker"), (claim_selector, "claim_entry")],
    );
    asm.label("marker");
    asm.op(0x00);
    asm.label("claim_entry");
    body(&mut asm);
    asm.assemble()
}

// ---------------------------------------------------------------------------
// Offline tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_selectors_and_erc165_ids_match_official_spec() {
    assert_eq!(
        selector_u32("requestDeposit(uint256,address,address)"),
        SEL_REQUEST_DEPOSIT
    );
    assert_eq!(
        selector_u32("requestRedeem(uint256,address,address)"),
        SEL_REQUEST_REDEEM
    );
    assert_eq!(
        selector_u32("pendingDepositRequest(uint256,address)"),
        SEL_PENDING_DEPOSIT
    );
    assert_eq!(
        selector_u32("claimableDepositRequest(uint256,address)"),
        SEL_CLAIMABLE_DEPOSIT
    );
    assert_eq!(
        selector_u32("pendingRedeemRequest(uint256,address)"),
        SEL_PENDING_REDEEM
    );
    assert_eq!(
        selector_u32("claimableRedeemRequest(uint256,address)"),
        SEL_CLAIMABLE_REDEEM
    );
    assert_eq!(selector_u32("setOperator(address,bool)"), SEL_SET_OPERATOR);
    assert_eq!(selector_u32("isOperator(address,address)"), SEL_IS_OPERATOR);
    assert_eq!(
        selector_u32("deposit(uint256,address,address)"),
        SEL_DEPOSIT_3
    );
    assert_eq!(
        selector_u32("redeem(uint256,address,address)"),
        SEL_REDEEM_3
    );
    assert_eq!(selector_u32("mint(uint256,address,address)"), SEL_MINT_3);
    assert_eq!(
        selector_u32("withdraw(uint256,address,address)"),
        SEL_WITHDRAW_3
    );
    assert_eq!(selector_u32("share()"), SEL_SHARE);
    assert_eq!(
        selector_u32("supportsInterface(bytes4)"),
        SEL_SUPPORTS_INTERFACE
    );
    assert_eq!(hex4(SEL_SHARE), "0xa8d5fd65");
    assert_eq!(hex4(SEL_SUPPORTS_INTERFACE), "0x01ffc9a7");

    let operator_id = SEL_SET_OPERATOR ^ SEL_IS_OPERATOR;
    assert_eq!(operator_id, ID_ERC7540_OPERATOR);
    assert_eq!(hex4(operator_id), "0xe3bc4e65");

    let async_deposit_id = SEL_REQUEST_DEPOSIT
        ^ SEL_PENDING_DEPOSIT
        ^ SEL_CLAIMABLE_DEPOSIT
        ^ SEL_DEPOSIT_3
        ^ SEL_MINT_3;
    assert_eq!(async_deposit_id, ID_ERC7540_ASYNC_DEPOSIT);
    assert_eq!(hex4(async_deposit_id), "0xce3bbe50");

    let async_redeem_id = SEL_REQUEST_REDEEM ^ SEL_PENDING_REDEEM ^ SEL_CLAIMABLE_REDEEM;
    assert_eq!(async_redeem_id, ID_ERC7540_ASYNC_REDEEM);
    assert_eq!(hex4(async_redeem_id), "0x620ee8e4");

    let mut erc4626_id = 0u32;
    for sig in ERC4626_SIGNATURES {
        let sel = selector_u32(sig);
        erc4626_id ^= sel;
        assert_ne!(sel, 0);
    }
    assert_eq!(erc4626_id, 0x87dfe5a0);
    let erc7575_vault_id = erc4626_id ^ SEL_SHARE;
    assert_eq!(erc7575_vault_id, ID_ERC7575_VAULT);
    assert_eq!(hex4(erc7575_vault_id), "0x2f0a18c5");
    assert_eq!(selector_u32("vault(address)"), ID_ERC7575_SHARE);
}

#[test]
fn clean_erc7540_async_vault_has_no_findings() {
    let bytecode = build_clean_async_vault();
    let report = detect_contract(&bytecode);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(report.interfaces.has_erc7540_operator);
    assert!(report.interfaces.has_erc7540_async_deposit);
    assert!(report.interfaces.has_erc7540_async_redeem);
    assert!(report.interfaces.has_erc7575_share);
    assert_eq!(
        report.interfaces.detected_interface_ids,
        vec![
            "0x2f0a18c5".to_string(),
            "0x620ee8e4".to_string(),
            "0xce3bbe50".to_string(),
            "0xe3bc4e65".to_string(),
        ]
    );
}

#[test]
fn request_deposit_missing_owner_guard_is_flagged_critical() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
        .expect("spoof finding");
    assert_eq!(finding.severity, "Critical");
    assert_eq!(finding.selector, hex4(SEL_REQUEST_DEPOSIT));
}

#[test]
fn request_redeem_missing_guard_is_flagged() {
    let bytecode = build_single_function_contract(SEL_REQUEST_REDEEM, |asm| {
        emit_store_const(asm, 4, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_REQUEST_REDEEM)));
}

#[test]
fn deposit3_missing_controller_guard_is_flagged() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.push_u64(4);
        asm.op(0x35);
        asm.op(0x90);
        asm.op(0x03);
        asm.op(0x90);
        asm.op(0x55);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_DEPOSIT_3)));
}

#[test]
fn redeem3_missing_controller_guard_is_flagged() {
    let bytecode = build_async_context_with_claim(SEL_REDEEM_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_store_const(asm, 8, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_REDEEM_3)));
}

#[test]
fn origin_based_guard_is_rejected_for_async_request() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        asm.op(0x32); // ORIGIN
        asm.push_u64(0x44);
        asm.op(0x35);
        asm.op(0x14); // EQ
        asm.push_label("pass");
        asm.op(0x57); // JUMPI
        asm.jump_to("revert");
        asm.label("pass");
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
    );
}

#[test]
fn inverted_auth_guard_polarity_is_rejected() {
    // `if (CALLER == owner) revert;` leaves the mutation reachable from unauthenticated callers.
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        asm.op(0x33);
        asm.push_u64(0x44);
        asm.op(0x35);
        asm.op(0x14);
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
    );
}

#[test]
fn non_dominating_auth_guard_is_rejected() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        asm.op(0x33);
        asm.push_u64(0x44);
        asm.op(0x35);
        asm.op(0x14);
        asm.push_label("guarded");
        asm.op(0x57); // if caller == owner goto guarded
        // Unguarded fallthrough performs the mutation.
        emit_store_const(asm, 3, 1);
        asm.jump_to("done");
        asm.label("guarded");
        emit_store_const(asm, 3, 1);
        asm.label("done");
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
    );
}

#[test]
fn operator_mapping_only_guard_is_accepted() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_operator_mapping_slot(asm, 0x44, OPERATOR_SLOT);
        asm.op(0x54); // SLOAD
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57); // JUMPI
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
    );
}

#[test]
fn double_claim_without_writeback_is_flagged_critical() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x54); // SLOAD claimable
        asm.op(0x50); // POP
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim" && f.severity == "Critical")
    );
}

#[test]
fn double_claim_zero_write_to_mismatched_slot_is_flagged() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x54);
        asm.op(0x50);
        asm.push_u64(0);
        asm.push_u64(9); // wrong slot zeroed
        asm.op(0x55);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim")
    );
}

#[test]
fn double_claim_transient_tstore_does_not_clear_persistent_request() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80); // DUP1 -> [S, S]
        asm.op(0x54); // SLOAD -> [S, claimable]
        asm.op(0x50); // POP -> [S]
        asm.op(0x5f); // PUSH0 -> [S, 0]
        asm.op(0x90); // SWAP1 -> [0, S]
        asm.op(0x5d); // TSTORE key=S value=0 (transient only)
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim")
    );
}

#[test]
fn double_claim_clean_zero_writeback_is_accepted() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.op(0x50);
        asm.op(0x5f);
        asm.op(0x90);
        asm.op(0x55); // SSTORE same slot = 0
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim")
    );
}

#[test]
fn double_claim_clean_subtraction_writeback_is_accepted() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.push_u64(4);
        asm.op(0x35);
        asm.op(0x90);
        asm.op(0x03); // SUB
        asm.op(0x90);
        asm.op(0x55);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim")
    );
}

#[test]
fn redeem_double_claim_without_writeback_is_flagged() {
    let bytecode = build_async_context_with_claim(SEL_REDEEM_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x54);
        asm.op(0x50);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 2);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim"
                && f.selector == hex4(SEL_REDEEM_3))
    );
}

#[test]
fn fulfill_redeem_missing_curator_guard_is_flagged() {
    let sel = selector_u32("fulfillRedeem(uint256,uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        emit_store_const(asm, CLAIMABLE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
        .expect("fulfillment finding");
    assert_eq!(finding.severity, "Critical");
    assert_eq!(finding.function, "fulfillRedeem");
}

#[test]
fn fulfillment_origin_guard_is_rejected() {
    let sel = selector_u32("fulfillDeposit(uint256,uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        asm.push_u64(CURATOR_SLOT);
        asm.op(0x54);
        asm.op(0x32); // ORIGIN instead of CALLER
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, CLAIMABLE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
    );
}

#[test]
fn settle_epoch_inverted_guard_is_flagged() {
    let sel = selector_u32("settleEpoch(uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        asm.push_u64(CURATOR_SLOT);
        asm.op(0x54);
        asm.op(0x33);
        asm.op(0x14); // EQ
        asm.push_label("revert");
        asm.op(0x57); // if CALLER == curator revert (inverted)
        emit_store_const(asm, 9, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
    );
}

#[test]
fn settle_epoch_non_dominating_guard_is_flagged() {
    let sel = selector_u32("settleEpoch(uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        asm.push_u64(CURATOR_SLOT);
        asm.op(0x54);
        asm.op(0x33);
        asm.op(0x14);
        asm.push_label("guarded");
        asm.op(0x57);
        emit_store_const(asm, 9, 1);
        asm.jump_to("done");
        asm.label("guarded");
        emit_store_const(asm, 9, 1);
        asm.label("done");
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
    );
}

#[test]
fn fulfill_redeem_storage_owner_guard_is_accepted() {
    let sel = selector_u32("fulfillRedeem(uint256,uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        emit_require_storage_caller(asm, CURATOR_SLOT, "revert");
        emit_store_const(asm, CLAIMABLE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
    );
}

#[test]
fn fulfill_deposit_constant_owner_guard_is_accepted() {
    let sel = selector_u32("fulfillDeposit(uint256,uint256)");
    let bytecode = build_single_function_contract(sel, |asm| {
        asm.op(0x33); // CALLER
        asm.push_bytes(&[0x11; 20]); // immutable owner address
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, CLAIMABLE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
    );
}

#[test]
fn set_operator_missing_self_check_is_flagged_medium() {
    let bytecode = build_single_function_contract(SEL_SET_OPERATOR, |asm| {
        emit_store_const(asm, OPERATOR_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck")
        .expect("missing self-operator finding");
    assert_eq!(finding.severity, "Medium");
    assert_eq!(finding.selector, hex4(SEL_SET_OPERATOR));
}

#[test]
fn set_operator_inverted_self_check_is_flagged() {
    let bytecode = build_single_function_contract(SEL_SET_OPERATOR, |asm| {
        asm.op(0x33);
        asm.push_u64(4);
        asm.op(0x35);
        asm.op(0x14); // EQ
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57); // reverts when operator != caller
        emit_store_const(asm, OPERATOR_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck")
    );
}

#[test]
fn set_operator_with_self_revert_guard_is_accepted() {
    let bytecode = build_single_function_contract(SEL_SET_OPERATOR, |asm| {
        emit_require_not_self_operator(asm, "revert");
        emit_store_const(asm, OPERATOR_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck")
    );
}

#[test]
fn async_deposit_missing_zero_guard_is_flagged_medium() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.push_u64(4);
        asm.op(0x35);
        asm.op(0x90);
        asm.op(0x03);
        asm.op(0x90);
        asm.op(0x55);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck")
        .expect("missing zero-guard finding");
    assert_eq!(finding.severity, "Medium");
    assert_eq!(finding.selector, hex4(SEL_DEPOSIT_3));
}

#[test]
fn async_redeem_zero_guard_is_accepted() {
    let bytecode = build_async_context_with_claim(SEL_REDEEM_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.push_u64(4);
        asm.op(0x35);
        asm.op(0x90);
        asm.op(0x03);
        asm.op(0x90);
        asm.op(0x55);
        emit_store_const(asm, SHARE_BALANCE_SLOT, 2);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck")
    );
}

#[test]
fn plain_synchronous_erc4626_non_fp_is_clean() {
    let mut asm = Asm::default();
    let funcs = [
        (selector_u32("deposit(uint256,address)"), "deposit2"),
        (SEL_REDEEM_3, "redeem3"),
        (SEL_WITHDRAW_3, "withdraw3"),
        (SEL_SHARE, "share"),
        (selector_u32("asset()"), "asset"),
        (selector_u32("totalAssets()"), "totalAssets"),
    ];
    emit_dispatcher(&mut asm, &funcs);
    asm.label("deposit2");
    asm.push_u64(4);
    asm.op(0x35); // assets
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 1);
    asm.op(0x00);
    asm.label("redeem3");
    // Synchronous ERC-4626 redeem reads totalSupply/totalAssets-like static slots.
    asm.push_u64(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.push_u64(2);
    asm.op(0x54);
    asm.op(0x50);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 0);
    asm.op(0x00);
    for stub in ["withdraw3", "share", "asset", "totalAssets"] {
        asm.label(stub);
        asm.op(0x00);
    }
    let bytecode = asm.assemble();
    let report = detect_contract(&bytecode);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(!report.interfaces.has_erc7540_async_deposit);
    assert!(!report.interfaces.has_erc7540_async_redeem);
}

#[test]
fn cbor_metadata_does_not_spoof_or_hide_findings() {
    let mut clean = build_clean_async_vault();
    // Append a valid solc-style CBOR auxdata map containing ascii selector-like bytes.
    let mut cbor = vec![0xa2];
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[0x42; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    clean.extend_from_slice(&cbor);
    clean.extend_from_slice(&len.to_be_bytes());
    let clean_report = detect_contract(&clean);
    assert!(clean_report.findings.is_empty());
    assert!(clean_report.exec_len < clean_report.raw_len);

    let mut vulnerable = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    vulnerable.extend_from_slice(&cbor);
    vulnerable.extend_from_slice(&len.to_be_bytes());
    let vulnerable_report = detect_contract(&vulnerable);
    assert!(
        vulnerable_report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof")
    );
}

#[test]
fn unreachable_appended_code_is_not_analyzed() {
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, &[(SEL_REQUEST_DEPOSIT, "safe")]);
    asm.label("safe");
    emit_require_controller_or_operator(&mut asm, 0x44, "ok", "revert", OPERATOR_SLOT);
    asm.label("ok");
    emit_store_const(&mut asm, 3, 1);
    asm.op(0x00);
    // Unreachable dead block containing an unprotected mutation and another selector.
    asm.label("dead");
    emit_store_const(&mut asm, 3, 9);
    asm.op(0x00);
    let bytecode = asm.assemble();
    let report = detect_contract(&bytecode);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report_a = detect_contract(&bytecode);
    let report_b = detect_contract(&bytecode);
    let json_a = report_json(&report_a);
    let json_b = report_json(&report_b);
    assert_eq!(json_a, json_b);
    let parsed: serde_json::Value = serde_json::from_str(&json_a).expect("valid json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["bounded"], true);
    assert!(parsed["findings"].as_array().is_some_and(|a| !a.is_empty()));
    let findings = &report_a.findings;
    let mut sorted = findings.clone();
    sorted.sort_by(|a, b| {
        (
            &a.detector,
            &a.selector,
            a.entry_pc,
            a.evidence_pc,
            &a.message,
        )
            .cmp(&(
                &b.detector,
                &b.selector,
                b.entry_pc,
                b.evidence_pc,
                &b.message,
            ))
    });
    assert_eq!(findings, &sorted);
}

#[test]
fn combined_vulnerable_vault_emits_all_detector_families() {
    let fulfill_sel = selector_u32("fulfillRedeem(uint256,uint256)");
    let mut asm = Asm::default();
    let mut funcs: Vec<(u32, &str)> = vec![
        (SEL_REQUEST_DEPOSIT, "requestDeposit"),
        (SEL_REQUEST_REDEEM, "requestRedeem"),
        (SEL_SET_OPERATOR, "setOperator"),
        (SEL_DEPOSIT_3, "deposit3"),
        (fulfill_sel, "fulfillRedeem"),
    ];
    funcs.sort_by_key(|(s, _)| *s);
    emit_dispatcher(&mut asm, &funcs);

    asm.label("requestDeposit");
    emit_store_const(&mut asm, 3, 1);
    asm.op(0x00);

    asm.label("requestRedeem");
    emit_store_const(&mut asm, 4, 1);
    asm.op(0x00);

    asm.label("deposit3");
    // No zero guard, no auth guard, no claimable writeback.
    emit_mapping_slot_for_calldata_key(&mut asm, 0x44, CLAIMABLE_SLOT);
    asm.op(0x54);
    asm.op(0x50);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 1);
    asm.op(0x00);

    asm.label("setOperator");
    emit_store_const(&mut asm, OPERATOR_SLOT, 1);
    asm.op(0x00);

    asm.label("fulfillRedeem");
    emit_store_const(&mut asm, CLAIMABLE_SLOT, 1);
    asm.op(0x00);

    let report = detect_contract(&asm.assemble());
    let detectors: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect();
    assert!(detectors.contains("UnprotectedAsyncControllerOrOperatorSpoof"));
    assert!(detectors.contains("AsyncVaultRequestDoubleClaim"));
    assert!(detectors.contains("UnprotectedAsyncRequestFulfillment"));
    assert!(detectors.contains("MissingAsyncVaultZeroShareOrSelfOperatorCheck"));
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_under_latency_budget() {
    let mut asm = Asm::default();
    // Dispatcher points at an entry with a tight loop and a large symbolic expression chain.
    emit_dispatcher(&mut asm, &[(SEL_REQUEST_DEPOSIT, "loop")]);
    asm.label("loop");
    asm.push_u64(1);
    asm.push_u64(2);
    for _ in 0..5_500 {
        asm.op(0x80); // DUP1
        asm.op(0x01); // ADD
        asm.op(0x50); // POP
    }
    emit_store_const(&mut asm, 3, 1);
    asm.label("loop_back");
    asm.jump_to("loop");
    // Pad with additional reachable-looking blocks containing pushes and ops.
    for i in 0..1_600 {
        asm.label(&format!("pad_{i}"));
        asm.push_u64(i as u64);
        asm.op(0x15); // ISZERO
        asm.op(0x50); // POP
        asm.op(0x00); // STOP
    }
    let bytecode = asm.assemble();
    assert!(
        bytecode.len() >= 24 * 1024,
        "adversarial fixture too small: {}",
        bytecode.len()
    );

    let start = Instant::now();
    let report = detect_contract(&bytecode);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis exceeded latency budget: {elapsed:?}"
    );
    assert!(report.bounded);
    assert_eq!(report.schema_version, 1);
}

#[test]
fn adversarial_data_section_spoof_with_24kib_tail_is_bounded() {
    let mut bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    // Large trailing garbage/data section, no valid CBOR length framing.
    while bytecode.len() < 24 * 1024 {
        bytecode.extend_from_slice(&[0x7f, 0xaa, 0xbb, 0xcc, 0xdd]);
    }
    let start = Instant::now();
    let report = detect_contract(&bytecode);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1));
    assert!(report.findings.is_empty());
}

// ---------------------------------------------------------------------------
// Red-team regression tests: arg offsets, Vyper layouts, partial claims,
// self-operator polarity, ERC-165 wildcard spoofing and decoy guards.
// ---------------------------------------------------------------------------

#[test]
fn request_deposit_and_redeem_receiver_arg1_guard_is_still_flagged() {
    for selector in [SEL_REQUEST_DEPOSIT, SEL_REQUEST_REDEEM] {
        let bytecode = build_single_function_contract(selector, |asm| {
            emit_require_nonzero_arg(asm, 4, "revert");
            asm.op(0x33); // CALLER
            asm.push_u64(0x24); // arg1 (controller/receiver), NOT the authorized arg2
            asm.op(0x35);
            asm.op(0x14);
            asm.push_label("pass");
            asm.op(0x57);
            asm.jump_to("revert");
            asm.label("pass");
            emit_store_const(asm, 3, 1);
            asm.op(0x00);
        });
        let report = detect_contract(&bytecode);
        assert!(
            report.findings.iter().any(|f| f.detector
                == "UnprotectedAsyncControllerOrOperatorSpoof"
                && f.selector == hex4(selector)),
            "arg1 receiver guard must not authorize {selector:#x}: {:?}",
            report.findings
        );
    }
}

#[test]
fn request_deposit_operator_mapping_on_arg1_is_still_flagged() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_operator_mapping_slot(asm, 0x24, OPERATOR_SLOT);
        asm.op(0x54);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_REQUEST_DEPOSIT)));
}

#[test]
fn request_deposit_vyper_operator_mapping_compound_or_guard_is_accepted() {
    let bytecode = build_single_function_contract(SEL_REQUEST_DEPOSIT, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        asm.op(0x33); // CALLER
        asm.push_u64(0x44);
        asm.op(0x35); // owner
        asm.op(0x14); // EQ
        emit_vyper_operator_mapping_slot(asm, 0x44, OPERATOR_SLOT);
        asm.op(0x54); // SLOAD isOperator mapping
        asm.op(0x17); // OR
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, 3, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncControllerOrOperatorSpoof"),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn request_deposit_decoy_guard_in_unrelated_function_is_still_flagged() {
    let mut asm = Asm::default();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_REQUEST_DEPOSIT, "requestDeposit"),
            (SEL_REQUEST_REDEEM, "decoy"),
        ],
    );
    asm.label("requestDeposit");
    emit_store_const(&mut asm, 3, 1);
    asm.op(0x00);
    asm.label("decoy");
    emit_require_controller_or_operator(&mut asm, 0x44, "ok", "revert", OPERATOR_SLOT);
    asm.label("ok");
    emit_store_const(&mut asm, 4, 1);
    asm.op(0x00);
    let report = detect_contract(&asm.assemble());
    assert!(report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_REQUEST_DEPOSIT)));
    assert!(!report.findings.iter().any(|f| f.detector
        == "UnprotectedAsyncControllerOrOperatorSpoof"
        && f.selector == hex4(SEL_REQUEST_REDEEM)));
}

#[test]
fn double_claim_push1_zero_full_clear_is_accepted() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.op(0x50);
        asm.push_bytes(&[0x00]); // explicit PUSH1 0x00
        asm.op(0x90);
        asm.op(0x55); // SSTORE same slot = 0
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim"),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn transient_tstore_double_claim_is_still_flagged_critical() {
    let bytecode = build_async_context_with_claim(SEL_DEPOSIT_3, |asm| {
        emit_require_nonzero_arg(asm, 4, "revert");
        emit_require_controller_or_operator(asm, 0x44, "ok", "revert", OPERATOR_SLOT);
        asm.label("ok");
        emit_mapping_slot_for_calldata_key(asm, 0x44, CLAIMABLE_SLOT);
        asm.op(0x80);
        asm.op(0x54);
        asm.op(0x50);
        asm.op(0x5f);
        asm.op(0x90);
        asm.op(0x5d); // TSTORE transient only, persistent claim slot intact
        emit_store_const(asm, SHARE_BALANCE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "AsyncVaultRequestDoubleClaim" && f.severity == "Critical")
    );
}

#[test]
fn plain_synchronous_erc4626_full_interface_never_false_positives() {
    assert_eq!(selector_u32("deposit(uint256,address)"), 0x6e55_3f65);
    let labels = [
        "asset",
        "totalAssets",
        "convertToShares",
        "convertToAssets",
        "maxDeposit",
        "previewDeposit",
        "deposit2",
        "maxMint",
        "previewMint",
        "mint2",
        "maxWithdraw",
        "previewWithdraw",
        "withdraw3",
        "maxRedeem",
        "previewRedeem",
        "redeem3",
    ];
    let mut asm = Asm::default();
    let funcs: Vec<(u32, &str)> = ERC4626_SIGNATURES
        .iter()
        .zip(labels)
        .map(|(sig, label)| (selector_u32(sig), label))
        .collect();
    emit_dispatcher(&mut asm, &funcs);

    asm.label("deposit2");
    asm.push_u64(4);
    asm.op(0x35); // assets
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 1);
    asm.op(0x00);

    asm.label("redeem3");
    asm.push_u64(1);
    asm.op(0x54); // totalSupply-like read
    asm.op(0x50);
    emit_store_const(&mut asm, SHARE_BALANCE_SLOT, 0);
    asm.op(0x00);

    for label in labels {
        if label != "deposit2" && label != "redeem3" {
            asm.label(label);
            asm.op(0x00);
        }
    }
    let bytecode = asm.assemble();
    let report = detect_contract(&bytecode);
    assert!(
        report.findings.is_empty(),
        "sync ERC-4626 false positive: {:?}",
        report.findings
    );
    assert!(!report.interfaces.has_erc7540_async_deposit);
    assert!(!report.interfaces.has_erc7540_async_redeem);
}

#[test]
fn fulfillment_accepts_push15_through_push20_curator_constants() {
    let sel = selector_u32("fulfillDeposit(uint256,uint256)");
    for width in 15..=20usize {
        let bytes = vec![0x11u8; width];
        let bytecode = build_single_function_contract(sel, |asm| {
            asm.op(0x33); // CALLER
            asm.push_bytes(&bytes);
            asm.op(0x14);
            asm.op(0x15);
            asm.push_label("revert");
            asm.op(0x57);
            emit_store_const(asm, CLAIMABLE_SLOT, 1);
            asm.op(0x00);
        });
        let report = detect_contract(&bytecode);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment"),
            "PUSH{width} curator wrongly flagged: {:?}",
            report.findings
        );
    }
}

#[test]
fn fulfillment_accepts_push16_leading_zero_curator() {
    let sel = selector_u32("fulfillRedeem(uint256,uint256)");
    let mut bytes = vec![0u8; 14];
    bytes.extend_from_slice(&[0x12, 0x34]);
    let bytecode = build_single_function_contract(sel, |asm| {
        asm.op(0x33); // CALLER
        asm.push_bytes(&bytes);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, CLAIMABLE_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment"),
        "PUSH16 leading-zero curator wrongly flagged: {:?}",
        report.findings
    );
}

#[test]
fn fulfillment_accepts_curator_mapping_solidity_and_vyper_orders() {
    let sel = selector_u32("settleEpoch(uint256)");
    for vyper in [false, true] {
        let bytecode = build_single_function_contract(sel, |asm| {
            if vyper {
                emit_caller_mapping_slot_vyper(asm, CURATOR_SLOT);
            } else {
                emit_caller_mapping_slot_solidity(asm, CURATOR_SLOT);
            }
            asm.op(0x54);
            asm.op(0x15);
            asm.push_label("revert");
            asm.op(0x57);
            emit_store_const(asm, 9, 1);
            asm.op(0x00);
        });
        let report = detect_contract(&bytecode);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == "UnprotectedAsyncRequestFulfillment"),
            "curator mapping (vyper={vyper}) wrongly flagged: {:?}",
            report.findings
        );
    }
}

#[test]
fn fulfillment_decoy_guard_in_another_function_is_still_flagged() {
    let fulfill_sel = selector_u32("fulfillRedeem(uint256,uint256)");
    let mut asm = Asm::default();
    emit_dispatcher(
        &mut asm,
        &[(fulfill_sel, "fulfill"), (SEL_REQUEST_DEPOSIT, "decoy")],
    );
    asm.label("fulfill");
    emit_store_const(&mut asm, CLAIMABLE_SLOT, 1);
    asm.op(0x00);
    asm.label("decoy");
    emit_require_storage_caller(&mut asm, CURATOR_SLOT, "revert");
    emit_store_const(&mut asm, 3, 1);
    asm.op(0x00);
    let report = detect_contract(&asm.assemble());
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "UnprotectedAsyncRequestFulfillment")
        .expect("fulfillment finding despite decoy guard elsewhere");
    assert_eq!(finding.function, "fulfillRedeem");
}

#[test]
fn set_operator_reversed_operand_order_self_guard_is_accepted() {
    let bytecode = build_single_function_contract(SEL_SET_OPERATOR, |asm| {
        asm.push_u64(4);
        asm.op(0x35); // operator
        asm.op(0x33); // CALLER
        asm.op(0x14); // operator == CALLER
        asm.push_label("revert");
        asm.op(0x57);
        emit_store_const(asm, OPERATOR_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "MissingAsyncVaultZeroShareOrSelfOperatorCheck"),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn set_operator_inverted_eq_accepts_self_is_flagged() {
    let bytecode = build_single_function_contract(SEL_SET_OPERATOR, |asm| {
        asm.op(0x33); // CALLER
        asm.push_u64(4);
        asm.op(0x35); // operator
        asm.op(0x14); // CALLER == operator
        asm.push_label("ok");
        asm.op(0x57); // if operator == caller jump ok (allows self-operator)
        asm.jump_to("revert");
        asm.label("ok");
        emit_store_const(asm, OPERATOR_SLOT, 1);
        asm.op(0x00);
    });
    let report = detect_contract(&bytecode);
    assert!(report.findings.iter().any(|f| f.detector
        == "MissingAsyncVaultZeroShareOrSelfOperatorCheck"
        && f.selector == hex4(SEL_SET_OPERATOR)));
}

#[test]
fn supports_interface_wildcard_true_is_rejected() {
    let bytecode = build_single_function_contract(SEL_SUPPORTS_INTERFACE, |asm| {
        asm.push_u64(4);
        asm.op(0x35); // interfaceId
        asm.push_selector(0xffff_ffff);
        asm.op(0x14); // EQ
        asm.push_label("wild");
        asm.op(0x57);
        asm.push_u64(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // RETURN false
        asm.label("wild");
        asm.push_u64(1);
        asm.op(0x5f);
        asm.op(0x52); // MSTORE 0 = 1
        asm.push_u64(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // RETURN true
    });
    let report = detect_contract(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == "WildcardSupportsInterfaceSpoof"
                && f.selector == hex4(SEL_SUPPORTS_INTERFACE)),
        "wildcard supportsInterface not rejected: {:?}",
        report.findings
    );
    assert!(report.interfaces.detected_interface_ids.is_empty());
}

#[test]
fn supports_interface_unconditional_true_and_wildcard_false_rejection() {
    let unconditional = build_single_function_contract(SEL_SUPPORTS_INTERFACE, |asm| {
        asm.push_u64(1);
        asm.op(0x5f);
        asm.op(0x52);
        asm.push_u64(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // unconditional return true
    });
    assert!(
        detect_contract(&unconditional)
            .findings
            .iter()
            .any(|f| f.detector == "WildcardSupportsInterfaceSpoof")
    );

    let rejects_wildcard = build_single_function_contract(SEL_SUPPORTS_INTERFACE, |asm| {
        asm.push_u64(4);
        asm.op(0x35);
        asm.push_selector(0xffff_ffff);
        asm.op(0x14);
        asm.push_label("reject");
        asm.op(0x57);
        asm.push_u64(1);
        asm.op(0x5f);
        asm.op(0x52);
        asm.push_u64(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // returns true for non-wildcard IDs
        asm.label("reject");
        asm.push_u64(0x20);
        asm.op(0x5f);
        asm.op(0xf3); // returns false for 0xffffffff
    });
    let report = detect_contract(&rejects_wildcard);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == "WildcardSupportsInterfaceSpoof"),
        "valid ERC-165 rejection flagged: {:?}",
        report.findings
    );
}
