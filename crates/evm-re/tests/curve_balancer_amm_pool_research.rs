//! Stage-3 research analyzer for Curve StableSwap and Balancer multi-asset AMM pools.
//!
//! This file is intentionally self-contained: it reuses `evm_re`'s disassembly, metadata
//! stripping, CFG and dispatcher recovery, then layers a bounded, reachable-only and
//! polarity-aware security analyzer on top. Every selector used by tests is verified against
//! an independent Keccak-256 computation.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::keccak256_hex;
use evm_re::opcode::decode_opcode;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Canonical selectors and constants
// ---------------------------------------------------------------------------

const SEL_GET_VIRTUAL_PRICE: [u8; 4] = [0xbb, 0x7b, 0x8b, 0x80];
const SEL_REMOVE_LIQUIDITY: [u8; 4] = [0x5b, 0x36, 0x38, 0x9c];
const SEL_REMOVE_LIQUIDITY_ONE_COIN: [u8; 4] = [0x1a, 0x4d, 0x01, 0xd2];
const SEL_RAMP_A: [u8; 4] = [0x3c, 0x15, 0x7e, 0x64];
const SEL_GET_RATE: [u8; 4] = [0x67, 0x9a, 0xef, 0xce];
const SEL_RECEIVE_FLASH_LOAN: [u8; 4] = [0xf0, 0x4f, 0x27, 0x07];
const SEL_ON_JOIN_POOL: [u8; 4] = [0xd5, 0xc0, 0x96, 0xc4];
const SEL_ON_EXIT_POOL: [u8; 4] = [0x74, 0xf3, 0xb0, 0x09];
const SEL_ON_SWAP: [u8; 4] = [0x9d, 0x2c, 0x11, 0x0c];

// Archetype helpers referenced by the research scope.
const SEL_ADD_LIQUIDITY: [u8; 4] = [0x0b, 0x4c, 0x7e, 0x4d];
const SEL_EXCHANGE: [u8; 4] = [0x3d, 0xf0, 0x21, 0x24];
const SEL_GET_POOL_TOKENS: [u8; 4] = [0xf9, 0x4d, 0x46, 0x68];

const BALANCER_VAULT: [u8; 20] = [
    0xba, 0x12, 0x22, 0x22, 0x22, 0x22, 0x8d, 0x8b, 0xa4, 0x45, 0x95, 0x8a, 0x75, 0xa0, 0x70, 0x4d,
    0x56, 0x6b, 0xf2, 0xc8,
];
const OTHER_ADDRESS: [u8; 20] = [0x11; 20];
const RECIPIENT_ADDRESS: [u8; 20] = [0x22; 20];

const MIN_RAMP_TIME: u64 = 86_400;
const MAX_LOOP_CAP: u64 = 1_024;
const MAX_REACHABLE_BLOCKS: usize = 2_048;
const MAX_ANALYSIS_FUNCTIONS: usize = 256;
const MAX_ADVERSARIAL_BYTES: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    #[serde(rename = "Medium")]
    Medium,
    #[serde(rename = "High")]
    High,
    #[serde(rename = "Critical")]
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Finding {
    detector: &'static str,
    severity: Severity,
    selector: String,
    entry_pc: usize,
    pc: usize,
    summary: String,
    evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FunctionReport {
    selector: String,
    entry_pc: usize,
    reachable_blocks: usize,
    mutability: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AnalysisReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    functions: Vec<FunctionReport>,
    findings: Vec<Finding>,
}

fn report_json(report: &AnalysisReport) -> String {
    serde_json::to_string_pretty(report).expect("analysis report serializes deterministically")
}

// ---------------------------------------------------------------------------
// Symbolic stack expressions and per-block lifting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    Caller,
    Origin,
    Timestamp,
    SLoad(Box<Expr>),
    TLoad(Box<Expr>),
    Calldata(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    CallResult(Box<Expr>),
    Unknown,
}

impl Expr {
    fn minor(&self) -> Option<u64> {
        let Expr::Const(w) = self else {
            return None;
        };
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&w[24..]);
        Some(u64::from_be_bytes(tail))
    }

    fn is_zero(&self) -> bool {
        matches!(self, Expr::Const(w) if w.iter().all(|&b| b == 0))
    }

    fn is_address_const(&self) -> Option<[u8; 20]> {
        let Expr::Const(w) = self else {
            return None;
        };
        if w[..12].iter().any(|&b| b != 0) {
            return None;
        }
        let mut out = [0u8; 20];
        out.copy_from_slice(&w[12..]);
        if out.iter().all(|&b| b == 0) {
            None
        } else {
            Some(out)
        }
    }
}

fn boxed(e: Expr) -> Box<Expr> {
    Box::new(e)
}

fn push_word(stack: &mut Vec<Expr>, w: [u8; 32]) {
    stack.push(Expr::Const(w));
}

fn pop_or_unknown(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

#[derive(Debug, Clone)]
struct StoreEvent {
    block_pc: usize,
    order: usize,
    pc: usize,
    slot: Option<[u8; 32]>,
    value: Expr,
}

#[derive(Debug, Clone)]
struct LoadEvent {
    block_pc: usize,
    order: usize,
    pc: usize,
    slot: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
    Create,
    Create2,
    SelfDestruct,
}

#[derive(Debug, Clone)]
struct CallEvent {
    block_pc: usize,
    order: usize,
    pc: usize,
    kind: CallKind,
    value: Option<Expr>,
}

#[derive(Debug, Clone)]
struct JumpiCond {
    pc: usize,
    cond: Expr,
}

#[derive(Debug, Clone, Default)]
struct BlockLift {
    sstores: Vec<StoreEvent>,
    tstores: Vec<StoreEvent>,
    sloads: Vec<LoadEvent>,
    tloads: Vec<LoadEvent>,
    calls: Vec<CallEvent>,
    jumpi: Option<JumpiCond>,
}

fn lift_block(insns: &[Instruction], block_pc: usize) -> BlockLift {
    let mut out = BlockLift::default();
    let mut stack: Vec<Expr> = Vec::new();

    for (order, insn) in insns.iter().enumerate() {
        let b = insn.opcode.byte;
        match b {
            0x5f => push_word(&mut stack, [0u8; 32]),
            0x60..=0x7f => {
                if let Some(w) = insn.imm_as_word32() {
                    push_word(&mut stack, w);
                } else {
                    stack.push(Expr::Unknown);
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    stack.push(Expr::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x01 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Add(boxed(c), boxed(a)));
            }
            0x02 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Mul(boxed(c), boxed(a)));
            }
            0x03 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Sub(boxed(c), boxed(a)));
            }
            0x04 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Div(boxed(c), boxed(a)));
            }
            0x10 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Lt(boxed(a), boxed(c)));
            }
            0x11 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Gt(boxed(a), boxed(c)));
            }
            0x14 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                stack.push(Expr::Eq(boxed(a), boxed(c)));
            }
            0x15 | 0x19 => {
                let a = pop_or_unknown(&mut stack);
                stack.push(Expr::Not(boxed(a)));
            }
            0x30 => stack.push(Expr::Unknown),
            0x32 => stack.push(Expr::Origin),
            0x33 => stack.push(Expr::Caller),
            0x35 => {
                let off = pop_or_unknown(&mut stack);
                stack.push(Expr::Calldata(boxed(off)));
            }
            0x42 => stack.push(Expr::Timestamp),
            0x50 => {
                let _ = pop_or_unknown(&mut stack);
            }
            0x52 | 0x53 => {
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
            }
            0x54 => {
                let key = pop_or_unknown(&mut stack);
                out.sloads.push(LoadEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    slot: static_slot(&key),
                });
                stack.push(Expr::SLoad(boxed(key)));
            }
            0x55 => {
                let key = pop_or_unknown(&mut stack);
                let value = pop_or_unknown(&mut stack);
                out.sstores.push(StoreEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    slot: static_slot(&key),
                    value,
                });
            }
            0x5c => {
                let key = pop_or_unknown(&mut stack);
                out.tloads.push(LoadEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    slot: static_slot(&key),
                });
                stack.push(Expr::TLoad(boxed(key)));
            }
            0x5d => {
                let key = pop_or_unknown(&mut stack);
                let value = pop_or_unknown(&mut stack);
                out.tstores.push(StoreEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    slot: static_slot(&key),
                    value,
                });
            }
            0x56 => {
                let _ = pop_or_unknown(&mut stack);
            }
            0x57 => {
                let _dest = pop_or_unknown(&mut stack);
                let cond = pop_or_unknown(&mut stack);
                out.jumpi = Some(JumpiCond { pc: insn.pc, cond });
            }
            0xf0 => {
                let value = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
                out.calls.push(CallEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    kind: CallKind::Create,
                    value: Some(value),
                });
                stack.push(Expr::Unknown);
            }
            0xf5 => {
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
                out.calls.push(CallEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    kind: CallKind::Create2,
                    value: None,
                });
                stack.push(Expr::Unknown);
            }
            0xf1 | 0xf2 => {
                let _gas = pop_or_unknown(&mut stack);
                let target = pop_or_unknown(&mut stack);
                let value = pop_or_unknown(&mut stack);
                let _in_off = pop_or_unknown(&mut stack);
                let _in_size = pop_or_unknown(&mut stack);
                let _out_off = pop_or_unknown(&mut stack);
                let _out_size = pop_or_unknown(&mut stack);
                out.calls.push(CallEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    kind: if b == 0xf1 {
                        CallKind::Call
                    } else {
                        CallKind::CallCode
                    },
                    value: Some(value),
                });
                stack.push(Expr::CallResult(boxed(target)));
            }
            0xf4 | 0xfa => {
                let _gas = pop_or_unknown(&mut stack);
                let target = pop_or_unknown(&mut stack);
                let _in_off = pop_or_unknown(&mut stack);
                let _in_size = pop_or_unknown(&mut stack);
                let _out_off = pop_or_unknown(&mut stack);
                let _out_size = pop_or_unknown(&mut stack);
                out.calls.push(CallEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    kind: if b == 0xf4 {
                        CallKind::DelegateCall
                    } else {
                        CallKind::StaticCall
                    },
                    value: None,
                });
                stack.push(Expr::CallResult(boxed(target)));
            }
            0xff => {
                let _ = pop_or_unknown(&mut stack);
                out.calls.push(CallEvent {
                    block_pc,
                    order,
                    pc: insn.pc,
                    kind: CallKind::SelfDestruct,
                    value: None,
                });
            }
            0xf3 | 0xfd => {
                let _ = pop_or_unknown(&mut stack);
                let _ = pop_or_unknown(&mut stack);
            }
            0xfe | 0x00 => {}
            _ => {
                let info = decode_opcode(b);
                for _ in 0..info.inputs {
                    let _ = pop_or_unknown(&mut stack);
                }
                for _ in 0..info.outputs {
                    stack.push(Expr::Unknown);
                }
            }
        }
    }
    out
}

fn static_slot(expr: &Expr) -> Option<[u8; 32]> {
    match expr {
        Expr::Const(w) => Some(*w),
        _ => None,
    }
}

fn slot_label(slot: &[u8; 32]) -> String {
    let mut idx = 0;
    while idx < 31 && slot[idx] == 0 {
        idx += 1;
    }
    format!("0x{}", hex::encode(&slot[idx..]))
}

// ---------------------------------------------------------------------------
// Guards, dominance and predicate matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct GuardInfo {
    block_pc: usize,
    pc: usize,
    expr: Expr,
    nonzero: bool,
}

fn normalize_pred(mut expr: Expr, mut nonzero: bool) -> (Expr, bool) {
    loop {
        match expr {
            Expr::Not(inner) => {
                expr = *inner;
                nonzero = !nonzero;
            }
            other => {
                expr = other;
                break;
            }
        }
    }
    (expr, nonzero)
}

fn is_revert_sink(
    cfg: &ControlFlowGraph,
    pc: usize,
    depth: usize,
    seen: &mut BTreeSet<usize>,
) -> bool {
    if depth > 4 || !seen.insert(pc) {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1 && !block.has_dynamic_jump {
        let edge = &block.edges[0];
        if matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough)
            && is_revert_sink(cfg, edge.target_pc, depth + 1, seen)
        {
            return true;
        }
    }
    false
}

fn extract_guards(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    lifts: &BTreeMap<usize, BlockLift>,
) -> Vec<GuardInfo> {
    let mut guards = Vec::new();
    for &block_pc in reachable {
        let Some(jc) = lifts.get(&block_pc).and_then(|b| b.jumpi.as_ref()) else {
            continue;
        };
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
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
        let true_rejects = true_pc.is_some_and(|t| {
            let mut seen = BTreeSet::new();
            is_revert_sink(cfg, t, 0, &mut seen)
        });
        let false_rejects = false_pc.is_some_and(|t| {
            let mut seen = BTreeSet::new();
            is_revert_sink(cfg, t, 0, &mut seen)
        });
        if true_rejects == false_rejects {
            continue;
        }
        // The non-reverting edge is the continuation path.
        let required_nonzero = !true_rejects;
        let (expr, nonzero) = normalize_pred(jc.cond.clone(), required_nonzero);
        guards.push(GuardInfo {
            block_pc,
            pc: jc.pc,
            expr,
            nonzero,
        });
    }
    guards
}

/// True iff `guard_pc` lies on every reachable path from `entry_pc` to `target_pc`.
fn block_dominates(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    entry_pc: usize,
    guard_pc: usize,
    target_pc: usize,
) -> bool {
    if guard_pc == target_pc || !reachable.contains(&guard_pc) || !reachable.contains(&target_pc) {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if entry_pc != guard_pc {
        visited.insert(entry_pc);
        queue.push_back(entry_pc);
    }
    while let Some(pc) = queue.pop_front() {
        if pc == target_pc {
            return false;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            let t = edge.target_pc;
            if t != guard_pc && reachable.contains(&t) && visited.insert(t) {
                queue.push_back(t);
            }
        }
    }
    true
}

fn is_caller_eq_operand(expr: &Expr) -> bool {
    let Expr::Eq(a, b) = expr else {
        return false;
    };
    let matches_caller = |e: &Expr| matches!(e, Expr::Caller);
    let matches_operand = |e: &Expr| {
        e.is_address_const().is_some() || matches!(e, Expr::SLoad(_)) || matches!(e, Expr::TLoad(_))
    };
    (matches_caller(a) && matches_operand(b)) || (matches_caller(b) && matches_operand(a))
}

fn is_admin_guard(g: &GuardInfo) -> bool {
    g.nonzero && is_caller_eq_operand(&g.expr)
}

fn is_vault_guard(g: &GuardInfo) -> bool {
    if !g.nonzero {
        return false;
    }
    let Expr::Eq(a, b) = &g.expr else {
        return false;
    };
    let matches_vault_operand = |e: &Expr| {
        e.is_address_const()
            .is_some_and(|addr| addr == BALANCER_VAULT)
            || matches!(e, Expr::SLoad(_))
            || matches!(e, Expr::TLoad(_))
    };
    (matches!(a.as_ref(), Expr::Caller) && matches_vault_operand(b))
        || (matches!(b.as_ref(), Expr::Caller) && matches_vault_operand(a))
}

fn expr_contains_timestamp(expr: &Expr) -> bool {
    match expr {
        Expr::Timestamp => true,
        Expr::SLoad(e)
        | Expr::TLoad(e)
        | Expr::Calldata(e)
        | Expr::Not(e)
        | Expr::CallResult(e) => expr_contains_timestamp(e),
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Div(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Eq(a, b) => expr_contains_timestamp(a) || expr_contains_timestamp(b),
        Expr::Const(_) | Expr::Caller | Expr::Origin | Expr::Unknown => false,
    }
}

fn is_future_minus_timestamp(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Sub(a, b)
            if matches!(b.as_ref(), Expr::Timestamp) && !expr_contains_timestamp(a)
    )
}

fn add_timestamp_const_value(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Add(a, b) => match (a.as_ref(), b.as_ref()) {
            (Expr::Timestamp, Expr::Const(w)) | (Expr::Const(w), Expr::Timestamp) => {
                let c = Expr::Const(*w);
                c.minor()
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_timestamp_ramp_guard(g: &GuardInfo) -> bool {
    let relation_ok = |expr: &Expr, nonzero: bool| -> bool {
        // Interpret the required condition as a relation between ramp end and
        // block.timestamp, enforcing a minimum delay >= MIN_RAMP_TIME.
        let check_ge = |lhs: &Expr, rhs: &Expr| -> bool {
            if is_future_minus_timestamp(lhs) {
                return rhs
                    .minor()
                    .is_some_and(|min_time| min_time >= MIN_RAMP_TIME);
            }
            if let Some(min_time) = add_timestamp_const_value(rhs)
                && min_time >= MIN_RAMP_TIME
                && !expr_contains_timestamp(lhs)
            {
                return true;
            }
            false
        };
        let check_le = |lhs: &Expr, rhs: &Expr| -> bool {
            if let Some(min_time) = add_timestamp_const_value(lhs)
                && min_time >= MIN_RAMP_TIME
                && !expr_contains_timestamp(rhs)
            {
                return true;
            }
            false
        };
        match expr {
            Expr::Lt(a, b) => {
                if nonzero {
                    // a < b is an upper-bound check on the ramp duration, not a
                    // minimum-delay guard.
                    false
                } else {
                    // NOT(a < b) => a >= b
                    check_ge(a, b) || check_le(b, a)
                }
            }
            Expr::Gt(a, b) => {
                if nonzero {
                    // a > b is a valid strict lower-bound when it encodes
                    // future_time > TIMESTAMP + min.
                    check_ge(a, b) || check_le(b, a)
                } else {
                    // NOT(a > b) => a <= b
                    check_le(a, b) || check_ge(b, a)
                }
            }
            Expr::Eq(a, b) => {
                let _ = (a, b);
                false
            }
            _ => false,
        }
    };

    relation_ok(&g.expr, g.nonzero)
}

fn is_unlocked_lock_const(expr: &Expr) -> bool {
    matches!(expr.minor(), Some(v) if v == 0 || v == 2)
}

/// Returns the storage slot of a correctly-polarized reentrancy lock guard.
/// The required continuation predicate must be `SLOAD(slot) == c` where `c`
/// is an unlocked marker (0 or Vyper's 2). Inverted checks such as
/// `require(lock != 0)` normalize to `Eq(..., nonzero = false)` and are
/// deliberately rejected.
fn lock_guard_slot(g: &GuardInfo) -> Option<[u8; 32]> {
    if !g.nonzero {
        return None;
    }
    let Expr::Eq(a, b) = &g.expr else {
        return None;
    };
    let slot_of = |e: &Expr| match e {
        Expr::SLoad(inner) | Expr::TLoad(inner) => static_slot(inner),
        _ => None,
    };
    if let Some(slot) = slot_of(a)
        && is_unlocked_lock_const(b)
    {
        return Some(slot);
    }
    if let Some(slot) = slot_of(b)
        && is_unlocked_lock_const(a)
    {
        return Some(slot);
    }
    None
}

/// Slots the exit function uses as its own reentrancy lock.
fn exit_lock_slots(f: &FunctionModel) -> BTreeSet<[u8; 32]> {
    let mut guard_slots = BTreeSet::new();
    for g in &f.guards {
        if let Some(slot) = lock_guard_slot(g) {
            guard_slots.insert(slot);
        }
    }
    let mut stored_small = BTreeSet::new();
    let mut stored_strong = BTreeSet::new();
    for lift in f.lifts.values() {
        for ev in lift.sstores.iter().chain(lift.tstores.iter()) {
            let Some(slot) = ev.slot else {
                continue;
            };
            if let Some(v) = ev.value.minor() {
                if v <= 3 {
                    stored_small.insert(slot);
                }
                if v == 2 || v == 3 {
                    stored_strong.insert(slot);
                }
            }
        }
    }
    let mut slots = stored_strong;
    slots.extend(guard_slots.intersection(&stored_small).copied());
    slots
}

/// Balancer V2's vault-context probe (`STATICCALL` to the Vault gated by
/// success/failure) is also a valid oracle read guard.
fn is_vault_context_guard(g: &GuardInfo) -> bool {
    if !g.nonzero {
        return false;
    }
    match &g.expr {
        Expr::CallResult(inner) => inner
            .is_address_const()
            .is_some_and(|addr| addr == BALANCER_VAULT),
        _ => false,
    }
}

fn guard_matches_vault(g: &GuardInfo) -> bool {
    is_vault_guard(g)
}

fn function_has_dominating_guard(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    entry_pc: usize,
    target_block: usize,
    guards: &[GuardInfo],
    matcher: impl Fn(&GuardInfo) -> bool,
) -> Option<usize> {
    guards.iter().find_map(|g| {
        if matcher(g) && block_dominates(cfg, reachable, entry_pc, g.block_pc, target_block) {
            Some(g.pc)
        } else {
            None
        }
    })
}

// ---------------------------------------------------------------------------
// Function model and analysis helpers
// ---------------------------------------------------------------------------

struct FunctionModel {
    selector: [u8; 4],
    selector_hex: String,
    entry_pc: usize,
    reachable: BTreeSet<usize>,
    lifts: BTreeMap<usize, BlockLift>,
    guards: Vec<GuardInfo>,
}

impl FunctionModel {
    fn is_selector(&self, sel: [u8; 4]) -> bool {
        self.selector == sel
    }

    fn static_stores(&self) -> BTreeSet<[u8; 32]> {
        let mut slots = BTreeSet::new();
        for lift in self.lifts.values() {
            for ev in lift.sstores.iter().chain(lift.tstores.iter()) {
                if let Some(s) = ev.slot {
                    slots.insert(s);
                }
            }
        }
        slots
    }

    fn static_reads(&self) -> BTreeSet<[u8; 32]> {
        let mut slots = BTreeSet::new();
        for lift in self.lifts.values() {
            for ev in lift.sloads.iter().chain(lift.tloads.iter()) {
                if let Some(s) = ev.slot {
                    slots.insert(s);
                }
            }
        }
        slots
    }

    fn sloads_of_shared(&self, shared: &BTreeSet<[u8; 32]>) -> Vec<LoadEvent> {
        let mut out = Vec::new();
        for lift in self.lifts.values() {
            for ev in &lift.sloads {
                if let Some(s) = ev.slot
                    && shared.contains(&s)
                {
                    out.push(ev.clone());
                }
            }
        }
        out.sort_by_key(|e| (e.pc, e.order));
        out
    }
}

fn analyze_amm_security(raw: &[u8]) -> AnalysisReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw);

    let mut functions = Vec::new();
    let mut selector_entries: Vec<([u8; 4], usize, String)> = Vec::new();
    for f in &analysis.dispatch.functions {
        let hex_sel = f.selector.strip_prefix("0x").unwrap_or(&f.selector);
        if hex_sel.len() != 8 {
            continue;
        }
        let mut sel = [0u8; 4];
        if hex::decode_to_slice(hex_sel, &mut sel).is_err() {
            continue;
        }
        selector_entries.push((sel, f.entry_pc, f.selector.clone()));
    }
    selector_entries.sort_by_key(|(_, pc, sel)| (*pc, sel.clone()));

    for (sel, entry_pc, sel_hex) in selector_entries.into_iter().take(MAX_ANALYSIS_FUNCTIONS) {
        let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
        if reachable.is_empty() {
            continue;
        }
        let mut lifts = BTreeMap::new();
        for &block_pc in &reachable {
            if let Some(block) = cfg.blocks.get(&block_pc) {
                lifts.insert(
                    block_pc,
                    lift_block(&insns[block.insn_start..block.insn_end], block_pc),
                );
            }
        }
        let guards = extract_guards(&cfg, &reachable, &lifts);
        functions.push(FunctionModel {
            selector: sel,
            selector_hex: sel_hex,
            entry_pc,
            reachable,
            lifts,
            guards,
        });
    }

    let mut findings = Vec::new();
    detect_read_only_reentrancy(&cfg, &functions, &mut findings);
    detect_unsafe_ramp_a(&cfg, &functions, &mut findings);
    detect_unprotected_callbacks(&cfg, &functions, &mut findings);
    detect_unbounded_loops(&cfg, &insns, &functions, &mut findings);

    // Stable, deterministic ordering.
    findings.sort_by(|a, b| {
        (a.detector, &a.selector, a.entry_pc, a.pc, &a.summary).cmp(&(
            b.detector,
            &b.selector,
            b.entry_pc,
            b.pc,
            &b.summary,
        ))
    });
    findings.dedup();

    let function_reports = functions
        .iter()
        .map(|f| FunctionReport {
            selector: f.selector_hex.clone(),
            entry_pc: f.entry_pc,
            reachable_blocks: f.reachable.len(),
            mutability: "analyzed".to_string(),
        })
        .collect();

    AnalysisReport {
        schema_version: 1,
        codehash: keccak256_hex(raw),
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        functions: function_reports,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Detector 1: Curve/Balancer read-only reentrancy
// ---------------------------------------------------------------------------

fn is_nonzero_eth_call(ev: &CallEvent) -> bool {
    if ev.kind != CallKind::Call {
        return false;
    }
    match &ev.value {
        Some(v) => !v.is_zero(),
        None => false,
    }
}

fn can_reach_shared_store(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    start_block: usize,
    shared_slots: &BTreeSet<[u8; 32]>,
    lifts: &BTreeMap<usize, BlockLift>,
    include_self: bool,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if include_self {
        visited.insert(start_block);
        queue.push_back(start_block);
    } else if let Some(block) = cfg.blocks.get(&start_block) {
        for edge in &block.edges {
            if reachable.contains(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    while let Some(pc) = queue.pop_front() {
        if let Some(lift) = lifts.get(&pc) {
            let has_shared_store = lift
                .sstores
                .iter()
                .chain(lift.tstores.iter())
                .any(|ev| ev.slot.is_some_and(|s| shared_slots.contains(&s)));
            if has_shared_store {
                return true;
            }
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    false
}

fn detect_read_only_reentrancy(
    cfg: &ControlFlowGraph,
    functions: &[FunctionModel],
    findings: &mut Vec<Finding>,
) {
    let exit_selectors = [
        SEL_REMOVE_LIQUIDITY,
        SEL_REMOVE_LIQUIDITY_ONE_COIN,
        SEL_ON_EXIT_POOL,
    ];
    let oracle_selectors = [SEL_GET_VIRTUAL_PRICE, SEL_GET_RATE];

    for exit_fn in functions
        .iter()
        .filter(|f| exit_selectors.contains(&f.selector))
    {
        let exit_slots = exit_fn.static_stores();
        if exit_slots.is_empty() {
            continue;
        }
        let exit_lock = exit_lock_slots(exit_fn);
        for oracle_fn in functions
            .iter()
            .filter(|f| oracle_selectors.contains(&f.selector))
        {
            let oracle_lock_slots: BTreeSet<[u8; 32]> = oracle_fn
                .guards
                .iter()
                .filter_map(lock_guard_slot)
                .collect();
            let oracle_slots = oracle_fn.static_reads();
            let mut shared: BTreeSet<[u8; 32]> =
                oracle_slots.intersection(&exit_slots).copied().collect();
            // Reentrancy lock slots are not the balance/supply state whose
            // stale read is exploitable. Excluding them also prevents the lock
            // reset after the ETH transfer from being mistaken for a pending
            // balance update, and prevents oracle-side lock SLOADs themselves
            // from being reported as unprotected reads.
            for slot in exit_lock.iter().chain(oracle_lock_slots.iter()) {
                shared.remove(slot);
            }
            if shared.is_empty() {
                continue;
            }
            let shared_reads = oracle_fn.sloads_of_shared(&shared);
            if shared_reads.is_empty() {
                continue;
            }

            let mut vulnerable_call: Option<(usize, [u8; 32])> = None;
            'call_search: for &block_pc in &exit_fn.reachable {
                let Some(lift) = exit_fn.lifts.get(&block_pc) else {
                    continue;
                };
                for call in lift.calls.iter().filter(|c| is_nonzero_eth_call(c)) {
                    let stores_after_same_block =
                        lift.sstores.iter().chain(lift.tstores.iter()).any(|ev| {
                            ev.order > call.order && ev.slot.is_some_and(|s| shared.contains(&s))
                        });
                    let stores_after = stores_after_same_block
                        || can_reach_shared_store(
                            cfg,
                            &exit_fn.reachable,
                            block_pc,
                            &shared,
                            &exit_fn.lifts,
                            false,
                        );
                    if stores_after {
                        let slot = *shared.iter().next().expect("shared slots non-empty");
                        vulnerable_call = Some((call.pc, slot));
                        break 'call_search;
                    }
                }
            }

            let Some((call_pc, sample_slot)) = vulnerable_call else {
                continue;
            };

            // Is every shared-slot read protected by a dominating,
            // polarity-correct guard? A lock guard must reference the SAME
            // lock slot the exit function uses; a mismatched lock slot does not
            // prevent reentrancy into the oracle.
            let mut unprotected_read: Option<LoadEvent> = None;
            for read in &shared_reads {
                let protected = oracle_fn.guards.iter().any(|g| {
                    if !block_dominates(
                        cfg,
                        &oracle_fn.reachable,
                        oracle_fn.entry_pc,
                        g.block_pc,
                        read.block_pc,
                    ) {
                        return false;
                    }
                    if is_vault_context_guard(g) {
                        return true;
                    }
                    let Some(slot) = lock_guard_slot(g) else {
                        return false;
                    };
                    exit_lock.is_empty() || exit_lock.contains(&slot)
                });
                if !protected {
                    unprotected_read = Some(read.clone());
                    break;
                }
            }
            let Some(read) = unprotected_read else {
                continue;
            };
            findings.push(Finding {
                detector: "CurveBalancerReadOnlyReentrancy",
                severity: Severity::Critical,
                selector: exit_fn.selector_hex.clone(),
                entry_pc: exit_fn.entry_pc,
                pc: call_pc,
                summary: "ETH CALL precedes shared balance/supply SSTORE and oracle view reads stale slot without lock guard".to_string(),
                evidence: vec![
                    format!("exit_selector={}", exit_fn.selector_hex),
                    format!("oracle_selector={}", oracle_fn.selector_hex),
                    format!("eth_call_pc={call_pc}"),
                    format!("oracle_read_pc={}", read.pc),
                    format!("shared_slot={}", slot_label(&sample_slot)),
                ],
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Detector 2: unsafe A amplification ramp
// ---------------------------------------------------------------------------

fn is_ramp_target_store(ev: &StoreEvent) -> bool {
    // Ignore small-constant lock-flag stores (e.g. Vyper nonreentrant 2/3/0).
    !matches!(ev.value.minor(), Some(v) if v <= 3)
}

fn detect_unsafe_ramp_a(
    cfg: &ControlFlowGraph,
    functions: &[FunctionModel],
    findings: &mut Vec<Finding>,
) {
    for f in functions.iter().filter(|f| f.is_selector(SEL_RAMP_A)) {
        let mut target_stores: Vec<&StoreEvent> = Vec::new();
        for lift in f.lifts.values() {
            for ev in lift.sstores.iter().chain(lift.tstores.iter()) {
                if is_ramp_target_store(ev) {
                    target_stores.push(ev);
                }
            }
        }
        if target_stores.is_empty() {
            continue;
        }
        target_stores.sort_by_key(|ev| (ev.pc, ev.order));

        let mut missing_admin: Option<usize> = None;
        let mut missing_timelock: Option<usize> = None;
        for ev in &target_stores {
            let admin = function_has_dominating_guard(
                cfg,
                &f.reachable,
                f.entry_pc,
                ev.block_pc,
                &f.guards,
                is_admin_guard,
            );
            let timelock = function_has_dominating_guard(
                cfg,
                &f.reachable,
                f.entry_pc,
                ev.block_pc,
                &f.guards,
                is_timestamp_ramp_guard,
            );
            if admin.is_none() && missing_admin.is_none() {
                missing_admin = Some(ev.pc);
            }
            if timelock.is_none() && missing_timelock.is_none() {
                missing_timelock = Some(ev.pc);
            }
        }

        if let Some(store_pc) = missing_admin {
            findings.push(Finding {
                detector: "UnsafeAmplificationRampNoTimelock",
                severity: Severity::Critical,
                selector: f.selector_hex.clone(),
                entry_pc: f.entry_pc,
                pc: store_pc,
                summary: "ramp_A updates A storage without a dominating polarity-correct CALLER admin guard".to_string(),
                evidence: vec![
                    format!("ramp_selector={}", f.selector_hex),
                    format!("unguarded_store_pc={store_pc}"),
                ],
            });
        } else if let Some(store_pc) = missing_timelock {
            findings.push(Finding {
                detector: "UnsafeAmplificationRampNoTimelock",
                severity: Severity::High,
                selector: f.selector_hex.clone(),
                entry_pc: f.entry_pc,
                pc: store_pc,
                summary: "ramp_A updates A storage without a dominating minimum TIMESTAMP ramp-duration check".to_string(),
                evidence: vec![
                    format!("ramp_selector={}", f.selector_hex),
                    format!("unguarded_store_pc={store_pc}"),
                ],
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Detector 3: unprotected Balancer vault callbacks
// ---------------------------------------------------------------------------

fn callback_has_effects(f: &FunctionModel) -> Vec<(usize, usize)> {
    let mut effects = Vec::new();
    for lift in f.lifts.values() {
        for ev in lift.sstores.iter().chain(lift.tstores.iter()) {
            effects.push((ev.block_pc, ev.pc));
        }
        for ev in &lift.calls {
            if !matches!(ev.kind, CallKind::StaticCall) {
                effects.push((ev.block_pc, ev.pc));
            }
        }
    }
    effects.sort();
    effects.dedup();
    effects
}

fn detect_unprotected_callbacks(
    cfg: &ControlFlowGraph,
    functions: &[FunctionModel],
    findings: &mut Vec<Finding>,
) {
    let callback_selectors = [
        SEL_ON_SWAP,
        SEL_ON_JOIN_POOL,
        SEL_ON_EXIT_POOL,
        SEL_RECEIVE_FLASH_LOAN,
    ];
    for f in functions
        .iter()
        .filter(|f| callback_selectors.contains(&f.selector))
    {
        let effects = callback_has_effects(f);
        if effects.is_empty() {
            continue;
        }
        let unprotected = effects.iter().find(|(block_pc, _)| {
            function_has_dominating_guard(
                cfg,
                &f.reachable,
                f.entry_pc,
                *block_pc,
                &f.guards,
                guard_matches_vault,
            )
            .is_none()
        });
        if let Some((_, effect_pc)) = unprotected {
            findings.push(Finding {
                detector: "UnprotectedBalancerVaultCallback",
                severity: Severity::Critical,
                selector: f.selector_hex.clone(),
                entry_pc: f.entry_pc,
                pc: *effect_pc,
                summary: "Balancer callback mutates state or calls externally without dominating CALLER == vault guard".to_string(),
                evidence: vec![
                    format!("callback_selector={}", f.selector_hex),
                    format!("effect_pc={effect_pc}"),
                    format!("vault=0x{}", hex::encode(BALANCER_VAULT)),
                ],
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Detector 4: unbounded invariant convergence loop
// ---------------------------------------------------------------------------

fn const_iteration_cap(expr: &Expr) -> Option<u64> {
    // `1` is commonly a convergence tolerance (`abs(D - Dprev) <= 1`), not an
    // iteration bound, so it must not turn an unbounded Newton loop into a
    // "bounded" one.
    expr.minor().filter(|&v| (2..=MAX_LOOP_CAP).contains(&v))
}

fn is_nonconstant(expr: &Expr) -> bool {
    expr.minor().is_none()
}

/// True iff `cond` (evaluated as required truth value `required_nonzero`)
/// encodes a monotone upper bound on an induction variable:
///   i < c, c > i, i != c, i <= c
/// Inverted forms (`i > c` as the continue condition) and equality-to-cap
/// continue tests are rejected.
fn is_valid_cap_pred(cond: &Expr, required_nonzero: bool) -> bool {
    let (expr, nonzero) = normalize_pred(cond.clone(), required_nonzero);
    match expr {
        Expr::Lt(a, b) => {
            if nonzero {
                // a < b: valid only when b is the cap and a is the counter.
                const_iteration_cap(&b).is_some() && is_nonconstant(&a)
            } else {
                // NOT(a < b) => a >= b: valid only as cap >= counter.
                const_iteration_cap(&a).is_some() && is_nonconstant(&b)
            }
        }
        Expr::Gt(a, b) => {
            if nonzero {
                // a > b: valid only as cap > counter.
                const_iteration_cap(&a).is_some() && is_nonconstant(&b)
            } else {
                // NOT(a > b) => a <= b: valid only as counter <= cap.
                is_nonconstant(&a) && const_iteration_cap(&b).is_some()
            }
        }
        Expr::Eq(a, b) => {
            if nonzero {
                false
            } else {
                // NOT(a == b) => a != b, i.e. `EQ(i, cap) -> break`.
                (const_iteration_cap(&a).is_some() && is_nonconstant(&b))
                    || (const_iteration_cap(&b).is_some() && is_nonconstant(&a))
            }
        }
        _ => false,
    }
}

fn detect_unbounded_loops(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    functions: &[FunctionModel],
    findings: &mut Vec<Finding>,
) {
    for f in functions {
        let mut predecessors: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &pc in &f.reachable {
            if let Some(block) = cfg.blocks.get(&pc) {
                for edge in &block.edges {
                    if f.reachable.contains(&edge.target_pc) {
                        predecessors.entry(edge.target_pc).or_default().push(pc);
                    }
                }
            }
        }

        let mut seen_headers = BTreeSet::new();
        for &latch_pc in &f.reachable {
            let Some(block) = cfg.blocks.get(&latch_pc) else {
                continue;
            };
            let last_byte = insns[block.insn_end - 1].opcode.byte;
            let mut headers = Vec::new();
            if last_byte == 0x57 {
                for edge in &block.edges {
                    if edge.kind == EdgeKind::ConditionalJumpTrue
                        && edge.target_pc <= latch_pc
                        && f.reachable.contains(&edge.target_pc)
                    {
                        headers.push(edge.target_pc);
                    }
                }
            } else if last_byte == 0x56 {
                for edge in &block.edges {
                    if edge.kind == EdgeKind::Jump
                        && edge.target_pc <= latch_pc
                        && f.reachable.contains(&edge.target_pc)
                    {
                        headers.push(edge.target_pc);
                    }
                }
            }
            for header_pc in headers {
                if !seen_headers.insert((header_pc, latch_pc)) {
                    continue;
                }
                // Forward reachable from the header, intersected with blocks
                // that can reach the latch: the natural loop body.
                let mut forward = BTreeSet::new();
                let mut queue = VecDeque::new();
                forward.insert(header_pc);
                queue.push_back(header_pc);
                while let Some(pc) = queue.pop_front() {
                    if let Some(blk) = cfg.blocks.get(&pc) {
                        for e in &blk.edges {
                            if f.reachable.contains(&e.target_pc) && forward.insert(e.target_pc) {
                                queue.push_back(e.target_pc);
                            }
                        }
                    }
                }
                if !forward.contains(&latch_pc) {
                    continue;
                }
                let mut backward = BTreeSet::new();
                let mut rq = VecDeque::new();
                backward.insert(latch_pc);
                rq.push_back(latch_pc);
                while let Some(pc) = rq.pop_front() {
                    if let Some(preds) = predecessors.get(&pc) {
                        for &p in preds {
                            if forward.contains(&p) && backward.insert(p) {
                                rq.push_back(p);
                            }
                        }
                    }
                }
                let loop_blocks: BTreeSet<usize> =
                    forward.intersection(&backward).copied().collect();

                // Newton-Raphson invariant arithmetic must include MUL or DIV.
                let has_arith = loop_blocks.iter().any(|&pc| {
                    let Some(block) = cfg.blocks.get(&pc) else {
                        return false;
                    };
                    insns[block.insn_start..block.insn_end]
                        .iter()
                        .any(|i| i.opcode.byte == 0x02 || i.opcode.byte == 0x04)
                });
                if !has_arith {
                    continue;
                }

                let bounded = loop_blocks.iter().any(|&pc| {
                    if pc != latch_pc
                        && !block_dominates(cfg, &f.reachable, f.entry_pc, pc, latch_pc)
                    {
                        return false;
                    }
                    let Some(block) = cfg.blocks.get(&pc) else {
                        return false;
                    };
                    let last = insns[block.insn_end - 1].opcode.byte;
                    if last != 0x57 {
                        return false;
                    }
                    let Some(j) = f.lifts.get(&pc).and_then(|l| l.jumpi.as_ref()) else {
                        return false;
                    };
                    let true_in_loop = block.edges.iter().any(|e| {
                        e.kind == EdgeKind::ConditionalJumpTrue
                            && loop_blocks.contains(&e.target_pc)
                    });
                    let false_in_loop = block.edges.iter().any(|e| {
                        e.kind == EdgeKind::ConditionalJumpFalse
                            && loop_blocks.contains(&e.target_pc)
                    });
                    let required_nonzero = match (true_in_loop, false_in_loop) {
                        (true, false) => true,
                        (false, true) => false,
                        _ => return false,
                    };
                    is_valid_cap_pred(&j.cond, required_nonzero)
                });
                if bounded {
                    continue;
                }

                findings.push(Finding {
                    detector: "UnboundedInvariantConvergenceLoop",
                    severity: Severity::Medium,
                    selector: f.selector_hex.clone(),
                    entry_pc: f.entry_pc,
                    pc: header_pc,
                    summary: "invariant convergence loop with MUL/DIV lacks a dominating constant iteration cap".to_string(),
                    evidence: vec![
                        format!("loop_header_pc={header_pc}"),
                        format!("latch_pc={latch_pc}"),
                        format!("loop_blocks={}", loop_blocks.len()),
                    ],
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal bytecode assembler for self-contained tests
// ---------------------------------------------------------------------------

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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.op(0x60);
        self.op(v);
    }

    fn push2(&mut self, v: u16) {
        self.op(0x61);
        self.raw(&v.to_be_bytes());
    }

    fn push3(&mut self, v: u32) {
        self.op(0x62);
        self.raw(&v.to_be_bytes()[1..]);
    }

    fn push4(&mut self, v: [u8; 4]) {
        self.op(0x63);
        self.raw(&v);
    }

    fn push20(&mut self, addr: [u8; 20]) {
        self.op(0x73);
        self.raw(&addr);
    }

    fn label(&mut self, name: &str) {
        self.op(0x5b);
        let pc = self.code.len() - 1;
        self.labels.insert(name.to_string(), pc);
    }

    fn push_label(&mut self, name: &str) {
        let pos = self.code.len();
        self.op(0x61);
        self.op(0x00);
        self.op(0x00);
        self.fixups.push((pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unresolved label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos + 1] = bytes[0];
            self.code[pos + 2] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(&str, [u8; 4])]) {
    asm.push1(4);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x10); // LT: calldatasize < 4
    asm.jumpi("not_found");
    asm.push0();
    asm.op(0x35); // CALLDATALOAD
    asm.push1(0xe0);
    asm.op(0x1c); // SHR
    for (label, sel) in entries {
        asm.op(0x80); // DUP1
        asm.push4(*sel);
        asm.op(0x14); // EQ
        asm.jumpi(label);
    }
    asm.jump("not_found");
    asm.label("not_found");
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
}

fn emit_revert_sink(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
}

fn emit_eth_call(asm: &mut Asm, value: Option<u8>, to: [u8; 20]) {
    asm.push0(); // out_size
    asm.push0(); // out_offset
    asm.push0(); // in_size
    asm.push0(); // in_offset
    match value {
        Some(v) => asm.push1(v),
        None => asm.push0(),
    }
    asm.push20(to);
    asm.push2(0xffff);
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success
}

fn emit_staticcall(asm: &mut Asm, to: [u8; 20]) {
    asm.push0(); // out_size
    asm.push0(); // out_offset
    asm.push0(); // in_size
    asm.push0(); // in_offset
    asm.push20(to);
    asm.push2(0xffff);
    asm.op(0xfa); // STATICCALL
}

fn emit_store_const(asm: &mut Asm, slot: u8, value: u8) {
    asm.push1(value);
    asm.push1(slot);
    asm.op(0x55);
}

fn emit_store_calldata_arg0(asm: &mut Asm, slot: u8) {
    asm.push1(4);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.push1(slot);
    asm.op(0x55);
}

fn emit_admin_eq_guard(asm: &mut Asm, admin: [u8; 20], revert: &str) {
    asm.op(0x33); // CALLER
    asm.push20(admin);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(revert);
}

fn emit_admin_sload_guard(asm: &mut Asm, slot: u8, revert: &str) {
    asm.op(0x33); // CALLER
    asm.push1(slot);
    asm.op(0x54); // SLOAD
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(revert);
}

fn emit_origin_guard(asm: &mut Asm, admin: [u8; 20], revert: &str) {
    asm.op(0x32); // ORIGIN
    asm.push20(admin);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi(revert);
}

fn emit_admin_inverted_guard(asm: &mut Asm, admin: [u8; 20], revert: &str) {
    asm.op(0x33); // CALLER
    asm.push20(admin);
    asm.op(0x14); // EQ
    asm.jumpi(revert); // jumps only when caller IS admin (inverted polarity)
}

fn emit_vault_guard(asm: &mut Asm, revert: &str) {
    emit_admin_eq_guard(asm, BALANCER_VAULT, revert);
}

fn emit_vault_sload_guard(asm: &mut Asm, slot: u8, revert: &str) {
    emit_admin_sload_guard(asm, slot, revert);
}

fn emit_timestamp_sub_guard(asm: &mut Asm, min_time: u32, revert: &str) {
    asm.push1(4);
    asm.op(0x35); // future_time
    asm.op(0x42); // TIMESTAMP
    asm.op(0x03); // SUB: future_time - TIMESTAMP
    asm.push3(min_time);
    asm.op(0x90); // SWAP1
    asm.op(0x10); // LT: (future_time - TIMESTAMP) < min_time
    asm.jumpi(revert);
}

fn emit_timestamp_inverted_guard(asm: &mut Asm, min_time: u32, ok: &str, revert: &str) {
    asm.push1(4);
    asm.op(0x35);
    asm.op(0x42);
    asm.op(0x03); // future_time - TIMESTAMP
    asm.push3(min_time);
    asm.op(0x90); // SWAP1
    asm.op(0x10); // LT: duration < min_time
    asm.jumpi(ok); // continue only when ramp is too short
    asm.jump(revert);
}

fn emit_timestamp_add_guard(asm: &mut Asm, min_time: u32, revert: &str) {
    asm.op(0x42); // TIMESTAMP
    asm.push3(min_time);
    asm.op(0x01); // ADD
    asm.push1(4);
    asm.op(0x35); // future_time
    asm.op(0x10); // LT: future_time < TIMESTAMP + min_time
    asm.jumpi(revert);
}

fn emit_lock_guard(asm: &mut Asm, slot: u8, revert: &str) {
    // require SLOAD(slot) == 0
    asm.push1(slot);
    asm.op(0x54);
    asm.push0();
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi(revert);
}

fn emit_lock_guard_inverted(asm: &mut Asm, slot: u8, revert: &str) {
    // Inverted polarity: proceed only when SLOAD(slot) != 0.
    asm.push1(slot);
    asm.op(0x54);
    asm.push0();
    asm.op(0x14);
    asm.jumpi(revert);
}

fn emit_timestamp_add_le_guard(asm: &mut Asm, min_time: u32, revert: &str) {
    // Revert when TIMESTAMP + min_time > future_time, i.e. require
    // TIMESTAMP + min_time <= future_time.
    asm.op(0x42); // TIMESTAMP
    asm.push3(min_time);
    asm.op(0x01); // ADD
    asm.push1(4);
    asm.op(0x35); // future_time
    asm.op(0x90); // SWAP1
    asm.op(0x11); // GT: TIMESTAMP + min_time > future_time
    asm.jumpi(revert);
}

fn emit_vault_guard_reversed(asm: &mut Asm, revert: &str) {
    // PUSH20 vault; CALLER; EQ; ISZERO; JUMPI revert
    asm.push20(BALANCER_VAULT);
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(revert);
}

fn emit_vault_guard_branch_continue(asm: &mut Asm, ok: &str, revert: &str) {
    // CALLER; PUSH20 vault; EQ; JUMPI ok; JUMP revert; ok:
    asm.op(0x33);
    asm.push20(BALANCER_VAULT);
    asm.op(0x14);
    asm.jumpi(ok);
    asm.jump(revert);
    asm.label(ok);
}

fn emit_vault_guard_reversed_branch_continue(asm: &mut Asm, ok: &str, revert: &str) {
    // PUSH20 vault; CALLER; EQ; JUMPI ok; JUMP revert; ok:
    asm.push20(BALANCER_VAULT);
    asm.op(0x33);
    asm.op(0x14);
    asm.jumpi(ok);
    asm.jump(revert);
    asm.label(ok);
}

// ---------------------------------------------------------------------------
// Selector verification and analyzer tests
// ---------------------------------------------------------------------------

fn keccak_selector(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

#[test]
fn selectors_match_keccak256() {
    assert_eq!(
        keccak_selector("get_virtual_price()"),
        SEL_GET_VIRTUAL_PRICE
    );
    assert_eq!(
        keccak_selector("remove_liquidity(uint256,uint256[2])"),
        SEL_REMOVE_LIQUIDITY
    );
    assert_eq!(
        keccak_selector("remove_liquidity_one_coin(uint256,int128,uint256)"),
        SEL_REMOVE_LIQUIDITY_ONE_COIN
    );
    assert_eq!(keccak_selector("ramp_A(uint256,uint256)"), SEL_RAMP_A);
    assert_eq!(keccak_selector("getRate()"), SEL_GET_RATE);
    assert_eq!(
        keccak_selector("receiveFlashLoan(address[],uint256[],uint256[],bytes)"),
        SEL_RECEIVE_FLASH_LOAN
    );
    assert_eq!(
        keccak_selector("onJoinPool(bytes32,address,address,uint256[],uint256,uint256,bytes)"),
        SEL_ON_JOIN_POOL
    );
    assert_eq!(
        keccak_selector("onExitPool(bytes32,address,address,uint256[],uint256,uint256,bytes)"),
        SEL_ON_EXIT_POOL
    );
    assert_eq!(
        keccak_selector(
            "onSwap((uint8,address,address,uint256,bytes32,uint256,address,address,bytes),uint256,uint256)"
        ),
        SEL_ON_SWAP
    );
}

#[test]
fn archetype_selectors_match_keccak256() {
    assert_eq!(
        keccak_selector("add_liquidity(uint256[2],uint256)"),
        SEL_ADD_LIQUIDITY
    );
    assert_eq!(
        keccak_selector("exchange(int128,int128,uint256,uint256)"),
        SEL_EXCHANGE
    );
    assert_eq!(
        keccak_selector("getPoolTokens(bytes32)"),
        SEL_GET_POOL_TOKENS
    );
    // Canonical Balancer V2 Vault address literal sanity check.
    assert_eq!(BALANCER_VAULT.len(), 20);
    assert_eq!(
        format!("0x{}", hex::encode(BALANCER_VAULT)),
        "0xba12222222228d8ba445958a75a0704d566bf2c8"
    );
}

#[test]
fn read_only_reentrancy_curve_vulnerable_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "CurveBalancerReadOnlyReentrancy"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn read_only_reentrancy_balancer_exit_and_get_rate_vulnerable() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[("exit_fn", SEL_ON_EXIT_POOL), ("rate_fn", SEL_GET_RATE)],
    );
    asm.label("exit_fn");
    emit_vault_guard(&mut asm, "exit_revert");
    emit_eth_call(&mut asm, Some(2), RECIPIENT_ADDRESS);
    emit_store_calldata_arg0(&mut asm, 5);
    asm.op(0x00);
    asm.label("rate_fn");
    asm.push1(5);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "CurveBalancerReadOnlyReentrancy"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn read_only_reentrancy_strict_cei_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_store_const(&mut asm, 1, 9);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_locked_view_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    // Reentrancy lock in slot 0x20: revert when lock != 0.
    asm.push1(0x20);
    asm.op(0x54);
    asm.push0();
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("view_revert");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "view_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_staticcall_only_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_staticcall(&mut asm, RECIPIENT_ADDRESS);
    asm.op(0x50);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_zero_value_call_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_eth_call(&mut asm, None, RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_unrelated_view_slot_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(2);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_vault_context_guard_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[("exit_fn", SEL_ON_EXIT_POOL), ("rate_fn", SEL_GET_RATE)],
    );
    asm.label("exit_fn");
    emit_vault_guard(&mut asm, "exit_revert");
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 5, 9);
    asm.op(0x00);
    asm.label("rate_fn");
    // ensureNotInVaultContext-style staticcall + revert guard.
    emit_staticcall(&mut asm, BALANCER_VAULT);
    asm.op(0x15); // ISZERO(success)
    asm.jumpi("rate_revert");
    asm.push1(5);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "rate_revert");
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn unsafe_ramp_a_missing_admin_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnsafeAmplificationRampNoTimelock"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unsafe_ramp_a_origin_admin_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_origin_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unsafe_ramp_a_inverted_admin_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_inverted_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unsafe_ramp_a_missing_timelock_is_high() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn unsafe_ramp_a_inverted_timelock_is_high() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_inverted_guard(&mut asm, MIN_RAMP_TIME as u32, "ok", "revert");
    asm.label("ok");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn unsafe_ramp_a_short_constant_timelock_is_high() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_sub_guard(&mut asm, 3_600, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn safe_ramp_a_sub_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn safe_ramp_a_add_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_sload_guard(&mut asm, 7, "revert");
    emit_timestamp_add_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn non_dominating_ramp_admin_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    asm.push1(1);
    asm.jumpi("path_a");
    asm.jump("path_b");
    asm.label("path_a");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "reject");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "reject");
    asm.jump("store");
    asm.label("path_b");
    asm.jump("store");
    emit_revert_sink(&mut asm, "reject");
    asm.label("store");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnsafeAmplificationRampNoTimelock"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unprotected_balancer_on_swap_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedBalancerVaultCallback"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn unprotected_balancer_on_join_transfer_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("join", SEL_ON_JOIN_POOL)]);
    asm.label("join");
    emit_eth_call(&mut asm, None, RECIPIENT_ADDRESS);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedBalancerVaultCallback"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn callback_guarded_by_non_vault_owner_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("exit", SEL_ON_EXIT_POOL)]);
    asm.label("exit");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn receive_flash_loan_origin_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("flash", SEL_RECEIVE_FLASH_LOAN)]);
    asm.label("flash");
    emit_origin_guard(&mut asm, BALANCER_VAULT, "revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn callback_inverted_vault_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    emit_admin_inverted_guard(&mut asm, BALANCER_VAULT, "revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn callback_non_dominating_vault_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    asm.push1(1);
    asm.jumpi("guarded");
    asm.jump("bypass");
    asm.label("guarded");
    emit_vault_guard(&mut asm, "revert");
    asm.jump("effect");
    asm.label("bypass");
    asm.jump("effect");
    emit_revert_sink(&mut asm, "revert");
    asm.label("effect");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedBalancerVaultCallback"
    );
}

#[test]
fn protected_balancer_callbacks_are_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("swap", SEL_ON_SWAP),
            ("join", SEL_ON_JOIN_POOL),
            ("exit", SEL_ON_EXIT_POOL),
            ("flash", SEL_RECEIVE_FLASH_LOAN),
        ],
    );
    for (label, effect_transfer) in [
        ("swap", false),
        ("join", false),
        ("exit", false),
        ("flash", true),
    ] {
        asm.label(label);
        emit_vault_guard(&mut asm, "revert");
        if effect_transfer {
            emit_eth_call(&mut asm, None, RECIPIENT_ADDRESS);
        } else {
            emit_store_const(&mut asm, 3, 7);
        }
        asm.op(0x00);
    }
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn protected_callback_sload_vault_guard_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    emit_vault_sload_guard(&mut asm, 0, "revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn callback_without_effects_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    asm.push1(2);
    asm.push1(3);
    asm.op(0x02);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn unbounded_invariant_loop_is_medium() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02); // MUL
    asm.push1(3);
    asm.op(0x04); // DIV
    asm.op(0x50);
    asm.push1(1);
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnboundedInvariantConvergenceLoop"
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn bounded_255_invariant_loop_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push1(0);
    asm.op(0x54); // counter
    asm.push2(0x00ff);
    asm.op(0x90); // SWAP1 -> counter on top, 255 under it
    asm.op(0x10); // LT: counter < 255
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn bounded_128_invariant_loop_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push1(0);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x90);
    asm.op(0x10); // counter < 128
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn non_dominating_loop_cap_is_medium() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.op(0x50);
    asm.push1(1);
    asm.jumpi("gate");
    asm.jump("bypass");
    asm.label("bypass");
    asm.jump("latch");
    asm.label("gate");
    asm.push1(0);
    asm.op(0x54);
    asm.push2(0x00ff);
    asm.op(0x90);
    asm.op(0x10); // counter < 255
    asm.jumpi("exit");
    asm.jump("latch");
    asm.label("latch");
    asm.push1(1);
    asm.jumpi("loop");
    asm.label("exit");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnboundedInvariantConvergenceLoop"
    );
}

#[test]
fn loop_without_div_or_mul_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(1);
    asm.push1(2);
    asm.op(0x01); // ADD only
    asm.op(0x50);
    asm.push1(1);
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

fn append_ipfs_metadata(code: &mut Vec<u8>, payload: &[u8]) {
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x64);
    cbor.extend_from_slice(b"ipfs");
    if payload.len() < 24 {
        cbor.push(0x40 + payload.len() as u8);
    } else if payload.len() <= 255 {
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
    } else {
        cbor.push(0x59);
        cbor.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    cbor.extend_from_slice(payload);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
}

#[test]
fn cbor_metadata_anti_spoof_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_store_const(&mut asm, 1, 9);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let clean_code = asm.finish();
    let clean_report = analyze_amm_security(&clean_code);

    let mut payload = Vec::new();
    // Fake vulnerable-looking pattern embedded in CBOR byte string payload.
    payload.push(0xf1);
    payload.extend_from_slice(&[0x55, 0x60, 0x00, 0x54, 0x00]);
    payload.extend_from_slice(&SEL_REMOVE_LIQUIDITY);
    payload.extend_from_slice(&SEL_GET_VIRTUAL_PRICE);
    let mut with_metadata = clean_code.clone();
    append_ipfs_metadata(&mut with_metadata, &payload);
    let metadata_report = analyze_amm_security(&with_metadata);
    assert_eq!(clean_report.findings, metadata_report.findings);
    assert_eq!(
        clean_report.functions.len(),
        metadata_report.functions.len()
    );
}

#[test]
fn unreachable_data_section_anti_spoof_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("view_fn", SEL_GET_VIRTUAL_PRICE)]);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let mut code = asm.finish();

    // Append an unreachable vulnerable-looking sequence after the terminal STOP.
    let mut fake = Asm::new();
    fake.push1(2);
    fake.jumpi("revert");
    fake.push0();
    fake.jump("revert");
    fake.label("revert");
    emit_eth_call(&mut fake, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut fake, 1, 9);
    fake.op(0x00);
    code.extend_from_slice(&fake.finish());
    let report = analyze_amm_security(&code);
    assert!(report.findings.is_empty());
    assert_eq!(report.functions.len(), 1);
}

#[test]
fn report_json_is_deterministic_and_sorted() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("swap", SEL_ON_SWAP),
            ("ramp", SEL_RAMP_A),
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("swap");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    asm.label("ramp");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    asm.label("exit_fn");
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let code = asm.finish();
    let r1 = analyze_amm_security(&code);
    let r2 = analyze_amm_security(&code);
    let j1 = report_json(&r1);
    let j2 = report_json(&r2);
    assert_eq!(j1, j2);
    let parsed: serde_json::Value = serde_json::from_str(&j1).expect("valid JSON report");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(r1.findings.len(), 3);

    // Findings must be ordered by detector name, then selector and PC.
    let keys: Vec<(&str, &str, usize, usize)> = r1
        .findings
        .iter()
        .map(|f| (f.detector, f.selector.as_str(), f.entry_pc, f.pc))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn adversarial_24kib_latency_is_bounded() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_store_const(&mut asm, 1, 9);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let mut code = asm.finish();

    // Build a >=24 KiB adversarial tail using PUSH32 chunks that embed fake
    // selectors and opcodes but remain unreachable from the dispatcher.
    let mut fake_word = [0u8; 32];
    fake_word[..4].copy_from_slice(&SEL_GET_VIRTUAL_PRICE);
    fake_word[4..8].copy_from_slice(&SEL_REMOVE_LIQUIDITY);
    fake_word[8] = 0xf1;
    fake_word[9] = 0x55;
    while code.len() < 24 * 1024 {
        code.push(0x7f);
        code.extend_from_slice(&fake_word);
    }
    assert!(code.len() >= 24 * 1024);
    assert!(code.len() <= MAX_ADVERSARIAL_BYTES);

    let start = Instant::now();
    let report = analyze_amm_security(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_curve_locked_exit_unlocked_oracle_is_critical() {
    // July 2023 Curve/Vyper pattern: remove_liquidity is @nonreentrant, but
    // get_virtual_price does not enforce the same lock slot.
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "CurveBalancerReadOnlyReentrancy"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn read_only_reentrancy_mismatched_lock_slot_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    emit_lock_guard(&mut asm, 0x30, "view_revert");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    emit_revert_sink(&mut asm, "view_revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "CurveBalancerReadOnlyReentrancy"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn read_only_reentrancy_inverted_oracle_lock_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    emit_lock_guard_inverted(&mut asm, 0x20, "view_revert");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    emit_revert_sink(&mut asm, "view_revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "CurveBalancerReadOnlyReentrancy"
    );
}

#[test]
fn read_only_reentrancy_matching_oracle_lock_slot_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    emit_lock_guard(&mut asm, 0x20, "view_revert");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    emit_revert_sink(&mut asm, "view_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_locked_exit_unrelated_view_slot_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(2);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_locked_exit_strict_cei_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_store_const(&mut asm, 1, 9);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_staticcall_with_locked_exit_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    emit_lock_guard(&mut asm, 0x20, "exit_revert");
    emit_store_const(&mut asm, 0x20, 2);
    emit_staticcall(&mut asm, RECIPIENT_ADDRESS);
    asm.op(0x50);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 0);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn safe_ramp_a_add_le_timelock_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_add_le_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn ramp_a_timelock_guard_after_store_is_high() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_store_calldata_arg0(&mut asm, 1);
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnsafeAmplificationRampNoTimelock"
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn stop_ramp_a_emergency_stop_is_not_flagged() {
    let stop_selector = keccak_selector("stop_ramp_A()");
    assert_ne!(stop_selector, SEL_RAMP_A);
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("stop_ramp", stop_selector)]);
    asm.label("stop_ramp");
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_store_const(&mut asm, 1, 0);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn callback_vault_guard_operand_orders_and_branch_polarities_are_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("swap", SEL_ON_SWAP),
            ("join", SEL_ON_JOIN_POOL),
            ("flash", SEL_RECEIVE_FLASH_LOAN),
        ],
    );
    asm.label("swap");
    emit_vault_guard_reversed(&mut asm, "revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    asm.label("join");
    emit_vault_guard_branch_continue(&mut asm, "join_ok", "revert");
    emit_store_const(&mut asm, 3, 8);
    asm.op(0x00);
    asm.label("flash");
    emit_vault_guard_reversed_branch_continue(&mut asm, "flash_ok", "revert");
    emit_store_const(&mut asm, 3, 9);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn callback_vault_guard_after_store_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("exit", SEL_ON_EXIT_POOL)]);
    asm.label("exit");
    emit_store_const(&mut asm, 3, 7);
    emit_vault_guard(&mut asm, "revert");
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedBalancerVaultCallback"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn callback_inverted_sload_vault_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    // Inverted polarity: revert only when CALLER == SLOAD(0).
    asm.op(0x33);
    asm.push1(0);
    asm.op(0x54);
    asm.op(0x14);
    asm.jumpi("revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnprotectedBalancerVaultCallback"
    );
}

#[test]
fn bounded_gt_255_invariant_loop_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push1(0);
    asm.op(0x54); // counter
    asm.push2(0x00ff);
    asm.op(0x11); // GT: 255 > counter
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn bounded_eq_255_break_invariant_loop_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push1(0);
    asm.op(0x54); // counter
    asm.push2(0x00ff);
    asm.op(0x14); // EQ(counter, 255)
    asm.jumpi("done"); // break when counter == 255
    asm.jump("loop");
    asm.label("done");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn unbounded_convergence_only_loop_with_tolerance_is_medium() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push1(5);
    asm.push1(6);
    asm.op(0x03); // D - Dprev
    asm.push1(1);
    asm.op(0x90);
    asm.op(0x11); // GT: diff > 1 (convergence tolerance only)
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnboundedInvariantConvergenceLoop"
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn inverted_counter_gt_i_255_loop_is_medium() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("loop", SEL_GET_RATE)]);
    asm.label("loop");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.push2(0x00ff);
    asm.push1(0);
    asm.op(0x54); // counter
    asm.op(0x11); // GT: counter > 255 (inverted lower bound)
    asm.jumpi("loop");
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnboundedInvariantConvergenceLoop"
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn straight_line_div_mul_invariant_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("rate", SEL_GET_RATE)]);
    asm.label("rate");
    asm.push1(2);
    asm.push1(4);
    asm.op(0x02);
    asm.push1(3);
    asm.op(0x04);
    asm.op(0x50);
    asm.op(0x00);
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn ramp_a_admin_guard_after_store_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("ramp", SEL_RAMP_A)]);
    asm.label("ramp");
    emit_store_calldata_arg0(&mut asm, 1);
    emit_admin_eq_guard(&mut asm, OTHER_ADDRESS, "revert");
    emit_timestamp_sub_guard(&mut asm, MIN_RAMP_TIME as u32, "revert");
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        "UnsafeAmplificationRampNoTimelock"
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn callback_vault_sload_guard_reversed_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[("swap", SEL_ON_SWAP)]);
    asm.label("swap");
    asm.push1(0);
    asm.op(0x54); // SLOAD(0)
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi("revert");
    emit_store_const(&mut asm, 3, 7);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}

#[test]
fn read_only_reentrancy_vyper_unlocked_const_lock_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            ("exit_fn", SEL_REMOVE_LIQUIDITY),
            ("view_fn", SEL_GET_VIRTUAL_PRICE),
        ],
    );
    asm.label("exit_fn");
    // Vyper-style unlocked marker 2, locked marker 3.
    asm.push1(0x20);
    asm.op(0x54);
    asm.push1(2);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("exit_revert");
    emit_store_const(&mut asm, 0x20, 3);
    emit_eth_call(&mut asm, Some(1), RECIPIENT_ADDRESS);
    emit_store_const(&mut asm, 1, 9);
    emit_store_const(&mut asm, 0x20, 2);
    asm.op(0x00);
    asm.label("view_fn");
    asm.push1(0x20);
    asm.op(0x54);
    asm.push1(2);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("view_revert");
    asm.push1(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    emit_revert_sink(&mut asm, "exit_revert");
    emit_revert_sink(&mut asm, "view_revert");
    let report = analyze_amm_security(&asm.finish());
    assert!(report.findings.is_empty());
}
