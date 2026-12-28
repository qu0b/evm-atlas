//! Stage-3 research prototype: native-ETH withdrawal, pull-push accounting and
//! forced-ETH security analyzer (offline, standalone).
//!
//! This integration test lives entirely in `tests/` so it can be developed without
//! modifying `crates/evm-re/src/`. It reuses `evm_re::analyze_bytecode` (metadata
//! stripping, disassembly, CFG construction and selector dispatch recovery) and
//! runs a bounded, reachable-only, polarity-aware abstract stack/path analysis.
//!
//! Detectors:
//! 1. `StrictSelfbalanceForcedEthDos` (High)
//! 2. `CallvalueReusedInsideLoop` (Critical)
//! 3. `PayableWithoutEthWithdrawalPath` (Medium)
//! 4. `UncheckedEthTransferReturnOrExcessRefund` (High)
//!
//! Determinism: findings are stored in ordered sets and serialized through a
//! stable struct layout, so repeated runs produce byte-identical JSON.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const REPORT_SCHEMA_VERSION: u32 = 1;
const MAX_REACHABLE_BLOCKS: usize = 4_096;
const MAX_EXPANSIONS_PER_RUN: usize = 4_096;
const MAX_CONTRACT_EXPANSIONS: usize = 4_096;
const MAX_STATES_PER_BLOCK: usize = 8;
const MAX_EXPR_DEPTH: usize = 8;
const MAX_STACK_ITEMS: usize = 1_024;
const MAX_REVERT_LOOKAHEAD: usize = 12;

// ---------------------------------------------------------------------------
// 256-bit word helpers (only the operations needed by the abstract domain)
// ---------------------------------------------------------------------------

type Word = [u8; 32];

fn w_zero() -> Word {
    [0u8; 32]
}

fn w_from_u64(n: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn w_from_immediate(bytes: &[u8]) -> Word {
    let mut w = [0u8; 32];
    let len = bytes.len().min(32);
    if len > 0 {
        w[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    }
    w
}

fn w_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn w_as_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(buf))
}

fn w_as_usize(w: &Word) -> Option<usize> {
    w_as_u64(w).and_then(|v| usize::try_from(v).ok())
}

fn w_cmp(a: &Word, b: &Word) -> std::cmp::Ordering {
    a.cmp(b)
}

fn w_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn w_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = diff as u8;
    }
    out
}

// ---------------------------------------------------------------------------
// Abstract value domain
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AVal {
    Const(Word),
    CallValue,
    SelfBalance,
    AddressSelf,
    Caller,
    Calldata,
    Sload,
    CallResult(u64),
    IsZero(Box<AVal>),
    Eq(Box<AVal>, Box<AVal>),
    Lt(Box<AVal>, Box<AVal>),
    Sub(Box<AVal>, Box<AVal>),
    Add(Box<AVal>, Box<AVal>),
    Other,
}

fn val_zero() -> AVal {
    AVal::Const(w_zero())
}

fn val_bool(b: bool) -> AVal {
    AVal::Const(w_from_u64(u64::from(b)))
}

fn expr_depth(v: &AVal) -> usize {
    match v {
        AVal::IsZero(inner) => 1 + expr_depth(inner),
        AVal::Eq(a, b) | AVal::Lt(a, b) | AVal::Sub(a, b) | AVal::Add(a, b) => {
            1 + expr_depth(a).max(expr_depth(b))
        }
        _ => 0,
    }
}

fn is_boolean_expr(v: &AVal) -> bool {
    matches!(
        v,
        AVal::IsZero(_) | AVal::Eq(_, _) | AVal::Lt(_, _) | AVal::CallResult(_)
    )
}

fn mk_unary_iszero(a: AVal) -> AVal {
    match a {
        AVal::Const(w) => val_bool(w_is_zero(&w)),
        // ISZERO(ISZERO(x)) == x when x is guaranteed to be 0/1.
        AVal::IsZero(inner) if is_boolean_expr(&inner) => *inner,
        other => {
            if expr_depth(&other) + 1 > MAX_EXPR_DEPTH {
                AVal::Other
            } else {
                AVal::IsZero(Box::new(other))
            }
        }
    }
}

fn mk_eq(a: AVal, b: AVal) -> AVal {
    if let (AVal::Const(x), AVal::Const(y)) = (&a, &b) {
        return val_bool(x == y);
    }
    if a == b {
        return val_bool(true);
    }
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    if 1 + expr_depth(&left).max(expr_depth(&right)) > MAX_EXPR_DEPTH {
        return AVal::Other;
    }
    AVal::Eq(Box::new(left), Box::new(right))
}

fn mk_lt(a: AVal, b: AVal) -> AVal {
    if let (AVal::Const(x), AVal::Const(y)) = (&a, &b) {
        return val_bool(w_cmp(x, y) == std::cmp::Ordering::Less);
    }
    if a == b {
        return val_bool(false);
    }
    if 1 + expr_depth(&a).max(expr_depth(&b)) > MAX_EXPR_DEPTH {
        return AVal::Other;
    }
    AVal::Lt(Box::new(a), Box::new(b))
}

fn mk_sub(a: AVal, b: AVal) -> AVal {
    if let (AVal::Const(x), AVal::Const(y)) = (&a, &b) {
        return AVal::Const(w_sub(x, y));
    }
    if a == b {
        return val_zero();
    }
    if 1 + expr_depth(&a).max(expr_depth(&b)) > MAX_EXPR_DEPTH {
        return AVal::Other;
    }
    AVal::Sub(Box::new(a), Box::new(b))
}

fn mk_add(a: AVal, b: AVal) -> AVal {
    if let (AVal::Const(x), AVal::Const(y)) = (&a, &b) {
        return AVal::Const(w_add(x, y));
    }
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    if 1 + expr_depth(&left).max(expr_depth(&right)) > MAX_EXPR_DEPTH {
        return AVal::Other;
    }
    AVal::Add(Box::new(left), Box::new(right))
}

fn contains_callvalue(v: &AVal) -> bool {
    match v {
        AVal::CallValue => true,
        AVal::IsZero(inner) => contains_callvalue(inner),
        AVal::Eq(a, b) | AVal::Lt(a, b) | AVal::Sub(a, b) | AVal::Add(a, b) => {
            contains_callvalue(a) || contains_callvalue(b)
        }
        _ => false,
    }
}

fn is_callvalue_refund_expr(v: &AVal) -> bool {
    matches!(v, AVal::Sub(a, _) if contains_callvalue(a))
}

/// True when an SSTORE value credits the full incoming `CALLVALUE` to a ledger
/// entry (e.g. `balances[msg.sender] += msg.value`) instead of paying out a
/// refund of `CALLVALUE - price`.
fn is_callvalue_credit_expr(v: &AVal) -> bool {
    match v {
        AVal::CallValue => true,
        AVal::Add(a, b) => {
            (contains_callvalue(a) && !is_callvalue_refund_expr(a))
                || (contains_callvalue(b) && !is_callvalue_refund_expr(b))
        }
        _ => false,
    }
}

impl AVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            AVal::Const(w) => w_as_u64(w),
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        match self {
            AVal::Const(w) => w_as_usize(w),
            _ => None,
        }
    }

    fn is_const_zero(&self) -> bool {
        matches!(self, AVal::Const(w) if w_is_zero(w))
    }
}

// ---------------------------------------------------------------------------
// Boolean predicate decomposition (polarity-aware guards)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Atom {
    /// True iff `SELFBALANCE == rhs`.
    BalanceEq(AVal),
    /// True iff `CALLVALUE == rhs`.
    CallValueEq(AVal),
    /// True iff `CALLVALUE < rhs`.
    CallValueLt(AVal),
    /// True iff `CALLVALUE > rhs`.
    CallValueGt(AVal),
    /// True iff the CALL at `pc` returned success (1).
    CallResultSuccess(u64),
    Other,
}

/// Decompose a stack value used as a JUMPI condition into an atom plus a
/// negation parity: `cond_true_implies = atom` when `negated == false`, and
/// `!atom` when `negated == true`.
fn decompose_cond(v: &AVal) -> (Atom, bool) {
    match v {
        AVal::IsZero(inner) => {
            // `inner` is already a 0/1 predicate? Then ISZERO is logical NOT.
            if is_boolean_expr(inner) {
                let (atom, neg) = decompose_cond(inner);
                return (atom, !neg);
            }
            match inner.as_ref() {
                AVal::CallValue => (Atom::CallValueEq(val_zero()), false),
                AVal::Sub(a, b) => {
                    if matches!(a.as_ref(), AVal::SelfBalance) {
                        (Atom::BalanceEq((**b).clone()), false)
                    } else if matches!(b.as_ref(), AVal::SelfBalance) {
                        (Atom::BalanceEq((**a).clone()), false)
                    } else if matches!(a.as_ref(), AVal::CallValue) {
                        (Atom::CallValueEq((**b).clone()), false)
                    } else if matches!(b.as_ref(), AVal::CallValue) {
                        (Atom::CallValueEq((**a).clone()), false)
                    } else {
                        (Atom::Other, false)
                    }
                }
                _ => (Atom::Other, false),
            }
        }
        AVal::CallValue => (Atom::CallValueEq(val_zero()), true),
        AVal::CallResult(id) => (Atom::CallResultSuccess(*id), false),
        AVal::Eq(a, b) => decompose_eq(a, b),
        AVal::Lt(a, b) => {
            if matches!(a.as_ref(), AVal::CallValue) {
                (Atom::CallValueLt((**b).clone()), false)
            } else if matches!(b.as_ref(), AVal::CallValue) {
                (Atom::CallValueGt((**a).clone()), false)
            } else if matches!(a.as_ref(), AVal::SelfBalance) {
                // Strict inequality on balance is not a strict-equality guard.
                (Atom::Other, false)
            } else {
                (Atom::Other, false)
            }
        }
        _ => (Atom::Other, false),
    }
}

fn decompose_eq(a: &AVal, b: &AVal) -> (Atom, bool) {
    if matches!(a, AVal::SelfBalance) {
        return (Atom::BalanceEq(b.clone()), false);
    }
    if matches!(b, AVal::SelfBalance) {
        return (Atom::BalanceEq(a.clone()), false);
    }
    if matches!(a, AVal::CallValue) {
        return (Atom::CallValueEq(b.clone()), false);
    }
    if matches!(b, AVal::CallValue) {
        return (Atom::CallValueEq(a.clone()), false);
    }
    match (a, b) {
        (AVal::CallResult(id), AVal::Const(w)) | (AVal::Const(w), AVal::CallResult(id)) => {
            match w_as_u64(w) {
                Some(0) => (Atom::CallResultSuccess(*id), true),
                Some(1) => (Atom::CallResultSuccess(*id), false),
                _ => (Atom::Other, false),
            }
        }
        _ => (Atom::Other, false),
    }
}

// ---------------------------------------------------------------------------
// Report schema (deterministic JSON)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
enum Detector {
    StrictSelfbalanceForcedEthDos,
    CallvalueReusedInsideLoop,
    PayableWithoutEthWithdrawalPath,
    UncheckedEthTransferReturnOrExcessRefund,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: Detector,
    severity: Severity,
    pc: usize,
    function_entry_pc: Option<usize>,
    selector: Option<String>,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct FindingCounts {
    critical: usize,
    high: usize,
    medium: usize,
    total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EthAccountingReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    function_count: usize,
    findings: Vec<Finding>,
    counts: FindingCounts,
}

impl Finding {
    fn new(
        detector: Detector,
        severity: Severity,
        pc: usize,
        entry_pc: Option<usize>,
        selector: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            detector,
            severity,
            pc,
            function_entry_pc: entry_pc,
            selector,
            detail: detail.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded path exploration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SimState {
    stack: Vec<AVal>,
    cv_zero: bool,
    floor_guard_passed: bool,
    pending_eth_calls: BTreeSet<u64>,
}

impl SimState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            cv_zero: false,
            floor_guard_passed: false,
            pending_eth_calls: BTreeSet::new(),
        }
    }
}

fn push_val(stack: &mut Vec<AVal>, v: AVal) {
    if stack.len() >= MAX_STACK_ITEMS {
        stack.remove(0);
    }
    stack.push(v);
}

fn pop_val(stack: &mut Vec<AVal>) -> AVal {
    stack.pop().unwrap_or(AVal::Other)
}

struct RunOptions<'a> {
    selector: Option<&'a str>,
    entry_pc: usize,
    loop_blocks: Option<&'a BTreeSet<usize>>,
    record_findings: bool,
}

#[derive(Default)]
struct RunResult {
    findings: BTreeSet<Finding>,
    eth_call_pcs: BTreeSet<u64>,
    refund_call_pcs: BTreeSet<u64>,
    floor_guard_pcs: BTreeSet<usize>,
    exact_callvalue_guard_pcs: BTreeSet<usize>,
    callvalue_credited: bool,
    payable_terminal_pcs: BTreeSet<usize>,
    visited_blocks: BTreeSet<usize>,
}

struct Budget {
    remaining: usize,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    fn take(&mut self) -> bool {
        if self.remaining == 0 {
            false
        } else {
            self.remaining -= 1;
            true
        }
    }
}

fn branch_reverts(cfg: &ControlFlowGraph, target_pc: usize, depth: usize) -> bool {
    let mut visited = BTreeSet::new();
    branch_reverts_inner(cfg, target_pc, depth, &mut visited)
}

fn branch_reverts_inner(
    cfg: &ControlFlowGraph,
    target_pc: usize,
    depth: usize,
    visited: &mut BTreeSet<usize>,
) -> bool {
    if depth > MAX_REVERT_LOOKAHEAD || !visited.insert(target_pc) {
        return false;
    }
    let Some(block) = cfg.blocks.get(&target_pc) else {
        return true; // jump to a non-JUMPDEST / out-of-range PC exceptional-halts
    };
    if block.ends_with_revert {
        return true;
    }
    if block.ends_with_return || block.ends_with_stop {
        return false;
    }
    if block.edges.len() == 1 {
        let edge = &block.edges[0];
        if matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough) {
            return branch_reverts_inner(cfg, edge.target_pc, depth + 1, visited);
        }
    }
    false
}

fn apply_binary_instruction(
    op: u8,
    a: AVal,
    b: AVal,
    result: &mut RunResult,
    state: &mut SimState,
    pc: usize,
) {
    match op {
        // ADD
        0x01 => push_val(&mut state.stack, mk_add(a, b)),
        // MUL
        0x02 => {
            let v = match (&a, &b) {
                (AVal::Const(x), AVal::Const(y)) => {
                    let mut out = [0u8; 32];
                    let mut carry = 0u128;
                    for i in (0..32).rev() {
                        let prod = x[i] as u128 * y[i] as u128 + carry;
                        out[i] = (prod & 0xff) as u8;
                        carry = prod >> 8;
                    }
                    AVal::Const(out)
                }
                _ => AVal::Other,
            };
            push_val(&mut state.stack, v);
        }
        // SUB: EVM pops `a` (top) then `b`, computes `a - b`.
        0x03 => push_val(&mut state.stack, mk_sub(a, b)),
        // DIV / SDIV / MOD / SMOD / EXP / SIGNEXTEND
        0x04..=0x0b => push_val(&mut state.stack, AVal::Other),
        // LT: `a < b`
        0x10 => push_val(&mut state.stack, mk_lt(a, b)),
        // GT: `a > b` == `b < a`
        0x11 => push_val(&mut state.stack, mk_lt(b, a)),
        // SLT / SGT
        0x12 | 0x13 => push_val(&mut state.stack, AVal::Other),
        // EQ
        0x14 => push_val(&mut state.stack, mk_eq(a, b)),
        // AND
        0x16 => {
            let v = match (&a, &b) {
                (AVal::Const(x), AVal::Const(y)) => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = x[i] & y[i];
                    }
                    AVal::Const(out)
                }
                _ => AVal::Other,
            };
            push_val(&mut state.stack, v);
        }
        // OR
        0x17 => {
            let v = match (&a, &b) {
                (AVal::Const(x), AVal::Const(y)) => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = x[i] | y[i];
                    }
                    AVal::Const(out)
                }
                _ => AVal::Other,
            };
            push_val(&mut state.stack, v);
        }
        // XOR
        0x18 => {
            let v = match (&a, &b) {
                (AVal::Const(x), AVal::Const(y)) => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = x[i] ^ y[i];
                    }
                    AVal::Const(out)
                }
                _ => AVal::Other,
            };
            push_val(&mut state.stack, v);
        }
        // NOT
        0x19 => push_val(&mut state.stack, AVal::Other),
        // SHL / SHR / SAR / BYTE: `a` is shift/index, `b` is value.
        0x1a..=0x1d => push_val(&mut state.stack, AVal::Other),
        _ => {
            let _ = (pc, result);
            push_val(&mut state.stack, AVal::Other);
        }
    }
}

fn apply_instruction(insn: &Instruction, state: &mut SimState, result: &mut RunResult) {
    let b = insn.opcode.byte;
    match b {
        0x5f => push_val(&mut state.stack, val_zero()),
        0x60..=0x7f => {
            let w = w_from_immediate(&insn.immediate);
            push_val(&mut state.stack, AVal::Const(w));
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let len = state.stack.len();
            let v = if len > depth {
                state.stack[len - 1 - depth].clone()
            } else {
                AVal::Other
            };
            push_val(&mut state.stack, v);
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            let len = state.stack.len();
            if len > depth {
                let top = len - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop_val(&mut state.stack);
        }
        0x30 => push_val(&mut state.stack, AVal::AddressSelf),
        0x31 => {
            let addr = pop_val(&mut state.stack);
            let v = if matches!(addr, AVal::AddressSelf) {
                AVal::SelfBalance
            } else {
                AVal::Other
            };
            push_val(&mut state.stack, v);
        }
        0x33 => push_val(&mut state.stack, AVal::Caller),
        0x34 => push_val(&mut state.stack, AVal::CallValue),
        0x35 => {
            let _ = pop_val(&mut state.stack);
            push_val(&mut state.stack, AVal::Calldata);
        }
        0x47 => push_val(&mut state.stack, AVal::SelfBalance),
        0x54 | 0x5c => {
            let _ = pop_val(&mut state.stack);
            push_val(&mut state.stack, AVal::Sload);
        }
        // ISZERO
        0x15 => {
            let a = pop_val(&mut state.stack);
            push_val(&mut state.stack, mk_unary_iszero(a));
        }
        // Binary arithmetic / comparison / bitwise
        0x01..=0x0b | 0x10..=0x14 | 0x16..=0x1d => {
            let a = pop_val(&mut state.stack);
            let bb = pop_val(&mut state.stack);
            apply_binary_instruction(b, a, bb, result, state, insn.pc);
        }
        // SSTORE: pops key (top) then value.
        0x55 => {
            let _key = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            if state.floor_guard_passed && is_callvalue_credit_expr(&value) {
                result.callvalue_credited = true;
            }
        }
        // KECCAK256
        0x20 => {
            let _ = pop_val(&mut state.stack);
            let _ = pop_val(&mut state.stack);
            push_val(&mut state.stack, AVal::Other);
        }
        // CALL: pops gas, to, value, in_offset, in_size, out_offset, out_size.
        0xf1 => {
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            let _in_off = pop_val(&mut state.stack);
            let _in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            let sends_eth = !value.is_const_zero();
            let call_id = insn.pc as u64;
            if sends_eth {
                result.eth_call_pcs.insert(call_id);
                state.pending_eth_calls.insert(call_id);
                if is_callvalue_refund_expr(&value) {
                    result.refund_call_pcs.insert(call_id);
                }
            }
            push_val(&mut state.stack, AVal::CallResult(call_id));
        }
        // CALLCODE
        0xf2 => {
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let _value = pop_val(&mut state.stack);
            let _in_off = pop_val(&mut state.stack);
            let _in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            push_val(&mut state.stack, AVal::Other);
        }
        // DELEGATECALL / STATICCALL
        0xf4 | 0xfa => {
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let _in_off = pop_val(&mut state.stack);
            let _in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            push_val(&mut state.stack, AVal::Other);
        }
        // CREATE / CREATE2
        0xf0 | 0xf5 => {
            let inputs = if b == 0xf5 { 4 } else { 3 };
            for _ in 0..inputs {
                let _ = pop_val(&mut state.stack);
            }
            push_val(&mut state.stack, AVal::Other);
        }
        // LOG0..LOG4
        0xa0..=0xa4 => {
            let arity = (b - 0xa0) as usize;
            for _ in 0..(2 + arity) {
                let _ = pop_val(&mut state.stack);
            }
        }
        // Stack/flow/halting opcodes handled by their block/terminator semantics,
        // or generic environment opcodes.
        0x56 | 0x57 | 0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
        _ => {
            let inputs = insn.opcode.inputs as usize;
            let outputs = insn.opcode.outputs as usize;
            for _ in 0..inputs {
                let _ = pop_val(&mut state.stack);
            }
            for _ in 0..outputs {
                push_val(&mut state.stack, AVal::Other);
            }
        }
    }
}

fn add_finding(
    result: &mut RunResult,
    detector: Detector,
    severity: Severity,
    pc: usize,
    options: &RunOptions<'_>,
    detail: impl Into<String>,
) {
    if !options.record_findings {
        return;
    }
    result.findings.insert(Finding::new(
        detector,
        severity,
        pc,
        Some(options.entry_pc),
        options.selector.map(ToOwned::to_owned),
        detail,
    ));
}

fn explore_from(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    options: &RunOptions<'_>,
    budget: &mut Budget,
) -> RunResult {
    let mut result = RunResult::default();
    if !cfg.blocks.contains_key(&options.entry_pc) {
        return result;
    }

    let mut queue: VecDeque<(usize, SimState)> = VecDeque::new();
    queue.push_back((options.entry_pc, SimState::new()));

    let mut visited_states: BTreeSet<(usize, SimState)> = BTreeSet::new();
    let mut visits_per_block: BTreeMap<usize, usize> = BTreeMap::new();
    let mut expansions = 0usize;

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if !budget.take() || expansions >= MAX_EXPANSIONS_PER_RUN {
            break;
        }
        expansions += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let visit_count = visits_per_block.entry(block_pc).or_insert(0);
        if *visit_count >= MAX_STATES_PER_BLOCK {
            continue;
        }
        *visit_count += 1;
        if !visited_states.insert((block_pc, state.clone())) {
            continue;
        }
        result.visited_blocks.insert(block_pc);

        let block_insns = &insns[block.insn_start..block.insn_end];
        let mut callvalue_pcs = Vec::new();
        let mut delegatecall_pcs = Vec::new();

        for insn in block_insns {
            if insn.opcode.byte == 0x34 {
                callvalue_pcs.push(insn.pc);
            }
            if insn.opcode.byte == 0xf4 {
                delegatecall_pcs.push(insn.pc);
            }
            apply_instruction(insn, &mut state, &mut result);
        }

        // Detector 2: CALLVALUE read / DELEGATECALL loop in a payable function.
        if let Some(loop_blocks) = options.loop_blocks
            && loop_blocks.contains(&block_pc)
            && !state.cv_zero
        {
            for &pc in &callvalue_pcs {
                add_finding(
                    &mut result,
                    Detector::CallvalueReusedInsideLoop,
                    Severity::Critical,
                    pc,
                    options,
                    "CALLVALUE is read inside a reachable natural loop body of a payable function",
                );
            }
            for &pc in &delegatecall_pcs {
                add_finding(
                    &mut result,
                    Detector::CallvalueReusedInsideLoop,
                    Severity::Critical,
                    pc,
                    options,
                    "DELEGATECALL batch loop inside a payable function can reuse msg.value across iterations",
                );
            }
        }

        let Some(last_insn) = block_insns.last() else {
            continue;
        };
        let last = last_insn.opcode.byte;

        match last {
            0x57 => {
                // JUMPI: pop destination then condition.
                let dest = pop_val(&mut state.stack);
                let cond = pop_val(&mut state.stack);

                let next_pc = block
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                    .map(|e| e.target_pc);

                let mut true_target = dest
                    .as_usize()
                    .filter(|pc| cfg.blocks.contains_key(pc) && cfg.valid_jumpdests.contains(pc));
                if true_target.is_none() {
                    true_target = block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc);
                }
                let false_target = next_pc;

                let invalid_const_jump = dest.as_u64().is_some()
                    && dest
                        .as_usize()
                        .is_none_or(|pc| !cfg.valid_jumpdests.contains(&pc));
                let true_reverts = if invalid_const_jump {
                    true
                } else {
                    true_target.is_some_and(|t| branch_reverts(cfg, t, 0))
                };
                let false_reverts = false_target.is_some_and(|t| branch_reverts(cfg, t, 0));

                let (atom, negated) = decompose_cond(&cond);
                let true_atom_truth = !negated;
                let false_atom_truth = negated;

                let enforced_atom_truth = if true_reverts && !false_reverts {
                    Some(false_atom_truth)
                } else if false_reverts && !true_reverts {
                    Some(true_atom_truth)
                } else {
                    None
                };

                if cond.as_u64().is_none() {
                    match &atom {
                        Atom::BalanceEq(_) if enforced_atom_truth == Some(true) => {
                            add_finding(
                                &mut result,
                                Detector::StrictSelfbalanceForcedEthDos,
                                Severity::High,
                                last_insn.pc,
                                options,
                                "strict SELFBALANCE/BALANCE(ADDRESS) equality guards a reverting check and can be bricked by 1 wei of forced ETH",
                            );
                        }
                        Atom::CallValueLt(_)
                            if enforced_atom_truth == Some(false) && !state.cv_zero =>
                        {
                            result.floor_guard_pcs.insert(last_insn.pc);
                        }
                        Atom::CallValueGt(_)
                            if enforced_atom_truth == Some(true) && !state.cv_zero =>
                        {
                            result.floor_guard_pcs.insert(last_insn.pc);
                        }
                        Atom::CallValueEq(rhs)
                            if enforced_atom_truth == Some(true)
                                && !rhs.is_const_zero()
                                && !state.cv_zero =>
                        {
                            result.exact_callvalue_guard_pcs.insert(last_insn.pc);
                        }
                        _ => {}
                    }
                }

                let const_cond = cond.as_u64();
                let take_true = const_cond != Some(0);
                let take_false = const_cond.is_none() || const_cond == Some(0);

                if take_true && let Some(target) = true_target {
                    let mut next_state = state.clone();
                    let branch_atom_truth = true_atom_truth;
                    if let Atom::CallResultSuccess(id) = &atom
                        && branch_atom_truth
                        && !true_reverts
                    {
                        next_state.pending_eth_calls.remove(id);
                    }
                    if let Atom::CallValueEq(rhs) = &atom
                        && rhs.is_const_zero()
                        && branch_atom_truth
                    {
                        next_state.cv_zero = true;
                    }
                    if !true_reverts
                        && ((matches!(&atom, Atom::CallValueLt(_)) && !branch_atom_truth)
                            || (matches!(&atom, Atom::CallValueGt(_)) && branch_atom_truth))
                    {
                        next_state.floor_guard_passed = true;
                    }
                    queue.push_back((target, next_state));
                }
                if take_false && let Some(target) = false_target {
                    let mut next_state = state;
                    let branch_atom_truth = false_atom_truth;
                    if let Atom::CallResultSuccess(id) = &atom
                        && branch_atom_truth
                        && !false_reverts
                    {
                        next_state.pending_eth_calls.remove(id);
                    }
                    if let Atom::CallValueEq(rhs) = &atom
                        && rhs.is_const_zero()
                        && branch_atom_truth
                    {
                        next_state.cv_zero = true;
                    }
                    if !false_reverts
                        && ((matches!(&atom, Atom::CallValueLt(_)) && !branch_atom_truth)
                            || (matches!(&atom, Atom::CallValueGt(_)) && branch_atom_truth))
                    {
                        next_state.floor_guard_passed = true;
                    }
                    queue.push_back((target, next_state));
                }
            }
            0x56 => {
                let dest = pop_val(&mut state.stack);
                let mut targets = Vec::new();
                if let Some(pc) = dest.as_usize()
                    && cfg.blocks.contains_key(&pc)
                    && cfg.valid_jumpdests.contains(&pc)
                {
                    targets.push(pc);
                } else if dest.as_u64().is_none() {
                    for edge in &block.edges {
                        if cfg.blocks.contains_key(&edge.target_pc) {
                            targets.push(edge.target_pc);
                        }
                    }
                }
                targets.sort_unstable();
                targets.dedup();
                for target in targets {
                    queue.push_back((target, state.clone()));
                }
            }
            0x00 | 0xf3 | 0xff => {
                if !state.cv_zero {
                    result.payable_terminal_pcs.insert(last_insn.pc);
                }
                if options.record_findings {
                    for call_pc in &state.pending_eth_calls {
                        add_finding(
                            &mut result,
                            Detector::UncheckedEthTransferReturnOrExcessRefund,
                            Severity::High,
                            *call_pc as usize,
                            options,
                            "native-ETH CALL return status is not checked on a reverting failure path",
                        );
                    }
                }
            }
            0xfd | 0xfe => {
                // Revert / invalid: state changes (including the value transfer) roll back.
            }
            _ => {
                let mut targets = Vec::new();
                for edge in &block.edges {
                    if cfg.blocks.contains_key(&edge.target_pc) {
                        targets.push(edge.target_pc);
                    }
                }
                if targets.is_empty() {
                    let next_pc = last_insn.pc + last_insn.byte_len();
                    if cfg.blocks.contains_key(&next_pc) {
                        targets.push(next_pc);
                    }
                }
                targets.sort_unstable();
                targets.dedup();
                for target in targets {
                    queue.push_back((target, state.clone()));
                }
            }
        }
    }

    // Detector 4 second clause: overpayment accepted without refund or exact check.
    if options.record_findings
        && !result.floor_guard_pcs.is_empty()
        && result.exact_callvalue_guard_pcs.is_empty()
        && result.refund_call_pcs.is_empty()
        && !result.callvalue_credited
        && let Some(&pc) = result.floor_guard_pcs.iter().next()
    {
        result.findings.insert(Finding::new(
            Detector::UncheckedEthTransferReturnOrExcessRefund,
            Severity::High,
            pc,
            Some(options.entry_pc),
            options.selector.map(ToOwned::to_owned),
            "payable function accepts msg.value above price without refunding SUB(CALLVALUE, price) or enforcing exact payment",
        ));
    }

    result
}

// ---------------------------------------------------------------------------
// Natural-loop recovery (strongly connected components of the reachable CFG)
// ---------------------------------------------------------------------------

fn compute_loop_blocks(cfg: &ControlFlowGraph, entry_pc: usize) -> BTreeSet<usize> {
    let reachable = cfg.reachable_from(entry_pc, MAX_REACHABLE_BLOCKS);
    let mut loop_blocks = BTreeSet::new();
    if reachable.is_empty() {
        return loop_blocks;
    }

    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut radj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in &reachable {
        let mut neighbors = Vec::new();
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    neighbors.push(edge.target_pc);
                }
            }
        }
        neighbors.sort_unstable();
        neighbors.dedup();
        for &n in &neighbors {
            radj.entry(n).or_default().push(pc);
        }
        adj.insert(pc, neighbors);
    }

    // First pass: iterative DFS finish order.
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut order: Vec<usize> = Vec::new();
    for &start in &reachable {
        if !visited.insert(start) {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some((node, idx)) = stack.last().copied() {
            let next = adj.get(&node).and_then(|v| v.get(idx)).copied();
            if let Some(next_node) = next {
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
                if visited.insert(next_node) {
                    stack.push((next_node, 0));
                }
            } else {
                order.push(node);
                stack.pop();
            }
        }
    }

    // Second pass: components on the reversed graph.
    let mut assigned: BTreeSet<usize> = BTreeSet::new();
    for &start in order.iter().rev() {
        if !assigned.insert(start) {
            continue;
        }
        let mut component = Vec::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            component.push(node);
            if let Some(preds) = radj.get(&node) {
                for &pred in preds {
                    if assigned.insert(pred) {
                        stack.push(pred);
                    }
                }
            }
        }
        let self_loop = component.len() == 1
            && adj
                .get(&component[0])
                .is_some_and(|v| v.contains(&component[0]));
        if component.len() > 1 || self_loop {
            for node in component {
                loop_blocks.insert(node);
            }
        }
    }

    loop_blocks
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

fn analyze_contract(raw_bytecode: &[u8]) -> EthAccountingReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);

    let mut findings: BTreeSet<Finding> = BTreeSet::new();
    let mut eth_call_pcs: BTreeSet<u64> = BTreeSet::new();
    let mut payable_terminal_pcs: BTreeSet<usize> = BTreeSet::new();

    let mut functions: Vec<(String, usize, bool)> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| (f.selector.clone(), f.entry_pc, !f.has_nonpayable_guard))
        .collect();
    functions.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut budget = Budget::new(MAX_CONTRACT_EXPANSIONS);

    for (selector, entry_pc, _) in &functions {
        let loops = compute_loop_blocks(&cfg, *entry_pc);
        let options = RunOptions {
            selector: Some(selector.as_str()),
            entry_pc: *entry_pc,
            loop_blocks: Some(&loops),
            record_findings: true,
        };
        let run = explore_from(&insns, &cfg, &options, &mut budget);
        findings.extend(run.findings);
        eth_call_pcs.extend(run.eth_call_pcs);
        payable_terminal_pcs.extend(run.payable_terminal_pcs);
    }

    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        let loops = compute_loop_blocks(&cfg, 0);
        let options = RunOptions {
            selector: None,
            entry_pc: 0,
            loop_blocks: Some(&loops),
            record_findings: true,
        };
        let run = explore_from(&insns, &cfg, &options, &mut budget);
        findings.extend(run.findings);
        eth_call_pcs.extend(run.eth_call_pcs);
        payable_terminal_pcs.extend(run.payable_terminal_pcs);
    }

    // Contract-wide reachability pass for payable acceptance and payout paths
    // (covers fallback/receive branches and internal call graph edges).
    if cfg.blocks.contains_key(&0) {
        let mut contract_budget = Budget::new(MAX_CONTRACT_EXPANSIONS);
        let options = RunOptions {
            selector: None,
            entry_pc: 0,
            loop_blocks: None,
            record_findings: false,
        };
        let run = explore_from(&insns, &cfg, &options, &mut contract_budget);
        eth_call_pcs.extend(run.eth_call_pcs);
        payable_terminal_pcs.extend(run.payable_terminal_pcs);
    }

    let mut reachable_blocks = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
    for (_, entry_pc, _) in &functions {
        reachable_blocks.extend(cfg.reachable_from(*entry_pc, MAX_REACHABLE_BLOCKS));
    }

    let mut has_delegatecall_or_selfdestruct = false;
    for &pc in &reachable_blocks {
        if let Some(block) = cfg.blocks.get(&pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                if matches!(insn.opcode.byte, 0xf4 | 0xff) {
                    has_delegatecall_or_selfdestruct = true;
                }
            }
        }
    }

    let mut accepting_entries: Vec<(String, usize)> = functions
        .iter()
        .filter(|(_, _, payable)| *payable)
        .map(|(sel, pc, _)| (sel.clone(), *pc))
        .collect();
    accepting_entries.sort();

    let accepts_eth = !accepting_entries.is_empty() || !payable_terminal_pcs.is_empty();
    if accepts_eth && eth_call_pcs.is_empty() && !has_delegatecall_or_selfdestruct {
        let pc = accepting_entries
            .first()
            .map(|(_, pc)| *pc)
            .or_else(|| payable_terminal_pcs.iter().next().copied())
            .unwrap_or(0);
        let selector = accepting_entries.first().map(|(sel, _)| sel.clone());
        findings.insert(Finding::new(
            Detector::PayableWithoutEthWithdrawalPath,
            Severity::Medium,
            pc,
            selector.as_ref().map(|_| pc),
            selector,
            "contract accepts native ETH but has no reachable outbound ETH CALL, DELEGATECALL, or SELFDESTRUCT path",
        ));
    }

    let findings_vec: Vec<Finding> = findings.into_iter().collect();
    let mut counts = FindingCounts::default();
    for finding in &findings_vec {
        match finding.severity {
            Severity::Critical => counts.critical += 1,
            Severity::High => counts.high += 1,
            Severity::Medium => counts.medium += 1,
        }
    }
    counts.total = findings_vec.len();

    EthAccountingReport {
        schema_version: REPORT_SCHEMA_VERSION,
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        instruction_count: analysis.instruction_count,
        block_count: analysis.block_count,
        function_count: analysis.dispatch.functions.len(),
        findings: findings_vec,
        counts,
    }
}

fn report_json(report: &EthAccountingReport) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

// ---------------------------------------------------------------------------
// Synthetic bytecode assembler and contract fixtures
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.op(0x60);
        self.code.push(v);
    }

    fn push_u64(&mut self, n: u64) {
        if n == 0 {
            self.push0();
            return;
        }
        let bytes = n.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - start;
        self.op(0x60 + (len as u8 - 1));
        self.code.extend_from_slice(&bytes[start..]);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push20(&mut self, addr: [u8; 20]) {
        self.op(0x73);
        self.code.extend_from_slice(&addr);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn ref2(&mut self, name: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.push(0);
        self.code.push(0);
        self.fixups.push((pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.ref2(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.ref2(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("undeclared label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn build_contract(funcs: &[([u8; 4], &str)], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut a = Asm::new();
    // calldatasize < 4 -> revert
    a.push1(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert");
    // selector = calldataload(0) >> 224
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    for (sel, label) in funcs {
        a.op(0x80); // DUP1
        a.push4(*sel);
        a.op(0x14); // EQ
        a.jumpi(label);
    }
    a.jump("revert");
    body(&mut a);
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish()
}

fn body_prologue(a: &mut Asm, name: &str) {
    a.label(name);
    a.op(0x50); // POP dispatcher selector
}

/// Inline non-payable guard: revert when CALLVALUE != 0, continue at `ok_label`.
fn emit_nonpayable_guard(a: &mut Asm, ok_label: &str) {
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.jumpi(ok_label);
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    a.label(ok_label);
}

/// Emit a CALL with the given value expression and recipient address.
fn emit_call_with_value(a: &mut Asm, to: u8, value: impl FnOnce(&mut Asm)) {
    a.push0(); // out size
    a.push0(); // out offset
    a.push0(); // in size
    a.push0(); // in offset
    value(a); // value
    a.push1(to); // to
    a.op(0x5a); // GAS
    a.op(0xf1); // CALL
}

fn emit_delegatecall(a: &mut Asm, to: u8) {
    a.push0(); // out size
    a.push0(); // out offset
    a.push0(); // in size
    a.push0(); // in offset
    a.push1(to); // to
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
}

fn emit_check_call_status_valid(a: &mut Asm, revert_label: &str) {
    a.op(0x15); // ISZERO
    a.jumpi(revert_label);
}

fn emit_callvalue_lt_price(a: &mut Asm, price: u64) {
    a.push_u64(price); // right operand
    a.op(0x34); // CALLVALUE (left/top)
    a.op(0x10); // LT => CALLVALUE < price
}

fn emit_callvalue_eq_price(a: &mut Asm, price: u64) {
    a.push_u64(price);
    a.op(0x34);
    a.op(0x14); // EQ
}

fn emit_refund_value(a: &mut Asm, price: u64) {
    a.push_u64(price); // right operand
    a.op(0x34); // CALLVALUE (left/top)
    a.op(0x03); // SUB => CALLVALUE - price
}

const SEL_A: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
const SEL_B: [u8; 4] = [0x22, 0x33, 0x44, 0x55];

fn findings_for(report: &EthAccountingReport, detector: Detector) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect()
}

fn assert_no_findings(report: &EthAccountingReport) {
    assert!(
        report.findings.is_empty(),
        "expected no findings, got: {:#?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Detector 1: StrictSelfbalanceForcedEthDos
// ---------------------------------------------------------------------------

#[test]
fn strict_selfbalance_eq_revert_guard_detected() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push_u64(100);
        a.op(0x47); // SELFBALANCE
        a.op(0x14); // EQ
        a.op(0x15); // ISZERO
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::StrictSelfbalanceForcedEthDos);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(hits[0].selector.as_deref(), Some("0x11223344"));
}

#[test]
fn strict_balance_address_eq_jumpi_ok_revert_detected() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x30); // ADDRESS
        a.op(0x31); // BALANCE
        a.push_u64(77);
        a.op(0x14); // EQ
        a.jumpi("ok");
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT fallthrough
        a.label("ok");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::StrictSelfbalanceForcedEthDos);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("strict"));
}

#[test]
fn strict_iszero_sub_selfbalance_detected() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push_u64(250);
        a.op(0x47); // SELFBALANCE
        a.op(0x03); // SUB => SELFBALANCE - 250
        a.op(0x15); // ISZERO
        a.jumpi("ok");
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT
        a.label("ok");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::StrictSelfbalanceForcedEthDos).len(),
        1
    );
}

#[test]
fn strict_selfbalance_inequality_ge_guard_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push_u64(100);
        a.op(0x47); // SELFBALANCE
        a.op(0x10); // LT => SELFBALANCE < 100
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn strict_eq_selfbalance_zero_revert_guard_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push0();
        a.op(0x47); // SELFBALANCE
        a.op(0x14); // EQ(SELFBALANCE, 0)
        a.jumpi("revert"); // revert when balance == 0 => requires balance != 0
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn strict_iszero_selfbalance_early_return_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x47); // SELFBALANCE
        a.op(0x15); // ISZERO
        a.jumpi("done"); // early return when balance is empty
        a.op(0x00);
        a.label("done");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn strict_inverted_eq_guard_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push_u64(100);
        a.op(0x47);
        a.op(0x14);
        a.jumpi("revert"); // reverts when equal => requires inequality
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn strict_unreachable_after_stop_not_flagged() {
    let mut code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x00); // STOP
    });
    // Unreachable trailing code containing a strict balance equality guard.
    code.extend_from_slice(&[
        0x60, 0x05, 0x47, 0x14, 0x15, 0x61, 0x00, 0x00, 0x57, 0x5f, 0x5f, 0xfd,
    ]);
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

// ---------------------------------------------------------------------------
// Detector 2: CallvalueReusedInsideLoop
// ---------------------------------------------------------------------------

#[test]
fn loop_callvalue_payable_function_detected() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        a.label("loop");
        a.op(0x34); // CALLVALUE inside loop
        a.op(0x50); // POP
        a.push1(1);
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::CallvalueReusedInsideLoop);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert_eq!(hits[0].selector.as_deref(), Some("0x11223344"));
}

#[test]
fn loop_delegatecall_payable_multicall_detected() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        a.label("loop");
        emit_delegatecall(a, 0xbb);
        a.op(0x50); // POP status
        a.op(0x36); // CALLDATASIZE as symbolic loop condition
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::CallvalueReusedInsideLoop);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("DELEGATECALL"));
    assert!(findings_for(&report, Detector::PayableWithoutEthWithdrawalPath).is_empty());
}

#[test]
fn batch_loop_callvalue_checked_once_outside_clean() {
    let price = 100u64;
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        a.push0(); // total accumulator
        a.label("loop");
        a.push1(1);
        a.op(0x01); // ADD total += item cost
        a.push0();
        a.op(0x35); // CALLDATALOAD item price/count (symbolic loop condition)
        a.jumpi("loop");
        // CALLVALUE checked ONCE outside the loop.
        emit_callvalue_lt_price(a, price);
        a.jumpi("revert");
        // Refund excess: CALL with value = CALLVALUE - price, status checked.
        emit_call_with_value(a, 0xcc, |a| emit_refund_value(a, price));
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn nonpayable_entry_guard_with_callvalue_loop_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.label("loop");
        a.op(0x34); // CALLVALUE read inside loop, but entry guard guarantees zero
        a.op(0x50);
        a.op(0x36);
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn callvalue_loop_in_nonpayable_function_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.label("loop");
        a.op(0x36);
        a.op(0x50);
        a.push1(1);
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

// ---------------------------------------------------------------------------
// Detector 3: PayableWithoutEthWithdrawalPath
// ---------------------------------------------------------------------------

#[test]
fn payable_without_withdrawal_detected() {
    let code = build_contract(&[(SEL_A, "deposit")], |a| {
        body_prologue(a, "deposit");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::PayableWithoutEthWithdrawalPath);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Medium);
    assert_eq!(hits[0].selector.as_deref(), Some("0x11223344"));
}

#[test]
fn payable_receive_fallback_no_selectors_detected() {
    let report = analyze_contract(&[0x00]);
    let hits = findings_for(&report, Detector::PayableWithoutEthWithdrawalPath);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Medium);

    // Also test a payable fallback that accepts non-empty calldata and stops.
    let report2 = analyze_contract(&[0x36, 0x50, 0x00]);
    assert_eq!(
        findings_for(&report2, Detector::PayableWithoutEthWithdrawalPath).len(),
        1
    );
}

#[test]
fn nonpayable_contract_without_withdrawal_clean() {
    let code = build_contract(&[(SEL_A, "f"), (SEL_B, "g")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok_f");
        a.op(0x00);
        body_prologue(a, "g");
        emit_nonpayable_guard(a, "np_ok_g");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_sload_withdraw_clean() {
    let code = build_contract(&[(SEL_A, "deposit"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "deposit");
        a.op(0x00);
        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54); // SLOAD balance
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_selfbalance_withdraw_clean() {
    let code = build_contract(&[(SEL_A, "deposit"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "deposit");
        a.op(0x00);
        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.op(0x47); // SELFBALANCE
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_calldataload_withdraw_clean() {
    let code = build_contract(&[(SEL_A, "deposit"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "deposit");
        a.op(0x00);
        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x35); // CALLDATALOAD amount
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_delegatecall_not_stuck_clean() {
    let code = build_contract(&[(SEL_A, "batch")], |a| {
        body_prologue(a, "batch");
        emit_delegatecall(a, 0xbb);
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_selfdestruct_not_stuck_clean() {
    let code = build_contract(&[(SEL_A, "sweep")], |a| {
        body_prologue(a, "sweep");
        a.push1(0xaa);
        a.op(0xff); // SELFDESTRUCT
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_with_zero_value_call_still_stuck_detected() {
    let code = build_contract(&[(SEL_A, "deposit")], |a| {
        body_prologue(a, "deposit");
        emit_call_with_value(a, 0xee, |a| a.push0()); // value == 0
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::PayableWithoutEthWithdrawalPath).len(),
        1
    );
    assert!(findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).is_empty());
}

// ---------------------------------------------------------------------------
// Detector 4: UncheckedEthTransferReturnOrExcessRefund
// ---------------------------------------------------------------------------

#[test]
fn unchecked_eth_call_status_detected() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.op(0x50); // POP status
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::High);
    assert!(hits[0].detail.contains("return status"));
    assert!(findings_for(&report, Detector::PayableWithoutEthWithdrawalPath).is_empty());
}

#[test]
fn unchecked_eth_call_symbolic_value_detected() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push0();
            a.op(0x54); // SLOAD value (symbolic)
        });
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).len(),
        1
    );
}

#[test]
fn unchecked_eth_call_valid_iszero_check_clean() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn unchecked_eth_call_valid_jumpi_ok_revert_clean() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.jumpi("ok"); // status true -> ok
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT on status false
        a.label("ok");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn unchecked_eth_call_inverted_polarity_detected() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.jumpi("revert"); // reverts on success, continues on failure
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).len(),
        1
    );
}

#[test]
fn unchecked_eth_call_non_dominating_check_detected() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.op(0x33); // CALLER symbolic condition
        a.jumpi("skip_check");
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
        a.label("skip_check");
        a.op(0x50); // POP status without checking
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).len(),
        1
    );
}

#[test]
fn unchecked_eth_call_zero_value_ignored_clean() {
    let code = build_contract(&[(SEL_A, "call")], |a| {
        body_prologue(a, "call");
        emit_nonpayable_guard(a, "np_ok");
        emit_call_with_value(a, 0xbb, |a| a.push0());
        a.op(0x50); // POP zero-value call status
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn excess_refund_overpayment_detected() {
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        emit_callvalue_lt_price(a, 100);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("above price"));
}

#[test]
fn excess_refund_require_ge_variant_detected() {
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        emit_callvalue_lt_price(a, 100);
        a.op(0x15); // ISZERO (msg.value >= price)
        a.jumpi("ok");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("ok");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund);
    assert!(!hits.is_empty());
    assert!(hits.iter().any(|h| h.detail.contains("above price")));
}

#[test]
fn excess_refund_exact_payment_mint_clean() {
    let code = build_contract(&[(SEL_A, "mint"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "mint");
        emit_callvalue_eq_price(a, 100);
        a.op(0x15);
        a.jumpi("revert");
        a.op(0x00);

        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54);
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn excess_refund_refund_call_clean() {
    let price = 100u64;
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        emit_callvalue_lt_price(a, price);
        a.jumpi("revert");
        emit_call_with_value(a, 0xcc, |a| emit_refund_value(a, price));
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

// ---------------------------------------------------------------------------
// Clean vault, CBOR/data-section anti-spoof, determinism and latency bounds
// ---------------------------------------------------------------------------

#[test]
fn clean_eth_vault_with_tracked_total_inequality_and_checked_withdraw() {
    let code = build_contract(&[(SEL_A, "deposit"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "deposit");
        a.push0(); // slot 0 totalDeposits
        a.op(0x34); // CALLVALUE
        a.push0();
        a.op(0x54); // SLOAD total
        a.op(0x01); // ADD
        a.push0();
        a.op(0x55); // SSTORE total
        a.op(0x00);
        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        // Safe inequality: require(address(this).balance >= totalDeposits)
        a.push0();
        a.op(0x54); // SLOAD total
        a.op(0x47); // SELFBALANCE
        a.op(0x10); // LT(SELFBALANCE, total)
        a.jumpi("revert");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54); // SLOAD amount
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn cbor_and_data_section_anti_spoof() {
    let mut code = build_contract(&[(SEL_A, "safe")], |a| {
        body_prologue(a, "safe");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x00);
    });
    // Unreachable data-section bytes that look like vulnerable patterns.
    code.extend_from_slice(&[
        0x60, 0x01, 0x47, 0x14, 0x15, 0x61, 0x00, 0x00, 0x57, 0x5f, 0x5f, 0xfd,
    ]);
    // Valid Solidity-style CBOR metadata tail: {"solc": h'00081a'}.
    let metadata = [
        0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, 0x00, 0x0a,
    ];
    code.extend_from_slice(&metadata);
    let report = analyze_contract(&code);
    assert_eq!(report.raw_len, code.len());
    assert!(report.exec_len < report.raw_len);
    assert_no_findings(&report);
}

#[test]
fn deterministic_json_report() {
    let code = build_contract(&[(SEL_A, "loopbuy"), (SEL_B, "send")], |a| {
        body_prologue(a, "loopbuy");
        a.label("loop");
        a.op(0x34);
        a.op(0x50);
        a.op(0x36);
        a.jumpi("loop");
        a.op(0x00);
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.op(0x50);
        a.op(0x00);
    });
    let r1 = analyze_contract(&code);
    let r2 = analyze_contract(&code);
    assert_eq!(r1, r2);
    let j1 = report_json(&r1);
    let j2 = report_json(&r2);
    assert_eq!(j1, j2);
    let decoded: EthAccountingReport = serde_json::from_str(&j1).expect("valid report json");
    assert_eq!(decoded, r1);
    assert_eq!(decoded.schema_version, 1);
    assert_eq!(decoded.counts.total, decoded.findings.len());
    assert_eq!(
        decoded.counts.critical + decoded.counts.high + decoded.counts.medium,
        decoded.counts.total
    );
    assert!(!decoded.findings.is_empty());
}

#[test]
fn malformed_bytecode_does_not_panic() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x60],
        vec![0x7f, 0x01, 0x02, 0x03],
        vec![0xff],
        vec![0xfe],
        vec![0x5b],
        vec![0x39, 0x5f, 0x5f],
        vec![0x57],
        vec![0x34, 0x57],
    ];
    for code in cases {
        let report = analyze_contract(&code);
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.raw_len, code.len());
    }
}

#[test]
fn adversarial_24kib_latency_bound() {
    let path_blocks = 1_200usize;
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        // One vulnerable loop with CALLVALUE inside the loop body.
        a.label("loop");
        a.op(0x34);
        a.op(0x50);
        a.op(0x36);
        a.jumpi("loop");
        // Long reachable straight-line chain of basic blocks.
        for i in 0..path_blocks {
            a.label(&format!("b{i}"));
            a.push1(1);
            a.op(0x50);
            if i + 1 < path_blocks {
                a.jump(&format!("b{}", i + 1));
            } else {
                a.op(0x00);
            }
        }
    });
    let mut code = code;
    // Pad to at least 24 KiB with unreachable adversarial-looking bytes.
    let target = 24 * 1024;
    if code.len() < target {
        let mut pad = Vec::with_capacity(target - code.len());
        let pattern = [
            0x5b, 0x34, 0x47, 0x14, 0x15, 0x57, 0xf4, 0xf1, 0x50, 0x56, 0xfd, 0xfe,
        ];
        while code.len() + pad.len() < target {
            let idx = pad.len() % pattern.len();
            pad.push(pattern[idx]);
        }
        code.extend_from_slice(&pad);
    }
    assert!(code.len() >= 24 * 1024);
    let start = std::time::Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
    assert!(!findings_for(&report, Detector::CallvalueReusedInsideLoop).is_empty());
}

#[test]
fn adversarial_24kib_loop_and_many_functions_bounded() {
    let funcs: Vec<([u8; 4], String)> = (0..64u8)
        .map(|i| {
            (
                [i, i.wrapping_add(1), i.wrapping_add(2), i.wrapping_add(3)],
                format!("f{i}"),
            )
        })
        .collect();
    let func_refs: Vec<([u8; 4], &str)> = funcs
        .iter()
        .map(|(sel, name)| (*sel, name.as_str()))
        .collect();
    let code = build_contract(&func_refs, |a| {
        for i in 0..64u8 {
            body_prologue(a, &format!("f{i}"));
            a.label(&format!("loop{i}"));
            a.op(0x34);
            a.op(0x50);
            a.op(0x36);
            a.jumpi(&format!("loop{i}"));
            emit_call_with_value(a, 0xbb, |a| {
                a.push1(1);
            });
            a.op(0x50);
            a.op(0x00);
        }
    });
    let mut code = code;
    let target = 24 * 1024;
    if code.len() < target {
        code.resize(target, 0xfe);
    }
    let start = std::time::Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
    assert_eq!(report.function_count, 64);
    assert!(!findings_for(&report, Detector::CallvalueReusedInsideLoop).is_empty());
}

// ---------------------------------------------------------------------------
// Red-team audit regression tests
// ---------------------------------------------------------------------------

#[test]
fn strict_balance_caller_eq_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x33); // CALLER
        a.op(0x31); // BALANCE(CALLER), not balance(address(this))
        a.push_u64(100);
        a.op(0x14); // EQ
        a.op(0x15); // ISZERO
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(findings_for(&report, Detector::StrictSelfbalanceForcedEthDos).is_empty());
    assert_no_findings(&report);
}

#[test]
fn strict_balance_other_account_eq_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.push20([0x42; 20]); // some external account
        a.op(0x31); // BALANCE(other)
        a.push_u64(100);
        a.op(0x14); // EQ
        a.op(0x15); // ISZERO
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(findings_for(&report, Detector::StrictSelfbalanceForcedEthDos).is_empty());
    assert_no_findings(&report);
}

#[test]
fn strict_iszero_selfbalance_revert_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x47); // SELFBALANCE
        a.op(0x15); // ISZERO => balance == 0
        a.jumpi("revert"); // requires balance > 0, inequality not strict equality
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(findings_for(&report, Detector::StrictSelfbalanceForcedEthDos).is_empty());
    assert_no_findings(&report);
}

#[test]
fn payable_with_push1_zero_value_call_still_stuck_detected() {
    let code = build_contract(&[(SEL_A, "deposit")], |a| {
        body_prologue(a, "deposit");
        emit_call_with_value(a, 0xee, |a| a.push1(0)); // value == 0 via PUSH1 0
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::PayableWithoutEthWithdrawalPath).len(),
        1
    );
    assert!(findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).is_empty());
}

#[test]
fn nonpayable_multicall_delegatecall_loop_clean() {
    let code = build_contract(&[(SEL_A, "multicall")], |a| {
        body_prologue(a, "multicall");
        emit_nonpayable_guard(a, "np_ok");
        a.label("loop");
        emit_delegatecall(a, 0xbb);
        a.op(0x50);
        a.op(0x36);
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn nonpayable_multicall_jumpi_revert_guard_loop_clean() {
    let code = build_contract(&[(SEL_A, "multicall")], |a| {
        body_prologue(a, "multicall");
        a.op(0x34); // CALLVALUE
        a.jumpi("revert"); // revert when msg.value != 0
        a.label("loop");
        emit_delegatecall(a, 0xbb);
        a.op(0x50);
        a.op(0x36);
        a.jumpi("loop");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn payable_batch_loop_callvalue_once_before_loop_clean() {
    let code = build_contract(&[(SEL_A, "batch")], |a| {
        body_prologue(a, "batch");
        a.op(0x34); // CALLVALUE read once before the loop
        a.op(0x50);
        a.label("loop");
        a.push1(1);
        a.op(0x01); // ADD
        a.op(0x36); // CALLDATASIZE symbolic loop condition
        a.jumpi("loop");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54);
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn deposit_full_callvalue_credited_with_min_guard_clean() {
    let code = build_contract(&[(SEL_A, "deposit"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "deposit");
        emit_callvalue_lt_price(a, 1_000); // require(msg.value >= MIN_DEPOSIT)
        a.jumpi("revert");
        // balances[msg.sender] += msg.value
        a.push0();
        a.op(0x54); // SLOAD old balance
        a.op(0x34); // CALLVALUE
        a.op(0x01); // ADD
        a.push0(); // storage key
        a.op(0x55); // SSTORE full CALLVALUE into ledger
        a.op(0x00);

        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54);
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn fixed_price_buy_without_callvalue_credit_flagged() {
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        emit_callvalue_lt_price(a, 100);
        a.jumpi("revert");
        // SSTORE(counter, counter + 1) does not credit CALLVALUE to the buyer.
        a.push0();
        a.op(0x54);
        a.push1(1);
        a.op(0x01);
        a.push0();
        a.op(0x55);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("above price"));
}

#[test]
fn callvalue_exact_payment_via_iszero_sub_clean() {
    let code = build_contract(&[(SEL_A, "mint"), (SEL_B, "withdraw")], |a| {
        body_prologue(a, "mint");
        emit_callvalue_lt_price(a, 100);
        a.jumpi("revert");
        emit_refund_value(a, 100); // SUB(CALLVALUE, price)
        a.op(0x15); // ISZERO => CALLVALUE == price
        a.jumpi("ok");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("ok");
        a.op(0x00);

        body_prologue(a, "withdraw");
        emit_nonpayable_guard(a, "np_ok_w");
        emit_call_with_value(a, 0xdd, |a| {
            a.push0();
            a.op(0x54);
        });
        emit_check_call_status_valid(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn double_iszero_nonpayable_guard_clean() {
    let code = build_contract(&[(SEL_A, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x34); // CALLVALUE
        a.op(0x15); // ISZERO
        a.op(0x15); // ISZERO(ISZERO(CALLVALUE)) => CALLVALUE != 0
        a.jumpi("revert"); // revert unless msg.value == 0
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn mixed_nonpayable_guards_with_reverting_fallback_clean() {
    let code = build_contract(&[(SEL_A, "f"), (SEL_B, "g")], |a| {
        body_prologue(a, "f");
        emit_nonpayable_guard(a, "np_ok_f");
        a.op(0x00);

        body_prologue(a, "g");
        a.op(0x34);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_no_findings(&report);
}

#[test]
fn excess_refund_gt_floor_guard_detected() {
    let code = build_contract(&[(SEL_A, "buy")], |a| {
        body_prologue(a, "buy");
        a.push_u64(100);
        a.op(0x34); // CALLVALUE
        a.op(0x11); // GT => CALLVALUE > 100
        a.op(0x15); // ISZERO => CALLVALUE <= 100
        a.jumpi("revert"); // requires strict > 100 with no exact check/refund
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let hits = findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].detail.contains("above price"));
}

#[test]
fn unchecked_call_inverted_iszero_jumpi_ok_detected() {
    let code = build_contract(&[(SEL_A, "send")], |a| {
        body_prologue(a, "send");
        emit_call_with_value(a, 0xbb, |a| {
            a.push1(1);
        });
        a.op(0x15); // ISZERO => failure flag
        a.jumpi("ok"); // jump to success path on failure (inverted polarity)
        a.push0();
        a.push0();
        a.op(0xfd); // reverts on success
        a.label("ok");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, Detector::UncheckedEthTransferReturnOrExcessRefund).len(),
        1
    );
}

#[test]
fn cbor_metadata_with_pattern_bytes_and_unreachable_data_clean() {
    let mut code = build_contract(&[(SEL_A, "safe")], |a| {
        body_prologue(a, "safe");
        emit_nonpayable_guard(a, "np_ok");
        a.op(0x00);
    });
    // Unreachable code bytes that resemble vulnerable guards/calls.
    code.extend_from_slice(&[
        0x60, 0x01, 0x47, 0x14, 0x15, 0x61, 0x00, 0x00, 0x57, 0x5f, 0x5f, 0xfd, 0x34, 0xf1,
    ]);
    // Valid solc CBOR metadata whose ipfs digest embeds 0x47, 0x34 and 0xf1.
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x43, 0x47, 0x34, 0xf1]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    let report = analyze_contract(&code);
    assert_eq!(report.raw_len, code.len());
    assert!(report.exec_len < report.raw_len);
    assert_no_findings(&report);
}
