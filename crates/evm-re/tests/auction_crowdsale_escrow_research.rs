//! Stage-3 research prototype: on-chain auction (English/Dutch), crowdsale, and escrow
//! security analyzer.
//!
//! This test file is intentionally self-contained: it ships a tiny EVM assembler for
//! synthetic fixtures, an independent Keccak-256 implementation used to verify every
//! selector, and a bounded, reachability-only, polarity-aware abstract interpreter over
//! `evm_re::{analyze_bytecode, disasm, cfg}`. No production crate code is modified.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Selectors (verified independently in `selectors_match_self_contained_keccak256`)
// ---------------------------------------------------------------------------

const SEL_BID: u32 = 0x1998_aeef;
const SEL_BID_UINT: u32 = 0x454a_2ab3;
const SEL_PLACE_BID: u32 = 0xecfc_7ecc;
const SEL_PLACE_BID_UINT: u32 = 0x9979_ef45;
const SEL_WITHDRAW: u32 = 0x3ccf_d60b;
const SEL_SETTLE: u32 = 0x11da_60b4;
const SEL_END_AUCTION: u32 = 0xfe67_a54b;
const SEL_GET_PRICE: u32 = 0x98d5_fdca;
const SEL_BUY: u32 = 0xa6f2_ae3a;
const SEL_BUY_UINT: u32 = 0xd96a_094a;
const SEL_RELEASE: u32 = 0x86d1_a69f;
const SEL_REFUND: u32 = 0x590e_1ae3;

const DETECTOR_PUSH_REFUND: &str = "PushRefundAuctionKingOfTheHillDos";
const DETECTOR_DUTCH: &str = "DutchAuctionDecayUnderflowOrFloorBypass";
const DETECTOR_BID_GUARDS: &str = "MissingBidIncrementOrEndTimeGuard";
const DETECTOR_ESCROW: &str = "UnprotectedEscrowReleaseOrArbitratorHijack";

// Storage slots used by synthetic fixtures.
const SLOT_HIGHEST_BIDDER: u64 = 0;
const SLOT_HIGHEST_BID: u64 = 1;
const SLOT_PENDING: u64 = 2;
const SLOT_END_TIME: u64 = 3;
const SLOT_START_TIME: u64 = 4;
const SLOT_START_PRICE: u64 = 5;
const SLOT_RATE: u64 = 6;
const SLOT_RESERVE_PRICE: u64 = 7;
const SLOT_RELEASED: u64 = 8;
const SLOT_BUYER: u64 = 9;
const SLOT_SELLER: u64 = 10;
const SLOT_ARBITER: u64 = 11;
const SLOT_ESCROW_AMOUNT: u64 = 12;

// ---------------------------------------------------------------------------
// Independent Keccak-256 (for self-contained selector verification)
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

fn keccak_rol(x: u64, n: u32) -> u64 {
    if n == 0 { x } else { x.rotate_left(n) }
}

fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ keccak_rol(c[(x + 1) % 5], 1);
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = keccak_rol(a[x + 5 * y], KECCAK_ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn keccak256_self_contained(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while padded.len() % RATE != RATE - 1 {
        padded.push(0x00);
    }
    padded.push(0x80);

    let mut state = [0u64; 25];
    for chunk in padded.chunks(RATE) {
        for (i, lane) in state.iter_mut().take(17).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&chunk[i * 8..i * 8 + 8]);
            *lane ^= u64::from_le_bytes(bytes);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> u32 {
    let hash = keccak256_self_contained(signature.as_bytes());
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

// ---------------------------------------------------------------------------
// Tiny EVM assembler and expression emitter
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_u64(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - first_nz;
        self.code.push(0x5f + len as u8);
        self.code.extend_from_slice(&bytes[first_nz..]);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61); // PUSH2
        let patch_at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((patch_at, label.to_string()));
    }

    fn label(&mut self, label: &str) {
        assert!(
            self.labels
                .insert(label.to_string(), self.code.len())
                .is_none(),
            "duplicate label {label}"
        );
        self.op(0x5b); // JUMPDEST
    }

    fn jump(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (patch_at, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            assert!(target <= u16::MAX as usize);
            let bytes = (target as u16).to_be_bytes();
            self.code[*patch_at] = bytes[0];
            self.code[*patch_at + 1] = bytes[1];
        }
        self.code
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Const(u64),
    Sload(u64),
    Caller,
    Origin,
    CallValue,
    Timestamp,
    CallDataSize,
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
}

fn emit_expr(asm: &mut Asm, expr: &Expr) {
    match expr {
        Expr::Const(v) => asm.push_u64(*v),
        Expr::Sload(slot) => {
            asm.push_u64(*slot);
            asm.op(0x54);
        }
        Expr::Caller => asm.op(0x33),
        Expr::Origin => asm.op(0x32),
        Expr::CallValue => asm.op(0x34),
        Expr::Timestamp => asm.op(0x42),
        Expr::CallDataSize => asm.op(0x36),
        Expr::IsZero(inner) => {
            emit_expr(asm, inner);
            asm.op(0x15);
        }
        Expr::Le(a, b) => {
            emit_expr(asm, &Expr::Gt(a.clone(), b.clone()));
            asm.op(0x15);
        }
        Expr::Ge(a, b) => {
            emit_expr(asm, &Expr::Lt(a.clone(), b.clone()));
            asm.op(0x15);
        }
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Eq(a, b)
        | Expr::Or(a, b) => {
            // EVM binary ops pop the top of stack as the left-hand operand.
            // Push the right-hand side first, then the left-hand side.
            emit_expr(asm, b);
            emit_expr(asm, a);
            let opcode = match expr {
                Expr::Add(..) => 0x01,
                Expr::Mul(..) => 0x02,
                Expr::Sub(..) => 0x03,
                Expr::Lt(..) => 0x10,
                Expr::Gt(..) => 0x11,
                Expr::Eq(..) => 0x14,
                Expr::Or(..) => 0x17,
                _ => unreachable!(),
            };
            asm.op(opcode);
        }
    }
}

fn emit_require(asm: &mut Asm, cond: &Expr) {
    emit_expr(asm, cond);
    asm.op(0x15); // ISZERO
    asm.jumpi("revert_tail");
}

fn emit_if_goto(asm: &mut Asm, cond: &Expr, label: &str) {
    emit_expr(asm, cond);
    asm.jumpi(label);
}

fn emit_sstore(asm: &mut Asm, slot: u64, value: &Expr) {
    emit_expr(asm, value);
    asm.push_u64(slot);
    asm.op(0x55); // SSTORE pops key (top), value (second)
}

fn emit_call(asm: &mut Asm, value: &Expr, to: &Expr) {
    asm.push_u64(0); // retSize
    asm.push_u64(0); // retOffset
    asm.push_u64(0); // argsSize
    asm.push_u64(0); // argsOffset
    emit_expr(asm, value);
    emit_expr(asm, to);
    asm.push_u64(0xffff); // gas
    asm.op(0xf1); // CALL leaves success flag on stack
}

fn emit_call_expect_ok(asm: &mut Asm, value: &Expr, to: &Expr) {
    emit_call(asm, value, to);
    asm.op(0x15); // ISZERO
    asm.jumpi("revert_tail");
}

fn emit_return(asm: &mut Asm, value: &Expr) {
    emit_expr(asm, value);
    asm.push_u64(0);
    asm.op(0x52); // MSTORE(offset=0, value)
    asm.push_u64(32);
    asm.push_u64(0);
    asm.op(0xf3); // RETURN(offset=0, size=32)
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(u32, &str)]) {
    // Solidity-style preamble: if calldatasize < 4 revert.
    emit_if_goto(
        asm,
        &Expr::Lt(Box::new(Expr::CallDataSize), Box::new(Expr::Const(4))),
        "revert_tail",
    );
    // selector = calldataload(0) >> 224
    asm.push_u64(0);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for (selector, label) in entries {
        asm.op(0x80); // DUP1
        asm.push_bytes(&selector.to_be_bytes());
        asm.op(0x14); // EQ
        asm.jumpi(label);
    }
    asm.jump("revert_tail");
}

type FunctionBody = fn(&mut Asm);
type ContractEntry<'a> = (u32, &'a str, FunctionBody);

fn build_contract(functions: &[ContractEntry<'_>]) -> Vec<u8> {
    let mut asm = Asm::new();
    let entries: Vec<(u32, &str)> = functions.iter().map(|(s, l, _)| (*s, *l)).collect();
    emit_dispatcher(&mut asm, &entries);
    for (_, label, body) in functions {
        asm.label(label);
        body(&mut asm);
        asm.op(0x00); // STOP fallthrough guard
    }
    asm.label("revert_tail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    asm.finish()
}

// ---------------------------------------------------------------------------
// Symbolic values, path guards, and the bounded reachability explorer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum BinOp {
    Add,
    Mul,
    Sub,
    Div,
    Mod,
    Exp,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Lt,
    Gt,
    Eq,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Val {
    Unknown,
    Const(u64),
    Caller,
    Origin,
    CallValue,
    Timestamp,
    CallDataSize,
    Calldata,
    Sload(Box<Val>),
    Bin(BinOp, Box<Val>, Box<Val>),
    IsZero(Box<Val>),
    CallSuccess(usize),
}

impl Val {
    fn is_sload(&self) -> bool {
        matches!(self, Val::Sload(_))
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn interesting_val(v: &Val) -> bool {
    match v {
        Val::Caller
        | Val::Origin
        | Val::CallValue
        | Val::Timestamp
        | Val::CallSuccess(_)
        | Val::Sload(_) => true,
        Val::Bin(_, a, b) => interesting_val(a) || interesting_val(b),
        Val::IsZero(inner) => interesting_val(inner),
        _ => false,
    }
}

fn contains_sload(v: &Val) -> bool {
    match v {
        Val::Sload(_) => true,
        Val::Bin(_, a, b) => contains_sload(a) || contains_sload(b),
        Val::IsZero(inner) => contains_sload(inner),
        _ => false,
    }
}

fn nonzero_call_value(v: &Val) -> bool {
    !matches!(v, Val::Const(0))
}

fn eval_bin_op(byte: u8, a: Val, b: Val) -> Val {
    if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
        let x = *x;
        let y = *y;
        let folded = match byte {
            0x01 => Some(x.wrapping_add(y)),
            0x02 => Some(x.wrapping_mul(y)),
            0x03 => Some(x.wrapping_sub(y)),
            0x04 => Some(x.checked_div(y).unwrap_or(0)),
            0x06 => Some(x.checked_rem(y).unwrap_or(0)),
            0x0a => Some(x.wrapping_pow(y as u32)),
            0x10 => Some(u64::from(x < y)),
            0x11 => Some(u64::from(x > y)),
            0x14 => Some(u64::from(x == y)),
            0x16 => Some(x & y),
            0x17 => Some(x | y),
            0x18 => Some(x ^ y),
            0x1b => Some(if x < 64 { y.wrapping_shl(x as u32) } else { 0 }),
            0x1c => Some(if x < 64 { y.wrapping_shr(x as u32) } else { 0 }),
            _ => None,
        };
        if let Some(value) = folded {
            return Val::Const(value);
        }
    }
    let op = match byte {
        0x01 => BinOp::Add,
        0x02 => BinOp::Mul,
        0x03 => BinOp::Sub,
        0x04 => BinOp::Div,
        0x06 => BinOp::Mod,
        0x0a => BinOp::Exp,
        0x10 => BinOp::Lt,
        0x11 => BinOp::Gt,
        0x14 => BinOp::Eq,
        0x16 => BinOp::And,
        0x17 => BinOp::Or,
        0x18 => BinOp::Xor,
        0x1b => BinOp::Shl,
        0x1c => BinOp::Shr,
        _ => return Val::Unknown,
    };
    Val::Bin(op, Box::new(a), Box::new(b))
}

#[derive(Clone, Debug)]
struct Guard {
    cond: Val,
    truth: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rel {
    op: RelOp,
    left: Val,
    right: Val,
}

fn flip_op(op: RelOp) -> RelOp {
    match op {
        RelOp::Lt => RelOp::Gt,
        RelOp::Le => RelOp::Ge,
        RelOp::Gt => RelOp::Lt,
        RelOp::Ge => RelOp::Le,
        RelOp::Eq => RelOp::Eq,
        RelOp::Ne => RelOp::Ne,
    }
}

fn strip_iszero(mut cond: Val, mut truth: bool) -> (Val, bool) {
    loop {
        match cond {
            Val::IsZero(inner) => {
                cond = *inner;
                truth = !truth;
            }
            other => return (other, truth),
        }
    }
}

fn normalize_rel(cond: &Val, truth: bool) -> Option<Rel> {
    let (cond, truth) = strip_iszero(cond.clone(), truth);
    if let Val::Bin(op, a, b) = cond {
        let (op, negated) = match op {
            BinOp::Lt => (RelOp::Lt, RelOp::Ge),
            BinOp::Gt => (RelOp::Gt, RelOp::Le),
            BinOp::Eq => (RelOp::Eq, RelOp::Ne),
            _ => return None,
        };
        return Some(Rel {
            op: if truth { op } else { negated },
            left: *a,
            right: *b,
        });
    }
    None
}

fn rel_oriented(rel: &Rel, a: &Val, b: &Val) -> Option<RelOp> {
    if &rel.left == a && &rel.right == b {
        Some(rel.op)
    } else if &rel.left == b && &rel.right == a {
        Some(flip_op(rel.op))
    } else {
        None
    }
}

fn rel_orient_to<'a>(rel: &'a Rel, target: &Val) -> Option<(RelOp, &'a Val)> {
    if &rel.left == target {
        Some((rel.op, &rel.right))
    } else if &rel.right == target {
        Some((flip_op(rel.op), &rel.left))
    } else {
        None
    }
}

#[derive(Clone, Debug)]
struct CallEvent {
    pc: usize,
    recipient: Val,
    value: Val,
    guards: Vec<Guard>,
    stores_seen: Vec<(Val, Val)>,
}

#[derive(Clone, Debug)]
struct StoreEvent {
    pc: usize,
    value: Val,
    guards: Vec<Guard>,
}

#[derive(Clone, Debug)]
struct RevertEvent {
    #[allow(dead_code)]
    pc: usize,
    guards: Vec<Guard>,
}

#[derive(Clone, Debug)]
struct ReturnEvent {
    #[allow(dead_code)]
    pc: usize,
    value: Val,
    guards: Vec<Guard>,
}

#[derive(Clone, Debug)]
struct ExprEvent {
    #[allow(dead_code)]
    pc: usize,
    value: Val,
}

#[derive(Default)]
struct FunctionTrace {
    calls: Vec<CallEvent>,
    stores: Vec<StoreEvent>,
    reverts: Vec<RevertEvent>,
    returns: Vec<ReturnEvent>,
    exprs: Vec<ExprEvent>,
    truncated: bool,
    steps: usize,
}

#[derive(Default)]
struct Budget {
    steps: usize,
    events: usize,
    path_nodes: usize,
}

const GLOBAL_STEP_LIMIT: usize = 300_000;
const GLOBAL_EVENT_LIMIT: usize = 24_000;
const GLOBAL_PATH_LIMIT: usize = 24_000;
const MAX_FN_STEPS: usize = 60_000;
const MAX_FN_EVENTS: usize = 4_000;
const MAX_FN_PATHS: usize = 4_000;
const MAX_GUARD_DEPTH: usize = 32;

#[derive(Clone)]
struct PathState {
    block_pc: usize,
    stack: Vec<Val>,
    mem: BTreeMap<u64, Val>,
    guards: Vec<Guard>,
    stores_seen: Vec<(Val, Val)>,
    visited: BTreeSet<usize>,
}

impl PathState {
    fn new(block_pc: usize) -> Self {
        Self {
            block_pc,
            stack: Vec::new(),
            mem: BTreeMap::new(),
            guards: Vec::new(),
            stores_seen: Vec::new(),
            visited: BTreeSet::new(),
        }
    }
}

fn record_allowed(trace: &mut FunctionTrace, budget: &mut Budget, fn_events: &mut usize) -> bool {
    if *fn_events >= MAX_FN_EVENTS || budget.events >= GLOBAL_EVENT_LIMIT {
        trace.truncated = true;
        false
    } else {
        *fn_events += 1;
        budget.events += 1;
        true
    }
}

fn push_successor(
    work: &mut Vec<PathState>,
    cfg: &ControlFlowGraph,
    state: &PathState,
    target_pc: usize,
    edge_guard: Option<Guard>,
) {
    if !cfg.blocks.contains_key(&target_pc) {
        return;
    }
    let mut guards = state.guards.clone();
    if let Some(g) = edge_guard {
        if guards.len() >= MAX_GUARD_DEPTH {
            return;
        }
        guards.push(g);
    }
    work.push(PathState {
        block_pc: target_pc,
        stack: state.stack.clone(),
        mem: state.mem.clone(),
        guards,
        stores_seen: state.stores_seen.clone(),
        visited: state.visited.clone(),
    });
}

fn execute_insn(
    insn: &Instruction,
    state: &mut PathState,
    trace: &mut FunctionTrace,
    budget: &mut Budget,
    fn_events: &mut usize,
) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f => state.stack.push(Val::Const(0)),
        0x60..=0x7f => {
            if let Some(v) = insn.imm_as_u64() {
                state.stack.push(Val::Const(v));
            } else {
                state.stack.push(Val::Unknown);
            }
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Val::Unknown
            };
            state.stack.push(value);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop_val(&mut state.stack);
        }
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18
        | 0x1b | 0x1c => {
            let a = pop_val(&mut state.stack);
            let b = pop_val(&mut state.stack);
            let value = eval_bin_op(byte, a, b);
            let interesting = interesting_val(&value);
            state.stack.push(value.clone());
            if interesting && record_allowed(trace, budget, fn_events) {
                trace.exprs.push(ExprEvent { pc: insn.pc, value });
            }
        }
        0x15 => {
            let a = pop_val(&mut state.stack);
            let value = match a {
                Val::Const(v) => Val::Const(u64::from(v == 0)),
                other => Val::IsZero(Box::new(other)),
            };
            state.stack.push(value);
        }
        0x19 | 0x1a | 0x1d => {
            let _ = pop_val(&mut state.stack);
            state.stack.push(Val::Unknown);
        }
        0x20 => {
            let _ = pop_val(&mut state.stack);
            let _ = pop_val(&mut state.stack);
            state.stack.push(Val::Unknown);
        }
        0x30 => state.stack.push(Val::Unknown),
        0x32 => state.stack.push(Val::Origin),
        0x33 => state.stack.push(Val::Caller),
        0x34 => state.stack.push(Val::CallValue),
        0x35 => {
            let _ = pop_val(&mut state.stack);
            state.stack.push(Val::Calldata);
        }
        0x36 => state.stack.push(Val::CallDataSize),
        0x37 | 0x39 | 0x3e | 0x5e => {
            for _ in 0..3 {
                let _ = pop_val(&mut state.stack);
            }
        }
        0x38 => state.stack.push(Val::Unknown),
        0x3d => state.stack.push(Val::Unknown),
        0x42 => state.stack.push(Val::Timestamp),
        0x51 => {
            let offset = pop_val(&mut state.stack);
            let value = match offset {
                Val::Const(off) => state.mem.get(&off).cloned().unwrap_or(Val::Unknown),
                _ => Val::Unknown,
            };
            state.stack.push(value);
        }
        0x52 => {
            let offset = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            if let Val::Const(off) = offset {
                state.mem.insert(off, value);
            }
        }
        0x53 => {
            let _ = pop_val(&mut state.stack);
            let _ = pop_val(&mut state.stack);
        }
        0x54 => {
            let slot = pop_val(&mut state.stack);
            state.stack.push(Val::Sload(Box::new(slot)));
        }
        0x55 => {
            let slot = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            state.stores_seen.push((slot.clone(), value.clone()));
            if record_allowed(trace, budget, fn_events) {
                trace.stores.push(StoreEvent {
                    pc: insn.pc,
                    value,
                    guards: state.guards.clone(),
                });
            }
        }
        0x5a => state.stack.push(Val::Unknown),
        0x5b => {}
        0xa0..=0xa4 => {
            let topics = (byte - 0xa0) as usize;
            for _ in 0..(2 + topics) {
                let _ = pop_val(&mut state.stack);
            }
        }
        0xf1 => {
            // CALL: gas, to, value, inOffset, inSize, outOffset, outSize.
            let _gas = pop_val(&mut state.stack);
            let to = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            let _in_off = pop_val(&mut state.stack);
            let _in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            if record_allowed(trace, budget, fn_events) {
                trace.calls.push(CallEvent {
                    pc: insn.pc,
                    recipient: to,
                    value,
                    guards: state.guards.clone(),
                    stores_seen: state.stores_seen.clone(),
                });
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xfa | 0xf4 => {
            // STATICCALL / DELEGATECALL: six inputs.
            for _ in 0..6 {
                let _ = pop_val(&mut state.stack);
            }
            state.stack.push(Val::Unknown);
        }
        0xf2 => {
            // CALLCODE: seven inputs.
            for _ in 0..7 {
                let _ = pop_val(&mut state.stack);
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xf0 | 0xf5 => {
            // CREATE / CREATE2.
            let count = if byte == 0xf0 { 3 } else { 4 };
            for _ in 0..count {
                let _ = pop_val(&mut state.stack);
            }
            state.stack.push(Val::Unknown);
        }
        0x3b | 0x3f | 0x40 | 0x49 => {
            let _ = pop_val(&mut state.stack);
            state.stack.push(Val::Unknown);
        }
        0x3c => {
            for _ in 0..4 {
                let _ = pop_val(&mut state.stack);
            }
        }
        _ => {
            let inputs = insn.opcode.inputs as usize;
            let outputs = insn.opcode.outputs as usize;
            for _ in 0..inputs {
                let _ = pop_val(&mut state.stack);
            }
            for _ in 0..outputs {
                state.stack.push(Val::Unknown);
            }
        }
    }
}

fn explore_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    budget: &mut Budget,
) -> FunctionTrace {
    let mut trace = FunctionTrace::default();
    if !cfg.blocks.contains_key(&entry_pc) {
        return trace;
    }
    let mut work = vec![PathState::new(entry_pc)];
    let mut fn_steps = 0usize;
    let mut fn_events = 0usize;
    let mut fn_paths = 0usize;

    while let Some(mut state) = work.pop() {
        if fn_steps >= MAX_FN_STEPS
            || fn_paths >= MAX_FN_PATHS
            || budget.steps >= GLOBAL_STEP_LIMIT
            || budget.path_nodes >= GLOBAL_PATH_LIMIT
            || work.len() > MAX_FN_PATHS
        {
            trace.truncated = true;
            break;
        }
        fn_paths += 1;
        budget.path_nodes += 1;

        let block_pc = state.block_pc;
        if !state.visited.insert(block_pc) {
            continue;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let b_insns = &insns[block.insn_start..block.insn_end];
        let mut terminated = false;

        for insn in b_insns {
            fn_steps += 1;
            budget.steps += 1;
            if fn_steps >= MAX_FN_STEPS || budget.steps >= GLOBAL_STEP_LIMIT {
                trace.truncated = true;
                break;
            }
            match insn.opcode.byte {
                0x57 => {
                    // JUMPI: stack top is destination, second is condition.
                    let _dest = pop_val(&mut state.stack);
                    let cond = pop_val(&mut state.stack);
                    for edge in &block.edges {
                        let truth = match edge.kind {
                            EdgeKind::ConditionalJumpTrue => true,
                            EdgeKind::ConditionalJumpFalse => false,
                            _ => continue,
                        };
                        let guard = Guard {
                            cond: cond.clone(),
                            truth,
                        };
                        push_successor(&mut work, cfg, &state, edge.target_pc, Some(guard));
                    }
                    terminated = true;
                    break;
                }
                0x56 => {
                    let _dest = pop_val(&mut state.stack);
                    for edge in &block.edges {
                        if edge.kind == EdgeKind::Jump {
                            push_successor(&mut work, cfg, &state, edge.target_pc, None);
                        }
                    }
                    terminated = true;
                    break;
                }
                0xfd | 0xfe => {
                    let _ = pop_val(&mut state.stack);
                    let _ = pop_val(&mut state.stack);
                    if record_allowed(&mut trace, budget, &mut fn_events) {
                        trace.reverts.push(RevertEvent {
                            pc: insn.pc,
                            guards: state.guards.clone(),
                        });
                    }
                    terminated = true;
                    break;
                }
                0xf3 => {
                    let offset = pop_val(&mut state.stack);
                    let size = pop_val(&mut state.stack);
                    let value = match (&offset, &size) {
                        (Val::Const(off), Val::Const(32)) => {
                            state.mem.get(off).cloned().unwrap_or(Val::Unknown)
                        }
                        _ => Val::Unknown,
                    };
                    if record_allowed(&mut trace, budget, &mut fn_events) {
                        trace.returns.push(ReturnEvent {
                            pc: insn.pc,
                            value,
                            guards: state.guards.clone(),
                        });
                    }
                    terminated = true;
                    break;
                }
                0x00 | 0xff => {
                    if insn.opcode.byte == 0xff {
                        let _ = pop_val(&mut state.stack);
                    }
                    terminated = true;
                    break;
                }
                _ => {
                    execute_insn(insn, &mut state, &mut trace, budget, &mut fn_events);
                }
            }
        }
        if !terminated {
            for edge in &block.edges {
                if matches!(edge.kind, EdgeKind::Fallthrough | EdgeKind::Jump) {
                    push_successor(&mut work, cfg, &state, edge.target_pc, None);
                }
            }
        }
    }

    trace.steps = fn_steps;
    trace
}

// ---------------------------------------------------------------------------
// Detector 1: push-refund synchronous auction DoS
// ---------------------------------------------------------------------------

fn guards_force_call_failure(guards: &[Guard], call_pc: usize) -> bool {
    for g in guards {
        let (cond, truth) = strip_iszero(g.cond.clone(), g.truth);
        if cond == Val::CallSuccess(call_pc) && !truth {
            return true;
        }
        if let Val::Bin(BinOp::Eq, a, b) = cond {
            let matches_zero = matches!((&*a, &*b), (Val::CallSuccess(pc), Val::Const(0)) | (Val::Const(0), Val::CallSuccess(pc)) if *pc == call_pc);
            if matches_zero && truth {
                return true;
            }
        }
    }
    false
}

fn detect_push_refund(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Option<Finding> {
    for call in &trace.calls {
        if !nonzero_call_value(&call.value) || !contains_sload(&call.recipient) {
            continue;
        }
        let failure_reverts = trace
            .reverts
            .iter()
            .any(|r| guards_force_call_failure(&r.guards, call.pc));
        let failure_credits = trace
            .stores
            .iter()
            .any(|s| guards_force_call_failure(&s.guards, call.pc));
        if failure_reverts && !failure_credits {
            return Some(Finding {
                detector: DETECTOR_PUSH_REFUND.to_string(),
                severity: Severity::Critical,
                selector: selector.to_string(),
                entry_pc,
                pc: call.pc,
                summary: "bid() synchronously refunds previous highest bidder and reverts if the refund CALL fails".to_string(),
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Detector 2: Dutch auction decay underflow / floor bypass
// ---------------------------------------------------------------------------

struct DutchFormula {
    price: Val,
    start_price: Val,
    start_time: Val,
    rate: Val,
    decay: Val,
}

fn match_decay(v: &Val) -> Option<(Val, Val)> {
    if let Val::Bin(BinOp::Mul, a, b) = v {
        for (x, y) in [(a, b), (b, a)] {
            if let Val::Bin(BinOp::Sub, ts, start_time) = x.as_ref()
                && **ts == Val::Timestamp
            {
                return Some(((**start_time).clone(), (**y).clone()));
            }
        }
    }
    None
}

fn match_dutch_price(v: &Val) -> Option<DutchFormula> {
    if let Val::Bin(BinOp::Sub, start_price, decay) = v
        && let Some((start_time, rate)) = match_decay(decay)
    {
        return Some(DutchFormula {
            price: v.clone(),
            start_price: (**start_price).clone(),
            start_time,
            rate,
            decay: (**decay).clone(),
        });
    }
    None
}

fn guards_imply_ts_ge(guards: &[Guard], start_time: &Val) -> bool {
    for g in guards {
        if let Some(rel) = normalize_rel(&g.cond, g.truth)
            && let Some(op) = rel_oriented(&rel, &Val::Timestamp, start_time)
            && matches!(op, RelOp::Gt | RelOp::Ge)
        {
            return true;
        }
    }
    false
}

fn is_reserve_expr(v: &Val) -> bool {
    matches!(v, Val::Sload(_) | Val::Const(_))
}

fn terminal_has_value(values: &[&Val], target: &Val) -> bool {
    values.contains(&target)
}

fn price_has_floor_clamp(
    formula: &DutchFormula,
    guards: &[Guard],
    terminal_uses: &[(&Val, &[Guard])],
) -> bool {
    let terminal_values: Vec<&Val> = terminal_uses.iter().map(|(v, _)| *v).collect();
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        // Form A: price compared directly against reservePrice.
        if let Some((op, other)) = rel_orient_to(&rel, &formula.price)
            && matches!(op, RelOp::Gt | RelOp::Ge)
            && is_reserve_expr(other)
            && terminal_has_value(&terminal_values, other)
        {
            return true;
        }
        // Form B: decay compared against (startPrice - reservePrice).
        if let Some((op, other)) = rel_orient_to(&rel, &formula.decay)
            && matches!(op, RelOp::Lt | RelOp::Le)
            && let Val::Bin(BinOp::Sub, start, reserve) = other
            && **start == formula.start_price
            && is_reserve_expr(reserve)
            && terminal_has_value(&terminal_values, reserve)
        {
            return true;
        }
        // Form C: end-time clamp. The decaying branch is bounded above by
        // `timestamp < endTime` (or `<=`), and the complementary
        // `timestamp >= endTime` branch pays a distinct reserve value, so the
        // elapsed interval and therefore the decay are bounded.
        if let Some((op, end_time)) = rel_orient_to(&rel, &Val::Timestamp)
            && matches!(op, RelOp::Lt | RelOp::Le)
            && end_time.is_sload()
            && end_time != &formula.start_time
            && end_time != &formula.start_price
            && end_time != &formula.rate
        {
            for &(value, tguards) in terminal_uses {
                if is_reserve_expr(value)
                    && value != &formula.start_time
                    && value != &formula.start_price
                    && value != &formula.rate
                    && value != end_time
                    && guards_imply_ts_ge(tguards, end_time)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_dutch(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Option<Finding> {
    let matches: Vec<(&ExprEvent, DutchFormula)> = trace
        .exprs
        .iter()
        .filter_map(|ev| match_dutch_price(&ev.value).map(|f| (ev, f)))
        .collect();
    let (_, formula) = matches.first()?;

    let mut terminal_uses: Vec<(&Val, &[Guard])> = Vec::new();
    for r in &trace.returns {
        terminal_uses.push((&r.value, &r.guards));
    }
    for c in &trace.calls {
        terminal_uses.push((&c.value, &c.guards));
    }
    for s in &trace.stores {
        terminal_uses.push((&s.value, &s.guards));
    }

    let mut price_uses = 0usize;
    let mut floor_ok = true;
    let mut start_guard_ok = true;
    for (value, guards) in &terminal_uses {
        if **value == formula.price {
            price_uses += 1;
            if !guards_imply_ts_ge(guards, &formula.start_time) {
                start_guard_ok = false;
            }
            if !price_has_floor_clamp(formula, guards, &terminal_uses) {
                floor_ok = false;
            }
        }
    }
    if price_uses == 0 {
        floor_ok = false;
    }

    let mut reasons = Vec::new();
    if !start_guard_ok {
        reasons.push("missing_or_inverted_start_time_guard");
    }
    if !floor_ok {
        reasons.push("missing_or_inverted_floor_clamp");
    }
    if reasons.is_empty() {
        return None;
    }
    Some(Finding {
        detector: DETECTOR_DUTCH.to_string(),
        severity: Severity::High,
        selector: selector.to_string(),
        entry_pc,
        pc: matches[0].0.pc,
        summary: format!("Dutch price decay {}", reasons.join(", ")),
    })
}

// ---------------------------------------------------------------------------
// Detector 3: missing bid increment / end-time guard polarity
// ---------------------------------------------------------------------------

fn positive_increment(v: &Val) -> Option<u64> {
    if let Val::Bin(BinOp::Add, a, b) = v {
        let (slot, inc) = match (a.as_ref(), b.as_ref()) {
            (Val::Sload(_), Val::Const(n)) | (Val::Const(n), Val::Sload(_)) => (true, *n),
            _ => (false, 0),
        };
        if slot {
            return Some(inc);
        }
    }
    None
}

fn is_strict_bid_increment(op: RelOp, other: &Val) -> bool {
    if other.is_sload() {
        // CALLVALUE > highestBid is strict; CALLVALUE >= highestBid allows tie hijack.
        return op == RelOp::Gt;
    }
    if let Some(inc) = positive_increment(other) {
        // CALLVALUE >= highestBid + minInc with minInc >= 1 is strict.
        return match op {
            RelOp::Gt => true,
            RelOp::Ge => inc >= 1,
            _ => false,
        };
    }
    false
}

fn store_guard_checks(guards: &[Guard]) -> (bool, bool) {
    let mut strict_increment = false;
    let mut valid_end_time = false;
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        // CALLVALUE > highestBid, or CALLVALUE >= highestBid + minInc (minInc >= 1);
        // reject >= highestBid / tie hijack.
        if !strict_increment {
            let oriented = if rel.left == Val::CallValue {
                Some((rel.op, &rel.right))
            } else if rel.right == Val::CallValue {
                Some((flip_op(rel.op), &rel.left))
            } else {
                None
            };
            if let Some((op, other)) = oriented
                && is_strict_bid_increment(op, other)
            {
                strict_increment = true;
            }
        }
        // TIMESTAMP < endTime (or <= endTime; reject inverted polarity).
        if !valid_end_time {
            let op = if rel.left == Val::Timestamp && rel.right.is_sload() {
                Some(rel.op)
            } else if rel.left.is_sload() && rel.right == Val::Timestamp {
                Some(flip_op(rel.op))
            } else {
                None
            };
            if matches!(op, Some(RelOp::Lt | RelOp::Le)) {
                valid_end_time = true;
            }
        }
    }
    (strict_increment, valid_end_time)
}

fn detect_bid_guards(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Option<Finding> {
    if trace.stores.is_empty() {
        return None;
    }
    let mut missing_increment = false;
    let mut missing_end_time = false;
    let mut first_pc = trace.stores[0].pc;
    for store in &trace.stores {
        let (strict, end_ok) = store_guard_checks(&store.guards);
        if !strict {
            missing_increment = true;
            first_pc = first_pc.min(store.pc);
        }
        if !end_ok {
            missing_end_time = true;
            first_pc = first_pc.min(store.pc);
        }
    }
    let mut reasons = Vec::new();
    if missing_increment {
        reasons.push("missing_strict_bid_increment");
    }
    if missing_end_time {
        reasons.push("missing_or_inverted_end_time_guard");
    }
    if reasons.is_empty() {
        return None;
    }
    Some(Finding {
        detector: DETECTOR_BID_GUARDS.to_string(),
        severity: Severity::High,
        selector: selector.to_string(),
        entry_pc,
        pc: first_pc,
        summary: format!("bid state update {}", reasons.join(", ")),
    })
}

// ---------------------------------------------------------------------------
// Detector 4: unprotected escrow release / arbitrator hijack
// ---------------------------------------------------------------------------

fn auth_identity(v: &Val) -> bool {
    v.is_sload() || matches!(v, Val::Const(n) if *n != 0)
}

fn caller_eq_identity(a: &Val, b: &Val) -> bool {
    (a == &Val::Caller && auth_identity(b)) || (b == &Val::Caller && auth_identity(a))
}

fn cond_authorizes_caller(cond: &Val, truth: bool) -> bool {
    match cond {
        Val::IsZero(inner) => cond_authorizes_caller(inner, !truth),
        // OR is true when any disjunct holds, so every disjunct must itself
        // authorize the caller for the compound guard to be safe.
        Val::Bin(BinOp::Or, a, b) if truth => {
            cond_authorizes_caller(a, true) && cond_authorizes_caller(b, true)
        }
        // AND is true only when both operands hold; one authorizing operand suffices.
        Val::Bin(BinOp::And, a, b) if truth => {
            cond_authorizes_caller(a, true) || cond_authorizes_caller(b, true)
        }
        Val::Bin(BinOp::Eq, a, b) if truth => caller_eq_identity(a, b),
        _ => false,
    }
}

fn has_caller_authorization(guards: &[Guard]) -> bool {
    guards
        .iter()
        .any(|g| cond_authorizes_caller(&g.cond, g.truth))
}

fn collect_zero_slots(guards: &[Guard]) -> Vec<Val> {
    let mut out = Vec::new();
    for g in guards {
        let (cond, truth) = strip_iszero(g.cond.clone(), g.truth);
        if let Val::Sload(slot) = cond
            && !truth
        {
            out.push(*slot);
            continue;
        }
        if let Some(rel) = normalize_rel(&g.cond, g.truth)
            && rel.op == RelOp::Eq
        {
            match (&rel.left, &rel.right) {
                (Val::Sload(slot), Val::Const(0)) | (Val::Const(0), Val::Sload(slot)) => {
                    out.push((**slot).clone());
                }
                _ => {}
            }
        }
    }
    out
}

fn has_same_slot_single_release(guards: &[Guard], stores_seen: &[(Val, Val)]) -> bool {
    let zero_slots = collect_zero_slots(guards);
    if zero_slots.is_empty() {
        return false;
    }
    stores_seen.iter().any(|(slot, value)| {
        *value == Val::Const(1) && zero_slots.iter().any(|zero_slot| zero_slot == slot)
    })
}

fn detect_escrow(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Option<Finding> {
    let mut reasons = BTreeSet::new();
    let mut first_pc: Option<usize> = None;
    for call in &trace.calls {
        let auth_ok = has_caller_authorization(&call.guards);
        let release_ok = has_same_slot_single_release(&call.guards, &call.stores_seen);
        if !auth_ok {
            reasons.insert("missing_or_inverted_caller_authorization");
            first_pc.get_or_insert(call.pc);
        }
        if !release_ok {
            reasons.insert("missing_same_slot_single_release_guard");
            first_pc.get_or_insert(call.pc);
        }
    }
    let first_pc = first_pc?;
    Some(Finding {
        detector: DETECTOR_ESCROW.to_string(),
        severity: Severity::Critical,
        selector: selector.to_string(),
        entry_pc,
        pc: first_pc,
        summary: format!(
            "escrow payout {}",
            reasons.into_iter().collect::<Vec<_>>().join(", ")
        ),
    })
}

// ---------------------------------------------------------------------------
// Report + driver
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    Critical,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Finding {
    detector: String,
    severity: Severity,
    selector: String,
    entry_pc: usize,
    pc: usize,
    summary: String,
}

#[derive(Clone, Debug, Serialize)]
struct ResearchReport {
    schema_version: &'static str,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    functions_analyzed: usize,
    trace_steps: usize,
    truncated: bool,
    findings: Vec<Finding>,
}

fn selector_u32(selector: &str) -> Option<u32> {
    u32::from_str_radix(selector.strip_prefix("0x").unwrap_or(selector), 16).ok()
}

fn is_bid_selector(selector: &str) -> bool {
    matches!(
        selector_u32(selector),
        Some(SEL_BID | SEL_BID_UINT | SEL_PLACE_BID | SEL_PLACE_BID_UINT)
    )
}

fn is_escrow_selector(selector: &str) -> bool {
    matches!(selector_u32(selector), Some(SEL_RELEASE | SEL_REFUND))
}

fn analyze_auction_contract(raw: &[u8]) -> ResearchReport {
    let (contract, insns, cfg) = evm_re::analyze_bytecode(raw);
    let mut budget = Budget::default();
    let mut findings = Vec::new();
    let mut truncated = false;
    let mut trace_steps = 0usize;

    for function in &contract.dispatch.functions {
        let trace = explore_function(&insns, &cfg, function.entry_pc, &mut budget);
        truncated |= trace.truncated;
        trace_steps += trace.steps;
        let selector = function.selector.as_str();
        if is_bid_selector(selector) {
            if let Some(finding) = detect_push_refund(selector, function.entry_pc, &trace) {
                findings.push(finding);
            }
            if let Some(finding) = detect_bid_guards(selector, function.entry_pc, &trace) {
                findings.push(finding);
            }
        }
        if is_escrow_selector(selector)
            && let Some(finding) = detect_escrow(selector, function.entry_pc, &trace)
        {
            findings.push(finding);
        }
        if let Some(finding) = detect_dutch(selector, function.entry_pc, &trace) {
            findings.push(finding);
        }
    }

    findings.sort_by(|a, b| {
        (
            a.selector.as_str(),
            a.entry_pc,
            a.detector.as_str(),
            a.pc,
            a.summary.as_str(),
        )
            .cmp(&(
                b.selector.as_str(),
                b.entry_pc,
                b.detector.as_str(),
                b.pc,
                b.summary.as_str(),
            ))
    });
    findings.dedup_by(|a, b| {
        a.detector == b.detector
            && a.selector == b.selector
            && a.entry_pc == b.entry_pc
            && a.pc == b.pc
    });

    ResearchReport {
        schema_version: "auction-crowdsale-escrow-research/v1",
        codehash: contract.codehash,
        raw_len: contract.raw_len,
        exec_len: contract.exec_len,
        instruction_count: contract.instruction_count,
        block_count: contract.block_count,
        functions_analyzed: contract.dispatch.functions.len(),
        trace_steps,
        truncated,
        findings,
    }
}

fn assert_finding(report: &ResearchReport, detector: &str, severity: Severity) {
    let found: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect();
    assert!(
        !found.is_empty(),
        "expected {detector}, report: {report:#?}"
    );
    for finding in found {
        assert_eq!(finding.severity, severity);
    }
}

fn assert_no_detector(report: &ResearchReport, detector: &str) {
    assert!(
        report.findings.iter().all(|f| f.detector != detector),
        "unexpected {detector}, report: {report:#?}"
    );
}

// ---------------------------------------------------------------------------
// Reusable fixture bodies
// ---------------------------------------------------------------------------

fn emit_bid_increment_and_time_guards_ok(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::CallValue),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
}

fn body_push_refund_bid(asm: &mut Asm) {
    emit_bid_increment_and_time_guards_ok(asm);
    let prev = Expr::Sload(SLOT_HIGHEST_BIDDER);
    emit_if_goto(
        asm,
        &Expr::Eq(Box::new(prev.clone()), Box::new(Expr::Const(0))),
        "push_refund_skip",
    );
    emit_call_expect_ok(asm, &Expr::Sload(SLOT_HIGHEST_BID), &prev);
    asm.label("push_refund_skip");
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_push_refund_iszero_prev_bidder_bid(asm: &mut Asm) {
    emit_bid_increment_and_time_guards_ok(asm);
    let prev = Expr::Sload(SLOT_HIGHEST_BIDDER);
    // if (highestBidder == address(0)) skip the refund CALL.
    emit_if_goto(
        asm,
        &Expr::IsZero(Box::new(prev.clone())),
        "push_iszero_skip",
    );
    emit_call_expect_ok(asm, &Expr::Sload(SLOT_HIGHEST_BID), &prev);
    asm.label("push_iszero_skip");
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_graceful_fallback_bid(asm: &mut Asm) {
    emit_bid_increment_and_time_guards_ok(asm);
    let prev = Expr::Sload(SLOT_HIGHEST_BIDDER);
    emit_if_goto(asm, &Expr::IsZero(Box::new(prev.clone())), "grace_done");
    emit_call(asm, &Expr::Sload(SLOT_HIGHEST_BID), &prev);
    // if (!success) { pendingReturns[prevBidder] += highestBid; }
    asm.op(0x15); // ISZERO
    asm.jumpi("grace_credit");
    asm.jump("grace_done");
    asm.label("grace_credit");
    emit_sstore(
        asm,
        SLOT_PENDING,
        &Expr::Add(
            Box::new(Expr::Sload(SLOT_PENDING)),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    asm.label("grace_done");
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_pull_over_push_bid(asm: &mut Asm) {
    emit_bid_increment_and_time_guards_ok(asm);
    emit_sstore(
        asm,
        SLOT_PENDING,
        &Expr::Add(
            Box::new(Expr::Sload(SLOT_PENDING)),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_withdraw_cei(asm: &mut Asm) {
    emit_sstore(asm, SLOT_PENDING, &Expr::Const(0));
    emit_call_expect_ok(asm, &Expr::Sload(SLOT_PENDING), &Expr::Caller);
}

fn body_withdraw_to_caller(asm: &mut Asm) {
    emit_sstore(asm, SLOT_PENDING, &Expr::Const(0));
    emit_call_expect_ok(asm, &Expr::Sload(SLOT_ESCROW_AMOUNT), &Expr::Caller);
}

fn dutch_price_expr() -> Expr {
    Expr::Sub(
        Box::new(Expr::Sload(SLOT_START_PRICE)),
        Box::new(Expr::Mul(
            Box::new(Expr::Sub(
                Box::new(Expr::Timestamp),
                Box::new(Expr::Sload(SLOT_START_TIME)),
            )),
            Box::new(Expr::Sload(SLOT_RATE)),
        )),
    )
}

fn dutch_decay_expr() -> Expr {
    Expr::Mul(
        Box::new(Expr::Sub(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        )),
        Box::new(Expr::Sload(SLOT_RATE)),
    )
}

fn body_dutch_clamped_get_price(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_early",
    );
    let price = dutch_price_expr();
    emit_if_goto(
        asm,
        &Expr::Gt(
            Box::new(price.clone()),
            Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
        ),
        "dutch_normal",
    );
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_normal");
    emit_return(asm, &price);
    asm.label("dutch_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_clamped_decay_limit(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_limit_early",
    );
    let decay = dutch_decay_expr();
    let limit = Expr::Sub(
        Box::new(Expr::Sload(SLOT_START_PRICE)),
        Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
    );
    emit_if_goto(
        asm,
        &Expr::Ge(Box::new(decay), Box::new(limit)),
        "dutch_limit_reserve",
    );
    emit_return(asm, &dutch_price_expr());
    asm.label("dutch_limit_reserve");
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_limit_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_missing_floor(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_nofloor_early",
    );
    emit_return(asm, &dutch_price_expr());
    asm.label("dutch_nofloor_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_missing_start_time(asm: &mut Asm) {
    let price = dutch_price_expr();
    emit_if_goto(
        asm,
        &Expr::Gt(
            Box::new(price.clone()),
            Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
        ),
        "dutch_nostart_normal",
    );
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_nostart_normal");
    emit_return(asm, &price);
}

fn body_dutch_inverted_start_time(asm: &mut Asm) {
    // Inverted polarity: requires timestamp <= startTime, leaving the subtraction underflowing.
    emit_require(
        asm,
        &Expr::Le(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
    );
    let price = dutch_price_expr();
    emit_if_goto(
        asm,
        &Expr::Gt(
            Box::new(price.clone()),
            Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
        ),
        "dutch_invstart_normal",
    );
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_invstart_normal");
    emit_return(asm, &price);
}

fn body_dutch_inverted_floor(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_invfloor_early",
    );
    let price = dutch_price_expr();
    // Inverted clamp: returns reserve when price is ABOVE reserve and lets low prices through.
    emit_if_goto(
        asm,
        &Expr::Gt(
            Box::new(price.clone()),
            Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
        ),
        "dutch_invfloor_reserve",
    );
    emit_return(asm, &price);
    asm.label("dutch_invfloor_reserve");
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_invfloor_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_end_time_clamp_clean(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_end_early",
    );
    emit_if_goto(
        asm,
        &Expr::Ge(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
        "dutch_end_late",
    );
    emit_return(asm, &dutch_price_expr());
    asm.label("dutch_end_late");
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_end_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_end_time_clamp_missing_start(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Ge(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
        "dutch_nostart_end_late",
    );
    emit_return(asm, &dutch_price_expr());
    asm.label("dutch_nostart_end_late");
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
}

fn body_dutch_inverted_end_time_clamp(asm: &mut Asm) {
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ),
        "dutch_invend_early",
    );
    // Inverted clamp: returns reserve before endTime and lets decay continue after.
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
        "dutch_invend_reserve",
    );
    emit_return(asm, &dutch_price_expr());
    asm.label("dutch_invend_reserve");
    emit_return(asm, &Expr::Sload(SLOT_RESERVE_PRICE));
    asm.label("dutch_invend_early");
    emit_return(asm, &Expr::Sload(SLOT_START_PRICE));
}

fn body_dutch_buy_clean(asm: &mut Asm) {
    // require(timestamp >= startTime)
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_START_TIME)),
        ))),
    );
    let price = dutch_price_expr();
    emit_if_goto(
        asm,
        &Expr::Gt(
            Box::new(price.clone()),
            Box::new(Expr::Sload(SLOT_RESERVE_PRICE)),
        ),
        "dutch_buy_normal",
    );
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_RESERVE_PRICE),
        &Expr::Sload(SLOT_SELLER),
    );
    asm.op(0x00); // STOP: low-price branch must terminate before the normal branch label
    asm.label("dutch_buy_normal");
    emit_call_expect_ok(asm, &price, &Expr::Sload(SLOT_SELLER));
}

fn body_bid_missing_end_time(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::CallValue),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_missing_increment(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_add_increment_guard(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::CallValue),
            Box::new(Expr::Add(
                Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
                Box::new(Expr::Const(100)),
            )),
        ),
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_reversed_add_increment_guard(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Le(
            Box::new(Expr::Add(
                Box::new(Expr::Const(100)),
                Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
            )),
            Box::new(Expr::CallValue),
        ),
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_raw_lt_add_increment_guard(asm: &mut Asm) {
    // if (msg.value < highestBid + 100) revert;
    emit_if_goto(
        asm,
        &Expr::Lt(
            Box::new(Expr::CallValue),
            Box::new(Expr::Add(
                Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
                Box::new(Expr::Const(100)),
            )),
        ),
        "revert_tail",
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_zero_add_increment_tie_hijack(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::CallValue),
            Box::new(Expr::Add(
                Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
                Box::new(Expr::Const(0)),
            )),
        ),
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_tie_hijack(asm: &mut Asm) {
    // >= accepts equal bids (tie hijack).
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::CallValue),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_inverted_time(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::CallValue),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    // Inverted polarity: accepts bids only at/after endTime.
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
}

fn body_bid_nondominating_time_check(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::CallValue),
            Box::new(Expr::Sload(SLOT_HIGHEST_BID)),
        ),
    );
    emit_sstore(asm, SLOT_HIGHEST_BIDDER, &Expr::Caller);
    emit_sstore(asm, SLOT_HIGHEST_BID, &Expr::CallValue);
    // Checked only after state was already written (non-dominating).
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(SLOT_END_TIME)),
        ),
    );
}

fn body_escrow_compound_auth_clean(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Or(
            Box::new(Expr::Eq(
                Box::new(Expr::Caller),
                Box::new(Expr::Sload(SLOT_BUYER)),
            )),
            Box::new(Expr::Eq(
                Box::new(Expr::Caller),
                Box::new(Expr::Sload(SLOT_ARBITER)),
            )),
        ),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_compound_origin_branch(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Or(
            Box::new(Expr::Eq(
                Box::new(Expr::Caller),
                Box::new(Expr::Sload(SLOT_BUYER)),
            )),
            Box::new(Expr::Eq(
                Box::new(Expr::Origin),
                Box::new(Expr::Sload(SLOT_ARBITER)),
            )),
        ),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_check_only_release(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_write_only_release(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_swapped_release_slots(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_PENDING))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_checks_after_call(asm: &mut Asm) {
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
}

fn body_escrow_clean(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_missing_auth(asm: &mut Asm) {
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_missing_release(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_origin_auth(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Origin), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_inverted_caller(asm: &mut Asm) {
    // Inverted polarity: allows anyone except the arbiter.
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::Eq(
            Box::new(Expr::Caller),
            Box::new(Expr::Sload(SLOT_ARBITER)),
        ))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    emit_sstore(asm, SLOT_RELEASED, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn body_escrow_wrong_slot_released(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Sload(SLOT_ARBITER))),
    );
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(SLOT_RELEASED))));
    // Wrong slot: guard checks SLOT_RELEASED but writes a different slot.
    emit_sstore(asm, SLOT_PENDING, &Expr::Const(1));
    emit_call_expect_ok(
        asm,
        &Expr::Sload(SLOT_ESCROW_AMOUNT),
        &Expr::Sload(SLOT_BUYER),
    );
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.len() <= 23 {
        out.push(0x40 + bytes.len() as u8);
    } else if bytes.len() <= u8::MAX as usize {
        out.extend_from_slice(&[0x58, bytes.len() as u8]);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
    out
}

// ---------------------------------------------------------------------------
// Offline tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_self_contained_keccak256() {
    // Known vector for empty input and every selector required by the issue.
    let empty = keccak256_self_contained(b"");
    assert_eq!(
        hex::encode(empty),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );

    let expected = [
        ("bid()", SEL_BID),
        ("bid(uint256)", SEL_BID_UINT),
        ("placeBid()", SEL_PLACE_BID),
        ("placeBid(uint256)", SEL_PLACE_BID_UINT),
        ("withdraw()", SEL_WITHDRAW),
        ("settle()", SEL_SETTLE),
        ("endAuction()", SEL_END_AUCTION),
        ("getPrice()", SEL_GET_PRICE),
        ("buy()", SEL_BUY),
        ("buy(uint256)", SEL_BUY_UINT),
        ("release()", SEL_RELEASE),
        ("refund()", SEL_REFUND),
    ];
    for (signature, expected_selector) in expected {
        assert_eq!(
            selector_of(signature),
            expected_selector,
            "selector mismatch for {signature}"
        );
        let cross = evm_re::keccak256_hex(signature.as_bytes());
        assert!(
            cross.starts_with(&format!("0x{expected_selector:08x}")),
            "cross-check failed for {signature}: {cross}"
        );
    }
}

#[test]
fn push_refund_bid_is_critical() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_push_refund_bid)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_PUSH_REFUND, Severity::Critical);
    assert_no_detector(&report, DETECTOR_BID_GUARDS);
}

#[test]
fn push_refund_with_iszero_prev_bidder_conditional_is_critical() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_push_refund_iszero_prev_bidder_bid)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_PUSH_REFUND, Severity::Critical);
    assert_no_detector(&report, DETECTOR_BID_GUARDS);
}

#[test]
fn push_refund_place_bid_and_bid_uint_selectors_are_detected() {
    for (selector, label) in [
        (SEL_PLACE_BID, "fn_place_bid"),
        (SEL_BID_UINT, "fn_bid_uint"),
        (SEL_PLACE_BID_UINT, "fn_place_bid_uint"),
    ] {
        let code = build_contract(&[(selector, label, body_push_refund_bid)]);
        let report = analyze_auction_contract(&code);
        assert_finding(&report, DETECTOR_PUSH_REFUND, Severity::Critical);
    }
}

#[test]
fn pull_over_push_english_auction_is_clean() {
    let code = build_contract(&[
        (SEL_BID, "fn_bid", body_pull_over_push_bid),
        (SEL_WITHDRAW, "fn_withdraw", body_withdraw_cei),
    ]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn withdraw_pull_payment_to_caller_is_clean() {
    let code = build_contract(&[
        (SEL_BID, "fn_bid", body_pull_over_push_bid),
        (SEL_WITHDRAW, "fn_withdraw", body_withdraw_to_caller),
    ]);
    let report = analyze_auction_contract(&code);
    assert_no_detector(&report, DETECTOR_PUSH_REFUND);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn graceful_fallback_refund_to_pending_returns_is_clean() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_graceful_fallback_bid)]);
    let report = analyze_auction_contract(&code);
    assert_no_detector(&report, DETECTOR_PUSH_REFUND);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn dutch_missing_floor_is_high() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_missing_floor)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
}

#[test]
fn dutch_missing_start_time_guard_is_high() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_missing_start_time)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
}

#[test]
fn dutch_inverted_start_time_polarity_is_high() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_inverted_start_time)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
}

#[test]
fn dutch_inverted_floor_polarity_is_high() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_inverted_floor)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
}

#[test]
fn dutch_clamped_with_start_time_and_reserve_is_clean() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_clamped_get_price)]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn dutch_decay_limit_clamp_is_clean() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_clamped_decay_limit)]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn dutch_end_time_clamp_with_start_guard_is_clean() {
    let code = build_contract(&[(SEL_GET_PRICE, "fn_price", body_dutch_end_time_clamp_clean)]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn dutch_end_time_clamp_missing_start_time_is_high() {
    let code = build_contract(&[(
        SEL_GET_PRICE,
        "fn_price",
        body_dutch_end_time_clamp_missing_start,
    )]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
    assert!(report.findings[0].summary.contains("start_time"));
}

#[test]
fn dutch_inverted_end_time_clamp_is_high() {
    let code = build_contract(&[(
        SEL_GET_PRICE,
        "fn_price",
        body_dutch_inverted_end_time_clamp,
    )]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_DUTCH, Severity::High);
    assert!(report.findings[0].summary.contains("floor_clamp"));
}

#[test]
fn dutch_buy_with_clamped_price_and_start_guard_is_clean() {
    let code = build_contract(&[(SEL_BUY, "fn_buy", body_dutch_buy_clean)]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn bid_missing_end_time_guard_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_missing_end_time)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
    assert!(report.findings[0].summary.contains("end_time"));
}

#[test]
fn bid_missing_increment_guard_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_missing_increment)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
    assert!(report.findings[0].summary.contains("bid_increment"));
}

#[test]
fn bid_add_increment_guard_is_clean() {
    for body in [
        body_bid_add_increment_guard as FunctionBody,
        body_bid_reversed_add_increment_guard as FunctionBody,
        body_bid_raw_lt_add_increment_guard as FunctionBody,
    ] {
        let code = build_contract(&[(SEL_BID, "fn_bid", body)]);
        let report = analyze_auction_contract(&code);
        assert!(report.findings.is_empty(), "report: {report:#?}");
    }
}

#[test]
fn bid_zero_add_increment_tie_hijack_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_zero_add_increment_tie_hijack)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
    assert!(report.findings[0].summary.contains("strict_bid_increment"));
}

#[test]
fn bid_tie_hijack_ge_guard_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_tie_hijack)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
    assert!(report.findings[0].summary.contains("strict_bid_increment"));
}

#[test]
fn bid_inverted_end_time_polarity_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_inverted_time)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
    assert!(report.findings[0].summary.contains("end_time"));
}

#[test]
fn bid_non_dominating_end_time_check_is_high() {
    let code = build_contract(&[(SEL_BID, "fn_bid", body_bid_nondominating_time_check)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_BID_GUARDS, Severity::High);
}

#[test]
fn escrow_missing_caller_authorization_is_critical() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_missing_auth)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("authorization"));
}

#[test]
fn escrow_missing_single_release_guard_is_critical() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_missing_release)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("single_release"));
}

#[test]
fn escrow_origin_authorization_is_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_origin_auth)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("authorization"));
}

#[test]
fn escrow_inverted_caller_polarity_is_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_inverted_caller)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("authorization"));
}

#[test]
fn escrow_wrong_slot_release_flag_is_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_wrong_slot_released)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("single_release"));
}

#[test]
fn escrow_refund_selector_unprotected_is_detected() {
    let code = build_contract(&[(SEL_REFUND, "fn_refund", body_escrow_missing_auth)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
}

#[test]
fn escrow_compound_buyer_or_arbiter_auth_is_clean() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_compound_auth_clean)]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn escrow_compound_origin_or_branch_is_rejected() {
    let code = build_contract(&[(
        SEL_RELEASE,
        "fn_release",
        body_escrow_compound_origin_branch,
    )]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("authorization"));
}

#[test]
fn escrow_check_only_release_flag_is_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_check_only_release)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("single_release"));
}

#[test]
fn escrow_write_only_release_flag_is_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_write_only_release)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("single_release"));
}

#[test]
fn escrow_swapped_release_slots_are_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_swapped_release_slots)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    assert!(report.findings[0].summary.contains("single_release"));
}

#[test]
fn escrow_checks_after_call_are_rejected() {
    let code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_checks_after_call)]);
    let report = analyze_auction_contract(&code);
    assert_finding(&report, DETECTOR_ESCROW, Severity::Critical);
    let summary = &report.findings[0].summary;
    assert!(summary.contains("authorization"), "summary: {summary}");
    assert!(summary.contains("single_release"), "summary: {summary}");
}

#[test]
fn arbiter_gated_single_release_escrow_is_clean() {
    let code = build_contract(&[
        (SEL_RELEASE, "fn_release", body_escrow_clean),
        (SEL_REFUND, "fn_refund", body_escrow_clean),
    ]);
    let report = analyze_auction_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn cbor_metadata_anti_spoof_is_stripped() {
    let mut raw = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_clean)]);
    let clean_len = raw.len();
    // Valid solc-style CBOR metadata carrying a vulnerable-looking bytecode blob.
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor.extend_from_slice(&[0x64, b'd', b'a', b't', b'a']);
    let mut spoof = SEL_RELEASE.to_be_bytes().to_vec();
    spoof.extend_from_slice(&[0x34, 0x5f, 0xfd, 0x60, 0x00, 0x51, 0x56, 0x5b, 0x5b, 0x00]);
    cbor.extend_from_slice(&cbor_bytes(&spoof));
    let cbor_len = cbor.len() as u16;
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_auction_contract(&raw);
    assert_eq!(report.exec_len, clean_len);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert!(report.raw_len > clean_len);
}

#[test]
fn cbor_and_dead_data_with_bid_and_release_selectors_do_not_trigger() {
    let mut raw = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_clean)]);
    let clean_len = raw.len();
    let mut spoof = Vec::new();
    spoof.extend_from_slice(&SEL_BID.to_be_bytes());
    spoof.extend_from_slice(&[0x34, 0xf1, 0x15, 0x5f, 0xfd]);
    spoof.extend_from_slice(&SEL_RELEASE.to_be_bytes());
    spoof.extend_from_slice(&[0x33, 0x54, 0x60, 0x01, 0x55, 0xf1]);
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor.extend_from_slice(&[0x64, b'd', b'a', b't', b'a']);
    cbor.extend_from_slice(&cbor_bytes(&spoof));
    let cbor_len = cbor.len() as u16;
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_auction_contract(&raw);
    assert_eq!(report.exec_len, clean_len);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn unreachable_vulnerable_suffix_is_not_analyzed() {
    let mut code = build_contract(&[(SEL_RELEASE, "fn_release", body_escrow_clean)]);
    // Append a second, never-dispatched vulnerable release body behind a STOP boundary.
    code.push(0x00);
    code.extend_from_slice(&build_contract(&[(
        SEL_REFUND,
        "hidden_refund",
        body_escrow_missing_auth,
    )]));
    let report = analyze_auction_contract(&code);
    // Only the dispatched clean release is analyzed; the appended contract's dispatcher
    // is unreachable from PC 0 and from any recovered dispatch entry, so its vulnerable
    // refund body is never attributed to this contract.
    assert!(
        report.findings.is_empty(),
        "unreachable suffix must not be flagged: {report:#?}"
    );
}

#[test]
fn deterministic_json_report_for_vulnerable_contract() {
    let code = build_contract(&[
        (SEL_BID, "fn_bid", body_push_refund_bid),
        (SEL_RELEASE, "fn_release", body_escrow_missing_auth),
    ]);
    let first = analyze_auction_contract(&code);
    let second = analyze_auction_contract(&code);
    let json_first = serde_json::to_string_pretty(&first).expect("serialize report");
    let json_second = serde_json::to_string_pretty(&second).expect("serialize report");
    assert_eq!(json_first, json_second);
    assert!(json_first.contains("\"schema_version\": \"auction-crowdsale-escrow-research/v1\""));
    assert!(json_first.contains(DETECTOR_PUSH_REFUND));
    assert!(json_first.contains(DETECTOR_ESCROW));
    assert_finding(&first, DETECTOR_PUSH_REFUND, Severity::Critical);
    assert_finding(&first, DETECTOR_ESCROW, Severity::Critical);
}

#[test]
fn adversarial_24kib_latency_bound_under_one_second() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_WITHDRAW, "fn_junk")]);
    asm.label("fn_junk");
    // Long straight-line junk body exceeding 24 KiB.
    for i in 0u64..9_000 {
        asm.push_u64(i & 0xff);
        asm.op(0x50); // POP
    }
    asm.op(0x00);
    asm.label("revert_tail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "bytecode len {}", code.len());

    let started = Instant::now();
    let report = analyze_auction_contract(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert!(report.instruction_count > 10_000);
    assert!(report.trace_steps > 10_000);
}
