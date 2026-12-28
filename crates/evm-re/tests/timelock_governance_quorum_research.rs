//! Stage-3 research prototype: DAO governance (GovernorBravo / OZ Governor) flash-loan voting,
//! quorum-bypass, double-voting, and unprotected governance mutation security analyzer.
//!
//! This integration test is intentionally self-contained (zero edits to `crates/evm-re/src/`).
//! It reuses `evm_re::analyze_bytecode` (metadata stripping, dispatcher recovery, CFG and
//! disassembly) and runs a bounded, reachable-only, polarity-aware symbolic path analyzer over
//! synthetic governance fixtures. No production crate code is modified.
//!
//! Public repo hygiene: synthetic bytecode only, no local paths, hostnames, or secrets.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Selectors (every constant is verified with the self-contained Keccak-256 test)
// ---------------------------------------------------------------------------

const SEL_PROPOSE: u32 = 0x7d5e_81e2;
const SEL_CAST_VOTE: u32 = 0x5678_1388;
const SEL_CAST_VOTE_WITH_REASON: u32 = 0x7b3c_71d3;
const SEL_CAST_VOTE_BY_SIG: u32 = 0x3bcc_f4fd;
const SEL_QUEUE: u32 = 0x160c_bed7;
const SEL_EXECUTE: u32 = 0x2656_227d;
const SEL_CANCEL: u32 = 0x40e5_8ee5;
const SEL_BALANCE_OF: u32 = 0x70a0_8231;
const SEL_GET_PAST_VOTES: u32 = 0x3a46_b1a8;
const SEL_GET_PRIOR_VOTES: u32 = 0x782d_6fe1;
const SEL_GET_PRIOR_VOTES_UINT96: u32 = 0x3ab1_0201;
const SEL_GET_VOTES: u32 = 0xeb90_19d4;

// Governance parameter setter selectors covered by detector 4.
const SEL_SET_VOTING_DELAY: u32 = 0x70b0_f660;
const SEL_SET_VOTING_PERIOD: u32 = 0xea02_17cf;
const SEL_SET_PROPOSAL_THRESHOLD: u32 = 0xece4_0cc1;
const SEL_SET_QUORUM_NUMERATOR: u32 = 0x7375_94ce;
const SEL_SET_QUORUM_NUMERATOR_U64: u32 = 0xb968_6cf5;

const DETECTOR_FLASH_LOAN: &str = "FlashLoanSpotBalanceGovernanceVoting";
const DETECTOR_DOUBLE_VOTE: &str = "GovernanceDoubleVoteMissingReceiptGuard";
const DETECTOR_EXECUTE_CHECKS: &str = "MissingQuorumOrExecutionTimelockCheck";
const DETECTOR_UNPROTECTED_MUTATION: &str = "UnprotectedGovernanceCancelOrParamsMutation";

// Storage slots used by synthetic fixtures.
const SLOT_VOTES_FOR_BASE: u64 = 0;
const SLOT_VOTES_AGAINST_BASE: u64 = 1;
const SLOT_RECEIPT_BASE: u64 = 2;
const SLOT_EXECUTED_BASE: u64 = 3;
const SLOT_PROPOSAL_END_BASE: u64 = 4;
const SLOT_PROPOSAL_ETA_BASE: u64 = 5;
const SLOT_QUORUM: u64 = 6;
const SLOT_LOCK_UNTIL_BASE: u64 = 7;
const SLOT_GUARDIAN: u64 = 8;
const SLOT_TIMELOCK: u64 = 9;
const SLOT_VOTING_DELAY: u64 = 10;
const SLOT_PROPOSAL_THRESHOLD: u64 = 11;
const SLOT_PROPOSAL_CANCELED_BASE: u64 = 12;
const SLOT_TOKEN: u64 = 13;
const SLOT_VOTING_POWER: u64 = 14;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (selector verification independent of production code)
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

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for &rc in &KECCAK_RC {
        for i in 0..5 {
            bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                state[j + i] ^= t;
            }
        }
        let mut t = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = state[j];
            state[j] = t.rotate_left(KECCAK_ROT[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&state[j..j + 5]);
            for i in 0..5 {
                state[j + i] = bc[i] ^ ((!bc[(i + 1) % 5]) & bc[(i + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let rate = 136usize;
    let mut state = [0u64; 25];
    let mut chunks = bytes.chunks_exact(rate);
    for chunk in &mut chunks {
        for (i, word) in chunk.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(word);
            state[i] ^= u64::from_le_bytes(buf);
        }
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut block = [0u8; 136];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x01;
    block[rate - 1] |= 0x80;
    for (i, word) in block.chunks_exact(8).enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(word);
        state[i] ^= u64::from_le_bytes(buf);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> u32 {
    let hash = keccak256(signature.as_bytes());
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
        self.op(0x61);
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
        self.op(0x5b);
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
enum Slot {
    Const(u64),
    Mapping { base: u64, keys: Vec<Expr> },
}

#[derive(Clone, Debug)]
enum Expr {
    Const(u64),
    Sload(Slot),
    Tload(Slot),
    Caller,
    Origin,
    Address,
    Timestamp,
    Number,
    CallDataSize,
    Calldata(u64),
    IsZero(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
}

fn emit_slot(asm: &mut Asm, slot: &Slot) {
    match slot {
        Slot::Const(slot) => asm.push_u64(*slot),
        Slot::Mapping { base, keys } => {
            asm.push_u64(*base);
            for key in keys {
                emit_expr(asm, key);
                asm.push_u64(0);
                asm.op(0x52); // mstore(0, key)
                asm.push_u64(32);
                asm.op(0x52); // mstore(32, inner slot)
                asm.push_u64(64);
                asm.push_u64(0);
                asm.op(0x20); // keccak256(0, 64)
            }
        }
    }
}

fn emit_expr(asm: &mut Asm, expr: &Expr) {
    match expr {
        Expr::Const(v) => asm.push_u64(*v),
        Expr::Sload(slot) => {
            emit_slot(asm, slot);
            asm.op(0x54);
        }
        Expr::Tload(slot) => {
            emit_slot(asm, slot);
            asm.op(0x5c);
        }
        Expr::Caller => asm.op(0x33),
        Expr::Origin => asm.op(0x32),
        Expr::Address => asm.op(0x30),
        Expr::Timestamp => asm.op(0x42),
        Expr::Number => asm.op(0x43),
        Expr::CallDataSize => asm.op(0x36),
        Expr::Calldata(offset) => {
            asm.push_u64(*offset);
            asm.op(0x35);
        }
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
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Eq(a, b) => {
            emit_expr(asm, b);
            emit_expr(asm, a);
            let opcode = match expr {
                Expr::Add(..) => 0x01,
                Expr::And(..) => 0x16,
                Expr::Or(..) => 0x17,
                Expr::Lt(..) => 0x10,
                Expr::Gt(..) => 0x11,
                Expr::Eq(..) => 0x14,
                _ => unreachable!(),
            };
            asm.op(opcode);
        }
    }
}

fn emit_require(asm: &mut Asm, cond: &Expr) {
    emit_expr(asm, cond);
    asm.op(0x15);
    asm.jumpi("revert_tail");
}

fn emit_if_goto(asm: &mut Asm, cond: &Expr, label: &str) {
    emit_expr(asm, cond);
    asm.jumpi(label);
}

fn emit_sstore(asm: &mut Asm, slot: &Slot, value: &Expr) {
    emit_expr(asm, value);
    emit_slot(asm, slot);
    asm.op(0x55);
}

fn emit_store_selector(asm: &mut Asm, selector: u32) {
    asm.push_bytes(&selector.to_be_bytes());
    asm.push_u64(224);
    asm.op(0x1b); // SHL 224
    asm.push_u64(0);
    asm.op(0x52); // MSTORE(0, selector << 224)
}

fn emit_staticcall(asm: &mut Asm, to: &Expr, in_size: u64) {
    asm.push_u64(0); // retSize
    asm.push_u64(0); // retOffset
    asm.push_u64(in_size); // argsSize
    asm.push_u64(0); // argsOffset
    emit_expr(asm, to);
    asm.push_u64(0xffff);
    asm.op(0xfa); // STATICCALL
}

fn emit_call(asm: &mut Asm, to: &Expr, value: &Expr, in_size: u64) {
    asm.push_u64(0); // retSize
    asm.push_u64(0); // retOffset
    asm.push_u64(in_size); // argsSize
    asm.push_u64(0); // argsOffset
    emit_expr(asm, value);
    emit_expr(asm, to);
    asm.push_u64(0xffff);
    asm.op(0xf1); // CALL
}

fn emit_staticcall_query(asm: &mut Asm, selector: u32) {
    emit_store_selector(asm, selector);
    emit_staticcall(asm, &Expr::Sload(Slot::Const(SLOT_TOKEN)), 4);
    asm.op(0x50); // pop success flag
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(u32, &str)]) {
    emit_if_goto(
        asm,
        &Expr::Lt(Box::new(Expr::CallDataSize), Box::new(Expr::Const(4))),
        "revert_tail",
    );
    asm.push_u64(0);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for (selector, label) in entries {
        asm.op(0x80);
        asm.push_bytes(&selector.to_be_bytes());
        asm.op(0x14);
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
        asm.op(0x00);
    }
    asm.label("revert_tail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    asm.finish()
}

// ---------------------------------------------------------------------------
// Slot helpers shared by fixtures
// ---------------------------------------------------------------------------

fn proposal_key() -> Expr {
    Expr::Calldata(4)
}

fn tally_for_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_VOTES_FOR_BASE,
        keys: vec![proposal_key()],
    }
}

fn tally_against_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_VOTES_AGAINST_BASE,
        keys: vec![proposal_key()],
    }
}

fn receipt_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_RECEIPT_BASE,
        keys: vec![proposal_key(), Expr::Caller],
    }
}

fn executed_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_EXECUTED_BASE,
        keys: vec![proposal_key()],
    }
}

fn proposal_end_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_PROPOSAL_END_BASE,
        keys: vec![proposal_key()],
    }
}

fn proposal_eta_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_PROPOSAL_ETA_BASE,
        keys: vec![proposal_key()],
    }
}

fn lock_until_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_LOCK_UNTIL_BASE,
        keys: vec![Expr::Caller],
    }
}

fn canceled_slot() -> Slot {
    Slot::Mapping {
        base: SLOT_PROPOSAL_CANCELED_BASE,
        keys: vec![proposal_key()],
    }
}

// ---------------------------------------------------------------------------
// Symbolic values, path guards, and bounded reachability explorer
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
    /// Non-zero 256-bit immediate that does not fit in `u64` (e.g. PUSH15..PUSH32 address).
    BigConst,
    Caller,
    Origin,
    CallValue,
    Address,
    Timestamp,
    Number,
    CallDataSize,
    Calldata(u64),
    Sload(Box<Val>),
    Keccak(Vec<Val>),
    Bin(BinOp, Box<Val>, Box<Val>),
    IsZero(Box<Val>),
    CallSuccess(usize),
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn contains_sload(v: &Val) -> bool {
    match v {
        Val::Sload(_) => true,
        Val::Bin(_, a, b) => contains_sload(a) || contains_sload(b),
        Val::IsZero(inner) => contains_sload(inner),
        _ => false,
    }
}

fn contains_add(v: &Val) -> bool {
    match v {
        Val::Bin(BinOp::Add, _, _) => true,
        Val::Bin(_, a, b) => contains_add(a) || contains_add(b),
        Val::IsZero(inner) => contains_add(inner),
        _ => false,
    }
}

fn contains_context(v: &Val) -> bool {
    match v {
        Val::Caller
        | Val::Origin
        | Val::CallValue
        | Val::Address
        | Val::Timestamp
        | Val::Number
        | Val::CallDataSize
        | Val::Calldata(_) => true,
        Val::Bin(_, a, b) => contains_context(a) || contains_context(b),
        Val::IsZero(inner) => contains_context(inner),
        Val::Sload(_) => false,
        _ => false,
    }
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
            0x1b => {
                if x < 64 {
                    Some(y.wrapping_shl(x as u32))
                } else if y == 0 {
                    Some(0)
                } else {
                    None
                }
            }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
}

#[derive(Clone, Debug)]
struct CallEvent {
    pc: usize,
    kind: CallKind,
    selectors: BTreeSet<u32>,
    guards: Vec<Guard>,
    stores_seen: Vec<(Val, Val)>,
}

#[derive(Clone, Debug)]
struct StoreEvent {
    pc: usize,
    value: Val,
    guards: Vec<Guard>,
    stores_seen: Vec<(Val, Val)>,
}

#[derive(Default)]
struct FunctionTrace {
    calls: Vec<CallEvent>,
    stores: Vec<StoreEvent>,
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

fn collect_selectors_from_word(v: &Val, out: &mut BTreeSet<u32>) {
    match v {
        Val::Const(n) if *n <= u32::MAX as u64 && *n != 0 => {
            out.insert(*n as u32);
        }
        Val::Bin(BinOp::Shl, shift, value) => {
            if let (Val::Const(s), Val::Const(sel)) = (&**shift, &**value)
                && *s >= 224
                && *sel <= u32::MAX as u64
                && *sel != 0
            {
                out.insert(*sel as u32);
            }
        }
        _ => {}
    }
}

fn extract_call_selectors(mem: &BTreeMap<u64, Val>, in_off: &Val, in_size: &Val) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    if let (Val::Const(off), Val::Const(size)) = (in_off, in_size) {
        if *size > 0 && *size <= 1024 {
            let end = off.saturating_add(*size);
            let mut cur = *off;
            while cur < end {
                if let Some(v) = mem.get(&cur) {
                    collect_selectors_from_word(v, &mut out);
                }
                cur = cur.saturating_add(32);
            }
        }
    } else {
        for v in mem.values() {
            collect_selectors_from_word(v, &mut out);
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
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
            } else if insn.immediate.iter().any(|&b| b != 0) {
                state.stack.push(Val::BigConst);
            } else {
                state.stack.push(Val::Const(0));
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
            state.stack.push(value);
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
            let offset = pop_val(&mut state.stack);
            let size = pop_val(&mut state.stack);
            let value = match (&offset, &size) {
                (Val::Const(off), Val::Const(sz)) if *sz > 0 && *sz <= 512 => {
                    let end = off.saturating_add(*sz);
                    let mut words = Vec::new();
                    let mut cur = *off;
                    while cur < end {
                        words.push(state.mem.get(&cur).cloned().unwrap_or(Val::Unknown));
                        cur = cur.saturating_add(32);
                    }
                    Val::Keccak(words)
                }
                _ => Val::Unknown,
            };
            state.stack.push(value);
        }
        0x30 => state.stack.push(Val::Address),
        0x32 => state.stack.push(Val::Origin),
        0x33 => state.stack.push(Val::Caller),
        0x34 => state.stack.push(Val::CallValue),
        0x35 => {
            let offset = pop_val(&mut state.stack);
            let value = match offset {
                Val::Const(off) => Val::Calldata(off),
                _ => Val::Unknown,
            };
            state.stack.push(value);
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
        0x43 => state.stack.push(Val::Number),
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
        0x5c => {
            // Transient storage is discarded after the transaction. A TLOAD receipt cannot
            // substitute for a persistent SLOAD receipt guard, so it stays opaque.
            let _ = pop_val(&mut state.stack);
            state.stack.push(Val::Unknown);
        }
        0x5d => {
            // TSTORE is transaction-scoped (replayable in the next transaction). It is
            // deliberately not recorded in `stores_seen` as a persistent receipt write.
            let _ = pop_val(&mut state.stack);
            let _ = pop_val(&mut state.stack);
        }
        0x55 => {
            let slot = pop_val(&mut state.stack);
            let value = pop_val(&mut state.stack);
            let prior_stores = state.stores_seen.clone();
            state.stores_seen.push((slot, value.clone()));
            if record_allowed(trace, budget, fn_events) {
                trace.stores.push(StoreEvent {
                    pc: insn.pc,
                    value,
                    guards: state.guards.clone(),
                    stores_seen: prior_stores,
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
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let _value = pop_val(&mut state.stack);
            let in_off = pop_val(&mut state.stack);
            let in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            let selectors = extract_call_selectors(&state.mem, &in_off, &in_size);
            if record_allowed(trace, budget, fn_events) {
                trace.calls.push(CallEvent {
                    pc: insn.pc,
                    kind: CallKind::Call,
                    selectors,
                    guards: state.guards.clone(),
                    stores_seen: state.stores_seen.clone(),
                });
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xfa => {
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let in_off = pop_val(&mut state.stack);
            let in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            let selectors = extract_call_selectors(&state.mem, &in_off, &in_size);
            if record_allowed(trace, budget, fn_events) {
                trace.calls.push(CallEvent {
                    pc: insn.pc,
                    kind: CallKind::StaticCall,
                    selectors,
                    guards: state.guards.clone(),
                    stores_seen: state.stores_seen.clone(),
                });
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xf4 => {
            let _gas = pop_val(&mut state.stack);
            let _to = pop_val(&mut state.stack);
            let in_off = pop_val(&mut state.stack);
            let in_size = pop_val(&mut state.stack);
            let _out_off = pop_val(&mut state.stack);
            let _out_size = pop_val(&mut state.stack);
            let selectors = extract_call_selectors(&state.mem, &in_off, &in_size);
            if record_allowed(trace, budget, fn_events) {
                trace.calls.push(CallEvent {
                    pc: insn.pc,
                    kind: CallKind::DelegateCall,
                    selectors,
                    guards: state.guards.clone(),
                    stores_seen: state.stores_seen.clone(),
                });
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xf2 => {
            for _ in 0..7 {
                let _ = pop_val(&mut state.stack);
            }
            if record_allowed(trace, budget, fn_events) {
                trace.calls.push(CallEvent {
                    pc: insn.pc,
                    kind: CallKind::CallCode,
                    selectors: BTreeSet::new(),
                    guards: state.guards.clone(),
                    stores_seen: state.stores_seen.clone(),
                });
            }
            state.stack.push(Val::CallSuccess(insn.pc));
        }
        0xf0 | 0xf5 => {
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
                    terminated = true;
                    break;
                }
                0xf3 => {
                    let _ = pop_val(&mut state.stack);
                    let _ = pop_val(&mut state.stack);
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
// Detector 1: flash-loan spot balance voting
// ---------------------------------------------------------------------------

fn is_checkpoint_selector(selector: u32) -> bool {
    matches!(
        selector,
        SEL_GET_PAST_VOTES | SEL_GET_PRIOR_VOTES | SEL_GET_PRIOR_VOTES_UINT96 | SEL_GET_VOTES
    )
}

fn guards_have_lockup(guards: &[Guard]) -> bool {
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        let op = if rel.left == Val::Timestamp && matches!(rel.right, Val::Sload(_)) {
            Some(rel.op)
        } else if matches!(rel.left, Val::Sload(_)) && rel.right == Val::Timestamp {
            Some(flip_op(rel.op))
        } else {
            None
        };
        if matches!(op, Some(RelOp::Lt | RelOp::Le)) {
            return true;
        }
    }
    false
}

fn detect_flash_loan_voting(
    selector: &str,
    entry_pc: usize,
    trace: &FunctionTrace,
) -> Option<Finding> {
    let has_checkpoint_call = trace.calls.iter().any(|call| {
        matches!(call.kind, CallKind::Call | CallKind::StaticCall)
            && call.selectors.iter().any(|s| is_checkpoint_selector(*s))
    });
    if has_checkpoint_call {
        return None;
    }
    let spot_calls: Vec<&CallEvent> = trace
        .calls
        .iter()
        .filter(|call| {
            matches!(call.kind, CallKind::Call | CallKind::StaticCall)
                && call.selectors.contains(&SEL_BALANCE_OF)
        })
        .collect();
    if spot_calls.is_empty() {
        return None;
    }
    if spot_calls
        .iter()
        .all(|call| guards_have_lockup(&call.guards))
    {
        return None;
    }
    let pc = spot_calls
        .iter()
        .find(|call| !guards_have_lockup(&call.guards))
        .map(|call| call.pc)
        .unwrap_or(spot_calls[0].pc);
    Some(Finding {
        detector: DETECTOR_FLASH_LOAN.to_string(),
        severity: Severity::Critical,
        selector: selector.to_string(),
        entry_pc,
        pc,
        summary: "castVote reads spot balanceOf() without checkpointed getPastVotes/getPriorVotes/getVotes or a dominating lockup timestamp guard".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Detector 2: double-vote missing receipt guard
// ---------------------------------------------------------------------------

fn is_nonzero_mask(v: &Val) -> bool {
    match v {
        Val::Const(n) => *n != 0,
        Val::BigConst => true,
        _ => false,
    }
}

/// Recognize a zero test on a packed storage field: `AND(SLOAD(slot), mask) == 0`.
fn masked_zero_slot(v: &Val) -> Option<Val> {
    if let Val::Bin(BinOp::And, a, b) = v {
        match (&**a, &**b) {
            (Val::Sload(slot), mask) if is_nonzero_mask(mask) => Some((**slot).clone()),
            (mask, Val::Sload(slot)) if is_nonzero_mask(mask) => Some((**slot).clone()),
            _ => None,
        }
    } else {
        None
    }
}

fn collect_zero_slots(guards: &[Guard]) -> Vec<Val> {
    let mut out = Vec::new();
    for g in guards {
        let (cond, truth) = strip_iszero(g.cond.clone(), g.truth);
        if let Val::Sload(slot) = cond {
            if !truth {
                out.push(*slot);
            }
            continue;
        }
        if let Some(slot) = masked_zero_slot(&cond) {
            if !truth {
                out.push(slot);
            }
            continue;
        }
        if let Some(rel) = normalize_rel(&g.cond, g.truth)
            && rel.op == RelOp::Eq
        {
            match (&rel.left, &rel.right) {
                (Val::Sload(slot), Val::Const(0)) | (Val::Const(0), Val::Sload(slot)) => {
                    out.push((**slot).clone());
                }
                (other, Val::Const(0)) | (Val::Const(0), other) => {
                    if let Some(slot) = masked_zero_slot(other) {
                        out.push(slot);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn is_nonzero_value(v: &Val) -> bool {
    match v {
        Val::Const(n) => *n != 0,
        Val::BigConst => true,
        Val::Bin(BinOp::Or, a, b) => is_nonzero_value(a) || is_nonzero_value(b),
        _ => false,
    }
}

fn detect_double_vote(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Option<Finding> {
    let tally_stores: Vec<&StoreEvent> = trace
        .stores
        .iter()
        .filter(|store| contains_add(&store.value))
        .collect();
    if tally_stores.is_empty() {
        return None;
    }
    let mut first_pc = None;
    let mut missing_zero_guard = false;
    let mut missing_same_slot_write = false;
    for store in &tally_stores {
        let zero_slots = collect_zero_slots(&store.guards);
        if zero_slots.is_empty() {
            missing_zero_guard = true;
            first_pc.get_or_insert(store.pc);
            continue;
        }
        let has_write = store.stores_seen.iter().any(|(slot, value)| {
            is_nonzero_value(value) && zero_slots.iter().any(|zero| zero == slot)
        });
        if !has_write {
            missing_same_slot_write = true;
            first_pc.get_or_insert(store.pc);
        }
    }
    let first_pc = first_pc?;
    let mut reasons = Vec::new();
    if missing_zero_guard {
        reasons.push("missing_dominating_zero_receipt_guard");
    }
    if missing_same_slot_write {
        reasons.push("missing_same_slot_nonzero_receipt_write");
    }
    Some(Finding {
        detector: DETECTOR_DOUBLE_VOTE.to_string(),
        severity: Severity::Critical,
        selector: selector.to_string(),
        entry_pc,
        pc: first_pc,
        summary: format!("castVote tally SSTORE+ADD {}", reasons.join(", ")),
    })
}

// ---------------------------------------------------------------------------
// Detector 3: missing quorum / timelock / replay checks on execute
// ---------------------------------------------------------------------------

fn is_vote_expr(v: &Val) -> bool {
    contains_sload(v) && !contains_context(v)
}

fn is_vote_expr_or_const(v: &Val) -> bool {
    is_vote_expr(v) || matches!(v, Val::Const(_) | Val::BigConst)
}

fn has_quorum_or_majority_guard(guards: &[Guard]) -> bool {
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        if !matches!(rel.op, RelOp::Gt | RelOp::Ge) {
            continue;
        }
        if contains_context(&rel.left) || contains_context(&rel.right) {
            continue;
        }
        if is_vote_expr(&rel.left) && is_vote_expr_or_const(&rel.right) {
            return true;
        }
    }
    false
}

fn is_time_boundary(v: &Val) -> bool {
    matches!(v, Val::Sload(_) | Val::Const(_) | Val::BigConst)
}

fn has_time_maturity_guard(guards: &[Guard]) -> bool {
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        let left_is_time = matches!(rel.left, Val::Number | Val::Timestamp);
        let right_is_time = matches!(rel.right, Val::Number | Val::Timestamp);
        let valid = match rel.op {
            RelOp::Gt | RelOp::Ge => left_is_time && is_time_boundary(&rel.right),
            // Equivalent reversed operand order: `endBlock < NUMBER` == `NUMBER > endBlock`.
            RelOp::Lt | RelOp::Le => right_is_time && is_time_boundary(&rel.left),
            _ => false,
        };
        if valid {
            return true;
        }
    }
    false
}

fn has_executed_replay_guard(guards: &[Guard], stores_seen: &[(Val, Val)]) -> bool {
    let zero_slots = collect_zero_slots(guards);
    if zero_slots.is_empty() {
        return false;
    }
    stores_seen
        .iter()
        .any(|(slot, value)| is_nonzero_value(value) && zero_slots.iter().any(|zero| zero == slot))
}

fn detect_execute_checks(selector: &str, entry_pc: usize, trace: &FunctionTrace) -> Vec<Finding> {
    let mut findings = Vec::new();
    for call in &trace.calls {
        if call.kind != CallKind::Call {
            continue;
        }
        let quorum_ok = has_quorum_or_majority_guard(&call.guards);
        let time_ok = has_time_maturity_guard(&call.guards);
        let executed_ok = has_executed_replay_guard(&call.guards, &call.stores_seen);
        if quorum_ok && time_ok && executed_ok {
            continue;
        }
        let mut reasons = Vec::new();
        if !quorum_ok {
            reasons.push("quorum_or_majority");
        }
        if !time_ok {
            reasons.push("end_block_or_eta_maturity");
        }
        if !executed_ok {
            reasons.push("executed_replay_flag");
        }
        findings.push(Finding {
            detector: DETECTOR_EXECUTE_CHECKS.to_string(),
            severity: Severity::High,
            selector: selector.to_string(),
            entry_pc,
            pc: call.pc,
            summary: format!(
                "execute external CALL missing dominating checks: {}",
                reasons.join(", ")
            ),
        });
    }
    findings
}

// ---------------------------------------------------------------------------
// Detector 4: unprotected cancel / governance parameter mutation
// ---------------------------------------------------------------------------

fn is_authority_value(v: &Val) -> bool {
    match v {
        Val::Sload(_) | Val::Address | Val::BigConst => true,
        Val::Const(n) => *n != 0,
        _ => false,
    }
}

fn has_caller_authorization(guards: &[Guard]) -> bool {
    for g in guards {
        let Some(rel) = normalize_rel(&g.cond, g.truth) else {
            continue;
        };
        if rel.op != RelOp::Eq {
            continue;
        }
        if rel.left == Val::Caller && is_authority_value(&rel.right) {
            return true;
        }
        if rel.right == Val::Caller && is_authority_value(&rel.left) {
            return true;
        }
    }
    false
}

fn detect_unprotected_mutation(
    selector: &str,
    entry_pc: usize,
    trace: &FunctionTrace,
) -> Option<Finding> {
    let offending = trace
        .stores
        .iter()
        .find(|store| !has_caller_authorization(&store.guards))?;
    Some(Finding {
        detector: DETECTOR_UNPROTECTED_MUTATION.to_string(),
        severity: Severity::High,
        selector: selector.to_string(),
        entry_pc,
        pc: offending.pc,
        summary: "governance state mutation lacks a dominating polarity-checked CALLER authorization guard".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Report and driver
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

fn is_cast_vote_selector(selector: &str) -> bool {
    matches!(
        selector_u32(selector),
        Some(SEL_CAST_VOTE | SEL_CAST_VOTE_WITH_REASON | SEL_CAST_VOTE_BY_SIG)
    )
}

fn is_execute_selector(selector: &str) -> bool {
    matches!(selector_u32(selector), Some(SEL_EXECUTE))
}

fn is_cancel_or_param_selector(selector: &str) -> bool {
    matches!(
        selector_u32(selector),
        Some(
            SEL_CANCEL
                | SEL_SET_VOTING_DELAY
                | SEL_SET_VOTING_PERIOD
                | SEL_SET_PROPOSAL_THRESHOLD
                | SEL_SET_QUORUM_NUMERATOR
                | SEL_SET_QUORUM_NUMERATOR_U64
        )
    )
}

fn analyze_governance_contract(raw: &[u8]) -> ResearchReport {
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
        if is_cast_vote_selector(selector) {
            if let Some(finding) = detect_flash_loan_voting(selector, function.entry_pc, &trace) {
                findings.push(finding);
            }
            if let Some(finding) = detect_double_vote(selector, function.entry_pc, &trace) {
                findings.push(finding);
            }
        }
        if is_execute_selector(selector) {
            findings.extend(detect_execute_checks(selector, function.entry_pc, &trace));
        }
        if is_cancel_or_param_selector(selector)
            && let Some(finding) = detect_unprotected_mutation(selector, function.entry_pc, &trace)
        {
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
        schema_version: "timelock-governance-quorum-research/v1",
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

fn emit_receipt_guard_and_write_ok(asm: &mut Asm) {
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(receipt_slot()))));
    emit_sstore(asm, &receipt_slot(), &Expr::Const(1));
}

fn emit_tally_add_votes(asm: &mut Asm) {
    let tally = tally_for_slot();
    let weight = Expr::Sload(Slot::Const(SLOT_VOTING_POWER));
    emit_sstore(
        asm,
        &tally,
        &Expr::Add(Box::new(Expr::Sload(tally.clone())), Box::new(weight)),
    );
}

fn body_cast_vote_spot_balance(asm: &mut Asm) {
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_BALANCE_OF);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_checkpointed_past_votes(asm: &mut Asm) {
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_GET_PAST_VOTES);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_checkpointed_prior_votes(asm: &mut Asm) {
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_GET_PRIOR_VOTES);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_locked_spot_balance(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(lock_until_slot())),
        ),
    );
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_BALANCE_OF);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_inverted_lockup(asm: &mut Asm) {
    // Inverted lockup polarity: accepts calls only after the lock expires.
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(lock_until_slot())),
        ),
    );
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_BALANCE_OF);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_locked_spot_balance_reversed(asm: &mut Asm) {
    // Equivalent valid form: lockUntil > timestamp.
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::Sload(lock_until_slot())),
            Box::new(Expr::Timestamp),
        ),
    );
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_BALANCE_OF);
    emit_tally_add_votes(asm);
}

fn body_cast_vote_inverted_lockup_reversed(asm: &mut Asm) {
    // Expired-lock polarity: lockUntil < timestamp.
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Sload(lock_until_slot())),
            Box::new(Expr::Timestamp),
        ),
    );
    emit_receipt_guard_and_write_ok(asm);
    emit_staticcall_query(asm, SEL_BALANCE_OF);
    emit_tally_add_votes(asm);
}

fn body_double_vote_missing_guard(asm: &mut Asm) {
    emit_tally_add_votes(asm);
}

fn body_double_vote_check_only(asm: &mut Asm) {
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(receipt_slot()))));
    emit_tally_add_votes(asm);
}

fn body_double_vote_write_only(asm: &mut Asm) {
    emit_sstore(asm, &receipt_slot(), &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn body_double_vote_mismatched_slots(asm: &mut Asm) {
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(receipt_slot()))));
    emit_sstore(asm, &executed_slot(), &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn body_double_vote_inverted_polarity(asm: &mut Asm) {
    // Reverts when the receipt slot is zero (allows only already-voted accounts).
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::Eq(
            Box::new(Expr::Sload(receipt_slot())),
            Box::new(Expr::Const(0)),
        ))),
    );
    emit_sstore(asm, &receipt_slot(), &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn body_double_vote_nondominating_check(asm: &mut Asm) {
    emit_tally_add_votes(asm);
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(receipt_slot()))));
    emit_sstore(asm, &receipt_slot(), &Expr::Const(1));
}

fn body_double_vote_clean(asm: &mut Asm) {
    emit_receipt_guard_and_write_ok(asm);
    emit_tally_add_votes(asm);
}

fn emit_packed_receipt_guard_and_write(asm: &mut Asm, use_eq_zero: bool) {
    let receipt = receipt_slot();
    let masked = Expr::And(
        Box::new(Expr::Sload(receipt.clone())),
        Box::new(Expr::Const(0xff)),
    );
    let guard = if use_eq_zero {
        Expr::Eq(Box::new(masked), Box::new(Expr::Const(0)))
    } else {
        Expr::IsZero(Box::new(masked))
    };
    emit_require(asm, &guard);
    let packed = Expr::Or(
        Box::new(Expr::And(
            Box::new(Expr::Sload(receipt.clone())),
            Box::new(Expr::Const(0xff00)),
        )),
        Box::new(Expr::Const(1)),
    );
    emit_sstore(asm, &receipt, &packed);
}

fn body_double_vote_packed_and_or_clean(asm: &mut Asm) {
    emit_packed_receipt_guard_and_write(asm, false);
    emit_tally_add_votes(asm);
}

fn body_double_vote_packed_and_or_eq_clean(asm: &mut Asm) {
    emit_packed_receipt_guard_and_write(asm, true);
    emit_tally_add_votes(asm);
}

fn body_double_vote_packed_inverted_polarity(asm: &mut Asm) {
    let receipt = receipt_slot();
    // Inverted: requires (receipt & 0xff) != 0, i.e. only already-voted accounts proceed.
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::IsZero(Box::new(Expr::And(
            Box::new(Expr::Sload(receipt.clone())),
            Box::new(Expr::Const(0xff)),
        ))))),
    );
    emit_sstore(
        asm,
        &receipt,
        &Expr::Or(
            Box::new(Expr::Sload(receipt.clone())),
            Box::new(Expr::Const(1)),
        ),
    );
    emit_tally_add_votes(asm);
}

fn body_double_vote_packed_zero_marker(asm: &mut Asm) {
    let receipt = receipt_slot();
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::And(
            Box::new(Expr::Sload(receipt.clone())),
            Box::new(Expr::Const(0xff)),
        ))),
    );
    // OR with zero does not set the hasVoted marker.
    emit_sstore(
        asm,
        &receipt,
        &Expr::Or(
            Box::new(Expr::Sload(receipt.clone())),
            Box::new(Expr::Const(0)),
        ),
    );
    emit_tally_add_votes(asm);
}

fn emit_tstore(asm: &mut Asm, slot: &Slot, value: &Expr) {
    emit_expr(asm, value);
    emit_slot(asm, slot);
    asm.op(0x5d); // TSTORE
}

fn body_double_vote_transient_tload_tstore(asm: &mut Asm) {
    let receipt = receipt_slot();
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Tload(receipt.clone()))));
    emit_tstore(asm, &receipt, &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn body_double_vote_persistent_guard_transient_write(asm: &mut Asm) {
    let receipt = receipt_slot();
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(receipt.clone()))));
    emit_tstore(asm, &receipt, &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn body_double_vote_transient_guard_persistent_write(asm: &mut Asm) {
    let receipt = receipt_slot();
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Tload(receipt.clone()))));
    emit_sstore(asm, &receipt, &Expr::Const(1));
    emit_tally_add_votes(asm);
}

fn emit_execute_quorum_ok(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::Sload(tally_for_slot())),
            Box::new(Expr::Sload(tally_against_slot())),
        ),
    );
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::Sload(tally_for_slot())),
            Box::new(Expr::Sload(Slot::Const(SLOT_QUORUM))),
        ),
    );
}

fn emit_execute_block_maturity_ok(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Gt(
            Box::new(Expr::Number),
            Box::new(Expr::Sload(proposal_end_slot())),
        ),
    );
}

fn emit_execute_eta_maturity_ok(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Ge(
            Box::new(Expr::Timestamp),
            Box::new(Expr::Sload(proposal_eta_slot())),
        ),
    );
}

fn emit_execute_replay_guard_and_write_ok(asm: &mut Asm) {
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(executed_slot()))));
    emit_sstore(asm, &executed_slot(), &Expr::Const(1));
}

fn emit_governance_target_call_and_pop(asm: &mut Asm) {
    emit_call(
        asm,
        &Expr::Sload(Slot::Const(SLOT_TIMELOCK)),
        &Expr::Const(0),
        0,
    );
    asm.op(0x50);
}

fn body_execute_missing_quorum(asm: &mut Asm) {
    emit_execute_block_maturity_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_missing_timelock(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_missing_executed_flag(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_block_maturity_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_missing_only_executed_eta(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_eta_maturity_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_mismatched_executed_slot(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_block_maturity_ok(asm);
    emit_require(asm, &Expr::IsZero(Box::new(Expr::Sload(executed_slot()))));
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_reversed_maturity_order(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    // Equivalent to NUMBER > endBlock in reversed operand order.
    emit_require(
        asm,
        &Expr::Lt(
            Box::new(Expr::Sload(proposal_end_slot())),
            Box::new(Expr::Number),
        ),
    );
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_inverted_quorum(asm: &mut Asm) {
    // Inverted majority polarity: only executes when forVotes <= againstVotes.
    emit_require(
        asm,
        &Expr::Le(
            Box::new(Expr::Sload(tally_for_slot())),
            Box::new(Expr::Sload(tally_against_slot())),
        ),
    );
    emit_execute_block_maturity_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_inverted_timelock(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    // Inverted maturity polarity: executes before the proposal end block.
    emit_require(
        asm,
        &Expr::Le(
            Box::new(Expr::Number),
            Box::new(Expr::Sload(proposal_end_slot())),
        ),
    );
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_inverted_executed(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_block_maturity_ok(asm);
    // Inverted replay polarity: requires executed[id] != 0 instead of == 0.
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::Eq(
            Box::new(Expr::Sload(executed_slot())),
            Box::new(Expr::Const(0)),
        ))),
    );
    emit_sstore(asm, &executed_slot(), &Expr::Const(1));
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_nondominating_checks(asm: &mut Asm) {
    emit_governance_target_call_and_pop(asm);
    emit_execute_quorum_ok(asm);
    emit_execute_block_maturity_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
}

fn body_execute_clean_block_guard(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_block_maturity_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_execute_clean_eta_guard(asm: &mut Asm) {
    emit_execute_quorum_ok(asm);
    emit_execute_eta_maturity_ok(asm);
    emit_execute_replay_guard_and_write_ok(asm);
    emit_governance_target_call_and_pop(asm);
}

fn body_cancel_missing_auth(asm: &mut Asm) {
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_cancel_origin_auth(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(
            Box::new(Expr::Origin),
            Box::new(Expr::Sload(Slot::Const(SLOT_GUARDIAN))),
        ),
    );
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_cancel_inverted_auth(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::IsZero(Box::new(Expr::Eq(
            Box::new(Expr::Caller),
            Box::new(Expr::Sload(Slot::Const(SLOT_GUARDIAN))),
        ))),
    );
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_cancel_nondominating_auth(asm: &mut Asm) {
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
    emit_require(
        asm,
        &Expr::Eq(
            Box::new(Expr::Caller),
            Box::new(Expr::Sload(Slot::Const(SLOT_GUARDIAN))),
        ),
    );
}

fn body_cancel_guardian_auth(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(
            Box::new(Expr::Caller),
            Box::new(Expr::Sload(Slot::Const(SLOT_GUARDIAN))),
        ),
    );
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_cancel_timelock_auth(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(
            Box::new(Expr::Caller),
            Box::new(Expr::Sload(Slot::Const(SLOT_TIMELOCK))),
        ),
    );
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_params_missing_auth(asm: &mut Asm) {
    emit_sstore(
        asm,
        &Slot::Const(SLOT_PROPOSAL_THRESHOLD),
        &Expr::Calldata(4),
    );
}

fn body_params_self_governed(asm: &mut Asm) {
    emit_require(
        asm,
        &Expr::Eq(Box::new(Expr::Caller), Box::new(Expr::Address)),
    );
    emit_sstore(asm, &Slot::Const(SLOT_VOTING_DELAY), &Expr::Calldata(4));
}

fn body_params_self_governed_address_caller_eq(asm: &mut Asm) {
    // Exact byte order: ADDRESS; CALLER; EQ (reversed operands of CALLER == ADDRESS).
    asm.op(0x30);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert_tail");
    emit_sstore(asm, &Slot::Const(SLOT_VOTING_DELAY), &Expr::Calldata(4));
}

fn body_params_self_governed_caller_address_eq(asm: &mut Asm) {
    asm.op(0x33);
    asm.op(0x30);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert_tail");
    emit_sstore(asm, &Slot::Const(SLOT_VOTING_DELAY), &Expr::Calldata(4));
}

fn emit_caller_eq_pushed_word(asm: &mut Asm, word: &[u8]) {
    asm.push_bytes(word);
    asm.op(0x33);
    asm.op(0x14);
    asm.op(0x15);
    asm.jumpi("revert_tail");
}

fn body_cancel_guardian_push20(asm: &mut Asm) {
    emit_caller_eq_pushed_word(asm, &[0xab; 20]);
    emit_sstore(asm, &canceled_slot(), &Expr::Const(1));
}

fn body_params_timelock_push15(asm: &mut Asm) {
    emit_caller_eq_pushed_word(asm, &[0xcd; 15]);
    emit_sstore(asm, &Slot::Const(SLOT_VOTING_DELAY), &Expr::Calldata(4));
}

fn body_governance_noop(asm: &mut Asm) {
    asm.op(0x00);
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
    let empty = keccak256(b"");
    assert_eq!(
        hex::encode(empty),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );

    let expected = [
        ("propose(address[],uint256[],bytes[],string)", SEL_PROPOSE),
        ("castVote(uint256,uint8)", SEL_CAST_VOTE),
        (
            "castVoteWithReason(uint256,uint8,string)",
            SEL_CAST_VOTE_WITH_REASON,
        ),
        (
            "castVoteBySig(uint256,uint8,uint8,bytes32,bytes32)",
            SEL_CAST_VOTE_BY_SIG,
        ),
        ("queue(address[],uint256[],bytes[],bytes32)", SEL_QUEUE),
        ("execute(address[],uint256[],bytes[],bytes32)", SEL_EXECUTE),
        ("cancel(uint256)", SEL_CANCEL),
        ("balanceOf(address)", SEL_BALANCE_OF),
        ("getPastVotes(address,uint256)", SEL_GET_PAST_VOTES),
        // Canonical Compound GovernorBravo signature uses uint256 (the issue's uint96
        // shorthand is retained as an additional recognized selector alias below).
        ("getPriorVotes(address,uint256)", SEL_GET_PRIOR_VOTES),
        ("getPriorVotes(address,uint96)", SEL_GET_PRIOR_VOTES_UINT96),
        ("getVotes(address,uint256)", SEL_GET_VOTES),
        ("setVotingDelay(uint256)", SEL_SET_VOTING_DELAY),
        ("setVotingPeriod(uint256)", SEL_SET_VOTING_PERIOD),
        ("setProposalThreshold(uint256)", SEL_SET_PROPOSAL_THRESHOLD),
        ("setQuorumNumerator(uint256)", SEL_SET_QUORUM_NUMERATOR),
        ("setQuorumNumerator(uint64)", SEL_SET_QUORUM_NUMERATOR_U64),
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
fn flash_loan_spot_balance_cast_vote_is_critical() {
    let code = build_contract(&[(SEL_CAST_VOTE, "fn_cast_vote", body_cast_vote_spot_balance)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_FLASH_LOAN, Severity::Critical);
    assert_no_detector(&report, DETECTOR_DOUBLE_VOTE);
}

#[test]
fn flash_loan_spot_balance_cast_vote_variants_detected() {
    for (selector, label) in [
        (SEL_CAST_VOTE_WITH_REASON, "fn_cast_reason"),
        (SEL_CAST_VOTE_BY_SIG, "fn_cast_sig"),
    ] {
        let code = build_contract(&[(selector, label, body_cast_vote_spot_balance)]);
        let report = analyze_governance_contract(&code);
        assert_finding(&report, DETECTOR_FLASH_LOAN, Severity::Critical);
    }
}

#[test]
fn cast_vote_by_sig_spot_balance_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE_BY_SIG,
        "fn_cast_sig",
        body_cast_vote_spot_balance,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_FLASH_LOAN, Severity::Critical);
    assert_no_detector(&report, DETECTOR_DOUBLE_VOTE);
}

#[test]
fn oz_governor_get_past_votes_is_clean() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_checkpointed_past_votes,
    )]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn governor_bravo_get_prior_votes_is_clean() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_checkpointed_prior_votes,
    )]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn ve_token_lockup_spot_balance_is_clean() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_locked_spot_balance,
    )]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn spot_balance_with_inverted_lockup_polarity_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_inverted_lockup,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_FLASH_LOAN, Severity::Critical);
}

#[test]
fn spot_balance_reversed_lockup_is_clean_and_expired_reversed_flags() {
    let clean = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_locked_spot_balance_reversed,
    )]);
    let report = analyze_governance_contract(&clean);
    assert!(report.findings.is_empty(), "report: {report:#?}");

    let expired = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_inverted_lockup_reversed,
    )]);
    let report = analyze_governance_contract(&expired);
    assert_finding(&report, DETECTOR_FLASH_LOAN, Severity::Critical);
}

#[test]
fn double_vote_missing_receipt_guard_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_double_vote_missing_guard,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("zero_receipt_guard"));
}

#[test]
fn double_vote_check_only_is_critical() {
    let code = build_contract(&[(SEL_CAST_VOTE, "fn_cast_vote", body_double_vote_check_only)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("receipt_write"));
}

#[test]
fn double_vote_write_only_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE_WITH_REASON,
        "fn_cast_vote",
        body_double_vote_write_only,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("zero_receipt_guard"));
}

#[test]
fn double_vote_mismatched_slots_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE_BY_SIG,
        "fn_cast_vote",
        body_double_vote_mismatched_slots,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("receipt_write"));
}

#[test]
fn double_vote_inverted_receipt_polarity_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_double_vote_inverted_polarity,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("zero_receipt_guard"));
}

#[test]
fn double_vote_nondominating_check_after_tally_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_double_vote_nondominating_check,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
}

#[test]
fn double_vote_same_slot_nested_receipt_guard_is_clean() {
    let code = build_contract(&[(SEL_CAST_VOTE, "fn_cast_vote", body_double_vote_clean)]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn double_vote_packed_2d_nested_and_or_receipt_is_clean() {
    let bodies: [FunctionBody; 2] = [
        body_double_vote_packed_and_or_clean,
        body_double_vote_packed_and_or_eq_clean,
    ];
    for body in bodies {
        let code = build_contract(&[(SEL_CAST_VOTE, "fn_cast_vote", body)]);
        let report = analyze_governance_contract(&code);
        assert!(report.findings.is_empty(), "report: {report:#?}");
    }
}

#[test]
fn double_vote_packed_inverted_polarity_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_double_vote_packed_inverted_polarity,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("zero_receipt_guard"));
}

#[test]
fn double_vote_packed_zero_marker_write_is_critical() {
    let code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_double_vote_packed_zero_marker,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    assert!(report.findings[0].summary.contains("receipt_write"));
}

#[test]
fn double_vote_transient_tload_tstore_receipt_is_critical() {
    let bodies: [FunctionBody; 3] = [
        body_double_vote_transient_tload_tstore,
        body_double_vote_persistent_guard_transient_write,
        body_double_vote_transient_guard_persistent_write,
    ];
    for body in bodies {
        let code = build_contract(&[(SEL_CAST_VOTE, "fn_cast_vote", body)]);
        let report = analyze_governance_contract(&code);
        assert_finding(&report, DETECTOR_DOUBLE_VOTE, Severity::Critical);
    }
}

#[test]
fn execute_missing_quorum_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_missing_quorum)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(report.findings[0].summary.contains("quorum_or_majority"));
}

#[test]
fn execute_missing_timelock_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_missing_timelock)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(
        report.findings[0]
            .summary
            .contains("end_block_or_eta_maturity")
    );
}

#[test]
fn execute_missing_executed_flag_is_high() {
    let code = build_contract(&[(
        SEL_EXECUTE,
        "fn_execute",
        body_execute_missing_executed_flag,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(report.findings[0].summary.contains("executed_replay_flag"));
}

#[test]
fn execute_inverted_quorum_polarity_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_inverted_quorum)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(report.findings[0].summary.contains("quorum_or_majority"));
}

#[test]
fn execute_inverted_timelock_polarity_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_inverted_timelock)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(
        report.findings[0]
            .summary
            .contains("end_block_or_eta_maturity")
    );
}

#[test]
fn execute_inverted_executed_polarity_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_inverted_executed)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(report.findings[0].summary.contains("executed_replay_flag"));
}

#[test]
fn execute_nondominating_checks_after_call_is_high() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_nondominating_checks)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
}

#[test]
fn execute_clean_block_guard_is_clean() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_clean_block_guard)]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn execute_clean_eta_guard_is_clean() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_clean_eta_guard)]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn execute_missing_only_quorum_reports_only_quorum() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_missing_quorum)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    let summary = &report.findings[0].summary;
    assert!(summary.contains("quorum_or_majority"), "{summary}");
    assert!(!summary.contains("end_block_or_eta_maturity"), "{summary}");
    assert!(!summary.contains("executed_replay_flag"), "{summary}");
}

#[test]
fn execute_missing_only_maturity_reports_only_maturity() {
    let code = build_contract(&[(SEL_EXECUTE, "fn_execute", body_execute_missing_timelock)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    let summary = &report.findings[0].summary;
    assert!(summary.contains("end_block_or_eta_maturity"), "{summary}");
    assert!(!summary.contains("quorum_or_majority"), "{summary}");
    assert!(!summary.contains("executed_replay_flag"), "{summary}");
}

#[test]
fn execute_missing_only_executed_replay_flag_is_high() {
    let code = build_contract(&[(
        SEL_EXECUTE,
        "fn_execute",
        body_execute_missing_only_executed_eta,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    let summary = &report.findings[0].summary;
    assert!(summary.contains("executed_replay_flag"), "{summary}");
    assert!(!summary.contains("quorum_or_majority"), "{summary}");
    assert!(!summary.contains("end_block_or_eta_maturity"), "{summary}");
}

#[test]
fn execute_mismatched_executed_slot_write_is_high() {
    let code = build_contract(&[(
        SEL_EXECUTE,
        "fn_execute",
        body_execute_mismatched_executed_slot,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_EXECUTE_CHECKS, Severity::High);
    assert!(report.findings[0].summary.contains("executed_replay_flag"));
}

#[test]
fn execute_reversed_maturity_operand_order_is_clean() {
    let code = build_contract(&[(
        SEL_EXECUTE,
        "fn_execute",
        body_execute_reversed_maturity_order,
    )]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn cancel_missing_caller_guard_is_high() {
    let code = build_contract(&[(SEL_CANCEL, "fn_cancel", body_cancel_missing_auth)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_UNPROTECTED_MUTATION, Severity::High);
}

#[test]
fn cancel_origin_guard_is_rejected() {
    let code = build_contract(&[(SEL_CANCEL, "fn_cancel", body_cancel_origin_auth)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_UNPROTECTED_MUTATION, Severity::High);
}

#[test]
fn cancel_inverted_caller_polarity_is_rejected() {
    let code = build_contract(&[(SEL_CANCEL, "fn_cancel", body_cancel_inverted_auth)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_UNPROTECTED_MUTATION, Severity::High);
}

#[test]
fn cancel_nondominating_caller_guard_is_rejected() {
    let code = build_contract(&[(SEL_CANCEL, "fn_cancel", body_cancel_nondominating_auth)]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_UNPROTECTED_MUTATION, Severity::High);
}

#[test]
fn cancel_guardian_and_timelock_guards_are_clean() {
    let code = build_contract(&[
        (SEL_CANCEL, "fn_cancel_guardian", body_cancel_guardian_auth),
        (
            SEL_SET_VOTING_PERIOD,
            "fn_set_period_timelock",
            body_cancel_timelock_auth,
        ),
    ]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert_eq!(report.functions_analyzed, 2);
}

#[test]
fn parameter_setter_missing_guard_is_high() {
    let code = build_contract(&[(
        SEL_SET_PROPOSAL_THRESHOLD,
        "fn_set_threshold",
        body_params_missing_auth,
    )]);
    let report = analyze_governance_contract(&code);
    assert_finding(&report, DETECTOR_UNPROTECTED_MUTATION, Severity::High);
}

#[test]
fn parameter_setter_self_governed_caller_is_address_clean() {
    let code = build_contract(&[(
        SEL_SET_VOTING_DELAY,
        "fn_set_delay",
        body_params_self_governed,
    )]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn parameter_setter_reversed_address_caller_eq_is_clean() {
    let bodies: [FunctionBody; 2] = [
        body_params_self_governed_address_caller_eq,
        body_params_self_governed_caller_address_eq,
    ];
    for body in bodies {
        let code = build_contract(&[(SEL_SET_VOTING_DELAY, "fn_set_delay", body)]);
        let report = analyze_governance_contract(&code);
        assert!(report.findings.is_empty(), "report: {report:#?}");
    }
}

#[test]
fn parameter_setter_push15_and_push20_authority_guards_are_clean() {
    let push20 = build_contract(&[(SEL_CANCEL, "fn_cancel", body_cancel_guardian_push20)]);
    let report = analyze_governance_contract(&push20);
    assert!(report.findings.is_empty(), "report: {report:#?}");

    let push15 = build_contract(&[(
        SEL_SET_VOTING_DELAY,
        "fn_set_delay",
        body_params_timelock_push15,
    )]);
    let report = analyze_governance_contract(&push15);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn cancel_with_decoy_guard_in_another_function_is_high() {
    let code = build_contract(&[
        (
            SEL_SET_VOTING_PERIOD,
            "fn_set_period_guarded",
            body_cancel_guardian_auth,
        ),
        (
            SEL_CANCEL,
            "fn_cancel_unprotected",
            body_cancel_missing_auth,
        ),
    ]);
    let report = analyze_governance_contract(&code);
    let findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.detector == DETECTOR_UNPROTECTED_MUTATION)
        .collect();
    assert_eq!(findings.len(), 1, "report: {report:#?}");
    assert_eq!(findings[0].selector, "0x40e58ee5");
}

#[test]
fn propose_and_queue_are_not_misflagged() {
    let code = build_contract(&[
        (SEL_PROPOSE, "fn_propose", body_governance_noop),
        (SEL_QUEUE, "fn_queue", body_governance_noop),
    ]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert_eq!(report.functions_analyzed, 2);
}

#[test]
fn full_clean_oz_governor_contract_has_no_findings() {
    let code = build_contract(&[
        (
            SEL_CAST_VOTE,
            "fn_cast_vote",
            body_cast_vote_checkpointed_past_votes,
        ),
        (SEL_EXECUTE, "fn_execute", body_execute_clean_block_guard),
        (SEL_CANCEL, "fn_cancel", body_cancel_guardian_auth),
        (
            SEL_SET_VOTING_PERIOD,
            "fn_set_period",
            body_params_self_governed,
        ),
    ]);
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert_eq!(report.functions_analyzed, 4);
}

#[test]
fn cbor_metadata_anti_spoof_is_stripped() {
    let mut raw = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_checkpointed_past_votes,
    )]);
    let clean_len = raw.len();
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor.extend_from_slice(&[0x64, b'd', b'a', b't', b'a']);
    let mut spoof = SEL_BALANCE_OF.to_be_bytes().to_vec();
    spoof.extend_from_slice(&[0x34, 0x5f, 0xfd, 0x60, 0x00, 0x51, 0x56, 0x5b, 0x5b, 0x00]);
    cbor.extend_from_slice(&cbor_bytes(&spoof));
    let cbor_len = cbor.len() as u16;
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_governance_contract(&raw);
    assert_eq!(report.exec_len, clean_len);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert!(report.raw_len > clean_len);
}

#[test]
fn cbor_data_section_with_all_governance_selectors_is_isolated() {
    let mut raw = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_checkpointed_past_votes,
    )]);
    let clean_len = raw.len();
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor.extend_from_slice(&[0x64, b'd', b'a', b't', b'a']);
    let mut spoof = Vec::new();
    for selector in [
        SEL_CAST_VOTE,
        SEL_CAST_VOTE_WITH_REASON,
        SEL_CAST_VOTE_BY_SIG,
        SEL_EXECUTE,
        SEL_BALANCE_OF,
    ] {
        spoof.extend_from_slice(&selector.to_be_bytes());
    }
    spoof.extend_from_slice(&[0x60, 0x00, 0x51, 0x56, 0x5b, 0x5b, 0x00]);
    cbor.extend_from_slice(&cbor_bytes(&spoof));
    let cbor_len = cbor.len() as u16;
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&cbor_len.to_be_bytes());

    let report = analyze_governance_contract(&raw);
    assert_eq!(report.exec_len, clean_len);
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert!(report.raw_len > clean_len);
}

#[test]
fn unreachable_vulnerable_suffix_is_not_analyzed() {
    let mut code = build_contract(&[(
        SEL_CAST_VOTE,
        "fn_cast_vote",
        body_cast_vote_checkpointed_past_votes,
    )]);
    code.push(0x00);
    code.extend_from_slice(&build_contract(&[(
        SEL_CAST_VOTE_WITH_REASON,
        "hidden_cast_vote",
        body_cast_vote_spot_balance,
    )]));
    let report = analyze_governance_contract(&code);
    assert!(report.findings.is_empty(), "report: {report:#?}");
}

#[test]
fn deterministic_json_report_for_vulnerable_governance_contract() {
    let code = build_contract(&[
        (SEL_CAST_VOTE, "fn_cast_vote", body_cast_vote_spot_balance),
        (
            SEL_CAST_VOTE_WITH_REASON,
            "fn_cast_reason",
            body_double_vote_missing_guard,
        ),
        (SEL_EXECUTE, "fn_execute", body_execute_missing_quorum),
        (SEL_CANCEL, "fn_cancel", body_cancel_missing_auth),
    ]);
    let first = analyze_governance_contract(&code);
    let second = analyze_governance_contract(&code);
    let json_first = serde_json::to_string_pretty(&first).expect("serialize report");
    let json_second = serde_json::to_string_pretty(&second).expect("serialize report");
    assert_eq!(json_first, json_second);
    assert!(json_first.contains("\"schema_version\": \"timelock-governance-quorum-research/v1\""));
    assert!(json_first.contains(DETECTOR_FLASH_LOAN));
    assert!(json_first.contains(DETECTOR_DOUBLE_VOTE));
    assert!(json_first.contains(DETECTOR_EXECUTE_CHECKS));
    assert!(json_first.contains(DETECTOR_UNPROTECTED_MUTATION));
}

#[test]
fn adversarial_24kib_latency_bound_under_one_second() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_CAST_VOTE, "fn_junk")]);
    asm.label("fn_junk");
    for i in 0u64..9_000 {
        asm.push_u64(i & 0xff);
        asm.op(0x50);
    }
    asm.op(0x00);
    asm.label("revert_tail");
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
    let code = asm.finish();
    assert!(code.len() >= 24 * 1024, "bytecode len {}", code.len());

    let started = Instant::now();
    let report = analyze_governance_contract(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
    assert!(report.findings.is_empty(), "report: {report:#?}");
    assert!(report.instruction_count > 10_000);
    assert!(report.trace_steps > 10_000);
}
