//! Stage-3 research analyzer for on-chain options and structured-vault expiry settlement contracts.
//!
//! This file is intentionally self-contained: it implements a deterministic offline bytecode
//! analyzer, a miniature EVM assembler for fixture synthesis, and a self-contained Keccak-256
//! implementation used to derive and assert every relevant 4-byte function selector.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256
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

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &round_const in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                state[idx] = b[idx] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= round_const;
    }
}

fn absorb_block(state: &mut [u64; 25], block: &[u8; 136]) {
    for (i, lane) in state.iter_mut().take(17).enumerate() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&block[i * 8..i * 8 + 8]);
        *lane ^= u64::from_le_bytes(bytes);
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + RATE <= data.len() {
        let mut block = [0u8; RATE];
        block.copy_from_slice(&data[offset..offset + RATE]);
        absorb_block(&mut state, &block);
        keccak_f1600(&mut state);
        offset += RATE;
    }
    let remainder = &data[offset..];
    let mut block = [0u8; RATE];
    block[..remainder.len()].copy_from_slice(remainder);
    block[remainder.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    absorb_block(&mut state, &block);
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn selector_hex(selector: [u8; 4]) -> String {
    format!("0x{}", hex::encode(selector))
}

const SEL_EXERCISE: [u8; 4] = [0xb0, 0x7f, 0x0a, 0x41];
const SEL_SETTLE: [u8; 4] = [0x8d, 0xf8, 0x28, 0x00];
const SEL_SET_SETTLEMENT_PRICE: [u8; 4] = [0x4d, 0x95, 0x81, 0x79];
const SEL_WRITE_OPTION: [u8; 4] = [0x8d, 0x73, 0xa3, 0x50];
const SEL_CLAIM_PAYOUT: [u8; 4] = [0x8a, 0x69, 0x61, 0x4e];
const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];

const DET_EXPIRY: &str = "OptionExpiryOrExerciseWindowBypass";
const DET_DOUBLE: &str = "OptionDoubleExerciseOrUnmarkedSettlement";
const DET_ORACLE: &str = "OptionOracleSettlementPriceUnchecked";
const DET_COLLATERAL: &str = "OptionCollateralUnderbackedOrStrikeZero";

fn canonical_function_name(selector: [u8; 4]) -> Option<&'static str> {
    if selector == SEL_EXERCISE {
        Some("exercise")
    } else if selector == SEL_SETTLE {
        Some("settle")
    } else if selector == SEL_SET_SETTLEMENT_PRICE {
        Some("setSettlementPrice")
    } else if selector == SEL_WRITE_OPTION {
        Some("writeOption")
    } else if selector == SEL_CLAIM_PAYOUT {
        Some("claimPayout")
    } else if selector == SEL_LATEST_ROUND_DATA {
        Some("latestRoundData")
    } else if selector == SEL_TRANSFER {
        Some("transfer")
    } else if selector == SEL_TRANSFER_FROM {
        Some("transferFrom")
    } else if selector == SEL_BALANCE_OF {
        Some("balanceOf")
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Finding {
    detector: String,
    severity: String,
    function: String,
    selector: String,
    block_pc: usize,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Report {
    codehash: String,
    raw_bytes: usize,
    executable_bytes: usize,
    functions: Vec<String>,
    findings: Vec<Finding>,
}

impl Report {
    fn to_json(&self) -> String {
        serde_json::to_string(self).expect("report JSON serialization is infallible")
    }

    fn has_detector(&self, detector: &str) -> bool {
        self.findings.iter().any(|f| f.detector == detector)
    }

    fn detail_contains(&self, detector: &str, needle: &str) -> bool {
        self.findings
            .iter()
            .any(|f| f.detector == detector && f.detail.contains(needle))
    }
}

// ---------------------------------------------------------------------------
// Abstract values, predicates, and events
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CallId {
    block_pc: usize,
    insn_idx: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AVal {
    Unknown,
    Const(u64),
    Bytes(Vec<u8>),
    SelectorWord([u8; 4]),
    Timestamp,
    Caller,
    Origin,
    CallValue,
    AddressSelf,
    Calldata(u64),
    CalldataLoad(Box<AVal>),
    StorageRead {
        slot: Box<AVal>,
        transient: bool,
    },
    MappingSlot {
        base: u64,
        key: Box<AVal>,
    },
    OracleAnswer,
    OracleUpdatedAt,
    CallResult {
        id: CallId,
        selector: Option<[u8; 4]>,
        kind: CallKind,
    },
    BinOp {
        op: &'static str,
        lhs: Box<AVal>,
        rhs: Box<AVal>,
    },
    UnaryOp {
        op: &'static str,
        arg: Box<AVal>,
    },
    Mem(Box<AVal>),
}

impl AVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            AVal::Const(value) => Some(*value),
            _ => None,
        }
    }

    fn as_selector_word(&self) -> Option<[u8; 4]> {
        match self {
            AVal::SelectorWord(selector) => Some(*selector),
            AVal::Const(value) if *value <= u32::MAX as u64 => {
                let bytes = (*value as u32).to_be_bytes();
                Some(bytes)
            }
            _ => None,
        }
    }
}

fn const_val(value: u64) -> AVal {
    AVal::Const(value)
}

fn is_zero_const(val: &AVal) -> bool {
    matches!(val, AVal::Const(0))
}

fn value_is_nonzero(val: &AVal) -> bool {
    match val {
        AVal::Const(v) => *v != 0,
        AVal::Unknown | AVal::StorageRead { .. } | AVal::Mem(_) | AVal::CallResult { .. } => false,
        _ => true,
    }
}

fn val_contains(val: &AVal, needle: &dyn Fn(&AVal) -> bool) -> bool {
    if needle(val) {
        return true;
    }
    match val {
        AVal::CalldataLoad(inner) | AVal::StorageRead { slot: inner, .. } => {
            val_contains(inner, needle)
        }
        AVal::MappingSlot { key, .. } => val_contains(key, needle),
        AVal::BinOp { lhs, rhs, .. } => val_contains(lhs, needle) || val_contains(rhs, needle),
        AVal::UnaryOp { arg, .. } | AVal::Mem(arg) => val_contains(arg, needle),
        _ => false,
    }
}

fn contains_kind(val: &AVal, stock: &AVal) -> bool {
    match stock {
        AVal::Timestamp => val_contains(val, &|v| matches!(v, AVal::Timestamp)),
        AVal::Caller => val_contains(val, &|v| matches!(v, AVal::Caller)),
        AVal::Origin => val_contains(val, &|v| matches!(v, AVal::Origin)),
        AVal::CallValue => val_contains(val, &|v| matches!(v, AVal::CallValue)),
        AVal::OracleAnswer => val_contains(val, &|v| matches!(v, AVal::OracleAnswer)),
        AVal::OracleUpdatedAt => val_contains(val, &|v| matches!(v, AVal::OracleUpdatedAt)),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PredOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Slt,
    Sle,
    Sgt,
    Sge,
}

impl PredOp {
    fn negate(self) -> Self {
        match self {
            PredOp::Eq => PredOp::Ne,
            PredOp::Ne => PredOp::Eq,
            PredOp::Lt => PredOp::Ge,
            PredOp::Le => PredOp::Gt,
            PredOp::Gt => PredOp::Le,
            PredOp::Ge => PredOp::Lt,
            PredOp::Slt => PredOp::Sge,
            PredOp::Sle => PredOp::Sgt,
            PredOp::Sgt => PredOp::Sle,
            PredOp::Sge => PredOp::Slt,
        }
    }

    fn from_opcode_name(name: &str) -> Option<Self> {
        match name {
            "EQ" => Some(PredOp::Eq),
            "LT" => Some(PredOp::Lt),
            "GT" => Some(PredOp::Gt),
            "SLT" => Some(PredOp::Slt),
            "SGT" => Some(PredOp::Sgt),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Pred {
    op: PredOp,
    lhs: AVal,
    rhs: AVal,
}

impl Pred {
    fn negate(self) -> Self {
        Self {
            op: self.op.negate(),
            lhs: self.lhs,
            rhs: self.rhs,
        }
    }
}

fn eval_cond_all(expr: &AVal, truth: bool) -> Vec<Pred> {
    match expr {
        AVal::UnaryOp { op, arg } if *op == "ISZERO" => eval_cond_all(arg, !truth),
        AVal::BinOp { op, lhs, rhs } if *op == "AND" && truth => {
            let mut preds = eval_cond_all(lhs, true);
            preds.extend(eval_cond_all(rhs, true));
            preds
        }
        AVal::BinOp { op, lhs, rhs } => {
            if let Some(pred_op) = PredOp::from_opcode_name(op) {
                let base = Pred {
                    op: pred_op,
                    lhs: (**lhs).clone(),
                    rhs: (**rhs).clone(),
                };
                vec![if truth { base } else { base.negate() }]
            } else {
                let raw = expr.clone();
                vec![if truth {
                    Pred {
                        op: PredOp::Ne,
                        lhs: raw,
                        rhs: const_val(0),
                    }
                } else {
                    Pred {
                        op: PredOp::Eq,
                        lhs: raw,
                        rhs: const_val(0),
                    }
                }]
            }
        }
        _ => vec![if truth {
            Pred {
                op: PredOp::Ne,
                lhs: expr.clone(),
                rhs: const_val(0),
            }
        } else {
            Pred {
                op: PredOp::Eq,
                lhs: expr.clone(),
                rhs: const_val(0),
            }
        }],
    }
}

#[derive(Clone, Debug)]
struct StorageOpEvent {
    block_pc: usize,
    insn_idx: usize,
    persistent: bool,
    write: bool,
    slot: AVal,
    value: Option<AVal>,
}

#[derive(Clone, Debug)]
struct CallEvent {
    id: CallId,
    block_pc: usize,
    insn_idx: usize,
    kind: CallKind,
    selector: Option<[u8; 4]>,
    value: AVal,
}

#[derive(Clone, Debug)]
struct OpEvent {
    block_pc: usize,
    op: &'static str,
    result: AVal,
}

#[derive(Clone, Debug)]
struct GuardSite {
    block_pc: usize,
    true_succ: Option<usize>,
    false_succ: Option<usize>,
    true_preds: Vec<Pred>,
    false_preds: Vec<Pred>,
}

// ---------------------------------------------------------------------------
// Abstract state and block interpreter
// ---------------------------------------------------------------------------

const MAX_STACK_DEPTH: usize = 256;
const MAX_MEM_SLOTS: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AbstractState {
    stack: Vec<AVal>,
    mem: BTreeMap<u64, AVal>,
    returndata: BTreeMap<u64, AVal>,
}

fn push_stack(stack: &mut Vec<AVal>, value: AVal) {
    if stack.len() >= MAX_STACK_DEPTH {
        stack.remove(0);
    }
    stack.push(value);
}

fn pop_stack(stack: &mut Vec<AVal>) -> AVal {
    stack.pop().unwrap_or(AVal::Unknown)
}

fn join_val(old: &AVal, new: &AVal) -> AVal {
    if old == new {
        old.clone()
    } else {
        AVal::Unknown
    }
}

fn join_state(old: &AbstractState, new: &AbstractState) -> AbstractState {
    let max_len = old.stack.len().max(new.stack.len());
    let mut stack = vec![AVal::Unknown; max_len];
    for offset in 0..max_len {
        let old_val = if offset < old.stack.len() {
            &old.stack[old.stack.len() - 1 - offset]
        } else {
            &AVal::Unknown
        };
        let new_val = if offset < new.stack.len() {
            &new.stack[new.stack.len() - 1 - offset]
        } else {
            &AVal::Unknown
        };
        stack[max_len - 1 - offset] = join_val(old_val, new_val);
    }
    let mut mem = BTreeMap::new();
    for (key, old_val) in &old.mem {
        if let Some(new_val) = new.mem.get(key) {
            mem.insert(*key, join_val(old_val, new_val));
        }
    }
    let mut returndata = BTreeMap::new();
    for (key, old_val) in &old.returndata {
        if let Some(new_val) = new.returndata.get(key) {
            returndata.insert(*key, join_val(old_val, new_val));
        }
    }
    AbstractState {
        stack,
        mem,
        returndata,
    }
}

fn make_binop(op: &'static str, lhs: AVal, rhs: AVal) -> AVal {
    if op == "SHL"
        && let (Some(value), Some(shift)) = (lhs.as_u64(), rhs.as_u64())
    {
        if shift == 224 && value <= u32::MAX as u64 {
            return AVal::SelectorWord((value as u32).to_be_bytes());
        }
        if shift < 64 {
            return const_val(value.wrapping_shl(shift as u32));
        }
    }
    if let (AVal::Const(a), AVal::Const(b)) = (&lhs, &rhs) {
        let folded = match op {
            "ADD" => Some(a.wrapping_add(*b)),
            "MUL" => Some(a.wrapping_mul(*b)),
            "SUB" => Some(a.wrapping_sub(*b)),
            "DIV" if *b != 0 => Some(a / b),
            "MOD" if *b != 0 => Some(a % b),
            "AND" => Some(a & b),
            "OR" => Some(a | b),
            "XOR" => Some(a ^ b),
            "SHL" if *b < 64 => Some(a.wrapping_shl(*b as u32)),
            "SHR" if *b < 64 => Some(a.wrapping_shr(*b as u32)),
            "LT" => Some(u64::from(a < b)),
            "GT" => Some(u64::from(a > b)),
            "EQ" => Some(u64::from(a == b)),
            _ => None,
        };
        if let Some(value) = folded {
            return const_val(value);
        }
    }
    AVal::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn make_unary(op: &'static str, arg: AVal) -> AVal {
    if op == "ISZERO"
        && let AVal::Const(value) = arg
    {
        return const_val(u64::from(value == 0));
    }
    AVal::UnaryOp {
        op,
        arg: Box::new(arg),
    }
}

fn push_immediate_value(insn: &Instruction) -> AVal {
    if insn.opcode.byte == 0x5f {
        return const_val(0);
    }
    if insn.immediate.len() <= 8 {
        let mut value = 0u64;
        for &byte in &insn.immediate {
            value = (value << 8) | u64::from(byte);
        }
        const_val(value)
    } else {
        AVal::Bytes(insn.immediate.clone())
    }
}

#[derive(Default)]
struct BlockExec {
    state: AbstractState,
    guards: Vec<GuardSite>,
    storage: Vec<StorageOpEvent>,
    calls: Vec<CallEvent>,
    ops: Vec<OpEvent>,
}

fn interpret_block(
    insns: &[Instruction],
    blk: &BasicBlock,
    entry_state: &AbstractState,
    region: &BTreeSet<usize>,
    collect: bool,
) -> BlockExec {
    let mut stack = entry_state.stack.clone();
    let mut mem = entry_state.mem.clone();
    let mut returndata = entry_state.returndata.clone();
    let mut out = BlockExec::default();

    for (idx, insn) in insns
        .iter()
        .enumerate()
        .take(blk.insn_end)
        .skip(blk.insn_start)
    {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => push_stack(&mut stack, const_val(0)),
            0x60..=0x7f => push_stack(&mut stack, push_immediate_value(insn)),
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    AVal::Unknown
                };
                push_stack(&mut stack, val);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_stack(&mut stack);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12 | 0x13 | 0x14
            | 0x16 | 0x17 | 0x18 => {
                let a = pop_stack(&mut stack);
                let b = pop_stack(&mut stack);
                let name = match byte {
                    0x01 => "ADD",
                    0x02 => "MUL",
                    0x03 => "SUB",
                    0x04 => "DIV",
                    0x06 => "MOD",
                    0x0a => "EXP",
                    0x0b => "SIGNEXTEND",
                    0x10 => "LT",
                    0x11 => "GT",
                    0x12 => "SLT",
                    0x13 => "SGT",
                    0x14 => "EQ",
                    0x16 => "AND",
                    0x17 => "OR",
                    0x18 => "XOR",
                    _ => "UNKNOWN",
                };
                let result = make_binop(name, a, b);
                if collect && name == "SUB" {
                    out.ops.push(OpEvent {
                        block_pc: blk.start_pc,
                        op: "SUB",
                        result: result.clone(),
                    });
                }
                push_stack(&mut stack, result);
            }
            0x1b..=0x1d => {
                let shift = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                let name = match byte {
                    0x1b => "SHL",
                    0x1c => "SHR",
                    _ => "SAR",
                };
                let result = make_binop(name, value, shift);
                push_stack(&mut stack, result);
            }
            0x15 | 0x19 => {
                let arg = pop_stack(&mut stack);
                let name = if byte == 0x15 { "ISZERO" } else { "NOT" };
                push_stack(&mut stack, make_unary(name, arg));
            }
            0x20 => {
                let offset = pop_stack(&mut stack);
                let size = pop_stack(&mut stack);
                let mut mapped = None;
                if offset.as_u64() == Some(0) && size.as_u64() == Some(0x40) {
                    let left = mem.get(&0);
                    let right = mem.get(&0x20);
                    if let (Some(left_val), Some(right_val)) = (left, right) {
                        let left_const = left_val.as_u64();
                        let right_const = right_val.as_u64();
                        match (left_const, right_const) {
                            (Some(slot), None) => {
                                mapped = Some(AVal::MappingSlot {
                                    base: slot,
                                    key: Box::new(right_val.clone()),
                                });
                            }
                            (None, Some(slot)) => {
                                mapped = Some(AVal::MappingSlot {
                                    base: slot,
                                    key: Box::new(left_val.clone()),
                                });
                            }
                            (Some(slot), Some(_)) => {
                                mapped = Some(AVal::MappingSlot {
                                    base: slot,
                                    key: Box::new(right_val.clone()),
                                });
                            }
                            _ => {}
                        }
                    }
                }
                push_stack(&mut stack, mapped.unwrap_or(AVal::Unknown));
            }
            0x30 => push_stack(&mut stack, AVal::AddressSelf),
            0x32 => push_stack(&mut stack, AVal::Origin),
            0x33 => push_stack(&mut stack, AVal::Caller),
            0x34 => push_stack(&mut stack, AVal::CallValue),
            0x35 => {
                let offset = pop_stack(&mut stack);
                let result = if let Some(constant) = offset.as_u64() {
                    AVal::Calldata(constant)
                } else {
                    AVal::CalldataLoad(Box::new(offset))
                };
                push_stack(&mut stack, result);
            }
            0x36 => push_stack(&mut stack, AVal::Unknown),
            0x42 => push_stack(&mut stack, AVal::Timestamp),
            0x43 => push_stack(&mut stack, AVal::Unknown),
            0x46 => push_stack(&mut stack, AVal::Unknown),
            0x51 => {
                let offset = pop_stack(&mut stack);
                let value = offset
                    .as_u64()
                    .and_then(|slot| mem.get(&slot).cloned())
                    .unwrap_or_else(|| AVal::Mem(Box::new(offset)));
                push_stack(&mut stack, value);
            }
            0x52 => {
                let offset = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                if let Some(slot) = offset.as_u64() {
                    if mem.len() >= MAX_MEM_SLOTS && !mem.contains_key(&slot) {
                        mem.clear();
                    }
                    mem.insert(slot, value);
                }
            }
            0x53 => {
                let offset = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                if let Some(slot) = offset.as_u64() {
                    mem.insert(slot, value);
                }
            }
            0x54 | 0x5c => {
                let slot = pop_stack(&mut stack);
                let transient = byte == 0x5c;
                if collect {
                    out.storage.push(StorageOpEvent {
                        block_pc: blk.start_pc,
                        insn_idx: idx,
                        persistent: !transient,
                        write: false,
                        slot: slot.clone(),
                        value: None,
                    });
                }
                push_stack(
                    &mut stack,
                    AVal::StorageRead {
                        slot: Box::new(slot),
                        transient,
                    },
                );
            }
            0x55 | 0x5d => {
                let slot = pop_stack(&mut stack);
                let value = pop_stack(&mut stack);
                let transient = byte == 0x5d;
                if collect {
                    out.storage.push(StorageOpEvent {
                        block_pc: blk.start_pc,
                        insn_idx: idx,
                        persistent: !transient,
                        write: true,
                        slot,
                        value: Some(value),
                    });
                }
            }
            0x56 => {
                let _ = pop_stack(&mut stack);
            }
            0x57 => {
                let _dest = pop_stack(&mut stack);
                let cond = pop_stack(&mut stack);
                if collect {
                    let true_succ = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc)
                        .filter(|pc| region.contains(pc));
                    let false_succ = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc)
                        .filter(|pc| region.contains(pc));
                    out.guards.push(GuardSite {
                        block_pc: blk.start_pc,
                        true_succ,
                        false_succ,
                        true_preds: eval_cond_all(&cond, true),
                        false_preds: eval_cond_all(&cond, false),
                    });
                }
            }
            0x3d => {
                let size = returndata
                    .keys()
                    .next_back()
                    .map(|last| last.saturating_add(0x20))
                    .unwrap_or(u64::MAX);
                if size == u64::MAX {
                    push_stack(&mut stack, AVal::Unknown);
                } else {
                    push_stack(&mut stack, const_val(size));
                }
            }
            0x3e => {
                let dest = pop_stack(&mut stack);
                let data_offset = pop_stack(&mut stack);
                let size = pop_stack(&mut stack);
                if let (Some(dest_off), Some(data_off), Some(copy_size)) =
                    (dest.as_u64(), data_offset.as_u64(), size.as_u64())
                {
                    let copy_end = data_off.saturating_add(copy_size);
                    for (field_off, value) in &returndata {
                        let word_end = field_off.saturating_add(0x20);
                        if *field_off >= data_off && word_end <= copy_end {
                            let slot = dest_off.saturating_add(*field_off - data_off);
                            if mem.len() >= MAX_MEM_SLOTS && !mem.contains_key(&slot) {
                                mem.clear();
                            }
                            mem.insert(slot, value.clone());
                        }
                    }
                }
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                // Terminators; stack effects are not needed after this point.
            }
            0xf0 | 0xf5 => {
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    let _ = pop_stack(&mut stack);
                }
                returndata.clear();
                push_stack(&mut stack, AVal::Unknown);
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let kind = match byte {
                    0xf1 => CallKind::Call,
                    0xf2 => CallKind::CallCode,
                    0xf4 => CallKind::DelegateCall,
                    _ => CallKind::StaticCall,
                };
                let _gas = pop_stack(&mut stack);
                let _addr = pop_stack(&mut stack);
                let value = if matches!(kind, CallKind::Call | CallKind::CallCode) {
                    pop_stack(&mut stack)
                } else {
                    const_val(0)
                };
                let in_offset = pop_stack(&mut stack);
                let _in_size = pop_stack(&mut stack);
                let out_offset = pop_stack(&mut stack);
                let out_size = pop_stack(&mut stack);
                let selector = in_offset
                    .as_u64()
                    .and_then(|slot| mem.get(&slot))
                    .and_then(AVal::as_selector_word);
                let id = CallId {
                    block_pc: blk.start_pc,
                    insn_idx: idx,
                };
                if collect {
                    out.calls.push(CallEvent {
                        id,
                        block_pc: blk.start_pc,
                        insn_idx: idx,
                        kind,
                        selector,
                        value: value.clone(),
                    });
                }
                returndata.clear();
                if selector == Some(SEL_LATEST_ROUND_DATA) {
                    let fields = [
                        (0u64, const_val(0)),
                        (0x20, AVal::OracleAnswer),
                        (0x40, const_val(0)),
                        (0x60, AVal::OracleUpdatedAt),
                        (0x80, const_val(0)),
                    ];
                    for (field_off, field_val) in &fields {
                        returndata.insert(*field_off, field_val.clone());
                    }
                    if let Some(ret_off) = out_offset.as_u64() {
                        let out_size_val = out_size.as_u64();
                        for (field_off, field_val) in &fields {
                            let covered = match out_size_val {
                                Some(size) => field_off.saturating_add(0x20) <= size,
                                None => true,
                            };
                            if covered {
                                let slot = ret_off.saturating_add(*field_off);
                                if mem.len() >= MAX_MEM_SLOTS && !mem.contains_key(&slot) {
                                    mem.clear();
                                }
                                mem.insert(slot, field_val.clone());
                            }
                        }
                    }
                }
                push_stack(&mut stack, AVal::CallResult { id, selector, kind });
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = pop_stack(&mut stack);
                }
                for _ in 0..outputs {
                    push_stack(&mut stack, AVal::Unknown);
                }
            }
        }
        if stack.len() > MAX_STACK_DEPTH {
            let drain = stack.len() - MAX_STACK_DEPTH;
            stack.drain(0..drain);
        }
        if mem.len() > MAX_MEM_SLOTS {
            mem.clear();
        }
    }

    out.state = AbstractState {
        stack,
        mem,
        returndata,
    };
    out
}

// ---------------------------------------------------------------------------
// Function facts, reachability, and dominance
// ---------------------------------------------------------------------------

struct FunctionFacts {
    selector: [u8; 4],
    entry_pc: usize,
    region: BTreeSet<usize>,
    adj: BTreeMap<usize, BTreeSet<usize>>,
    terminals: BTreeSet<usize>,
    guards: Vec<GuardSite>,
    storage: Vec<StorageOpEvent>,
    calls: Vec<CallEvent>,
    ops: Vec<OpEvent>,
}

impl FunctionFacts {
    fn can_reach(&self, start: usize, target: usize) -> bool {
        if start == target {
            return self.region.contains(&start);
        }
        if !self.region.contains(&start) || !self.region.contains(&target) {
            return false;
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start);
        queue.push_back(start);
        while let Some(pc) = queue.pop_front() {
            if let Some(succs) = self.adj.get(&pc) {
                for succ in succs {
                    if *succ == target {
                        return true;
                    }
                    if visited.insert(*succ) {
                        queue.push_back(*succ);
                    }
                }
            }
        }
        false
    }

    fn reachable_without(&self, removed: usize) -> BTreeSet<usize> {
        let mut visited = BTreeSet::new();
        if removed == self.entry_pc || !self.region.contains(&self.entry_pc) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(self.entry_pc);
        queue.push_back(self.entry_pc);
        while let Some(pc) = queue.pop_front() {
            if let Some(succs) = self.adj.get(&pc) {
                for succ in succs {
                    if *succ != removed && self.region.contains(succ) && visited.insert(*succ) {
                        queue.push_back(*succ);
                    }
                }
            }
        }
        visited
    }

    fn dominates(&self, guard_block: usize, target_block: usize) -> bool {
        if guard_block == target_block {
            return false;
        }
        if !self.region.contains(&guard_block) || !self.region.contains(&target_block) {
            return false;
        }
        !self.reachable_without(guard_block).contains(&target_block)
    }

    fn dominating_preds(&self, target_block: usize) -> Vec<(usize, Pred)> {
        let mut out = Vec::new();
        for guard in &self.guards {
            if !self.dominates(guard.block_pc, target_block) {
                continue;
            }
            let via_true = guard
                .true_succ
                .map(|succ| self.can_reach(succ, target_block))
                .unwrap_or(false);
            let via_false = guard
                .false_succ
                .map(|succ| self.can_reach(succ, target_block))
                .unwrap_or(false);
            match (via_true, via_false) {
                (true, false) => {
                    for pred in &guard.true_preds {
                        out.push((guard.block_pc, pred.clone()));
                    }
                }
                (false, true) => {
                    for pred in &guard.false_preds {
                        out.push((guard.block_pc, pred.clone()));
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn all_targets_have(&self, targets: &BTreeSet<usize>, matcher: &dyn Fn(&Pred) -> bool) -> bool {
        if targets.is_empty() {
            return false;
        }
        for target in targets {
            let preds = self.dominating_preds(*target);
            if !preds.iter().any(|(_, pred)| matcher(pred)) {
                return false;
            }
        }
        true
    }

    fn has_action(&self) -> bool {
        self.storage.iter().any(|s| s.write) || !self.calls.is_empty()
    }

    fn critical_blocks(&self) -> BTreeSet<usize> {
        let mut targets = self.terminals.clone();
        for op in &self.storage {
            if op.write {
                targets.insert(op.block_pc);
            }
        }
        for call in &self.calls {
            targets.insert(call.block_pc);
        }
        targets
    }

    fn persistent_write_blocks(&self) -> BTreeSet<usize> {
        self.storage
            .iter()
            .filter(|op| op.write && op.persistent)
            .map(|op| op.block_pc)
            .collect()
    }
}

fn collect_region(
    entry: usize,
    other_entries: &BTreeSet<usize>,
    cfg: &ControlFlowGraph,
) -> (BTreeSet<usize>, BTreeMap<usize, BTreeSet<usize>>) {
    let mut region = BTreeSet::new();
    let mut adj: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    if !cfg.blocks.contains_key(&entry) {
        return (region, adj);
    }
    let mut queue = VecDeque::new();
    region.insert(entry);
    queue.push_back(entry);
    while let Some(pc) = queue.pop_front() {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let mut succs = BTreeSet::new();
        for edge in &blk.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            if other_entries.contains(&target) && target != entry {
                continue;
            }
            succs.insert(target);
            if region.len() < 4096 && region.insert(target) {
                queue.push_back(target);
            }
        }
        adj.insert(pc, succs);
    }
    for pc in region.clone() {
        adj.entry(pc).or_default();
    }
    (region, adj)
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector: [u8; 4],
    entry_pc: usize,
    other_entries: &BTreeSet<usize>,
) -> FunctionFacts {
    let (region, adj) = collect_region(entry_pc, other_entries, cfg);
    let mut entry_states: BTreeMap<usize, AbstractState> = BTreeMap::new();
    entry_states.insert(entry_pc, AbstractState::default());
    let mut queue = VecDeque::new();
    queue.push_back(entry_pc);
    let mut iterations = 0usize;

    while let Some(pc) = queue.pop_front() {
        iterations += 1;
        if iterations > 20_000 {
            break;
        }
        let Some(state) = entry_states.get(&pc).cloned() else {
            continue;
        };
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let exec = interpret_block(insns, blk, &state, &region, false);
        let next_state = exec.state;
        if let Some(adj_succs) = adj.get(&pc).cloned() {
            for succ in adj_succs {
                let changed = match entry_states.get(&succ) {
                    None => {
                        entry_states.insert(succ, next_state.clone());
                        true
                    }
                    Some(old) => {
                        let joined = join_state(old, &next_state);
                        if joined != *old {
                            entry_states.insert(succ, joined);
                            true
                        } else {
                            false
                        }
                    }
                };
                if changed {
                    queue.push_back(succ);
                }
            }
        }
    }

    let mut facts = FunctionFacts {
        selector,
        entry_pc,
        region: region.clone(),
        adj,
        terminals: BTreeSet::new(),
        guards: Vec::new(),
        storage: Vec::new(),
        calls: Vec::new(),
        ops: Vec::new(),
    };

    for pc in &region {
        let Some(blk) = cfg.blocks.get(pc) else {
            continue;
        };
        if blk.ends_with_return || blk.ends_with_stop {
            facts.terminals.insert(*pc);
        }
        let state = entry_states.get(pc).cloned().unwrap_or_default();
        let exec = interpret_block(insns, blk, &state, &region, true);
        facts.guards.extend(exec.guards);
        facts.storage.extend(exec.storage);
        facts.calls.extend(exec.calls);
        facts.ops.extend(exec.ops);
    }
    facts
}

// ---------------------------------------------------------------------------
// Predicate matchers and detectors
// ---------------------------------------------------------------------------

fn valid_timestamp_bound(b: &AVal) -> Option<&AVal> {
    if contains_kind(b, &AVal::Timestamp) || matches!(b, AVal::Unknown) {
        None
    } else {
        Some(b)
    }
}

fn is_timestamp_upper_bound(pred: &Pred) -> Option<&AVal> {
    match pred.op {
        PredOp::Le | PredOp::Lt => {
            if contains_kind(&pred.lhs, &AVal::Timestamp) && pred.lhs == AVal::Timestamp {
                valid_timestamp_bound(&pred.rhs)
            } else {
                None
            }
        }
        PredOp::Ge | PredOp::Gt => {
            if contains_kind(&pred.rhs, &AVal::Timestamp) && pred.rhs == AVal::Timestamp {
                valid_timestamp_bound(&pred.lhs)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_timestamp_lower_bound(pred: &Pred) -> Option<&AVal> {
    match pred.op {
        PredOp::Ge | PredOp::Gt => {
            if pred.lhs == AVal::Timestamp {
                valid_timestamp_bound(&pred.rhs)
            } else {
                None
            }
        }
        PredOp::Le | PredOp::Lt => {
            if pred.rhs == AVal::Timestamp {
                valid_timestamp_bound(&pred.lhs)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_calldata_positive_guard(pred: &Pred, offset: u64) -> bool {
    let target = AVal::Calldata(offset);
    let lhs_target = pred.lhs == target;
    let rhs_target = pred.rhs == target;
    let lhs_const = pred.lhs.as_u64();
    let rhs_const = pred.rhs.as_u64();
    match pred.op {
        PredOp::Ne => (lhs_target && rhs_const == Some(0)) || (rhs_target && lhs_const == Some(0)),
        PredOp::Gt => lhs_target && rhs_const.is_some(),
        PredOp::Ge => lhs_target && rhs_const.map(|v| v >= 1).unwrap_or(false),
        PredOp::Lt => lhs_const.is_some() && rhs_target,
        PredOp::Le => rhs_target && lhs_const.map(|v| v >= 1).unwrap_or(false),
        PredOp::Eq => {
            (lhs_target && rhs_const.map(|v| v >= 1).unwrap_or(false))
                || (rhs_target && lhs_const.map(|v| v >= 1).unwrap_or(false))
        }
        _ => false,
    }
}

fn is_callvalue_positive_guard(pred: &Pred) -> bool {
    let lhs_cv = matches!(pred.lhs, AVal::CallValue);
    let rhs_cv = matches!(pred.rhs, AVal::CallValue);
    let lhs_const = pred.lhs.as_u64();
    let rhs_const = pred.rhs.as_u64();
    match pred.op {
        PredOp::Ne => (lhs_cv && rhs_const == Some(0)) || (rhs_cv && lhs_const == Some(0)),
        PredOp::Gt => lhs_cv && rhs_const.is_some(),
        PredOp::Ge => lhs_cv && rhs_const.map(|v| v >= 1).unwrap_or(false),
        PredOp::Lt => lhs_const.is_some() && rhs_cv,
        PredOp::Le => lhs_const.map(|v| v >= 1).unwrap_or(false) && rhs_cv,
        PredOp::Eq => {
            (lhs_cv && rhs_const.map(|v| v >= 1).unwrap_or(false))
                || (rhs_cv && lhs_const.map(|v| v >= 1).unwrap_or(false))
        }
        _ => false,
    }
}

fn is_address_push_constant(val: &AVal) -> bool {
    matches!(val, AVal::Bytes(bytes) if (15..=20).contains(&bytes.len()))
}

fn is_persistent_storage_read(val: &AVal) -> bool {
    matches!(
        val,
        AVal::StorageRead {
            transient: false,
            ..
        }
    )
}

fn is_caller_mapping_read(val: &AVal) -> bool {
    let AVal::StorageRead {
        slot,
        transient: false,
    } = val
    else {
        return false;
    };
    let AVal::MappingSlot { key, .. } = slot.as_ref() else {
        return false;
    };
    contains_kind(key, &AVal::Caller) && !contains_kind(key, &AVal::Origin)
}

fn is_auth_pred(pred: &Pred) -> bool {
    if contains_kind(&pred.lhs, &AVal::Origin) || contains_kind(&pred.rhs, &AVal::Origin) {
        return false;
    }
    let caller_eq_auth = |a: &AVal, b: &AVal| {
        (a == &AVal::Caller && (is_address_push_constant(b) || is_persistent_storage_read(b)))
            || (b == &AVal::Caller
                && (is_address_push_constant(a) || is_persistent_storage_read(a)))
    };
    match pred.op {
        PredOp::Eq => {
            caller_eq_auth(&pred.lhs, &pred.rhs)
                || (is_caller_mapping_read(&pred.lhs) && pred.rhs.as_u64() == Some(1))
                || (is_caller_mapping_read(&pred.rhs) && pred.lhs.as_u64() == Some(1))
        }
        PredOp::Ne => {
            (is_caller_mapping_read(&pred.lhs) && pred.rhs.as_u64() == Some(0))
                || (is_caller_mapping_read(&pred.rhs) && pred.lhs.as_u64() == Some(0))
        }
        PredOp::Gt => is_caller_mapping_read(&pred.lhs) && pred.rhs.as_u64() == Some(0),
        PredOp::Ge => {
            is_caller_mapping_read(&pred.lhs) && pred.rhs.as_u64().map(|v| v >= 1).unwrap_or(false)
        }
        _ => false,
    }
}

fn extract_flag_storage_ref(val: &AVal) -> Option<(&AVal, bool)> {
    match val {
        AVal::StorageRead { slot, transient } => Some((slot.as_ref(), *transient)),
        AVal::BinOp { op, lhs, rhs }
            if matches!(*op, "AND" | "OR" | "XOR" | "SHR" | "SHL" | "SAR") =>
        {
            extract_flag_storage_ref(lhs).or_else(|| extract_flag_storage_ref(rhs))
        }
        _ => None,
    }
}

fn zero_check_slot(pred: &Pred) -> Option<&AVal> {
    if pred.op != PredOp::Eq {
        return None;
    }
    let expr = if is_zero_const(&pred.rhs) {
        &pred.lhs
    } else if is_zero_const(&pred.lhs) {
        &pred.rhs
    } else {
        return None;
    };
    let (slot, transient) = extract_flag_storage_ref(expr)?;
    if transient { None } else { Some(slot) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockRule {
    MustEqual(u64),
    MustNotEqual(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockCheck {
    slot: AVal,
    transient: bool,
    rule: LockRule,
}

fn collect_lock_checks(pred: &Pred, out: &mut Vec<LockCheck>) {
    let (expr, const_val) = match pred.op {
        PredOp::Eq => {
            if let Some(v) = pred.rhs.as_u64() {
                (&pred.lhs, v)
            } else if let Some(v) = pred.lhs.as_u64() {
                (&pred.rhs, v)
            } else {
                return;
            }
        }
        PredOp::Ne => {
            if let Some(v) = pred.rhs.as_u64() {
                (&pred.lhs, v)
            } else if let Some(v) = pred.lhs.as_u64() {
                (&pred.rhs, v)
            } else {
                return;
            }
        }
        _ => return,
    };
    let Some((slot, transient)) = extract_flag_storage_ref(expr) else {
        return;
    };
    let rule = if pred.op == PredOp::Eq {
        LockRule::MustEqual(const_val)
    } else {
        LockRule::MustNotEqual(const_val)
    };
    let candidate = LockCheck {
        slot: slot.clone(),
        transient,
        rule,
    };
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

fn is_call_success_pred(pred: &Pred, id: CallId) -> bool {
    let is_result = |v: &AVal| matches!(v, AVal::CallResult { id: other, .. } if *other == id);
    let lhs_result = is_result(&pred.lhs);
    let rhs_result = is_result(&pred.rhs);
    let lhs_const = pred.lhs.as_u64();
    let rhs_const = pred.rhs.as_u64();
    match pred.op {
        PredOp::Ne => (lhs_result && rhs_const == Some(0)) || (rhs_result && lhs_const == Some(0)),
        PredOp::Eq => (lhs_result && rhs_const == Some(1)) || (rhs_result && lhs_const == Some(1)),
        PredOp::Gt => lhs_result && rhs_const == Some(0),
        PredOp::Ge => lhs_result && rhs_const.map(|v| v >= 1).unwrap_or(false),
        PredOp::Lt => rhs_result && lhs_const == Some(0),
        _ => false,
    }
}

fn is_oracle_answer_positive(pred: &Pred) -> bool {
    let lhs_answer = matches!(pred.lhs, AVal::OracleAnswer);
    let rhs_answer = matches!(pred.rhs, AVal::OracleAnswer);
    let lhs_const = pred.lhs.as_u64();
    let rhs_const = pred.rhs.as_u64();
    let small_positive = |v: u64| (1..(1u64 << 63)).contains(&v);
    let nonnegative_signed = |v: u64| v < (1u64 << 63);
    match pred.op {
        PredOp::Sgt => lhs_answer && rhs_const.map(nonnegative_signed).unwrap_or(false),
        PredOp::Sge => lhs_answer && rhs_const.map(small_positive).unwrap_or(false),
        PredOp::Slt => rhs_answer && lhs_const == Some(0),
        PredOp::Sle => rhs_answer && lhs_const.map(small_positive).unwrap_or(false),
        _ => false,
    }
}

fn is_add_with_updated(val: &AVal) -> bool {
    matches!(val, AVal::BinOp { op: "ADD", lhs, rhs }
        if (contains_kind(lhs, &AVal::OracleUpdatedAt) || contains_kind(rhs, &AVal::OracleUpdatedAt)))
}

fn is_age_expr(val: &AVal) -> bool {
    match val {
        AVal::BinOp {
            op: "SUB",
            lhs,
            rhs,
        } => contains_kind(lhs, &AVal::Timestamp) && contains_kind(rhs, &AVal::OracleUpdatedAt),
        _ => false,
    }
}

fn is_oracle_freshness(pred: &Pred) -> bool {
    let lhs_age = is_age_expr(&pred.lhs);
    let rhs_age = is_age_expr(&pred.rhs);
    let lhs_ts = pred.lhs == AVal::Timestamp;
    let rhs_ts = pred.rhs == AVal::Timestamp;
    let lhs_add_updated = is_add_with_updated(&pred.lhs);
    let rhs_add_updated = is_add_with_updated(&pred.rhs);
    let lhs_updated = matches!(pred.lhs, AVal::OracleUpdatedAt);
    let rhs_updated = matches!(pred.rhs, AVal::OracleUpdatedAt);
    match pred.op {
        PredOp::Le | PredOp::Lt => {
            (lhs_age && !contains_kind(&pred.rhs, &AVal::OracleUpdatedAt))
                || (lhs_ts && rhs_add_updated)
                || (rhs_updated && contains_kind(&pred.lhs, &AVal::Timestamp))
        }
        PredOp::Ge | PredOp::Gt => {
            (rhs_age && !contains_kind(&pred.lhs, &AVal::OracleUpdatedAt))
                || (lhs_add_updated && rhs_ts)
                || (lhs_updated && contains_kind(&pred.rhs, &AVal::Timestamp))
        }
        _ => false,
    }
}

fn pred_establishes_order(pred: &Pred, lhs: &AVal, rhs: &AVal) -> bool {
    let lhs_matches = &pred.lhs == lhs && &pred.rhs == rhs;
    let reversed_matches = &pred.lhs == rhs && &pred.rhs == lhs;
    match pred.op {
        PredOp::Gt | PredOp::Ge => lhs_matches,
        PredOp::Lt | PredOp::Le => reversed_matches,
        _ => false,
    }
}

fn is_payout_call(call: &CallEvent) -> bool {
    if call.selector == Some(SEL_TRANSFER) {
        return matches!(call.kind, CallKind::Call | CallKind::CallCode);
    }
    matches!(call.kind, CallKind::Call | CallKind::CallCode)
        && !matches!(call.value, AVal::Const(0))
}

fn storage_before_call(st: &StorageOpEvent, call: &CallEvent, facts: &FunctionFacts) -> bool {
    if st.block_pc == call.block_pc {
        st.insn_idx < call.insn_idx
    } else {
        facts.dominates(st.block_pc, call.block_pc)
    }
}

fn storage_after_call(st: &StorageOpEvent, call: &CallEvent, facts: &FunctionFacts) -> bool {
    if st.block_pc == call.block_pc {
        st.insn_idx > call.insn_idx
    } else {
        facts.dominates(call.block_pc, st.block_pc)
    }
}

fn call_before_write(call: &CallEvent, write: &StorageOpEvent, facts: &FunctionFacts) -> bool {
    if call.block_pc == write.block_pc {
        call.insn_idx < write.insn_idx
    } else {
        facts.dominates(call.block_pc, write.block_pc)
    }
}

fn lock_is_valid(facts: &FunctionFacts, call: &CallEvent, check: &LockCheck) -> bool {
    let writes: Vec<&StorageOpEvent> = facts
        .storage
        .iter()
        .filter(|op| {
            op.write
                && ((check.transient && !op.persistent) || (!check.transient && op.persistent))
                && op.slot == check.slot
        })
        .collect();
    let mut pre_values: Vec<u64> = Vec::new();
    let mut post_values: Vec<u64> = Vec::new();
    for op in writes {
        let Some(value) = op.value.as_ref().and_then(AVal::as_u64) else {
            continue;
        };
        if storage_before_call(op, call, facts) {
            pre_values.push(value);
        }
        if storage_after_call(op, call, facts) {
            post_values.push(value);
        }
    }
    match check.rule {
        LockRule::MustEqual(unlocked) => {
            pre_values.iter().any(|v| *v != unlocked) && post_values.contains(&unlocked)
        }
        LockRule::MustNotEqual(entered) => {
            pre_values.contains(&entered) && post_values.iter().any(|v| *v != entered)
        }
    }
}

fn analyze_double_exercise(facts: &FunctionFacts, name: &str, findings: &mut Vec<Finding>) {
    let payout_calls: Vec<&CallEvent> = facts.calls.iter().filter(|c| is_payout_call(c)).collect();
    if payout_calls.is_empty() {
        return;
    }
    for call in payout_calls {
        let dominating = facts.dominating_preds(call.block_pc);
        let mut checked_slots: Vec<AVal> = Vec::new();
        let mut lock_checks: Vec<LockCheck> = Vec::new();
        for (_, pred) in &dominating {
            if let Some(slot) = zero_check_slot(pred)
                && !checked_slots.contains(slot)
            {
                checked_slots.push(slot.clone());
            }
            collect_lock_checks(pred, &mut lock_checks);
        }
        if checked_slots.is_empty() {
            findings.push(Finding {
                detector: DET_DOUBLE.to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "missing persistent exercised/settled SLOAD check-and-mark".to_string(),
            });
            continue;
        }
        let mut state_mark_found = false;
        let mut pre_call_state_mark = false;
        let reentrancy_lock_ok = lock_checks
            .iter()
            .any(|check| lock_is_valid(facts, call, check));
        for slot in &checked_slots {
            let writes: Vec<&StorageOpEvent> = facts
                .storage
                .iter()
                .filter(|op| op.write && op.persistent && &op.slot == slot)
                .collect();
            let nonzero_writes: Vec<&StorageOpEvent> = writes
                .iter()
                .copied()
                .filter(|op| op.value.as_ref().map(value_is_nonzero).unwrap_or(false))
                .collect();
            if nonzero_writes.is_empty() {
                continue;
            }
            let is_valid_eq_lock = lock_checks.iter().any(|check| {
                !check.transient
                    && &check.slot == slot
                    && matches!(check.rule, LockRule::MustEqual(_))
                    && lock_is_valid(facts, call, check)
            });
            if is_valid_eq_lock {
                continue;
            }
            state_mark_found = true;
            if nonzero_writes
                .iter()
                .any(|op| storage_before_call(op, call, facts))
            {
                pre_call_state_mark = true;
            }
        }
        if !state_mark_found {
            findings.push(Finding {
                detector: DET_DOUBLE.to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "missing persistent exercised/settled SSTORE mark (transient TSTORE does not count)".to_string(),
            });
        } else if !pre_call_state_mark && !reentrancy_lock_ok {
            findings.push(Finding {
                detector: DET_DOUBLE.to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "state mark occurs after external payout CALL without reentrancy lock (CEI violation)".to_string(),
            });
        }
    }
}

fn analyze_oracle_reads(facts: &FunctionFacts, name: &str, findings: &mut Vec<Finding>) {
    let oracle_calls: Vec<&CallEvent> = facts
        .calls
        .iter()
        .filter(|c| c.selector == Some(SEL_LATEST_ROUND_DATA))
        .collect();
    for call in oracle_calls {
        let mut targets = BTreeSet::new();
        for op in &facts.storage {
            let after_call = if op.block_pc == call.block_pc {
                op.insn_idx > call.insn_idx
            } else {
                facts.can_reach(call.block_pc, op.block_pc)
            };
            if op.write && after_call {
                targets.insert(op.block_pc);
            }
        }
        for other in &facts.calls {
            let after_call = if other.block_pc == call.block_pc {
                other.insn_idx > call.insn_idx
            } else {
                facts.can_reach(call.block_pc, other.block_pc)
            };
            if other.id != call.id && after_call {
                targets.insert(other.block_pc);
            }
        }
        for terminal in &facts.terminals {
            if *terminal == call.block_pc || facts.can_reach(call.block_pc, *terminal) {
                targets.insert(*terminal);
            }
        }
        if !facts.all_targets_have(&targets, &|pred| is_call_success_pred(pred, call.id)) {
            findings.push(Finding {
                detector: DET_ORACLE.to_string(),
                severity: "High".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "latestRoundData call-success check missing or non-dominating".to_string(),
            });
        }
        if !facts.all_targets_have(&targets, &is_oracle_answer_positive) {
            findings.push(Finding {
                detector: DET_ORACLE.to_string(),
                severity: "High".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "latestRoundData signed answer > 0 check missing or non-dominating"
                    .to_string(),
            });
        }
        if !facts.all_targets_have(&targets, &is_oracle_freshness) {
            findings.push(Finding {
                detector: DET_ORACLE.to_string(),
                severity: "High".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: call.block_pc,
                detail: "latestRoundData updatedAt staleness check missing or non-dominating"
                    .to_string(),
            });
        }
    }
}

fn analyze_function_findings(facts: &FunctionFacts, findings: &mut Vec<Finding>) {
    let name = canonical_function_name(facts.selector).unwrap_or("unknown");
    let stateful = facts.has_action();

    if facts.selector == SEL_EXERCISE && stateful {
        let targets = facts.critical_blocks();
        if !facts.all_targets_have(&targets, &|pred| is_timestamp_upper_bound(pred).is_some()) {
            findings.push(Finding {
                detector: DET_EXPIRY.to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: facts.entry_pc,
                detail: "exercise missing dominating TIMESTAMP <= expiry window guard".to_string(),
            });
        }
    }
    if facts.selector == SEL_SETTLE && stateful {
        let targets = facts.critical_blocks();
        if !facts.all_targets_have(&targets, &|pred| is_timestamp_lower_bound(pred).is_some()) {
            findings.push(Finding {
                detector: DET_EXPIRY.to_string(),
                severity: "Critical".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: facts.entry_pc,
                detail: "settle missing dominating TIMESTAMP >= expiry maturity guard".to_string(),
            });
        }
    }

    if facts.selector == SEL_EXERCISE
        || facts.selector == SEL_CLAIM_PAYOUT
        || facts.selector == SEL_SETTLE
    {
        analyze_double_exercise(facts, name, findings);
    }

    if facts.selector == SEL_SET_SETTLEMENT_PRICE {
        let write_blocks = facts.persistent_write_blocks();
        if !write_blocks.is_empty() && !facts.all_targets_have(&write_blocks, &is_auth_pred) {
            findings.push(Finding {
                detector: DET_ORACLE.to_string(),
                severity: "High".to_string(),
                function: name.to_string(),
                selector: selector_hex(facts.selector),
                block_pc: facts.entry_pc,
                detail: "setSettlementPrice persistent SSTORE lacks dominating oracle/admin authorization".to_string(),
            });
        }
    }

    if facts.selector == SEL_WRITE_OPTION {
        let write_blocks = facts.persistent_write_blocks();
        if !write_blocks.is_empty() {
            let has_amount_guard =
                facts.all_targets_have(&write_blocks, &|pred| is_calldata_positive_guard(pred, 4));
            let has_strike_guard =
                facts.all_targets_have(&write_blocks, &|pred| is_calldata_positive_guard(pred, 36));
            if !has_amount_guard || !has_strike_guard {
                findings.push(Finding {
                    detector: DET_COLLATERAL.to_string(),
                    severity: "High".to_string(),
                    function: name.to_string(),
                    selector: selector_hex(facts.selector),
                    block_pc: facts.entry_pc,
                    detail: "writeOption minting position lacks dominating amount > 0 / strike > 0 guard".to_string(),
                });
            }
            let mut collateral_ok = false;
            for call in &facts.calls {
                if call.selector != Some(SEL_TRANSFER_FROM)
                    || !matches!(call.kind, CallKind::Call | CallKind::CallCode)
                {
                    continue;
                }
                let call_before_mint = write_blocks.iter().all(|block| {
                    let Some(write) = facts
                        .storage
                        .iter()
                        .find(|op| op.write && op.block_pc == *block)
                    else {
                        return false;
                    };
                    call_before_write(call, write, facts)
                });
                let success_dominates = facts
                    .all_targets_have(&write_blocks, &|pred| is_call_success_pred(pred, call.id));
                if call_before_mint && success_dominates {
                    collateral_ok = true;
                }
            }
            if !collateral_ok && facts.all_targets_have(&write_blocks, &is_callvalue_positive_guard)
            {
                collateral_ok = true;
            }
            if !collateral_ok {
                findings.push(Finding {
                    detector: DET_COLLATERAL.to_string(),
                    severity: "High".to_string(),
                    function: name.to_string(),
                    selector: selector_hex(facts.selector),
                    block_pc: facts.entry_pc,
                    detail: "writeOption minting position lacks checked transferFrom / CALLVALUE collateral lock".to_string(),
                });
            }
        }
    }

    if (facts.selector == SEL_EXERCISE || facts.selector == SEL_CLAIM_PAYOUT) && stateful {
        for op in &facts.ops {
            if op.op != "SUB" {
                continue;
            }
            let AVal::BinOp { lhs, rhs, .. } = &op.result else {
                continue;
            };
            if contains_kind(lhs, &AVal::Timestamp)
                || contains_kind(rhs, &AVal::Timestamp)
                || matches!(**lhs, AVal::Unknown)
                || matches!(**rhs, AVal::Unknown)
            {
                continue;
            }
            let preds = facts.dominating_preds(op.block_pc);
            let guarded = preds
                .iter()
                .any(|(_, pred)| pred_establishes_order(pred, lhs, rhs));
            if !guarded {
                findings.push(Finding {
                    detector: DET_COLLATERAL.to_string(),
                    severity: "High".to_string(),
                    function: name.to_string(),
                    selector: selector_hex(facts.selector),
                    block_pc: op.block_pc,
                    detail: "exercise payout SUB(spot, strike) lacks dominating ITM GT guard"
                        .to_string(),
                });
            }
        }
    }

    analyze_oracle_reads(facts, name, findings);
}

// ---------------------------------------------------------------------------
// Dispatcher extraction, metadata stripping, top-level analysis
// ---------------------------------------------------------------------------

fn strip_metadata(raw: &[u8]) -> &[u8] {
    if raw.len() < 4 {
        return raw;
    }
    let meta_len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    if meta_len == 0 || meta_len + 2 > raw.len() {
        return raw;
    }
    let start = raw.len() - meta_len - 2;
    let payload = &raw[start..raw.len() - 2];
    if looks_like_cbor_metadata(payload) {
        &raw[..start]
    } else {
        raw
    }
}

fn looks_like_cbor_metadata(payload: &[u8]) -> bool {
    if payload.is_empty() || !(0xa0..=0xbf).contains(&payload[0]) {
        return false;
    }
    payload.windows(4).any(|w| w == b"ipfs" || w == b"solc")
        || payload
            .windows(5)
            .any(|w| w == b"bzzr0" || w == b"bzzr1" || w == b"vyper")
}

fn find_selector_push(insns: &[Instruction]) -> Option<[u8; 4]> {
    for insn in insns.iter().rev().take(8) {
        if (0x5f..=0x63).contains(&insn.opcode.byte)
            && let Some(selector) = insn.imm_as_selector4()
        {
            return Some(selector);
        }
    }
    None
}

fn classify_dispatch_block(
    slice: &[Instruction],
    blk: &BasicBlock,
) -> Option<([u8; 4], usize, Option<usize>)> {
    let n = slice.len();
    if n < 4 || slice[n - 1].opcode.byte != 0x57 {
        return None;
    }
    if !slice[n - 2].opcode.is_push() {
        return None;
    }
    let true_succ = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    let false_succ = blk
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);
    let mut cmp_idx = n - 3;
    let mut inverted = false;
    while cmp_idx > 0 && slice[cmp_idx].opcode.byte == 0x15 {
        inverted = !inverted;
        cmp_idx -= 1;
    }
    let cmp_byte = slice[cmp_idx].opcode.byte;
    if !matches!(cmp_byte, 0x14 | 0x18 | 0x03) {
        return None;
    }
    let selector = find_selector_push(&slice[..cmp_idx])?;
    let (body, next) = if inverted {
        (false_succ?, true_succ)
    } else {
        (true_succ?, false_succ)
    };
    Some((selector, body, next))
}

fn extract_dispatched_functions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<[u8; 4], usize> {
    let mut functions = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut current = if cfg.blocks.contains_key(&0) {
        Some(0usize)
    } else {
        None
    };
    let mut steps = 0usize;
    while let Some(block_pc) = current {
        steps += 1;
        if steps > 1024 || !visited.insert(block_pc) {
            break;
        }
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            break;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        if let Some((selector, body_pc, next_pc)) = classify_dispatch_block(slice, blk) {
            if cfg.blocks.contains_key(&body_pc) {
                functions.entry(selector).or_insert(body_pc);
            }
            current = next_pc;
            continue;
        }
        if let Some(edge) = blk
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::Fallthrough)
        {
            current = Some(edge.target_pc);
            continue;
        }
        break;
    }
    functions
}

fn analyze_contract(raw: &[u8]) -> Report {
    let executable = strip_metadata(raw);
    let insns = disassemble(executable);
    let cfg = ControlFlowGraph::build(&insns);
    let functions = extract_dispatched_functions(&insns, &cfg);
    let all_entries: BTreeSet<usize> = functions.values().copied().collect();

    let mut function_names = Vec::new();
    for selector in functions.keys() {
        function_names.push(selector_hex(*selector));
    }

    let mut findings = Vec::new();
    for (selector, entry_pc) in &functions {
        if canonical_function_name(*selector).is_none() {
            continue;
        }
        let facts = analyze_function(&insns, &cfg, *selector, *entry_pc, &all_entries);
        analyze_function_findings(&facts, &mut findings);
    }
    findings.sort_by(|a, b| {
        (
            a.detector.as_str(),
            a.function.as_str(),
            a.block_pc,
            a.detail.as_str(),
        )
            .cmp(&(
                b.detector.as_str(),
                b.function.as_str(),
                b.block_pc,
                b.detail.as_str(),
            ))
    });
    findings.dedup();
    function_names.sort();
    function_names.dedup();

    Report {
        codehash: format!("0x{}", hex::encode(keccak256(raw))),
        raw_bytes: raw.len(),
        executable_bytes: executable.len(),
        functions: function_names,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Miniature EVM assembler for deterministic fixture construction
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

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.code.push(value);
    }

    fn push2(&mut self, value: u16) {
        self.op(0x61);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&value);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let len = bytes.len();
        assert!(
            (1..=32).contains(&len),
            "PUSH immediate length must be 1..=32"
        );
        self.op(0x5f + len as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push20(&mut self, byte: u8) {
        self.push_bytes(&[byte; 20]);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }

    fn emit_dispatch(&mut self, entries: &[([u8; 4], &str)]) {
        self.push1(0);
        self.op(0x35); // CALLDATALOAD(0)
        self.push1(0xe0);
        self.op(0x1c); // SHR -> selector on stack
        for (selector, label) in entries {
            self.op(0x80); // DUP1
            self.push4(*selector);
            self.op(0x14); // EQ
            self.push_label(label);
            self.op(0x57); // JUMPI
        }
        // fallback revert
        self.push1(0);
        self.push1(0);
        self.op(0xfd);
    }

    fn emit_revert_block(&mut self, label: &str) {
        self.label(label);
        self.push1(0);
        self.push1(0);
        self.op(0xfd);
    }

    fn require_top(&mut self, revert_label: &str) {
        self.op(0x15); // ISZERO
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_stop(&mut self) {
        self.op(0x00);
    }

    fn emit_selector_word(&mut self, selector: [u8; 4], mem_offset: u8) {
        self.push4(selector);
        self.push1(0xe0);
        self.op(0x1b); // SHL
        self.push1(mem_offset);
        self.op(0x52); // MSTORE(offset, value)
    }

    fn emit_mapping_slot(&mut self, base_slot: u8, key: MappingKey, vyper_order: bool) {
        if !vyper_order {
            // Solidity: keccak256(key . slot)
            self.emit_mapping_key(key);
            self.push1(0);
            self.op(0x52);
            self.push1(base_slot);
            self.push1(0x20);
            self.op(0x52);
        } else {
            // Vyper: keccak256(slot . key)
            self.push1(base_slot);
            self.push1(0);
            self.op(0x52);
            self.emit_mapping_key(key);
            self.push1(0x20);
            self.op(0x52);
        }
        self.push1(0x40);
        self.push1(0);
        self.op(0x20); // KECCAK256(0, 0x40)
    }

    fn emit_mapping_key(&mut self, key: MappingKey) {
        match key {
            MappingKey::Caller => self.op(0x33),
            MappingKey::CalldataArg(offset) => {
                self.push1(offset);
                self.op(0x35);
            }
        }
    }

    fn emit_call(
        &mut self,
        kind: CallKind,
        selector: Option<[u8; 4]>,
        value: u8,
        out_offset: u8,
        out_size: u8,
        selector_size: u8,
    ) {
        const SELECTOR_MEM_OFFSET: u8 = 0x80;
        if let Some(selector) = selector {
            self.emit_selector_word(selector, SELECTOR_MEM_OFFSET);
        }
        match kind {
            CallKind::Call | CallKind::CallCode => {
                let opcode = if kind == CallKind::Call { 0xf1 } else { 0xf2 };
                self.push1(out_size);
                self.push1(out_offset);
                self.push1(selector_size);
                self.push1(SELECTOR_MEM_OFFSET);
                self.push1(value);
                self.push20(0x55);
                self.push2(0xffff);
                self.op(opcode);
            }
            CallKind::StaticCall | CallKind::DelegateCall => {
                let opcode = if kind == CallKind::StaticCall {
                    0xfa
                } else {
                    0xf4
                };
                self.push1(out_size);
                self.push1(out_offset);
                self.push1(selector_size);
                self.push1(SELECTOR_MEM_OFFSET);
                self.push20(0x55);
                self.push2(0xffff);
                self.op(opcode);
            }
        }
    }

    fn emit_eth_call(&mut self, value: u8) {
        self.push1(0);
        self.push1(0);
        self.push1(0);
        self.push1(0);
        self.push1(value);
        self.push20(0x55);
        self.push2(0xffff);
        self.op(0xf1);
    }

    fn emit_transfer(&mut self, checked: bool, revert_label: &str) {
        self.emit_call(CallKind::Call, Some(SEL_TRANSFER), 0, 0, 0, 0x44);
        if checked {
            self.require_top(revert_label);
        } else {
            self.op(0x50); // POP
        }
    }

    fn emit_transfer_from(&mut self, checked: bool, revert_label: &str) {
        self.emit_call(CallKind::Call, Some(SEL_TRANSFER_FROM), 0, 0, 0, 0x64);
        if checked {
            self.require_top(revert_label);
        } else {
            self.op(0x50);
        }
    }

    fn emit_latest_round_data_call(&mut self, out_size: u8) {
        self.emit_call(
            CallKind::StaticCall,
            Some(SEL_LATEST_ROUND_DATA),
            0,
            0x00,
            out_size,
            0x04,
        );
    }

    fn emit_sgt_answer_positive(&mut self, revert_label: &str) {
        self.push1(0);
        self.push1(0x20);
        self.op(0x51);
        self.op(0x13);
        self.require_top(revert_label);
    }

    fn emit_oracle_freshness_check(&mut self, revert_label: &str) {
        self.push2(3600);
        self.push1(0x60);
        self.op(0x51);
        self.op(0x42);
        self.op(0x03);
        self.op(0x10);
        self.require_top(revert_label);
    }

    fn emit_latest_round_data(
        &mut self,
        check_success: bool,
        check_positive: bool,
        check_freshness: bool,
        inverted_freshness: bool,
        unsigned_positive: bool,
        revert_label: &str,
    ) {
        self.emit_call(
            CallKind::StaticCall,
            Some(SEL_LATEST_ROUND_DATA),
            0,
            0x00,
            0xa0,
            0x04,
        );
        if check_success {
            self.require_top(revert_label);
        } else {
            self.op(0x50);
        }
        if check_positive {
            if unsigned_positive {
                self.push1(0);
                self.push1(0x20);
                self.op(0x51);
                self.op(0x11); // GT
                self.require_top(revert_label);
            } else {
                self.push1(0);
                self.push1(0x20);
                self.op(0x51);
                self.op(0x13); // SGT(answer, 0)
                self.require_top(revert_label);
            }
        }
        if check_freshness {
            self.push2(3600);
            self.push1(0x60);
            self.op(0x51); // MLOAD updatedAt
            self.op(0x42); // TIMESTAMP
            self.op(0x03); // SUB -> age = timestamp - updatedAt
            if inverted_freshness {
                self.op(0x11); // GT -> age > maxDelay (stale allowed)
            } else {
                self.op(0x10); // LT -> age < maxDelay
            }
            self.require_top(revert_label);
        }
    }

    fn emit_exercised_check_and_mark(
        &mut self,
        base_slot: u8,
        key: MappingKey,
        vyper_order: bool,
        transient: bool,
        revert_label: &str,
    ) {
        let load = if transient { 0x5c } else { 0x54 };
        let store = if transient { 0x5d } else { 0x55 };
        self.emit_mapping_slot(base_slot, key, vyper_order);
        self.op(load);
        self.push1(0);
        self.op(0x14); // EQ(value, 0)
        self.require_top(revert_label);
        self.push1(1);
        self.emit_mapping_slot(base_slot, key, vyper_order);
        self.op(store);
    }

    fn emit_simple_zero_check_and_slot_mark(&mut self, slot: u8, mark: u8, revert_label: &str) {
        self.push1(slot);
        self.op(0x54);
        self.push1(0);
        self.op(0x14);
        self.require_top(revert_label);
        self.push1(mark);
        self.push1(slot);
        self.op(0x55);
    }

    fn emit_expiry_upper_slot(&mut self, expiry_slot: u8, revert_label: &str) {
        self.push1(expiry_slot);
        self.op(0x54);
        self.op(0x42); // TIMESTAMP
        self.op(0x11); // GT(timestamp, expiry) -> revert
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_expiry_lower_slot(&mut self, expiry_slot: u8, revert_label: &str) {
        self.push1(expiry_slot);
        self.op(0x54);
        self.op(0x42);
        self.op(0x10); // LT(timestamp, expiry) -> revert
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_expiry_upper_window_slot(&mut self, expiry_slot: u8, window: u8, revert_label: &str) {
        self.push1(expiry_slot);
        self.op(0x54);
        self.push1(window);
        self.op(0x01); // ADD expiry + window
        self.op(0x42); // TIMESTAMP
        self.op(0x11); // GT(timestamp, expiry + window) -> revert
        self.push_label(revert_label);
        self.op(0x57);
    }

    fn emit_require_callvalue_positive(&mut self, revert_label: &str) {
        self.push1(0);
        self.op(0x34); // CALLVALUE
        self.op(0x11); // GT(callvalue, 0)
        self.require_top(revert_label);
    }

    fn emit_require_calldata_positive(&mut self, offset: u8, revert_label: &str) {
        self.push1(0);
        self.push1(offset);
        self.op(0x35);
        self.op(0x11); // GT(calldata[offset], 0)
        self.require_top(revert_label);
    }

    fn emit_sstore_const(&mut self, slot: u8, value: u8) {
        self.push1(value);
        self.push1(slot);
        self.op(0x55);
    }

    fn emit_sstore_calldata(&mut self, slot: u8, arg_offset: u8) {
        self.push1(arg_offset);
        self.op(0x35);
        self.push1(slot);
        self.op(0x55);
    }

    fn emit_sstore_mload(&mut self, slot: u8, mem_offset: u8) {
        self.push1(mem_offset);
        self.op(0x51);
        self.push1(slot);
        self.op(0x55);
    }
}

#[derive(Clone, Copy)]
enum MappingKey {
    Caller,
    CalldataArg(u8),
}

// ---------------------------------------------------------------------------
// Shared clean fixtures
// ---------------------------------------------------------------------------

fn clean_american_exercise() -> Vec<u8> {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "exercise_revert");
    a.emit_exercised_check_and_mark(
        3,
        MappingKey::CalldataArg(4),
        false,
        false,
        "exercise_revert",
    );
    a.emit_transfer(true, "exercise_revert");
    a.emit_stop();
    a.emit_revert_block("exercise_revert");
    a.finish()
}

fn clean_european_exercise() -> Vec<u8> {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_lower_slot(1, "exercise_revert");
    a.emit_expiry_upper_window_slot(1, 2, "exercise_revert");
    a.emit_exercised_check_and_mark(
        3,
        MappingKey::CalldataArg(4),
        false,
        false,
        "exercise_revert",
    );
    a.emit_transfer(true, "exercise_revert");
    a.emit_stop();
    a.emit_revert_block("exercise_revert");
    a.finish()
}

fn clean_oracle_settled_vault() -> Vec<u8> {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "settle_revert");
    a.emit_latest_round_data(true, true, true, false, false, "settle_revert");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("settle_revert");
    a.finish()
}

// ---------------------------------------------------------------------------
// Tests: Keccak-256 and selector derivation
// ---------------------------------------------------------------------------

#[test]
fn keccak256_empty_vector() {
    let hash = keccak256(b"");
    assert_eq!(
        hex::encode(hash),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn keccak256_abc_vector() {
    let hash = keccak256(b"abc");
    assert_eq!(
        hex::encode(hash),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn selector_exercise_keccak_assertion() {
    let computed = selector_of("exercise(uint256)");
    assert_eq!(computed, SEL_EXERCISE);
    assert_eq!(hex::encode(computed), "b07f0a41");
}

#[test]
fn selector_settle_keccak_assertion() {
    let computed = selector_of("settle(uint256)");
    assert_eq!(computed, SEL_SETTLE);
    assert_eq!(hex::encode(computed), "8df82800");
}

#[test]
fn selector_set_settlement_price_keccak_assertion() {
    let computed = selector_of("setSettlementPrice(uint256,uint256)");
    assert_eq!(computed, SEL_SET_SETTLEMENT_PRICE);
    assert_eq!(hex::encode(computed), "4d958179");
}

#[test]
fn selector_write_option_keccak_assertion() {
    let computed = selector_of("writeOption(uint256,uint256,uint256)");
    assert_eq!(computed, SEL_WRITE_OPTION);
    assert_eq!(hex::encode(computed), "8d73a350");
}

#[test]
fn selector_claim_payout_keccak_assertion() {
    let computed = selector_of("claimPayout(uint256)");
    assert_eq!(computed, SEL_CLAIM_PAYOUT);
    assert_eq!(hex::encode(computed), "8a69614e");
}

#[test]
fn selector_latest_round_data_keccak_assertion() {
    let computed = selector_of("latestRoundData()");
    assert_eq!(computed, SEL_LATEST_ROUND_DATA);
    assert_eq!(hex::encode(computed), "feaf968c");
}

#[test]
fn selector_transfer_keccak_assertion() {
    let computed = selector_of("transfer(address,uint256)");
    assert_eq!(computed, SEL_TRANSFER);
    assert_eq!(hex::encode(computed), "a9059cbb");
}

#[test]
fn selector_transfer_from_keccak_assertion() {
    let computed = selector_of("transferFrom(address,address,uint256)");
    assert_eq!(computed, SEL_TRANSFER_FROM);
    assert_eq!(hex::encode(computed), "23b872dd");
}

#[test]
fn selector_balance_of_keccak_assertion() {
    let computed = selector_of("balanceOf(address)");
    assert_eq!(computed, SEL_BALANCE_OF);
    assert_eq!(hex::encode(computed), "70a08231");
}

// ---------------------------------------------------------------------------
// Tests: OptionExpiryOrExerciseWindowBypass
// ---------------------------------------------------------------------------

#[test]
fn exercise_missing_expiry_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
    assert!(!report.has_detector(DET_DOUBLE));
}

#[test]
fn exercise_inverted_expiry_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
}

#[test]
fn exercise_expiry_guard_after_action_not_dominating_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
}

#[test]
fn settle_missing_maturity_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
}

#[test]
fn settle_inverted_maturity_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
}

#[test]
fn clean_american_option_has_zero_findings() {
    let report = analyze_contract(&clean_american_exercise());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn clean_european_option_window_has_zero_findings() {
    let report = analyze_contract(&clean_european_exercise());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: OptionDoubleExerciseOrUnmarkedSettlement
// ---------------------------------------------------------------------------

#[test]
fn exercise_missing_state_mark_and_check_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(!report.has_detector(DET_EXPIRY));
}

#[test]
fn claim_payout_missing_state_mark_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_CLAIM_PAYOUT, "claimPayout")]);
    a.label("claimPayout");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
}

#[test]
fn exercise_tstore_only_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, true, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "persistent"));
}

#[test]
fn exercise_mark_after_payout_cei_violation_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_transfer(true, "rev");
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "CEI"));
}

#[test]
fn exercise_eth_payout_missing_mark_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_eth_call(1);
    a.op(0x50);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
}

#[test]
fn clean_claim_payout_check_mark_before_payout_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_CLAIM_PAYOUT, "claimPayout")]);
    a.label("claimPayout");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), true, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn clean_reentrancy_lock_with_post_call_mark_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_simple_zero_check_and_slot_mark(9, 1, "rev");
    a.emit_transfer(true, "rev");
    a.emit_sstore_const(9, 0);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: OptionOracleSettlementPriceUnchecked
// ---------------------------------------------------------------------------

#[test]
fn set_settlement_price_missing_auth_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
    assert!(report.detail_contains(DET_ORACLE, "authorization"));
}

#[test]
fn set_settlement_price_origin_auth_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.op(0x32); // ORIGIN
    a.push20(0x22);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
}

#[test]
fn set_settlement_price_inverted_auth_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.op(0x33); // CALLER
    a.push20(0x22);
    a.op(0x14);
    a.op(0x15); // require(caller != owner)
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
}

#[test]
fn set_settlement_price_post_sstore_auth_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.emit_sstore_calldata(2, 4);
    a.op(0x33);
    a.push20(0x22);
    a.op(0x14);
    a.require_top("rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
}

#[test]
fn set_settlement_price_only_owner_push20_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.op(0x33);
    a.push20(0x22);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn set_settlement_price_only_owner_push15_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.op(0x33);
    a.push_bytes(&[0xaa; 15]);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn set_settlement_price_solidity_role_mapping_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.emit_mapping_slot(5, MappingKey::Caller, false);
    a.op(0x54);
    a.push1(1);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn set_settlement_price_vyper_role_mapping_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.emit_mapping_slot(5, MappingKey::Caller, true);
    a.op(0x54);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn set_settlement_price_inverted_role_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.emit_mapping_slot(5, MappingKey::Caller, false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
}

#[test]
fn oracle_latest_round_missing_all_checks_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(false, false, false, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "call-success"));
    assert!(report.detail_contains(DET_ORACLE, "signed answer"));
    assert!(report.detail_contains(DET_ORACLE, "staleness"));
    assert!(!report.has_detector(DET_EXPIRY));
}

#[test]
fn oracle_missing_positive_answer_check_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(true, false, true, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "signed answer"));
    assert!(!report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_missing_staleness_check_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(true, true, false, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_missing_call_success_check_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(false, true, true, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "call-success"));
}

#[test]
fn oracle_inverted_staleness_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(true, true, true, true, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_unsigned_positive_check_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data(true, true, true, false, true, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "signed answer"));
}

#[test]
fn clean_oracle_settled_vault_has_zero_findings() {
    let report = analyze_contract(&clean_oracle_settled_vault());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: OptionCollateralUnderbackedOrStrikeZero
// ---------------------------------------------------------------------------

#[test]
fn write_option_missing_amount_and_strike_guards_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "amount > 0 / strike > 0"));
}

#[test]
fn write_option_missing_collateral_lock_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "collateral"));
}

#[test]
fn write_option_unchecked_transfer_from_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(false, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "collateral"));
}

#[test]
fn write_option_checked_transfer_from_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn write_option_callvalue_collateral_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_require_callvalue_positive("rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_sub_without_itm_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.push1(8);
    a.op(0x54);
    a.push1(7);
    a.op(0x54);
    a.op(0x03); // SUB(spot, strike)
    a.push1(9);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "ITM"));
    assert!(!report.has_detector(DET_EXPIRY));
}

#[test]
fn exercise_inverted_itm_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.push1(7);
    a.op(0x54);
    a.push1(8);
    a.op(0x54);
    a.op(0x11); // GT(strike, spot)
    a.require_top("rev");
    a.push1(8);
    a.op(0x54);
    a.push1(7);
    a.op(0x54);
    a.op(0x03); // SUB(spot, strike)
    a.push1(9);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "ITM"));
}

#[test]
fn exercise_itm_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.push1(8);
    a.op(0x54);
    a.push1(7);
    a.op(0x54);
    a.op(0x11); // GT(spot, strike)
    a.require_top("rev");
    a.push1(8);
    a.op(0x54);
    a.push1(7);
    a.op(0x54);
    a.op(0x03); // SUB(spot, strike)
    a.push1(9);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: Controls, anti-spoofing, JSON report, and latency bounds
// ---------------------------------------------------------------------------

#[test]
fn clean_read_only_view_getters_have_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[
        (SEL_BALANCE_OF, "balanceOf"),
        (SEL_LATEST_ROUND_DATA, "latestRoundData"),
    ]);
    a.label("balanceOf");
    a.emit_mapping_slot(4, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x52);
    a.push1(0x20);
    a.push1(0);
    a.op(0xf3); // RETURN
    a.label("latestRoundData");
    a.push1(1);
    a.op(0x54);
    a.push1(0);
    a.op(0x52);
    a.push1(0x20);
    a.push1(0);
    a.op(0xf3);
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.functions.len(), 2);
}

#[test]
fn cbor_metadata_spoof_is_stripped_and_ignored() {
    let mut raw = clean_american_exercise();
    let baseline_len = raw.len();
    let mut payload = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x20];
    payload.extend_from_slice(&[0xab; 32]);
    raw.extend_from_slice(&payload);
    raw.extend_from_slice(&(payload.len() as u16).to_be_bytes());

    assert_eq!(strip_metadata(&raw).len(), baseline_len);
    let report = analyze_contract(&raw);
    assert_eq!(report.executable_bytes, baseline_len);
    assert_eq!(report.functions, vec!["0xb07f0a41".to_string()]);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn malformed_cbor_length_does_not_strip_code() {
    let mut raw = clean_american_exercise();
    let baseline_len = raw.len();
    raw.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xff, 0xff]);
    assert_eq!(strip_metadata(&raw).len(), raw.len());
    assert_eq!(strip_metadata(&raw).len(), baseline_len + 6);
}

#[test]
fn dead_block_spoof_does_not_create_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    // Unreachable dead block containing selector-like and vulnerable-looking code.
    a.label("dead_block");
    a.push4(SEL_WRITE_OPTION);
    a.op(0x50);
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    let report = analyze_contract(&a.finish());
    assert_eq!(report.functions, vec!["0xb07f0a41".to_string()]);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn dead_block_guard_does_not_rescue_missing_window() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    // Dead block with a valid-looking expiry guard that is never reached.
    a.label("dead_guard");
    a.emit_expiry_upper_slot(1, "dead_rev");
    a.emit_stop();
    a.emit_revert_block("dead_rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_EXPIRY));
}

#[test]
fn json_report_is_deterministic_and_escaped() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let code = a.finish();
    let first = analyze_contract(&code);
    let second = analyze_contract(&code);
    assert_eq!(first, second);
    assert_eq!(first.to_json(), second.to_json());
    let parsed: serde_json::Value = serde_json::from_str(&first.to_json()).unwrap();
    assert_eq!(
        parsed["findings"].as_array().unwrap().len(),
        first.findings.len()
    );
    assert!(first.codehash.starts_with("0x"));
    assert_eq!(first.codehash.len(), 66);

    let escaped = serde_json::to_string(&Finding {
        detector: "Detector".to_string(),
        severity: "High".to_string(),
        function: "f".to_string(),
        selector: "0x00000000".to_string(),
        block_pc: 0,
        detail: "quote \" slash \\ newline \n tab \t".to_string(),
    })
    .unwrap();
    assert!(!escaped.contains('\n'));
    assert!(!escaped.contains('\t'));
    let roundtrip: serde_json::Value = serde_json::from_str(&escaped).unwrap();
    assert_eq!(
        roundtrip["detail"].as_str().unwrap(),
        "quote \" slash \\ newline \n tab \t"
    );
}

#[test]
fn adversarial_24kib_dup_add_latency_under_one_second() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    // Classic unbounded-stack DUP1/ADD pattern; must not be fed to evm_re::analyze.
    while a.code.len() < 24 * 1024 {
        a.push1(1);
        a.op(0x80); // DUP1
        a.op(0x01); // ADD
    }
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let code = a.finish();
    assert!(code.len() >= 24 * 1024);
    let started = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    assert!(report.to_json().starts_with('{'));
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Red-team regressions: expiry/window polarity and operand forms
// ---------------------------------------------------------------------------

#[test]
fn exercise_iszero_gt_expiry_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    // require(!(TIMESTAMP > expiry)) => TIMESTAMP <= expiry
    a.push1(1);
    a.op(0x54);
    a.op(0x42);
    a.op(0x11);
    a.op(0x15);
    a.require_top("rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_iszero_lt_expiry_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    // require(!(expiry < TIMESTAMP)) => expiry >= TIMESTAMP
    a.op(0x42);
    a.push1(1);
    a.op(0x54);
    a.op(0x10);
    a.op(0x15);
    a.require_top("rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn settle_iszero_lt_maturity_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    // require(!(TIMESTAMP < expiry)) => TIMESTAMP >= expiry
    a.push1(1);
    a.op(0x54);
    a.op(0x42);
    a.op(0x10);
    a.op(0x15);
    a.require_top("rev");
    a.emit_latest_round_data(true, true, true, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn settle_reversed_gt_maturity_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    // revert when expiry > TIMESTAMP => TIMESTAMP >= expiry on success
    a.op(0x42);
    a.push1(1);
    a.op(0x54);
    a.op(0x11);
    a.push_label("rev");
    a.op(0x57);
    a.emit_latest_round_data(true, true, true, false, false, "rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Red-team regressions: double exercise, packed flags, locks, and CEI
// ---------------------------------------------------------------------------

#[test]
fn exercise_packed_bitmap_flag_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    // require((SLOAD(5) & 0x0f) == 0)
    a.push1(5);
    a.op(0x54);
    a.push1(0x0f);
    a.op(0x16);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // SSTORE(5, SLOAD(5) | 1)
    a.push1(5);
    a.op(0x54);
    a.push1(1);
    a.op(0x17);
    a.push1(5);
    a.op(0x55);
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn claim_payout_shifted_bitmap_flag_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_CLAIM_PAYOUT, "claimPayout")]);
    a.label("claimPayout");
    // require((((SLOAD(5) >> 2) & 1)) == 0)
    a.push1(5);
    a.op(0x54);
    a.push1(2);
    a.op(0x1c);
    a.push1(1);
    a.op(0x16);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // SSTORE(5, SLOAD(5) | 4)
    a.push1(5);
    a.op(0x54);
    a.push1(4);
    a.op(0x17);
    a.push1(5);
    a.op(0x55);
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_oz_lock_post_call_mark_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // require(status != 2): OZ ReentrancyGuard
    a.push1(9);
    a.op(0x54);
    a.push1(2);
    a.op(0x14);
    a.op(0x15);
    a.require_top("rev");
    a.emit_sstore_const(9, 2);
    a.emit_transfer(true, "rev");
    a.emit_sstore_const(9, 1);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_transient_lock_post_call_mark_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // require(TLOAD(8) == 0)
    a.push1(8);
    a.op(0x5c);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // TSTORE(8, 1)
    a.push1(1);
    a.push1(8);
    a.op(0x5d);
    a.emit_transfer(true, "rev");
    // TSTORE(8, 0)
    a.push1(0);
    a.push1(8);
    a.op(0x5d);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_inverted_oz_lock_decoy_cei_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    // require(status == 2) is not a reentrancy lock
    a.push1(9);
    a.op(0x54);
    a.push1(2);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_const(9, 2);
    a.emit_transfer(true, "rev");
    a.emit_sstore_const(9, 1);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "CEI"));
}

#[test]
fn exercise_mismatched_lock_decoy_cei_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.push1(8);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_const(9, 1);
    a.emit_transfer(true, "rev");
    a.emit_sstore_const(9, 0);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "CEI"));
}

#[test]
fn exercise_write_only_lock_decoy_cei_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.push1(8);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_transfer(true, "rev");
    a.emit_sstore_const(8, 0);
    a.push1(1);
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "CEI"));
}

#[test]
fn exercise_unrelated_slot_mark_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_mapping_slot(3, MappingKey::CalldataArg(4), false);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_const(7, 1);
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "missing persistent"));
}

#[test]
fn exercise_missing_precheck_with_mark_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_sstore_const(3, 1);
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "check-and-mark"));
}

#[test]
fn exercise_inverted_precheck_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    // require(SLOAD(3) != 0) is not a fresh-exercise check
    a.push1(3);
    a.op(0x54);
    a.push1(0);
    a.op(0x14);
    a.op(0x15);
    a.require_top("rev");
    a.emit_sstore_const(3, 1);
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_DOUBLE));
    assert!(report.detail_contains(DET_DOUBLE, "check-and-mark"));
}

#[test]
fn exercise_burn_before_transfer_cei_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.emit_exercised_check_and_mark(3, MappingKey::CalldataArg(4), false, false, "rev");
    a.emit_transfer(true, "rev");
    a.emit_transfer(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

// ---------------------------------------------------------------------------
// Red-team regressions: oracle signedness, returndata, auth, and spoofing
// ---------------------------------------------------------------------------

#[test]
fn oracle_reversed_sgt_answer_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0xa0);
    a.require_top("rev");
    a.push1(0);
    a.push1(0x20);
    a.op(0x51);
    a.push1(0);
    a.op(0x13);
    a.require_top("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "signed answer"));
    assert!(!report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_reversed_sge_answer_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0xa0);
    a.require_top("rev");
    // require(!(1 < answer)) => 1 >= answer
    a.push1(0);
    a.push1(0x20);
    a.op(0x51);
    a.push1(1);
    a.op(0x12);
    a.op(0x15);
    a.require_top("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "signed answer"));
    assert!(!report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_iszero_slt_answer_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0xa0);
    a.require_top("rev");
    // require(!(answer < 1)) => answer >= 1
    a.push1(1);
    a.push1(0x20);
    a.op(0x51);
    a.op(0x12);
    a.op(0x15);
    a.require_top("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn oracle_slt_zero_answer_guard_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0xa0);
    a.require_top("rev");
    a.push1(0);
    a.push1(0x20);
    a.op(0x51);
    a.push1(0);
    a.op(0x12);
    a.require_top("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn oracle_returndatacopy_clean_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0x00);
    a.require_top("rev");
    a.op(0x3d);
    a.push1(0);
    a.push1(0);
    a.op(0x3e);
    a.emit_sgt_answer_positive("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn oracle_returndatacopy_missing_freshness_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    a.emit_latest_round_data_call(0x00);
    a.require_top("rev");
    a.op(0x3d);
    a.push1(0);
    a.push1(0);
    a.op(0x3e);
    a.emit_sgt_answer_positive("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn oracle_small_output_window_missing_updated_at_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SETTLE, "settle")]);
    a.label("settle");
    a.emit_expiry_lower_slot(1, "rev");
    // Only roundId and answer words are copied into memory; updatedAt is not.
    a.emit_latest_round_data_call(0x40);
    a.require_top("rev");
    a.emit_sgt_answer_positive("rev");
    a.emit_oracle_freshness_check("rev");
    a.emit_sstore_mload(2, 0x20);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_ORACLE, "staleness"));
}

#[test]
fn set_settlement_price_leading_zero_push20_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    a.op(0x33);
    a.push_bytes(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22, 0x44,
    ]);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn set_settlement_price_origin_key_role_mapping_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_SET_SETTLEMENT_PRICE, "setSettlementPrice")]);
    a.label("setSettlementPrice");
    // mapping keyed by ORIGIN must not count as msg.sender authorization
    a.op(0x32);
    a.push1(0);
    a.op(0x52);
    a.push1(5);
    a.push1(0x20);
    a.op(0x52);
    a.push1(0x40);
    a.push1(0);
    a.op(0x20);
    a.op(0x54);
    a.require_top("rev");
    a.emit_sstore_calldata(2, 4);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.has_detector(DET_ORACLE));
    assert!(report.detail_contains(DET_ORACLE, "authorization"));
}

// ---------------------------------------------------------------------------
// Red-team regressions: collateral guards, ITM order, and view getters
// ---------------------------------------------------------------------------

#[test]
fn write_option_reversed_gt_amount_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    // GT(10, amount) allows amount == 0
    a.push1(4);
    a.op(0x35);
    a.push1(10);
    a.op(0x11);
    a.require_top("rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "amount > 0 / strike > 0"));
}

#[test]
fn write_option_reversed_lt_amount_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    // LT(amount, 0) is always false, not a positive lower bound
    a.push1(0);
    a.push1(4);
    a.op(0x35);
    a.op(0x10);
    a.require_top("rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "amount > 0 / strike > 0"));
}

#[test]
fn write_option_reversed_ge_amount_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    // require(!(1 < amount)) => 1 >= amount, which allows amount == 0
    a.push1(4);
    a.op(0x35);
    a.push1(1);
    a.op(0x10);
    a.op(0x15);
    a.require_top("rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "amount > 0 / strike > 0"));
}

#[test]
fn write_option_upper_bound_le_amount_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    // require(!(amount > 1)) => amount <= 1, which allows amount == 0
    a.push1(1);
    a.push1(4);
    a.op(0x35);
    a.op(0x11);
    a.op(0x15);
    a.require_top("rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_transfer_from(true, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "amount > 0 / strike > 0"));
}

#[test]
fn write_option_reversed_callvalue_ge_guard_rejected() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    // require(!(1 < CALLVALUE)) => 1 >= CALLVALUE, allows zero value
    a.op(0x34);
    a.push1(1);
    a.op(0x10);
    a.op(0x15);
    a.require_top("rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "collateral"));
}

#[test]
fn write_option_transfer_from_after_mint_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_sstore_const(2, 1);
    a.emit_transfer_from(true, "rev");
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "collateral"));
}

#[test]
fn write_option_transfer_from_inverted_success_guard_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_WRITE_OPTION, "writeOption")]);
    a.label("writeOption");
    a.emit_require_calldata_positive(4, "rev");
    a.emit_require_calldata_positive(36, "rev");
    a.emit_call(CallKind::Call, Some(SEL_TRANSFER_FROM), 0, 0, 0, 0x64);
    // require(success == 0) accepts failed transferFrom
    a.push1(0);
    a.op(0x14);
    a.require_top("rev");
    a.emit_sstore_const(2, 1);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "collateral"));
}

#[test]
fn exercise_read_only_view_sub_has_zero_findings() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.push1(8);
    a.op(0x54);
    a.push1(7);
    a.op(0x54);
    a.op(0x03);
    a.push1(0);
    a.op(0x52);
    a.push1(0x20);
    a.push1(0);
    a.op(0xf3);
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn exercise_unguarded_sub_reversed_operands_flags() {
    let mut a = Asm::new();
    a.emit_dispatch(&[(SEL_EXERCISE, "exercise")]);
    a.label("exercise");
    a.emit_expiry_upper_slot(1, "rev");
    a.push1(7);
    a.op(0x54);
    a.push1(8);
    a.op(0x54);
    a.op(0x03);
    a.push1(9);
    a.op(0x55);
    a.emit_stop();
    a.emit_revert_block("rev");
    let report = analyze_contract(&a.finish());
    assert!(report.detail_contains(DET_COLLATERAL, "ITM"));
    assert!(!report.has_detector(DET_EXPIRY));
}
