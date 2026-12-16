//! Stage-3 research prototype: bounded ERC-1155 multi-token security analyzer.
//!
//! This test-only module implements four high-signal ERC-1155 detectors on top of
//! `evm_re`'s disassembler, CFG builder, metadata stripper, and dispatcher recovery:
//!
//! 1. `Erc1155BatchLengthMismatch` (High)
//! 2. `Erc1155SelfTransferBalanceInflation` (Critical)
//! 3. `Erc1155CallbackBeforeStateUpdateReentrancy` (High)
//! 4. `UnprotectedErc1155MintOrUriAdmin` (Critical)
//!
//! The implementation is deliberately self-contained and bounded so it can be evaluated
//! without touching production pass code.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------
// ERC-1155 selectors and receiver magics (verified by self-contained Keccak)
// ---------------------------------------------------------------------------

const SEL_SAFE_TRANSFER_FROM: u32 = 0xf242_432a;
const SEL_SAFE_BATCH_TRANSFER_FROM: u32 = 0x2eb2_c2d6;
const SEL_BALANCE_OF: u32 = 0x00fd_d58e;
const SEL_BALANCE_OF_BATCH: u32 = 0x4e12_73f4;
const SEL_SET_APPROVAL_FOR_ALL: u32 = 0xa22c_b465;
const SEL_IS_APPROVED_FOR_ALL: u32 = 0xe985_e9c5;
const MAGIC_ON_ERC1155_RECEIVED: u32 = 0xf23a_6e61;
const MAGIC_ON_ERC1155_BATCH_RECEIVED: u32 = 0xbc19_7c81;
const SEL_MINT_BATCH: u32 = 0x1f7f_dffa;
const SEL_SET_URI: u32 = 0x02fe_5305;

const MAX_FUNCTIONS: usize = 128;
const MAX_BLOCKS_PER_FUNCTION: usize = 1024;
const MAX_INSTRUCTIONS_PER_FUNCTION: usize = 32_768;

// ---------------------------------------------------------------------------
// Public report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Detector {
    Erc1155BatchLengthMismatch,
    Erc1155SelfTransferBalanceInflation,
    Erc1155CallbackBeforeStateUpdateReentrancy,
    UnprotectedErc1155MintOrUriAdmin,
}

impl Detector {
    fn severity(self) -> Severity {
        match self {
            Detector::Erc1155BatchLengthMismatch => Severity::High,
            Detector::Erc1155SelfTransferBalanceInflation => Severity::Critical,
            Detector::Erc1155CallbackBeforeStateUpdateReentrancy => Severity::High,
            Detector::UnprotectedErc1155MintOrUriAdmin => Severity::Critical,
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Detector::Erc1155BatchLengthMismatch => {
                "batch array lengths are used in a loop without a dominating equality guard"
            }
            Detector::Erc1155SelfTransferBalanceInflation => {
                "both balance slots are loaded before the from-slot write without a self-transfer guard"
            }
            Detector::Erc1155CallbackBeforeStateUpdateReentrancy => {
                "receiver callback is invoked before state update without a balanced reentrancy lock"
            }
            Detector::UnprotectedErc1155MintOrUriAdmin => {
                "admin function mutates storage without a dominating CALLER owner/minter guard"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub detector: Detector,
    pub severity: Severity,
    pub selector: String,
    pub entry_pc: usize,
    pub pc: usize,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erc1155Report {
    pub schema: String,
    pub codehash: String,
    pub exec_len: usize,
    pub selectors: Vec<String>,
    pub findings: Vec<Finding>,
}

impl Erc1155Report {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialization cannot fail")
    }
}

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (Ethereum domain separator 0x01)
// ---------------------------------------------------------------------------

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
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
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, //
        36, 44, 6, 55, 20, //
        3, 10, 43, 25, 39, //
        41, 45, 15, 21, 8, //
        18, 2, 61, 56, 14,
    ];
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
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
    let last = padded.len() - 1;
    padded[last] ^= 0x80;
    for block in padded.chunks(RATE) {
        for (i, word) in block.chunks(8).enumerate() {
            if word.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(word);
                state[i] ^= u64::from_le_bytes(arr);
            }
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().take(4).enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> u32 {
    let hash = keccak256(signature.as_bytes());
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

// ---------------------------------------------------------------------------
// Symbolic expressions and block-level abstract lifting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BinOpKind {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Exp,
    Eq,
    Lt,
    Gt,
    Slt,
    Sgt,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UnOpKind {
    IsZero,
    Not,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Expr {
    Const(u64),
    BigConst(Vec<u8>),
    CalldataLoad(Box<Expr>),
    CalldataSize,
    Caller,
    Origin,
    Address,
    CallValue,
    Sload(Box<Expr>),
    Tload(Box<Expr>),
    Mload(Box<Expr>),
    HashPair(Box<Expr>, Box<Expr>),
    Keccak {
        offset: Box<Expr>,
        size: Box<Expr>,
    },
    BinOp {
        op: BinOpKind,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unary {
        op: UnOpKind,
        arg: Box<Expr>,
    },
    Unknown(u32),
}

fn is_commutative(op: BinOpKind) -> bool {
    matches!(
        op,
        BinOpKind::Add
            | BinOpKind::Mul
            | BinOpKind::Eq
            | BinOpKind::And
            | BinOpKind::Or
            | BinOpKind::Xor
    )
}

fn make_bin(op: BinOpKind, lhs: Expr, rhs: Expr) -> Expr {
    if let (Expr::Const(a), Expr::Const(b)) = (&lhs, &rhs) {
        let folded = match op {
            BinOpKind::Add => Some(a.wrapping_add(*b)),
            BinOpKind::Sub => Some(a.wrapping_sub(*b)),
            BinOpKind::Mul => Some(a.wrapping_mul(*b)),
            BinOpKind::Div if *b != 0 => Some(a / b),
            BinOpKind::Mod if *b != 0 => Some(a % b),
            BinOpKind::Eq => Some(u64::from(a == b)),
            BinOpKind::Lt => Some(u64::from(a < b)),
            BinOpKind::Gt => Some(u64::from(a > b)),
            BinOpKind::Slt => Some(u64::from((*a as i64) < (*b as i64))),
            BinOpKind::Sgt => Some(u64::from((*a as i64) > (*b as i64))),
            BinOpKind::And => Some(a & b),
            BinOpKind::Or => Some(a | b),
            BinOpKind::Xor => Some(a ^ b),
            BinOpKind::Shl if *a < 64 => Some(b.wrapping_shl(*a as u32)),
            BinOpKind::Shr if *a < 64 => Some(b.wrapping_shr(*a as u32)),
            BinOpKind::Sar if *a < 64 => Some(((*b as i64).wrapping_shr(*a as u32)) as u64),
            _ => None,
        };
        if let Some(v) = folded {
            return Expr::Const(v);
        }
    }
    if op == BinOpKind::Eq && lhs == rhs {
        return Expr::Const(1);
    }
    let (lhs, rhs) = if is_commutative(op) && rhs < lhs {
        (rhs, lhs)
    } else {
        (lhs, rhs)
    };
    Expr::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn make_unary(op: UnOpKind, arg: Expr) -> Expr {
    if let Expr::Const(v) = arg {
        return Expr::Const(match op {
            UnOpKind::IsZero => u64::from(v == 0),
            UnOpKind::Not => !v,
        });
    }
    if let Expr::Unary {
        op: UnOpKind::IsZero,
        arg: inner,
    } = &arg
        && op == UnOpKind::IsZero
    {
        return Expr::Const(u64::from(matches!(**inner, Expr::Const(_))));
    }
    Expr::Unary {
        op,
        arg: Box::new(arg),
    }
}

fn expr_contains(expr: &Expr, pred: &impl Fn(&Expr) -> bool) -> bool {
    if pred(expr) {
        return true;
    }
    match expr {
        Expr::CalldataLoad(x)
        | Expr::Sload(x)
        | Expr::Tload(x)
        | Expr::Mload(x)
        | Expr::Unary { arg: x, .. } => expr_contains(x, pred),
        Expr::HashPair(a, b) | Expr::Keccak { offset: a, size: b } => {
            expr_contains(a, pred) || expr_contains(b, pred)
        }
        Expr::BinOp { lhs, rhs, .. } => expr_contains(lhs, pred) || expr_contains(rhs, pred),
        _ => false,
    }
}

fn unwrap_address_mask(expr: &Expr) -> &Expr {
    match expr {
        Expr::BinOp {
            op: BinOpKind::And,
            lhs,
            rhs,
        } => {
            let lhs_const = matches!(lhs.as_ref(), Expr::Const(_) | Expr::BigConst(_));
            let rhs_const = matches!(rhs.as_ref(), Expr::Const(_) | Expr::BigConst(_));
            if lhs_const && !rhs_const {
                unwrap_address_mask(rhs)
            } else if rhs_const && !lhs_const {
                unwrap_address_mask(lhs)
            } else {
                expr
            }
        }
        _ => expr,
    }
}

fn arg_offset(expr: &Expr) -> Option<u64> {
    let inner = unwrap_address_mask(expr);
    match inner {
        Expr::CalldataLoad(off) => match off.as_ref() {
            Expr::Const(v) => Some(*v),
            _ => None,
        },
        _ => None,
    }
}

fn is_caller_direct(expr: &Expr) -> bool {
    unwrap_address_mask(expr) == &Expr::Caller
}

fn is_arg(expr: &Expr, off: u64) -> bool {
    arg_offset(expr) == Some(off)
}

fn expr_contains_arg(expr: &Expr, off: u64) -> bool {
    expr_contains(expr, &|e| is_arg(e, off))
}

fn expr_contains_caller(expr: &Expr) -> bool {
    expr_contains(expr, &|e| matches!(e, Expr::Caller))
}

fn expr_contains_origin(expr: &Expr) -> bool {
    expr_contains(expr, &|e| matches!(e, Expr::Origin))
}

fn is_literal_const(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(_) | Expr::BigConst(_))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EventKind {
    CalldataLoad,
    Sload,
    Sstore,
    Tload,
    Tstore,
    Call,
}

#[derive(Debug, Clone)]
struct Event {
    kind: EventKind,
    pc: usize,
    insn_idx: usize,
    block_pc: usize,
    slot: Option<Expr>,
    value: Option<Expr>,
    offset: Option<Expr>,
    magic: Option<u32>,
    call_opcode: Option<u8>,
}

#[derive(Debug, Clone)]
struct BlockSummary {
    pc: usize,
    events: Vec<Event>,
    jumpi_cond: Option<Expr>,
    true_succ: Option<usize>,
    false_succ: Option<usize>,
}

fn parse_push_magic(insn: &Instruction) -> Option<u32> {
    if !insn.opcode.is_push() {
        return None;
    }
    if insn.immediate.is_empty() || insn.immediate.len() > 4 {
        return None;
    }
    let mut bytes = [0u8; 4];
    bytes[4 - insn.immediate.len()..].copy_from_slice(&insn.immediate);
    Some(u32::from_be_bytes(bytes))
}

fn is_receiver_magic(v: u32) -> bool {
    v == MAGIC_ON_ERC1155_RECEIVED || v == MAGIC_ON_ERC1155_BATCH_RECEIVED
}

fn lift_block(
    insns: &[Instruction],
    blk: &evm_re::cfg::BasicBlock,
    cfg_edges: &[evm_re::cfg::CfgEdge],
) -> BlockSummary {
    let mut stack: Vec<Expr> = Vec::with_capacity(32);
    let mut mem: BTreeMap<u64, Expr> = BTreeMap::new();
    let mut next_unknown = 0u32;
    let mut events = Vec::new();
    let mut jumpi_cond = None;
    let mut recent_magic: Option<(usize, u32)> = None;

    let pop = |stack: &mut Vec<Expr>, next_unknown: &mut u32| -> Expr {
        match stack.pop() {
            Some(v) => v,
            None => {
                let id = *next_unknown;
                *next_unknown = next_unknown.saturating_add(1);
                Expr::Unknown(id)
            }
        }
    };

    for (local_idx, insn) in insns[blk.insn_start..blk.insn_end].iter().enumerate() {
        let idx = blk.insn_start + local_idx;
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Expr::Const(0)),
            0x60..=0x7f => {
                let value = match insn.imm_as_u64() {
                    Some(v) => Expr::Const(v),
                    None => Expr::BigConst(insn.immediate.clone()),
                };
                stack.push(value);
                if let Some(magic) = parse_push_magic(insn)
                    && is_receiver_magic(magic)
                {
                    recent_magic = Some((idx, magic));
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize + 1;
                if stack.len() >= depth {
                    let v = stack[stack.len() - depth].clone();
                    stack.push(v);
                } else {
                    let id = next_unknown;
                    next_unknown = next_unknown.saturating_add(1);
                    stack.push(Expr::Unknown(id));
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90) as usize + 1;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop(&mut stack, &mut next_unknown);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a => {
                let a = pop(&mut stack, &mut next_unknown);
                let bb = pop(&mut stack, &mut next_unknown);
                let op = match b {
                    0x01 => BinOpKind::Add,
                    0x02 => BinOpKind::Mul,
                    0x03 => BinOpKind::Sub,
                    0x04 => BinOpKind::Div,
                    0x06 => BinOpKind::Mod,
                    _ => BinOpKind::Exp,
                };
                if op == BinOpKind::Exp {
                    stack.push(Expr::BinOp {
                        op,
                        lhs: Box::new(a),
                        rhs: Box::new(bb),
                    });
                } else {
                    stack.push(make_bin(op, a, bb));
                }
            }
            0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c | 0x1d => {
                let a = pop(&mut stack, &mut next_unknown);
                let bb = pop(&mut stack, &mut next_unknown);
                let op = match b {
                    0x10 => BinOpKind::Lt,
                    0x11 => BinOpKind::Gt,
                    0x12 => BinOpKind::Slt,
                    0x13 => BinOpKind::Sgt,
                    0x14 => BinOpKind::Eq,
                    0x16 => BinOpKind::And,
                    0x17 => BinOpKind::Or,
                    0x18 => BinOpKind::Xor,
                    0x1b => BinOpKind::Shl,
                    0x1c => BinOpKind::Shr,
                    _ => BinOpKind::Sar,
                };
                stack.push(make_bin(op, a, bb));
            }
            0x15 => {
                let a = pop(&mut stack, &mut next_unknown);
                stack.push(make_unary(UnOpKind::IsZero, a));
            }
            0x19 => {
                let a = pop(&mut stack, &mut next_unknown);
                stack.push(make_unary(UnOpKind::Not, a));
            }
            0x30 => stack.push(Expr::Address),
            0x32 => stack.push(Expr::Origin),
            0x33 => stack.push(Expr::Caller),
            0x34 => stack.push(Expr::CallValue),
            0x35 => {
                let off = pop(&mut stack, &mut next_unknown);
                let expr = Expr::CalldataLoad(Box::new(off.clone()));
                events.push(Event {
                    kind: EventKind::CalldataLoad,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: None,
                    value: None,
                    offset: Some(off),
                    magic: None,
                    call_opcode: None,
                });
                stack.push(expr);
            }
            0x36 => stack.push(Expr::CalldataSize),
            0x37 => {
                for _ in 0..3 {
                    let _ = pop(&mut stack, &mut next_unknown);
                }
            }
            0x20 => {
                let off = pop(&mut stack, &mut next_unknown);
                let size = pop(&mut stack, &mut next_unknown);
                let expr = if off == Expr::Const(0)
                    && size == Expr::Const(0x40)
                    && mem.contains_key(&0)
                    && mem.contains_key(&0x20)
                {
                    Expr::HashPair(
                        Box::new(mem.get(&0).cloned().unwrap_or(Expr::Unknown(0))),
                        Box::new(mem.get(&0x20).cloned().unwrap_or(Expr::Unknown(0))),
                    )
                } else {
                    Expr::Keccak {
                        offset: Box::new(off),
                        size: Box::new(size),
                    }
                };
                stack.push(expr);
            }
            0x51 => {
                let off = pop(&mut stack, &mut next_unknown);
                if let Expr::Const(o) = off {
                    if let Some(v) = mem.get(&o) {
                        stack.push(v.clone());
                    } else {
                        stack.push(Expr::Mload(Box::new(Expr::Const(o))));
                    }
                } else {
                    stack.push(Expr::Mload(Box::new(off)));
                }
            }
            0x52 => {
                let off = pop(&mut stack, &mut next_unknown);
                let val = pop(&mut stack, &mut next_unknown);
                if let Expr::Const(o) = off {
                    mem.insert(o, val);
                }
            }
            0x53 => {
                let _off = pop(&mut stack, &mut next_unknown);
                let _val = pop(&mut stack, &mut next_unknown);
            }
            0x54 => {
                let slot = pop(&mut stack, &mut next_unknown);
                events.push(Event {
                    kind: EventKind::Sload,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: Some(slot.clone()),
                    value: None,
                    offset: None,
                    magic: None,
                    call_opcode: None,
                });
                stack.push(Expr::Sload(Box::new(slot)));
            }
            0x55 => {
                let slot = pop(&mut stack, &mut next_unknown);
                let value = pop(&mut stack, &mut next_unknown);
                events.push(Event {
                    kind: EventKind::Sstore,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: Some(slot),
                    value: Some(value),
                    offset: None,
                    magic: None,
                    call_opcode: None,
                });
            }
            0x5c => {
                let slot = pop(&mut stack, &mut next_unknown);
                events.push(Event {
                    kind: EventKind::Tload,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: Some(slot.clone()),
                    value: None,
                    offset: None,
                    magic: None,
                    call_opcode: None,
                });
                stack.push(Expr::Tload(Box::new(slot)));
            }
            0x5d => {
                let slot = pop(&mut stack, &mut next_unknown);
                let value = pop(&mut stack, &mut next_unknown);
                events.push(Event {
                    kind: EventKind::Tstore,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: Some(slot),
                    value: Some(value),
                    offset: None,
                    magic: None,
                    call_opcode: None,
                });
            }
            0x56 => {
                let _dest = pop(&mut stack, &mut next_unknown);
            }
            0x57 => {
                let _dest = pop(&mut stack, &mut next_unknown);
                let cond = pop(&mut stack, &mut next_unknown);
                jumpi_cond = Some(cond);
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let magic = recent_magic.and_then(|(m_idx, m)| {
                    if idx.saturating_sub(m_idx) <= 64 {
                        Some(m)
                    } else {
                        None
                    }
                });
                events.push(Event {
                    kind: EventKind::Call,
                    pc: insn.pc,
                    insn_idx: idx,
                    block_pc: blk.start_pc,
                    slot: None,
                    value: None,
                    offset: None,
                    magic,
                    call_opcode: Some(b),
                });
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    let _ = pop(&mut stack, &mut next_unknown);
                }
                stack.push(Expr::Unknown(next_unknown));
                next_unknown = next_unknown.saturating_add(1);
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(&mut stack, &mut next_unknown);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Expr::Unknown(next_unknown));
                    next_unknown = next_unknown.saturating_add(1);
                }
            }
        }
    }

    let mut true_succ = None;
    let mut false_succ = None;
    for edge in cfg_edges {
        match edge.kind {
            EdgeKind::ConditionalJumpTrue => true_succ = Some(edge.target_pc),
            EdgeKind::ConditionalJumpFalse => false_succ = Some(edge.target_pc),
            _ => {}
        }
    }

    BlockSummary {
        pc: blk.start_pc,
        events,
        jumpi_cond,
        true_succ,
        false_succ,
    }
}

// ---------------------------------------------------------------------------
// Function view, live-block reachability and dominance
// ---------------------------------------------------------------------------

struct FunctionView {
    selector: u32,
    entry_pc: usize,
    blocks: BTreeMap<usize, BlockSummary>,
    succ: BTreeMap<usize, Vec<usize>>,
    dom: BTreeMap<usize, BTreeSet<usize>>,
}

impl FunctionView {
    fn build(
        selector: u32,
        entry_pc: usize,
        insns: &[Instruction],
        cfg: &ControlFlowGraph,
    ) -> Self {
        let reachable = cfg.reachable_from(entry_pc, MAX_BLOCKS_PER_FUNCTION);
        let mut blocks = BTreeMap::new();
        let mut succ = BTreeMap::new();
        let mut pred: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut insn_budget = MAX_INSTRUCTIONS_PER_FUNCTION;

        for &pc in &reachable {
            let Some(blk) = cfg.blocks.get(&pc) else {
                continue;
            };
            let len = blk.insn_end.saturating_sub(blk.insn_start);
            if len > insn_budget && !blocks.is_empty() {
                continue;
            }
            insn_budget = insn_budget.saturating_sub(len);
            blocks.insert(pc, lift_block(insns, blk, &blk.edges));
            let mut nexts = Vec::new();
            for edge in &blk.edges {
                if reachable.contains(&edge.target_pc) && !nexts.contains(&edge.target_pc) {
                    nexts.push(edge.target_pc);
                    pred.entry(edge.target_pc).or_default().push(pc);
                }
            }
            succ.insert(pc, nexts);
        }

        let all: BTreeSet<usize> = blocks.keys().copied().collect();
        let mut dom = BTreeMap::new();
        for &pc in &all {
            if pc == entry_pc {
                let mut s = BTreeSet::new();
                s.insert(pc);
                dom.insert(pc, s);
            } else {
                dom.insert(pc, all.clone());
            }
        }
        for _ in 0..64 {
            let mut changed = false;
            for &pc in &all {
                if pc == entry_pc {
                    continue;
                }
                let predecessors: Vec<usize> = pred
                    .get(&pc)
                    .map(|v| v.iter().copied().filter(|p| all.contains(p)).collect())
                    .unwrap_or_default();
                let mut new_dom = if predecessors.is_empty() {
                    let mut s = BTreeSet::new();
                    s.insert(pc);
                    s
                } else {
                    let mut iter = predecessors.iter();
                    let first = *iter.next().unwrap_or(&pc);
                    let mut s = dom.get(&first).cloned().unwrap_or_default();
                    for &p in iter {
                        if let Some(pd) = dom.get(&p) {
                            s = s.intersection(pd).copied().collect();
                        }
                    }
                    s
                };
                new_dom.insert(pc);
                if dom.get(&pc) != Some(&new_dom) {
                    dom.insert(pc, new_dom);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        Self {
            selector,
            entry_pc,
            blocks,
            succ,
            dom,
        }
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        self.dom.get(&b).is_some_and(|s| s.contains(&a))
    }

    fn can_reach_any(&self, from: usize, targets: &BTreeSet<usize>) -> bool {
        if targets.is_empty() {
            return false;
        }
        if targets.contains(&from) {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(from);
        queue.push_back(from);
        let mut steps = 0usize;
        while let Some(pc) = queue.pop_front() {
            steps += 1;
            if steps > MAX_BLOCKS_PER_FUNCTION * 4 {
                break;
            }
            if let Some(nexts) = self.succ.get(&pc) {
                for &next in nexts {
                    if targets.contains(&next) {
                        return true;
                    }
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    fn branch_targets(&self, pc: usize) -> Option<(usize, usize)> {
        let block = self.blocks.get(&pc)?;
        Some((block.true_succ?, block.false_succ?))
    }

    fn loop_headers(&self) -> BTreeSet<usize> {
        let mut headers = BTreeSet::new();
        let mut color: BTreeMap<usize, u8> = BTreeMap::new();
        for &start in self.blocks.keys() {
            if color.get(&start).copied().unwrap_or(0) != 0 {
                continue;
            }
            let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
            color.insert(start, 1);
            let mut steps = 0usize;
            while let Some((pc, edge_idx)) = stack.pop() {
                steps += 1;
                if steps > MAX_BLOCKS_PER_FUNCTION * 8 {
                    break;
                }
                let nexts = self.succ.get(&pc).cloned().unwrap_or_default();
                if edge_idx < nexts.len() {
                    stack.push((pc, edge_idx + 1));
                    let nxt = nexts[edge_idx];
                    match color.get(&nxt).copied().unwrap_or(0) {
                        0 => {
                            color.insert(nxt, 1);
                            stack.push((nxt, 0));
                        }
                        1 => {
                            headers.insert(nxt);
                        }
                        _ => {}
                    }
                } else {
                    color.insert(pc, 2);
                }
            }
        }
        headers
    }

    fn all_events(&self) -> Vec<&Event> {
        let mut out = Vec::new();
        for pc in self.blocks.keys() {
            if let Some(block) = self.blocks.get(pc) {
                for event in &block.events {
                    out.push(event);
                }
            }
        }
        out.sort_by_key(|e| (e.insn_idx, e.pc, e.kind));
        out
    }
}

// ---------------------------------------------------------------------------
// Generic guard evaluation helpers
// ---------------------------------------------------------------------------

fn unwrap_iszero(expr: &Expr) -> (&Expr, bool) {
    let mut cur = expr;
    let mut negated = false;
    while let Expr::Unary {
        op: UnOpKind::IsZero,
        arg,
    } = cur
    {
        negated = !negated;
        cur = arg.as_ref();
    }
    (cur, negated)
}

fn length_source_of(expr: &Expr) -> Option<Expr> {
    let Expr::CalldataLoad(off) = expr else {
        return None;
    };
    let Expr::BinOp {
        op: BinOpKind::Add,
        lhs,
        rhs,
    } = off.as_ref()
    else {
        return None;
    };
    let (a, b) = (lhs.as_ref(), rhs.as_ref());
    if a == &Expr::Const(4) && matches!(b, Expr::CalldataLoad(_)) {
        return Some(b.clone());
    }
    if b == &Expr::Const(4) && matches!(a, Expr::CalldataLoad(_)) {
        return Some(a.clone());
    }
    None
}

fn head_slot_of_source(source: &Expr) -> Option<u64> {
    match source {
        Expr::CalldataLoad(inner) => match inner.as_ref() {
            Expr::Const(v) => Some(*v),
            _ => None,
        },
        _ => None,
    }
}

fn condition_true_when_equal(
    cond: &Expr,
    match_pair: &impl Fn(&Expr, &Expr) -> bool,
) -> Option<bool> {
    let (inner, negated) = unwrap_iszero(cond);
    let base_true_when_equal = match inner {
        Expr::BinOp {
            op: BinOpKind::Eq,
            lhs,
            rhs,
        } => {
            if !(match_pair(lhs, rhs) || match_pair(rhs, lhs)) {
                return None;
            }
            true
        }
        Expr::BinOp {
            op: BinOpKind::Sub | BinOpKind::Xor,
            lhs,
            rhs,
        } => {
            if !(match_pair(lhs, rhs) || match_pair(rhs, lhs)) {
                return None;
            }
            false
        }
        _ => return None,
    };
    Some(base_true_when_equal != negated)
}

fn eval_auth_value(expr: &Expr, authorized: bool) -> Option<u64> {
    match expr {
        Expr::Const(v) => Some(*v),
        Expr::Caller => None,
        Expr::Origin => None,
        Expr::Unary {
            op: UnOpKind::IsZero,
            arg,
        } => Some(u64::from(eval_auth_value(arg, authorized)? == 0)),
        Expr::Unary {
            op: UnOpKind::Not,
            arg,
        } => Some(!eval_auth_value(arg, authorized)?),
        Expr::BinOp {
            op: BinOpKind::Eq,
            lhs,
            rhs,
        } => {
            let lhs = lhs.as_ref();
            let rhs = rhs.as_ref();
            if is_caller_direct(lhs) && !expr_contains_caller(rhs) && !expr_contains_origin(rhs) {
                return Some(u64::from(authorized));
            }
            if is_caller_direct(rhs) && !expr_contains_caller(lhs) && !expr_contains_origin(lhs) {
                return Some(u64::from(authorized));
            }
            let a = eval_auth_value(lhs, authorized)?;
            let b = eval_auth_value(rhs, authorized)?;
            Some(u64::from(a == b))
        }
        Expr::BinOp { op, lhs, rhs } => {
            let a = eval_auth_value(lhs, authorized)?;
            let b = eval_auth_value(rhs, authorized)?;
            let v = match op {
                BinOpKind::And => a & b,
                BinOpKind::Or => a | b,
                BinOpKind::Xor => a ^ b,
                BinOpKind::Add => a.wrapping_add(b),
                BinOpKind::Sub => a.wrapping_sub(b),
                BinOpKind::Mul => a.wrapping_mul(b),
                BinOpKind::Lt => u64::from(a < b),
                BinOpKind::Gt => u64::from(a > b),
                _ => return None,
            };
            Some(v)
        }
        Expr::Sload(slot)
            if expr_contains_caller(slot)
                && !expr_contains_origin(slot)
                && !expr_contains_arg(slot, 0) =>
        {
            Some(u64::from(authorized))
        }
        _ => None,
    }
}

fn auth_condition_authorized_truth(cond: &Expr) -> Option<bool> {
    if expr_contains_origin(cond) || !expr_contains_caller(cond) {
        return None;
    }
    let auth_val = eval_auth_value(cond, true)?;
    let unauth_val = eval_auth_value(cond, false)?;
    let auth_truth = auth_val != 0;
    let unauth_truth = unauth_val != 0;
    if auth_truth == unauth_truth {
        return None;
    }
    Some(auth_truth)
}

fn eval_lock_value(expr: &Expr, lock_slot: &Expr, read_value: u64) -> Option<u64> {
    match expr {
        Expr::Const(v) => Some(*v),
        Expr::Sload(slot) | Expr::Tload(slot) if slot.as_ref() == lock_slot => Some(read_value),
        Expr::Unary {
            op: UnOpKind::IsZero,
            arg,
        } => Some(u64::from(eval_lock_value(arg, lock_slot, read_value)? == 0)),
        Expr::Unary {
            op: UnOpKind::Not,
            arg,
        } => Some(!eval_lock_value(arg, lock_slot, read_value)?),
        Expr::BinOp { op, lhs, rhs } => {
            let a = eval_lock_value(lhs, lock_slot, read_value)?;
            let b = eval_lock_value(rhs, lock_slot, read_value)?;
            match op {
                BinOpKind::Eq => Some(u64::from(a == b)),
                BinOpKind::And => Some(a & b),
                BinOpKind::Or => Some(a | b),
                BinOpKind::Xor => Some(a ^ b),
                BinOpKind::Lt => Some(u64::from(a < b)),
                BinOpKind::Gt => Some(u64::from(a > b)),
                BinOpKind::Add => Some(a.wrapping_add(b)),
                BinOpKind::Sub => Some(a.wrapping_sub(b)),
                _ => None,
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Lock discovery (balanced storage or transient reentrancy lock)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LockSlot {
    slot: Expr,
    transient: bool,
    guard_block: usize,
    acquisition: Event,
    release: Event,
    unlocked_value: u64,
    locked_value: u64,
}

fn slot_const_eq(a: &Expr, b: &Expr) -> bool {
    a == b
}

fn lock_literal_value(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(v) => Some(*v),
        _ => None,
    }
}

fn discover_locks(f: &FunctionView, events: &[&Event]) -> Vec<LockSlot> {
    let mut candidate_slots = BTreeSet::new();
    for event in events {
        if matches!(event.kind, EventKind::Tstore | EventKind::Sstore)
            && let Some(slot) = &event.slot
            && matches!(slot, Expr::Const(_))
        {
            candidate_slots.insert(slot.clone());
        }
    }

    let mut locks = Vec::new();
    for slot in candidate_slots {
        for transient in [true, false] {
            let store_kind = if transient {
                EventKind::Tstore
            } else {
                EventKind::Sstore
            };
            let load_kind = if transient {
                EventKind::Tload
            } else {
                EventKind::Sload
            };
            let stores: Vec<Event> = events
                .iter()
                .filter(|e| {
                    e.kind == store_kind && e.slot.as_ref().is_some_and(|s| slot_const_eq(s, &slot))
                })
                .map(|e| (*e).clone())
                .collect();
            let mut values: BTreeSet<u64> = BTreeSet::new();
            for store in &stores {
                if let Some(v) = store.value.as_ref().and_then(lock_literal_value) {
                    values.insert(v);
                }
            }
            // A balanced lock has distinct locked and unlocked sentinel values.
            if values.len() < 2 {
                continue;
            }
            let values: Vec<u64> = values.into_iter().collect();

            let mut found = None;
            for block in f.blocks.values() {
                let Some(cond) = &block.jumpi_cond else {
                    continue;
                };
                let has_read = block.events.iter().any(|e| {
                    e.kind == load_kind && e.slot.as_ref().is_some_and(|s| slot_const_eq(s, &slot))
                });
                if !has_read {
                    continue;
                }
                let Some((true_pc, false_pc)) = f.branch_targets(block.pc) else {
                    continue;
                };
                'values: for &unlocked_value in &values {
                    let Some(unlocked_raw) = eval_lock_value(cond, &slot, unlocked_value) else {
                        continue;
                    };
                    let unlocked_truth = unlocked_raw != 0;
                    let unlocked_pc = if unlocked_truth { true_pc } else { false_pc };
                    for &locked_value in &values {
                        if locked_value == unlocked_value {
                            continue;
                        }
                        let Some(locked_raw) = eval_lock_value(cond, &slot, locked_value) else {
                            continue;
                        };
                        let locked_truth = locked_raw != 0;
                        if locked_truth == unlocked_truth {
                            continue;
                        }
                        let locked_pc = if locked_truth { true_pc } else { false_pc };
                        let Some(acquisition) = stores.iter().find(|s| {
                            if s.value.as_ref().and_then(lock_literal_value) != Some(locked_value) {
                                return false;
                            }
                            let targets: BTreeSet<usize> = [s.block_pc].into_iter().collect();
                            f.can_reach_any(unlocked_pc, &targets)
                                && !f.can_reach_any(locked_pc, &targets)
                        }) else {
                            continue;
                        };
                        if !f.dominates(block.pc, acquisition.block_pc) {
                            continue;
                        }
                        let Some(release) = stores.iter().find(|s| {
                            s.insn_idx > acquisition.insn_idx
                                && s.value.as_ref().and_then(lock_literal_value)
                                    == Some(unlocked_value)
                        }) else {
                            continue;
                        };
                        found = Some(LockSlot {
                            slot: slot.clone(),
                            transient,
                            guard_block: block.pc,
                            acquisition: acquisition.clone(),
                            release: release.clone(),
                            unlocked_value,
                            locked_value,
                        });
                        break 'values;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            if let Some(lock) = found {
                locks.push(lock);
            }
        }
    }
    locks
}

fn lock_protects_call(f: &FunctionView, lock: &LockSlot, call: &Event) -> bool {
    if !f.dominates(lock.guard_block, call.block_pc) {
        return false;
    }
    // Acquisition must happen before or in an ancestor of the callback block.
    let acq_before = if lock.acquisition.block_pc == call.block_pc {
        lock.acquisition.pc < call.pc
    } else {
        f.dominates(lock.acquisition.block_pc, call.block_pc)
    };
    if !acq_before {
        return false;
    }
    // Release must be reachable after the callback (balanced lock).
    let release_after = if lock.release.block_pc == call.block_pc {
        lock.release.pc > call.pc
    } else {
        f.can_reach_any(
            call.block_pc,
            &[lock.release.block_pc].into_iter().collect(),
        )
    };
    if !release_after {
        return false;
    }
    // Guard's unlocked branch must reach the callback while the locked branch must not.
    let Some(block) = f.blocks.get(&lock.guard_block) else {
        return false;
    };
    let Some(cond) = &block.jumpi_cond else {
        return false;
    };
    let Some((true_pc, false_pc)) = f.branch_targets(lock.guard_block) else {
        return false;
    };
    let unlocked = match eval_lock_value(cond, &lock.slot, lock.unlocked_value) {
        Some(v) => v != 0,
        None => return false,
    };
    let locked = match eval_lock_value(cond, &lock.slot, lock.locked_value) {
        Some(v) => v != 0,
        None => return false,
    };
    if unlocked == locked {
        return false;
    }
    let unlocked_pc = if unlocked { true_pc } else { false_pc };
    let locked_pc = if locked { true_pc } else { false_pc };
    let call_blocks: BTreeSet<usize> = [call.block_pc].into_iter().collect();
    f.can_reach_any(unlocked_pc, &call_blocks) && !f.can_reach_any(locked_pc, &call_blocks)
}

// ---------------------------------------------------------------------------
// Detector 1: Erc1155BatchLengthMismatch
// ---------------------------------------------------------------------------

fn expected_length_heads(selector: u32) -> Option<(u64, u64)> {
    match selector {
        SEL_SAFE_BATCH_TRANSFER_FROM => Some((0x44, 0x64)),
        SEL_BALANCE_OF_BATCH => Some((0x04, 0x24)),
        SEL_MINT_BATCH => Some((0x24, 0x44)),
        _ => None,
    }
}

fn detect_batch_length_mismatch(f: &FunctionView) -> Option<Finding> {
    if !matches!(
        f.selector,
        SEL_SAFE_BATCH_TRANSFER_FROM | SEL_BALANCE_OF_BATCH | SEL_MINT_BATCH
    ) {
        return None;
    }
    let events = f.all_events();
    let mut sources: BTreeMap<Expr, (usize, u64)> = BTreeMap::new();
    for event in &events {
        if event.kind != EventKind::CalldataLoad {
            continue;
        }
        let Some(offset) = event.offset.as_ref() else {
            continue;
        };
        let expr = Expr::CalldataLoad(Box::new(offset.clone()));
        if let Some(source) = length_source_of(&expr)
            && let Some(head) = head_slot_of_source(&source)
        {
            sources.entry(source).or_insert((event.pc, head));
        }
    }
    if sources.len() < 2 {
        return None;
    }

    let mut pair: Option<(Expr, Expr, usize)> = None;
    if let Some((h1, h2)) = expected_length_heads(f.selector) {
        let mut found1 = None;
        let mut found2 = None;
        for (source, (pc, head)) in &sources {
            if *head == h1 {
                found1 = Some((source.clone(), *pc));
            }
            if *head == h2 {
                found2 = Some((source.clone(), *pc));
            }
        }
        if let (Some((s1, p1)), Some((s2, p2))) = (found1, found2) {
            pair = Some((s1, s2, p1.min(p2)));
        }
    }
    if pair.is_none() {
        let mut iter = sources.iter();
        let (s1, (p1, _)) = iter.next()?;
        let (s2, (p2, _)) = iter.next()?;
        pair = Some((s1.clone(), s2.clone(), (*p1).min(*p2)));
    }
    let (source_a, source_b, finding_pc) = pair?;

    let loop_headers = f.loop_headers();
    if loop_headers.is_empty() {
        return None;
    }

    let protected = f.blocks.values().any(|block| {
        if !f.dominates(block.pc, *loop_headers.iter().next().unwrap_or(&block.pc)) {
            return false;
        }
        if !loop_headers.iter().all(|&h| f.dominates(block.pc, h)) {
            return false;
        }
        let Some(cond) = &block.jumpi_cond else {
            return false;
        };
        let match_pair = |a: &Expr, b: &Expr| -> bool {
            let sa = length_source_of(a);
            let sb = length_source_of(b);
            match (sa, sb) {
                (Some(x), Some(y)) => {
                    (x == source_a && y == source_b) || (x == source_b && y == source_a)
                }
                _ => false,
            }
        };
        let Some(true_when_equal) = condition_true_when_equal(cond, &match_pair) else {
            return false;
        };
        let Some((true_pc, false_pc)) = f.branch_targets(block.pc) else {
            return false;
        };
        let allowed_pc = if true_when_equal { true_pc } else { false_pc };
        let blocked_pc = if true_when_equal { false_pc } else { true_pc };
        f.can_reach_any(allowed_pc, &loop_headers) && !f.can_reach_any(blocked_pc, &loop_headers)
    });
    if protected {
        return None;
    }
    Some(Finding {
        detector: Detector::Erc1155BatchLengthMismatch,
        severity: Detector::Erc1155BatchLengthMismatch.severity(),
        selector: selector_string(f.selector),
        entry_pc: f.entry_pc,
        pc: finding_pc,
        detail: Detector::Erc1155BatchLengthMismatch.summary().to_string(),
    })
}

// ---------------------------------------------------------------------------
// Detector 2: Erc1155SelfTransferBalanceInflation
// ---------------------------------------------------------------------------

fn value_matches_balance_update(value: &Expr, op: BinOpKind, slot: &Expr, amount_arg: u64) -> bool {
    let Expr::BinOp {
        op: actual_op,
        lhs,
        rhs,
    } = value
    else {
        return false;
    };
    if *actual_op != op {
        return false;
    }
    let load = Expr::Sload(Box::new(slot.clone()));
    let lhs = lhs.as_ref();
    let rhs = rhs.as_ref();
    let load_matches = |e: &Expr| e == &load || expr_contains(e, &|x| x == &load);
    let amount_matches = |e: &Expr| expr_contains_arg(e, amount_arg);
    (load_matches(lhs) && amount_matches(rhs)) || (load_matches(rhs) && amount_matches(lhs))
}

fn detect_self_transfer_inflation(f: &FunctionView) -> Option<Finding> {
    if f.selector != SEL_SAFE_TRANSFER_FROM {
        return None;
    }
    const ARG_FROM: u64 = 0x04;
    const ARG_TO: u64 = 0x24;
    const ARG_AMOUNT: u64 = 0x64;

    let events = f.all_events();
    let loads: Vec<&Event> = events
        .iter()
        .filter(|e| e.kind == EventKind::Sload)
        .copied()
        .collect();
    let stores: Vec<&Event> = events
        .iter()
        .filter(|e| e.kind == EventKind::Sstore)
        .copied()
        .collect();

    let is_from_slot =
        |slot: &Expr| expr_contains_arg(slot, ARG_FROM) && !expr_contains_arg(slot, ARG_TO);
    let is_to_slot =
        |slot: &Expr| expr_contains_arg(slot, ARG_TO) && !expr_contains_arg(slot, ARG_FROM);

    for from_store in &stores {
        let Some(from_slot) = &from_store.slot else {
            continue;
        };
        if !is_from_slot(from_slot) {
            continue;
        }
        if !from_store
            .value
            .as_ref()
            .is_some_and(|v| value_matches_balance_update(v, BinOpKind::Sub, from_slot, ARG_AMOUNT))
        {
            continue;
        }
        for to_store in &stores {
            let Some(to_slot) = &to_store.slot else {
                continue;
            };
            if !is_to_slot(to_slot) || to_slot == from_slot {
                continue;
            }
            if to_store.insn_idx <= from_store.insn_idx {
                continue;
            }
            if !to_store.value.as_ref().is_some_and(|v| {
                value_matches_balance_update(v, BinOpKind::Add, to_slot, ARG_AMOUNT)
            }) {
                continue;
            }
            // The stored values must be computed from the latest reads of their slots,
            // and both reads must happen before the from-slot write. Looking at the latest
            // read before the to-slot write avoids pairing an unrelated early read of `to`
            // (or an isApprovedForAll allowance read, which uses a different slot).
            let from_loaded_early = loads
                .iter()
                .any(|l| l.slot.as_ref() == Some(from_slot) && l.insn_idx < from_store.insn_idx);
            if !from_loaded_early {
                continue;
            }
            let Some(to_load) = loads
                .iter()
                .filter(|l| l.slot.as_ref() == Some(to_slot) && l.insn_idx < to_store.insn_idx)
                .max_by_key(|l| l.insn_idx)
            else {
                continue;
            };
            if to_load.insn_idx >= from_store.insn_idx {
                continue;
            }

            let protected_blocks: BTreeSet<usize> = [from_store.block_pc, to_store.block_pc]
                .into_iter()
                .collect();
            let guarded = f.blocks.values().any(|block| {
                if !protected_blocks
                    .iter()
                    .all(|&bpc| f.dominates(block.pc, bpc))
                {
                    return false;
                }
                let Some(cond) = &block.jumpi_cond else {
                    return false;
                };
                let match_pair = |a: &Expr, b: &Expr| -> bool {
                    let (oa, ob) = (arg_offset(a), arg_offset(b));
                    matches!(
                        (oa, ob),
                        (Some(x), Some(y))
                            if (x == ARG_FROM && y == ARG_TO)
                                || (x == ARG_TO && y == ARG_FROM)
                    )
                };
                let Some(true_when_equal) = condition_true_when_equal(cond, &match_pair) else {
                    return false;
                };
                let Some((true_pc, false_pc)) = f.branch_targets(block.pc) else {
                    return false;
                };
                let equal_pc = if true_when_equal { true_pc } else { false_pc };
                let non_equal_pc = if true_when_equal { false_pc } else { true_pc };
                !f.can_reach_any(equal_pc, &protected_blocks)
                    && f.can_reach_any(non_equal_pc, &protected_blocks)
            });
            if guarded {
                continue;
            }
            return Some(Finding {
                detector: Detector::Erc1155SelfTransferBalanceInflation,
                severity: Detector::Erc1155SelfTransferBalanceInflation.severity(),
                selector: selector_string(f.selector),
                entry_pc: f.entry_pc,
                pc: from_store.pc.min(to_store.pc),
                detail: Detector::Erc1155SelfTransferBalanceInflation
                    .summary()
                    .to_string(),
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Detector 3: Erc1155CallbackBeforeStateUpdateReentrancy
// ---------------------------------------------------------------------------

fn detect_callback_reentrancy(f: &FunctionView) -> Option<Finding> {
    if !matches!(
        f.selector,
        SEL_SAFE_TRANSFER_FROM | SEL_SAFE_BATCH_TRANSFER_FROM | SEL_MINT_BATCH
    ) {
        return None;
    }
    let events = f.all_events();
    let locks = discover_locks(f, &events);
    let storage_lock_slots: BTreeSet<Expr> = locks
        .iter()
        .filter(|l| !l.transient)
        .map(|l| l.slot.clone())
        .collect();

    let callbacks: Vec<Event> = events
        .iter()
        .filter(|e| {
            e.kind == EventKind::Call
                && e.call_opcode == Some(0xf1)
                && e.magic.is_some_and(is_receiver_magic)
        })
        .map(|e| (*e).clone())
        .collect();
    if callbacks.is_empty() {
        return None;
    }

    let state_stores: Vec<&Event> = events
        .iter()
        .filter(|e| {
            if e.kind != EventKind::Sstore {
                return false;
            }
            if let Some(slot) = &e.slot {
                if storage_lock_slots.contains(slot) {
                    return false;
                }
                // Literal constant writes to constant slots are lock plumbing
                // (including unbalanced/write-only locks), not balance or supply state.
                if matches!(slot, Expr::Const(_)) && e.value.as_ref().is_some_and(is_literal_const)
                {
                    return false;
                }
            }
            true
        })
        .copied()
        .collect();

    for call in &callbacks {
        if locks.iter().any(|lock| lock_protects_call(f, lock, call)) {
            continue;
        }
        let prior_update = state_stores.iter().any(|store| {
            if store.block_pc == call.block_pc {
                store.pc < call.pc
            } else {
                f.dominates(store.block_pc, call.block_pc)
            }
        });
        if prior_update {
            continue;
        }
        let later_update = state_stores.iter().any(|store| {
            if store.block_pc == call.block_pc {
                store.pc > call.pc
            } else {
                f.can_reach_any(call.block_pc, &[store.block_pc].into_iter().collect())
            }
        });
        if later_update {
            return Some(Finding {
                detector: Detector::Erc1155CallbackBeforeStateUpdateReentrancy,
                severity: Detector::Erc1155CallbackBeforeStateUpdateReentrancy.severity(),
                selector: selector_string(f.selector),
                entry_pc: f.entry_pc,
                pc: call.pc,
                detail: Detector::Erc1155CallbackBeforeStateUpdateReentrancy
                    .summary()
                    .to_string(),
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Detector 4: UnprotectedErc1155MintOrUriAdmin
// ---------------------------------------------------------------------------

fn detect_unprotected_admin(f: &FunctionView) -> Option<Finding> {
    if !matches!(f.selector, SEL_MINT_BATCH | SEL_SET_URI) {
        return None;
    }
    let events = f.all_events();
    let mutation_blocks: BTreeSet<usize> = events
        .iter()
        .filter(|e| e.kind == EventKind::Sstore)
        .map(|e| e.block_pc)
        .collect();
    if mutation_blocks.is_empty() {
        return None;
    }
    let first_mutation_pc = events
        .iter()
        .filter(|e| e.kind == EventKind::Sstore)
        .map(|e| e.pc)
        .min()?;

    let protected = f.blocks.values().any(|block| {
        if !mutation_blocks
            .iter()
            .all(|&bpc| f.dominates(block.pc, bpc))
        {
            return false;
        }
        let Some(cond) = &block.jumpi_cond else {
            return false;
        };
        let Some(authorized_truth) = auth_condition_authorized_truth(cond) else {
            return false;
        };
        let Some((true_pc, false_pc)) = f.branch_targets(block.pc) else {
            return false;
        };
        let authorized_pc = if authorized_truth { true_pc } else { false_pc };
        let unauthorized_pc = if authorized_truth { false_pc } else { true_pc };
        f.can_reach_any(authorized_pc, &mutation_blocks)
            && !f.can_reach_any(unauthorized_pc, &mutation_blocks)
    });
    if protected {
        return None;
    }
    Some(Finding {
        detector: Detector::UnprotectedErc1155MintOrUriAdmin,
        severity: Detector::UnprotectedErc1155MintOrUriAdmin.severity(),
        selector: selector_string(f.selector),
        entry_pc: f.entry_pc,
        pc: first_mutation_pc,
        detail: Detector::UnprotectedErc1155MintOrUriAdmin
            .summary()
            .to_string(),
    })
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

fn selector_string(selector: u32) -> String {
    format!("0x{selector:08x}")
}

fn selector_from_hex(s: &str) -> Option<u32> {
    let hex = s.strip_prefix("0x")?;
    u32::from_str_radix(hex, 16).ok()
}

pub fn analyze_erc1155(bytecode: &[u8]) -> Erc1155Report {
    let (contract, insns, cfg) = evm_re::analyze_bytecode(bytecode);
    let mut selectors = Vec::new();
    let mut findings = Vec::new();
    let mut analyzed = 0usize;

    for function in &contract.dispatch.functions {
        if analyzed >= MAX_FUNCTIONS {
            break;
        }
        let Some(selector) = selector_from_hex(&function.selector) else {
            continue;
        };
        analyzed += 1;
        selectors.push(function.selector.clone());
        let view = FunctionView::build(selector, function.entry_pc, &insns, &cfg);
        if view.blocks.is_empty() {
            continue;
        }
        if let Some(finding) = detect_batch_length_mismatch(&view) {
            findings.push(finding);
        }
        if let Some(finding) = detect_self_transfer_inflation(&view) {
            findings.push(finding);
        }
        if let Some(finding) = detect_callback_reentrancy(&view) {
            findings.push(finding);
        }
        if let Some(finding) = detect_unprotected_admin(&view) {
            findings.push(finding);
        }
    }

    findings.sort_by(|a, b| {
        a.selector
            .cmp(&b.selector)
            .then(a.detector.cmp(&b.detector))
            .then(a.entry_pc.cmp(&b.entry_pc))
            .then(a.pc.cmp(&b.pc))
    });
    findings.dedup_by(|a, b| a.selector == b.selector && a.detector == b.detector && a.pc == b.pc);
    selectors.sort();
    selectors.dedup();

    Erc1155Report {
        schema: "evm-atlas.erc1155-research.v1".to_string(),
        codehash: contract.codehash,
        exec_len: contract.exec_len,
        selectors,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Minimal bytecode assembler for synthetic ERC-1155 fixtures
// ---------------------------------------------------------------------------

const OP_STOP: u8 = 0x00;
const OP_ADD: u8 = 0x01;
const OP_SUB: u8 = 0x03;
const OP_LT: u8 = 0x10;
const OP_EQ: u8 = 0x14;
const OP_ISZERO: u8 = 0x15;
const OP_SHR: u8 = 0x1c;
const OP_SHA3: u8 = 0x20;
const OP_ORIGIN: u8 = 0x32;
const OP_CALLER: u8 = 0x33;
const OP_CALLDATALOAD: u8 = 0x35;
const OP_CALLDATASIZE: u8 = 0x36;
const OP_POP: u8 = 0x50;
const OP_MLOAD: u8 = 0x51;
const OP_MSTORE: u8 = 0x52;
const OP_SLOAD: u8 = 0x54;
const OP_SSTORE: u8 = 0x55;
const OP_JUMP: u8 = 0x56;
const OP_JUMPI: u8 = 0x57;
const OP_JUMPDEST: u8 = 0x5b;
const OP_TLOAD: u8 = 0x5c;
const OP_TSTORE: u8 = 0x5d;
const OP_CALL: u8 = 0xf1;
const OP_RETURN: u8 = 0xf3;
const OP_STATICCALL: u8 = 0xfa;
const OP_REVERT: u8 = 0xfd;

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

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.code.push(value);
    }

    fn push_u64(&mut self, value: u64) {
        if value <= 0xff {
            self.push1(value as u8);
        } else if value <= 0xffff {
            self.op(0x61);
            self.code.extend_from_slice(&(value as u16).to_be_bytes());
        } else {
            let bytes = value.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let sig = &bytes[first..];
            self.op(0x5f + sig.len() as u8);
            self.code.extend_from_slice(sig);
        }
    }

    fn push_selector(&mut self, selector: u32) {
        self.op(0x63); // PUSH4
        self.code.extend_from_slice(&selector.to_be_bytes());
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.op(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jump(&mut self, label: &str) {
        self.push_label(label);
        self.op(OP_JUMP);
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(OP_JUMPI);
    }

    fn label(&mut self, label: &str) {
        self.labels.insert(label.to_string(), self.code.len());
        self.op(OP_JUMPDEST);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self.labels.get(&label).copied().unwrap_or(0);
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_load_arg(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(OP_CALLDATALOAD);
}

fn emit_nested_slot(asm: &mut Asm, account_arg: u64, id_arg: u64, base_slot: u64) {
    // inner = keccak256(abi.encode(id, base_slot))
    emit_load_arg(asm, id_arg);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(base_slot);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    // mem[0x20] = inner
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    // mem[0x00] = account
    emit_load_arg(asm, account_arg);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    // slot is on stack
}

fn emit_sload_nested(asm: &mut Asm, account_arg: u64, id_arg: u64, base_slot: u64) {
    emit_nested_slot(asm, account_arg, id_arg, base_slot);
    asm.op(OP_SLOAD);
}

fn emit_sstore_nested(asm: &mut Asm, account_arg: u64, id_arg: u64, base_slot: u64) {
    emit_nested_slot(asm, account_arg, id_arg, base_slot);
    asm.op(OP_SSTORE);
}

fn emit_length_load(asm: &mut Asm, head_slot: u64) {
    emit_load_arg(asm, head_slot);
    asm.push_u64(4);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATALOAD);
}

fn emit_revert(asm: &mut Asm) {
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(OP_REVERT);
}

fn emit_return(asm: &mut Asm) {
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(OP_RETURN);
}

fn emit_dispatcher(asm: &mut Asm, functions: &[(u32, &str)]) {
    // Standard Solidity selector preamble.
    asm.push_u64(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("dispatch_revert");
    asm.push_u64(0);
    asm.op(OP_CALLDATALOAD);
    asm.push1(0xe0);
    asm.op(OP_SHR);
    for (selector, label) in functions {
        asm.op(0x80); // DUP1
        asm.push_selector(*selector);
        asm.op(OP_EQ);
        asm.jumpi(label);
    }
    asm.jump("dispatch_revert");
}

fn build_contract(functions: &[(u32, &str)], emit_bodies: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, functions);
    emit_bodies(&mut asm);
    asm.label("dispatch_revert");
    emit_revert(&mut asm);
    asm.finish()
}

fn emit_self_transfer_body(asm: &mut Asm, sequential: bool) {
    const BASE: u64 = 0x02;
    const ID: u64 = 0x44;
    if sequential {
        // amount; fromBal = sload(fromSlot); fromNew = fromBal - amount; sstore(fromSlot)
        emit_load_arg(asm, 0x64);
        emit_sload_nested(asm, 0x04, ID, BASE);
        asm.op(OP_SUB);
        emit_sstore_nested(asm, 0x04, ID, BASE);
        // amount; toBal = sload(toSlot); toNew = toBal + amount; sstore(toSlot)
        emit_load_arg(asm, 0x64);
        emit_sload_nested(asm, 0x24, ID, BASE);
        asm.op(OP_ADD);
        emit_sstore_nested(asm, 0x24, ID, BASE);
    } else {
        // fromBal = sload(fromSlot); toBal = sload(toSlot) -- both loaded before write!
        emit_sload_nested(asm, 0x04, ID, BASE);
        emit_sload_nested(asm, 0x24, ID, BASE);
        asm.push_u64(0xa0);
        asm.op(OP_MSTORE);
        asm.push_u64(0x80);
        asm.op(OP_MSTORE);
        // sstore(fromSlot, fromBal - amount)
        emit_load_arg(asm, 0x64);
        asm.push_u64(0x80);
        asm.op(OP_MLOAD);
        asm.op(OP_SUB);
        emit_sstore_nested(asm, 0x04, ID, BASE);
        // sstore(toSlot, toBal + amount)
        emit_load_arg(asm, 0x64);
        asm.push_u64(0xa0);
        asm.op(OP_MLOAD);
        asm.op(OP_ADD);
        emit_sstore_nested(asm, 0x24, ID, BASE);
    }
}

fn emit_call_with_magic(asm: &mut Asm, magic: u32, opcode: u8, pop_status: bool) {
    asm.push_selector(magic);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    for _ in 0..7 {
        asm.push_u64(0);
    }
    asm.op(opcode);
    if pop_status {
        asm.op(OP_POP);
    }
}

fn emit_callback_call(asm: &mut Asm, magic: u32) {
    emit_call_with_magic(asm, magic, OP_CALL, true);
}

fn emit_allowance_sload(asm: &mut Asm, owner_arg: u64, base_slot: u64) {
    // allowance slot = keccak(owner, keccak(CALLER, base_slot))
    asm.op(OP_CALLER);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(base_slot);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    emit_load_arg(asm, owner_arg);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.op(OP_SLOAD);
    asm.op(OP_POP);
}

fn emit_balance_update(asm: &mut Asm, account_arg: u64, id_arg: u64, base_slot: u64) {
    emit_load_arg(asm, 0x64);
    emit_sstore_nested(asm, account_arg, id_arg, base_slot);
}

fn emit_owner_guard(asm: &mut Asm, use_origin: bool, inverted: bool, ok_label: &str) {
    if use_origin {
        asm.op(OP_ORIGIN);
    } else {
        asm.op(OP_CALLER);
    }
    asm.push_u64(0);
    asm.op(OP_SLOAD);
    asm.op(OP_EQ);
    if inverted {
        // Inverted: equal (owner) reverts, non-owner continues to the body.
        asm.jumpi("guard_revert");
        asm.jump(ok_label);
    } else {
        asm.jumpi(ok_label);
        emit_revert(asm);
        asm.label(ok_label);
    }
}

fn emit_minter_guard(asm: &mut Asm, ok_label: &str) {
    asm.op(OP_CALLER);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(0x05);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.op(OP_SLOAD);
    asm.op(OP_ISZERO);
    asm.jumpi("guard_revert");
    asm.label(ok_label);
}

fn emit_vyper_minter_guard(asm: &mut Asm, revert_label: &str) {
    // Vyper-style mapping: reversed word order keccak(slot || CALLER) in scratch memory.
    asm.push_u64(0x05);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.op(OP_CALLER);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.op(OP_SLOAD);
    asm.op(OP_ISZERO);
    asm.jumpi(revert_label);
}

fn emit_has_role_guard(asm: &mut Asm, role: u64, base_slot: u64, revert_label: &str) {
    // roles[role][CALLER] = SLOAD(keccak(CALLER, keccak(role, base_slot)))
    asm.push_u64(role);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(base_slot);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.push_u64(0x20);
    asm.op(OP_MSTORE);
    asm.op(OP_CALLER);
    asm.push_u64(0);
    asm.op(OP_MSTORE);
    asm.push_u64(0x40);
    asm.push_u64(0);
    asm.op(OP_SHA3);
    asm.op(OP_SLOAD);
    asm.op(OP_ISZERO);
    asm.jumpi(revert_label);
}

fn emit_lock_guard_and_acquire_value(
    asm: &mut Asm,
    slot: u64,
    locked_value: u64,
    transient: bool,
    revert_label: &str,
) {
    let load = if transient { OP_TLOAD } else { OP_SLOAD };
    let store = if transient { OP_TSTORE } else { OP_SSTORE };
    asm.push_u64(slot);
    asm.op(load);
    asm.push_u64(locked_value);
    asm.op(OP_EQ);
    asm.jumpi(revert_label);
    asm.push_u64(locked_value);
    asm.push_u64(slot);
    asm.op(store);
}

fn emit_lock_release_value(asm: &mut Asm, slot: u64, unlocked_value: u64, transient: bool) {
    let store = if transient { OP_TSTORE } else { OP_SSTORE };
    asm.push_u64(unlocked_value);
    asm.push_u64(slot);
    asm.op(store);
}

fn emit_storage_lock_guard_and_acquire(asm: &mut Asm, slot: u64, unlocked_label: &str) {
    asm.push_u64(slot);
    asm.op(OP_SLOAD);
    asm.op(OP_ISZERO);
    asm.jumpi(unlocked_label);
    emit_revert(asm);
    asm.label(unlocked_label);
    asm.push_u64(1);
    asm.push_u64(slot);
    asm.op(OP_SSTORE);
}

fn emit_storage_lock_release(asm: &mut Asm, slot: u64) {
    asm.push_u64(0);
    asm.push_u64(slot);
    asm.op(OP_SSTORE);
}

fn emit_transient_lock_guard_and_acquire(asm: &mut Asm, slot: u64, unlocked_label: &str) {
    asm.push_u64(slot);
    asm.op(OP_TLOAD);
    asm.op(OP_ISZERO);
    asm.jumpi(unlocked_label);
    emit_revert(asm);
    asm.label(unlocked_label);
    asm.push_u64(1);
    asm.push_u64(slot);
    asm.op(OP_TSTORE);
}

fn emit_transient_lock_release(asm: &mut Asm, slot: u64) {
    asm.push_u64(0);
    asm.push_u64(slot);
    asm.op(OP_TSTORE);
}

// ---------------------------------------------------------------------------
// Fixture constructors
// ---------------------------------------------------------------------------

fn clean_oz_erc1155() -> Vec<u8> {
    let funcs = [
        (SEL_SAFE_TRANSFER_FROM, "f_safe_transfer"),
        (SEL_SAFE_BATCH_TRANSFER_FROM, "f_safe_batch"),
        (SEL_BALANCE_OF, "f_balance_of"),
        (SEL_BALANCE_OF_BATCH, "f_balance_batch"),
        (SEL_SET_APPROVAL_FOR_ALL, "f_set_approval"),
        (SEL_IS_APPROVED_FOR_ALL, "f_is_approved"),
        (SEL_MINT_BATCH, "f_mint_batch"),
        (SEL_SET_URI, "f_set_uri"),
    ];
    build_contract(&funcs, |asm| {
        // safeTransferFrom: sequential from-write-before-to-read + CEI callback.
        asm.label("f_safe_transfer");
        emit_self_transfer_body(asm, true);
        emit_callback_call(asm, MAGIC_ON_ERC1155_RECEIVED);
        asm.op(OP_STOP);

        // safeBatchTransferFrom: dominating EQ(lenIds, lenAmounts) guard + CEI callback.
        asm.label("f_safe_batch");
        emit_length_load(asm, 0x44);
        emit_length_load(asm, 0x64);
        asm.op(OP_EQ);
        asm.jumpi("batch_ok");
        emit_revert(asm);
        asm.label("batch_ok");
        // Synthetic loop body with an SSTORE before the callback.
        asm.label("batch_loop");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        emit_callback_call(asm, MAGIC_ON_ERC1155_BATCH_RECEIVED);
        // Keep the CFG acyclic but still represent a loop header/body pair.
        asm.push_u64(0);
        asm.op(OP_CALLDATALOAD);
        asm.jumpi("batch_loop");
        asm.op(OP_STOP);

        // balanceOfBatch: dominating equality guard.
        asm.label("f_balance_batch");
        emit_length_load(asm, 0x04);
        emit_length_load(asm, 0x24);
        asm.op(OP_EQ);
        asm.jumpi("balance_ok");
        emit_revert(asm);
        asm.label("balance_ok");
        asm.label("balance_loop");
        emit_load_arg(asm, 0x04);
        asm.op(OP_POP);
        asm.jumpi("balance_loop");
        asm.op(OP_STOP);

        // balanceOf.
        asm.label("f_balance_of");
        emit_sload_nested(asm, 0x04, 0x24, 0x02);
        asm.op(OP_STOP);

        // setApprovalForAll: caller-keyed SSTORE.
        asm.label("f_set_approval");
        asm.op(OP_CALLER);
        asm.push_u64(0);
        asm.op(OP_MSTORE);
        asm.push_u64(0x07);
        asm.push_u64(0x20);
        asm.op(OP_MSTORE);
        asm.push_u64(0x40);
        asm.push_u64(0);
        asm.op(OP_SHA3);
        asm.push_u64(1);
        asm.op(OP_SSTORE);
        asm.op(OP_STOP);

        // isApprovedForAll.
        asm.label("f_is_approved");
        emit_sload_nested(asm, 0x04, 0x24, 0x07);
        asm.op(OP_STOP);

        // mintBatch: minter mapping guard, then CEI callback after mint SSTORE.
        asm.label("f_mint_batch");
        emit_minter_guard(asm, "mint_ok");
        emit_balance_update(asm, 0x04, 0x24, 0x02);
        emit_callback_call(asm, MAGIC_ON_ERC1155_BATCH_RECEIVED);
        asm.op(OP_STOP);

        // setURI: onlyOwner caller guard.
        asm.label("f_set_uri");
        emit_owner_guard(asm, false, false, "uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.op(OP_STOP);

        asm.label("guard_revert");
        emit_revert(asm);
    })
}

fn batch_function_contract(selector: u32, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    build_contract(&[(selector, "f_body")], |asm| {
        asm.label("f_body");
        body(asm);
        asm.op(OP_STOP);
    })
}

fn self_transfer_contract(body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    build_contract(&[(SEL_SAFE_TRANSFER_FROM, "f_body")], |asm| {
        asm.label("f_body");
        body(asm);
        asm.op(OP_STOP);
    })
}

fn admin_contract(selector: u32, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    build_contract(&[(selector, "f_body")], |asm| {
        asm.label("f_body");
        body(asm);
        asm.op(OP_STOP);
    })
}

fn emit_simple_loop(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push_u64(0);
    asm.op(OP_CALLDATALOAD);
    asm.jumpi(label);
}

fn vuln_batch_length(selector: u32, heads: (u64, u64)) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_length_load(asm, heads.0);
        asm.op(OP_POP);
        emit_length_load(asm, heads.1);
        asm.op(OP_POP);
        emit_simple_loop(asm, "len_loop");
    })
}

fn guarded_batch_length(selector: u32, heads: (u64, u64), inverted: bool) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_length_load(asm, heads.0);
        emit_length_load(asm, heads.1);
        asm.op(OP_EQ);
        if inverted {
            asm.jumpi("len_revert");
            asm.jump("len_loop");
        } else {
            asm.jumpi("len_ok");
            emit_revert(asm);
            asm.label("len_ok");
        }
        emit_simple_loop(asm, "len_loop");
        asm.label("len_revert");
        emit_revert(asm);
    })
}

fn non_dominating_length_guard(selector: u32, heads: (u64, u64)) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        // Branch directly to loop on a nonzero flag, bypassing the check.
        emit_load_arg(asm, 0x84);
        asm.jumpi("len_loop");
        emit_length_load(asm, heads.0);
        emit_length_load(asm, heads.1);
        asm.op(OP_EQ);
        asm.jumpi("len_ok");
        emit_revert(asm);
        asm.label("len_ok");
        emit_simple_loop(asm, "len_loop");
    })
}

fn vulnerable_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
    })
}

fn cei_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.label("before_cb");
        emit_callback_call(asm, magic);
    })
}

fn locked_callback_contract(selector: u32, magic: u32, transient: bool) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        if transient {
            emit_transient_lock_guard_and_acquire(asm, 0x0a, "lock_ok");
        } else {
            emit_storage_lock_guard_and_acquire(asm, 0x09, "lock_ok");
        }
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        if transient {
            emit_transient_lock_release(asm, 0x0a);
        } else {
            emit_storage_lock_release(asm, 0x09);
        }
    })
}

fn unbalanced_lock_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_storage_lock_guard_and_acquire(asm, 0x09, "lock_ok");
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        // No lock release: not a balanced lock, so reentrancy remains possible.
    })
}

fn balanced_value_lock_callback_contract(
    selector: u32,
    magic: u32,
    slot: u64,
    unlocked_value: u64,
    locked_value: u64,
    transient: bool,
) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_lock_guard_and_acquire_value(asm, slot, locked_value, transient, "lock_revert");
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        emit_lock_release_value(asm, slot, unlocked_value, transient);
        asm.op(OP_STOP);
        asm.label("lock_revert");
        emit_revert(asm);
    })
}

fn inverted_lock_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        // Inverted guard: reverts while unlocked (0) and proceeds while locked (1).
        asm.push_u64(0x09);
        asm.op(OP_SLOAD);
        asm.op(OP_ISZERO);
        asm.jumpi("lock_revert");
        asm.push_u64(1);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.push_u64(0);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
        asm.op(OP_STOP);
        asm.label("lock_revert");
        emit_revert(asm);
    })
}

fn mismatched_lock_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        // Guard rejects only sentinel 2, while acquisition writes 1, so reentry is not locked.
        asm.push_u64(0x09);
        asm.op(OP_SLOAD);
        asm.push_u64(2);
        asm.op(OP_EQ);
        asm.jumpi("lock_revert");
        asm.push_u64(1);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.push_u64(0);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
        asm.op(OP_STOP);
        asm.label("lock_revert");
        emit_revert(asm);
    })
}

fn write_only_lock_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        // Lock flag is written but never checked, so it does not prevent reentrancy.
        asm.push_u64(1);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
        emit_callback_call(asm, magic);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.push_u64(0);
        asm.push_u64(0x09);
        asm.op(OP_SSTORE);
    })
}

fn cross_block_callback_status_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        // CALL returns status on the stack; JUMPI branches to the later state update block.
        emit_call_with_magic(asm, magic, OP_CALL, false);
        asm.jumpi("cb_ok");
        emit_revert(asm);
        asm.label("cb_ok");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
    })
}

fn staticcall_callback_contract(selector: u32, magic: u32) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_call_with_magic(asm, magic, OP_STATICCALL, true);
        asm.label("after_cb");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
    })
}

fn sub_guarded_batch_length(selector: u32, heads: (u64, u64)) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_length_load(asm, heads.0);
        emit_length_load(asm, heads.1);
        asm.op(OP_SUB);
        asm.jumpi("len_revert");
        emit_simple_loop(asm, "len_loop");
        asm.label("len_revert");
        emit_revert(asm);
    })
}

fn iszero_eq_guarded_batch_length(selector: u32, heads: (u64, u64)) -> Vec<u8> {
    batch_function_contract(selector, |asm| {
        emit_length_load(asm, heads.0);
        emit_length_load(asm, heads.1);
        asm.op(OP_EQ);
        asm.op(OP_ISZERO);
        asm.jumpi("len_revert");
        emit_simple_loop(asm, "len_loop");
        asm.label("len_revert");
        emit_revert(asm);
    })
}

fn allowance_then_sequential_self_transfer_contract() -> Vec<u8> {
    self_transfer_contract(|asm| {
        emit_allowance_sload(asm, 0x04, 0x07);
        emit_self_transfer_body(asm, true);
    })
}

fn cbor_metadata_tail(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0xa2); // map(2)
    out.push(0x64);
    out.extend_from_slice(b"solc");
    out.extend_from_slice(&[0x43, 0x00, 0x08, 0x1a]);
    out.push(0x61); // text(1)
    out.push(b'x');
    assert!(payload.len() < 256);
    out.push(0x58); // bytes(len)
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
    let cbor_len = out.len() as u16;
    out.extend_from_slice(&cbor_len.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_self_contained_known_vectors() {
    let empty = keccak256(b"");
    assert_eq!(
        empty,
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70,
        ]
    );
    let abc = keccak256(b"abc");
    assert_eq!(
        abc,
        [
            0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8,
            0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f,
            0xa1, 0x2d, 0x6c, 0x45,
        ]
    );
    assert_eq!(
        format!("0x{}", keccak_bytes_hex(&keccak256(b"abc"))),
        evm_re::keccak256_hex(b"abc")
    );
}

fn keccak_bytes_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn keccak_verifies_all_erc1155_selectors_and_receiver_magics() {
    let vectors = [
        (
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            SEL_SAFE_TRANSFER_FROM,
            0xf242432a,
        ),
        (
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            SEL_SAFE_BATCH_TRANSFER_FROM,
            0x2eb2c2d6,
        ),
        ("balanceOf(address,uint256)", SEL_BALANCE_OF, 0x00fdd58e),
        (
            "balanceOfBatch(address[],uint256[])",
            SEL_BALANCE_OF_BATCH,
            0x4e1273f4,
        ),
        (
            "setApprovalForAll(address,bool)",
            SEL_SET_APPROVAL_FOR_ALL,
            0xa22cb465,
        ),
        (
            "isApprovedForAll(address,address)",
            SEL_IS_APPROVED_FOR_ALL,
            0xe985e9c5,
        ),
        (
            "onERC1155Received(address,address,uint256,uint256,bytes)",
            MAGIC_ON_ERC1155_RECEIVED,
            0xf23a6e61,
        ),
        (
            "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
            MAGIC_ON_ERC1155_BATCH_RECEIVED,
            0xbc197c81,
        ),
        (
            "mintBatch(address,uint256[],uint256[],bytes)",
            SEL_MINT_BATCH,
            0x1f7fdffa,
        ),
        ("setURI(string)", SEL_SET_URI, 0x02fe5305),
    ];
    for (signature, constant, expected) in vectors {
        assert_eq!(constant, expected, "constant mismatch for {signature}");
        assert_eq!(
            selector_of(signature),
            expected,
            "keccak mismatch for {signature}"
        );
    }
}

#[test]
fn dispatcher_recovers_all_erc1155_selectors() {
    let bytecode = clean_oz_erc1155();
    let report = analyze_erc1155(&bytecode);
    let expected: BTreeSet<String> = [
        SEL_SAFE_TRANSFER_FROM,
        SEL_SAFE_BATCH_TRANSFER_FROM,
        SEL_BALANCE_OF,
        SEL_BALANCE_OF_BATCH,
        SEL_SET_APPROVAL_FOR_ALL,
        SEL_IS_APPROVED_FOR_ALL,
        SEL_MINT_BATCH,
        SEL_SET_URI,
    ]
    .into_iter()
    .map(selector_string)
    .collect();
    let got: BTreeSet<String> = report.selectors.iter().cloned().collect();
    assert_eq!(got, expected);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:#?}",
        report.findings
    );
}

#[test]
fn clean_oz_erc1155_has_no_findings() {
    let report = analyze_erc1155(&clean_oz_erc1155());
    assert!(report.findings.is_empty());
    assert_eq!(report.schema, "evm-atlas.erc1155-research.v1");
}

#[test]
fn detects_safe_batch_transfer_from_length_mismatch() {
    let bytecode = vuln_batch_length(SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64));
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155BatchLengthMismatch
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].selector, "0x2eb2c2d6");
}

#[test]
fn detects_balance_of_batch_length_mismatch() {
    let bytecode = vuln_batch_length(SEL_BALANCE_OF_BATCH, (0x04, 0x24));
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155BatchLengthMismatch
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn detects_mint_batch_length_mismatch() {
    let bytecode = vuln_batch_length(SEL_MINT_BATCH, (0x24, 0x44));
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155BatchLengthMismatch
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn rejects_valid_length_equality_guards() {
    for (selector, heads) in [
        (SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64)),
        (SEL_BALANCE_OF_BATCH, (0x04, 0x24)),
        (SEL_MINT_BATCH, (0x24, 0x44)),
    ] {
        let report = analyze_erc1155(&guarded_batch_length(selector, heads, false));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch),
            "valid guard flagged for {selector:x}: {:#?}",
            report.findings
        );
    }
}

#[test]
fn flags_inverted_length_guard_polarity() {
    for (selector, heads) in [
        (SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64)),
        (SEL_BALANCE_OF_BATCH, (0x04, 0x24)),
        (SEL_MINT_BATCH, (0x24, 0x44)),
    ] {
        let report = analyze_erc1155(&guarded_batch_length(selector, heads, true));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch),
            "inverted length guard not flagged for {selector:x}: {:#?}",
            report.findings
        );
    }
}

#[test]
fn flags_non_dominating_length_guard() {
    let bytecode = non_dominating_length_guard(SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64));
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch)
    );
}

#[test]
fn detects_self_transfer_balance_inflation() {
    let bytecode = self_transfer_contract(|asm| emit_self_transfer_body(asm, false));
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155SelfTransferBalanceInflation
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].selector, "0xf242432a");
}

#[test]
fn rejects_sequential_oz_self_transfer_order() {
    let bytecode = self_transfer_contract(|asm| emit_self_transfer_body(asm, true));
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation)
    );
}

#[test]
fn rejects_explicit_self_transfer_guard_revert() {
    let bytecode = self_transfer_contract(|asm| {
        emit_load_arg(asm, 0x04);
        emit_load_arg(asm, 0x24);
        asm.op(OP_EQ);
        asm.jumpi("self_revert");
        emit_self_transfer_body(asm, false);
        asm.label("self_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation),
        "guarded self-transfer flagged: {:#?}",
        report.findings
    );
}

#[test]
fn rejects_explicit_self_transfer_skip_return() {
    let bytecode = self_transfer_contract(|asm| {
        emit_load_arg(asm, 0x04);
        emit_load_arg(asm, 0x24);
        asm.op(OP_EQ);
        asm.jumpi("self_return");
        emit_self_transfer_body(asm, false);
        asm.op(OP_STOP);
        asm.label("self_return");
        emit_return(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation)
    );
}

#[test]
fn flags_inverted_self_transfer_guard() {
    let bytecode = self_transfer_contract(|asm| {
        emit_load_arg(asm, 0x04);
        emit_load_arg(asm, 0x24);
        asm.op(OP_EQ);
        asm.jumpi("self_ok");
        emit_revert(asm);
        asm.label("self_ok");
        emit_self_transfer_body(asm, false);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation)
    );
}

#[test]
fn detects_callback_before_balance_update_reentrancy() {
    let bytecode = vulnerable_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155CallbackBeforeStateUpdateReentrancy
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn detects_batch_callback_before_update_reentrancy() {
    let bytecode = vulnerable_callback_contract(
        SEL_SAFE_BATCH_TRANSFER_FROM,
        MAGIC_ON_ERC1155_BATCH_RECEIVED,
    );
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::Erc1155CallbackBeforeStateUpdateReentrancy
    );
}

#[test]
fn detects_mint_batch_callback_before_supply_update() {
    let bytecode = vulnerable_callback_contract(SEL_MINT_BATCH, MAGIC_ON_ERC1155_BATCH_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy)
    );
}

#[test]
fn rejects_cei_callback_after_balance_sstore() {
    for (selector, magic) in [
        (SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED),
        (
            SEL_SAFE_BATCH_TRANSFER_FROM,
            MAGIC_ON_ERC1155_BATCH_RECEIVED,
        ),
        (SEL_MINT_BATCH, MAGIC_ON_ERC1155_BATCH_RECEIVED),
    ] {
        let bytecode = cei_callback_contract(selector, magic);
        let report = analyze_erc1155(&bytecode);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
            "CEI flagged for {selector:x}: {:#?}",
            report.findings
        );
    }
}

#[test]
fn rejects_reentrancy_with_balanced_storage_lock() {
    let bytecode =
        locked_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED, false);
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "storage-locked function flagged: {:#?}",
        report.findings
    );
}

#[test]
fn rejects_reentrancy_with_balanced_transient_lock() {
    let bytecode = locked_callback_contract(
        SEL_SAFE_BATCH_TRANSFER_FROM,
        MAGIC_ON_ERC1155_BATCH_RECEIVED,
        true,
    );
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "transient-locked function flagged: {:#?}",
        report.findings
    );
}

#[test]
fn flags_unbalanced_lock_callback() {
    let bytecode =
        unbalanced_lock_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy)
    );
}

#[test]
fn detects_unprotected_set_uri_admin() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
    });
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::UnprotectedErc1155MintOrUriAdmin
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].selector, "0x02fe5305");
}

#[test]
fn detects_unprotected_mint_batch_admin() {
    let bytecode = admin_contract(SEL_MINT_BATCH, |asm| {
        emit_balance_update(asm, 0x04, 0x24, 0x02);
    });
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].detector,
        Detector::UnprotectedErc1155MintOrUriAdmin
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn accepts_only_owner_caller_guard_for_set_uri() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_owner_guard(asm, false, false, "uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn accepts_minters_mapping_caller_guard_for_mint_batch() {
    let bytecode = admin_contract(SEL_MINT_BATCH, |asm| {
        emit_minter_guard(asm, "mint_ok");
        emit_balance_update(asm, 0x04, 0x24, 0x02);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn rejects_origin_admin_guard() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_owner_guard(asm, true, false, "uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::UnprotectedErc1155MintOrUriAdmin)
    );
}

#[test]
fn rejects_inverted_owner_guard_polarity() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_owner_guard(asm, false, true, "uri_ok");
        asm.label("uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::UnprotectedErc1155MintOrUriAdmin)
    );
}

#[test]
fn rejects_decoy_guard_in_unrelated_function() {
    let funcs = [(SEL_SET_URI, "uri"), (SEL_BALANCE_OF, "balance")];
    let bytecode = build_contract(&funcs, |asm| {
        asm.label("uri");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.op(OP_STOP);

        asm.label("balance");
        emit_owner_guard(asm, false, false, "bal_ok");
        asm.op(OP_STOP);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].selector, "0x02fe5305");
    assert_eq!(
        report.findings[0].detector,
        Detector::UnprotectedErc1155MintOrUriAdmin
    );
}

#[test]
fn rejects_non_dominating_owner_guard() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        // Branch to an unprotected path that bypasses the guard.
        emit_load_arg(asm, 0x04);
        asm.jumpi("uri_write");
        emit_owner_guard(asm, false, false, "guarded_path");
        asm.jump("uri_write");
        asm.label("guarded_path");
        asm.jump("uri_write");
        asm.label("uri_write");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::UnprotectedErc1155MintOrUriAdmin)
    );
}

#[test]
fn cbor_metadata_anti_spoof() {
    let mut bytecode = clean_oz_erc1155();
    // Append a valid-looking CBOR Solidity auxdata map containing selector/magic bytes.
    let fake_meta = [
        0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, // {"solc": 0.8.26}
        0x00, 0x0a, // cbor length 10
    ];
    bytecode.extend_from_slice(&fake_meta);
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.exec_len + fake_meta.len(), bytecode.len());
}

#[test]
fn unreachable_data_section_anti_spoof() {
    let mut bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_owner_guard(asm, false, false, "uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    // Append an unreachable fake vulnerable mintBatch body after STOP.
    let fake = vuln_batch_length(SEL_MINT_BATCH, (0x24, 0x44));
    bytecode.extend_from_slice(&fake);
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let bytecode = {
        let funcs = [
            (SEL_SET_URI, "uri"),
            (SEL_MINT_BATCH, "mint"),
            (SEL_SAFE_TRANSFER_FROM, "transfer"),
        ];
        build_contract(&funcs, |asm| {
            asm.label("uri");
            asm.push_u64(0x2a);
            asm.push_u64(0x08);
            asm.op(OP_SSTORE);
            asm.op(OP_STOP);
            asm.label("mint");
            emit_balance_update(asm, 0x04, 0x24, 0x02);
            asm.op(OP_STOP);
            asm.label("transfer");
            emit_callback_call(asm, MAGIC_ON_ERC1155_RECEIVED);
            emit_self_transfer_body(asm, false);
            asm.op(OP_STOP);
        })
    };
    let r1 = analyze_erc1155(&bytecode);
    let r2 = analyze_erc1155(&bytecode);
    let json1 = r1.to_json();
    let json2 = r2.to_json();
    assert_eq!(json1, json2);
    let parsed: Erc1155Report = serde_json::from_str(&json1).expect("valid report json");
    assert_eq!(parsed, r1);
    let selectors: Vec<&str> = r1.findings.iter().map(|f| f.selector.as_str()).collect();
    let mut sorted = selectors.clone();
    sorted.sort();
    assert_eq!(selectors, sorted);
    assert!(
        r1.findings
            .iter()
            .any(|f| f.detector == Detector::UnprotectedErc1155MintOrUriAdmin)
    );
    assert!(
        r1.findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation)
    );
    assert!(
        r1.findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy)
    );
}

#[test]
fn handles_malformed_and_truncated_bytecode_without_panicking() {
    let inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x60],
        vec![0x61, 0x00],
        vec![0x7f, 0x01, 0x02, 0x03],
        vec![0x5b; 64],
        vec![0xff; 128],
        vec![0x5f, 0x35, 0x60, 0xe0, 0x1c],
    ];
    for input in inputs {
        let report = analyze_erc1155(&input);
        assert_eq!(report.schema, "evm-atlas.erc1155-research.v1");
    }
}

#[test]
fn adversarial_24kib_latency_is_bounded() {
    // Build a 24 KiB bytecode with many unreachable/dead blocks that also contain fake
    // ERC-1155 selectors and receiver magics, then measure a bounded analysis run.
    let mut bytecode = clean_oz_erc1155();
    let mut junk = Vec::new();
    while bytecode.len() + junk.len() < 24 * 1024 {
        junk.push(OP_STOP);
        junk.push(OP_JUMPDEST);
        junk.push(0x63); // PUSH4 fake selector
        junk.extend_from_slice(&SEL_SAFE_TRANSFER_FROM.to_be_bytes());
        junk.push(0x63); // PUSH4 receiver magic
        junk.extend_from_slice(&MAGIC_ON_ERC1155_RECEIVED.to_be_bytes());
        junk.push(OP_CALL);
    }
    bytecode.extend_from_slice(&junk);
    let started = std::time::Instant::now();
    let report = analyze_erc1155(&bytecode);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {elapsed:?} for {} bytes",
        bytecode.len()
    );
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn allows_allowance_sload_before_sequential_self_transfer() {
    // isApprovedForAll[from][CALLER] is read before SLOAD(from), SSTORE(from), SLOAD(to), SSTORE(to).
    let report = analyze_erc1155(&allowance_then_sequential_self_transfer_contract());
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation),
        "allowance read before sequential transfer flagged: {:#?}",
        report.findings
    );
}

#[test]
fn accepts_sub_based_batch_length_guard() {
    for (selector, heads) in [
        (SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64)),
        (SEL_BALANCE_OF_BATCH, (0x04, 0x24)),
        (SEL_MINT_BATCH, (0x24, 0x44)),
    ] {
        let report = analyze_erc1155(&sub_guarded_batch_length(selector, heads));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch),
            "SUB length guard flagged for {selector:x}: {:#?}",
            report.findings
        );
    }
}

#[test]
fn accepts_iszero_eq_batch_length_guard() {
    for (selector, heads) in [
        (SEL_SAFE_BATCH_TRANSFER_FROM, (0x44, 0x64)),
        (SEL_BALANCE_OF_BATCH, (0x04, 0x24)),
        (SEL_MINT_BATCH, (0x24, 0x44)),
    ] {
        let report = analyze_erc1155(&iszero_eq_guarded_batch_length(selector, heads));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch),
            "EQ+ISZERO length guard flagged for {selector:x}: {:#?}",
            report.findings
        );
    }
}

#[test]
fn flags_batch_length_guard_placed_after_loop() {
    let bytecode = batch_function_contract(SEL_SAFE_BATCH_TRANSFER_FROM, |asm| {
        emit_simple_loop(asm, "len_loop");
        emit_length_load(asm, 0x44);
        emit_length_load(asm, 0x64);
        asm.op(OP_EQ);
        asm.jumpi("len_ok");
        emit_revert(asm);
        asm.label("len_ok");
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155BatchLengthMismatch)
    );
}

#[test]
fn detects_cross_block_callback_status_then_sstore() {
    let bytecode =
        cross_block_callback_status_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "cross-block callback status branch not flagged: {:#?}",
        report.findings
    );
}

#[test]
fn accepts_oz_1_2_and_vyper_2_3_balanced_storage_locks() {
    let oz = balanced_value_lock_callback_contract(
        SEL_SAFE_TRANSFER_FROM,
        MAGIC_ON_ERC1155_RECEIVED,
        0x0b,
        1,
        2,
        false,
    );
    let oz_report = analyze_erc1155(&oz);
    assert!(
        !oz_report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "OZ 1/2 lock flagged: {:#?}",
        oz_report.findings
    );

    let vyper = balanced_value_lock_callback_contract(
        SEL_SAFE_BATCH_TRANSFER_FROM,
        MAGIC_ON_ERC1155_BATCH_RECEIVED,
        0x0c,
        2,
        3,
        false,
    );
    let vyper_report = analyze_erc1155(&vyper);
    assert!(
        !vyper_report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "Vyper 2/3 lock flagged: {:#?}",
        vyper_report.findings
    );
}

#[test]
fn flags_inverted_storage_lock_reentrancy() {
    let bytecode =
        inverted_lock_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "inverted lock not flagged: {:#?}",
        report.findings
    );
}

#[test]
fn flags_mismatched_storage_lock_reentrancy() {
    let bytecode =
        mismatched_lock_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "mismatched lock not flagged: {:#?}",
        report.findings
    );
}

#[test]
fn flags_write_only_storage_lock_reentrancy() {
    let bytecode =
        write_only_lock_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "write-only lock not flagged: {:#?}",
        report.findings
    );
}

#[test]
fn staticcall_before_sstore_never_triggers_callback_reentrancy() {
    let bytecode = staticcall_callback_contract(SEL_SAFE_TRANSFER_FROM, MAGIC_ON_ERC1155_RECEIVED);
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155CallbackBeforeStateUpdateReentrancy),
        "STATICCALL flagged as callback reentrancy: {:#?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn accepts_vyper_minter_mapping_guard_for_mint_batch() {
    let bytecode = admin_contract(SEL_MINT_BATCH, |asm| {
        emit_vyper_minter_guard(asm, "guard_revert");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn flags_unguarded_mint_batch_with_decoy_guard_in_unrelated_function() {
    let funcs = [(SEL_MINT_BATCH, "mint"), (SEL_BALANCE_OF, "balance")];
    let bytecode = build_contract(&funcs, |asm| {
        asm.label("mint");
        emit_balance_update(asm, 0x04, 0x44, 0x02);
        asm.op(OP_STOP);

        asm.label("balance");
        emit_owner_guard(asm, false, false, "bal_ok");
        asm.op(OP_STOP);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].selector, "0x1f7fdffa");
    assert_eq!(
        report.findings[0].detector,
        Detector::UnprotectedErc1155MintOrUriAdmin
    );
}

#[test]
fn cbor_metadata_with_erc1155_selectors_and_magics_anti_spoof() {
    let mut bytecode = clean_oz_erc1155();
    let mut payload = Vec::new();
    for value in [
        SEL_SAFE_TRANSFER_FROM,
        SEL_SAFE_BATCH_TRANSFER_FROM,
        SEL_MINT_BATCH,
        MAGIC_ON_ERC1155_RECEIVED,
        MAGIC_ON_ERC1155_BATCH_RECEIVED,
    ] {
        payload.extend_from_slice(&value.to_be_bytes());
    }
    let tail = cbor_metadata_tail(&payload);
    bytecode.extend_from_slice(&tail);
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.exec_len + tail.len(), bytecode.len());
}

#[test]
fn accepts_push20_owner_equality_guard_for_set_uri() {
    let owner = [0x11u8; 20];
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        asm.op(OP_CALLER);
        asm.push_bytes(&owner);
        asm.op(OP_EQ);
        asm.jumpi("uri_ok");
        emit_revert(asm);
        asm.label("uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn accepts_has_role_caller_mapping_guard() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_has_role_guard(asm, 0x01, 0x06, "guard_revert");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn flags_owner_guard_placed_after_sstore() {
    let bytecode = admin_contract(SEL_SET_URI, |asm| {
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        emit_owner_guard(asm, false, false, "uri_ok");
        asm.label("uri_ok");
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.detector == Detector::UnprotectedErc1155MintOrUriAdmin),
        "post-SSTORE guard not flagged: {:#?}",
        report.findings
    );
}

#[test]
fn accepts_iszero_eq_self_transfer_guard() {
    // if (from != to) { body } compiles to EQ; ISZERO; JUMPI(body).
    let bytecode = self_transfer_contract(|asm| {
        emit_load_arg(asm, 0x04);
        emit_load_arg(asm, 0x24);
        asm.op(OP_EQ);
        asm.op(OP_ISZERO);
        asm.jumpi("transfer_body");
        emit_return(asm);
        asm.label("transfer_body");
        emit_self_transfer_body(asm, false);
    });
    let report = analyze_erc1155(&bytecode);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.detector == Detector::Erc1155SelfTransferBalanceInflation),
        "ISZERO(EQ) self-transfer guard flagged: {:#?}",
        report.findings
    );
}

#[test]
fn unreachable_data_with_all_erc1155_selectors_and_magics_anti_spoof() {
    let mut bytecode = admin_contract(SEL_SET_URI, |asm| {
        emit_owner_guard(asm, false, false, "uri_ok");
        asm.push_u64(0x2a);
        asm.push_u64(0x08);
        asm.op(OP_SSTORE);
        asm.label("guard_revert");
        emit_revert(asm);
    });
    bytecode.push(OP_STOP);
    for value in [
        SEL_SAFE_TRANSFER_FROM,
        SEL_SAFE_BATCH_TRANSFER_FROM,
        SEL_MINT_BATCH,
        MAGIC_ON_ERC1155_RECEIVED,
        MAGIC_ON_ERC1155_BATCH_RECEIVED,
    ] {
        bytecode.push(0x63);
        bytecode.extend_from_slice(&value.to_be_bytes());
    }
    bytecode.push(OP_CALL);
    bytecode.push(OP_STOP);
    let report = analyze_erc1155(&bytecode);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}
