//! Stage-3 research prototype: continuous token-streaming & linear-vesting security analyzer.
//!
//! Scope: standalone test-only analyzer for Sablier / LlamaPay-style streaming contracts.
//! It reuses `evm_re::analyze_bytecode` (disassembly, CFG, selector recovery, metadata stripping)
//! and layers reachable-only, polarity-aware guard analysis plus four high-signal detectors on top.

use evm_re::cfg::{BasicBlock, ControlFlowGraph};
use evm_re::disasm::Instruction;
use evm_re::{ContractAnalysis, analyze_bytecode};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const SEL_CREATE_STREAM: [u8; 4] = [0xcc, 0x1b, 0x4b, 0xf6];
const SEL_WITHDRAW_FROM_STREAM: [u8; 4] = [0x7a, 0x9b, 0x2c, 0x6c];
const SEL_WITHDRAW: [u8; 4] = [0xfd, 0xd4, 0x6d, 0x60];
const SEL_CANCEL_STREAM: [u8; 4] = [0x6d, 0xb9, 0x24, 0x1b];
const SEL_CANCEL: [u8; 4] = [0x40, 0xe5, 0x8e, 0xe5];
const SEL_BALANCE_OF_STREAM: [u8; 4] = [0x36, 0x56, 0xee, 0xc2];
const SEL_WITHDRAWABLE_AMOUNT_OF: [u8; 4] = [0xd9, 0x75, 0xdf, 0xed];

const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];

const DET_ZERO_DURATION: &str = "StreamZeroDurationDivByZeroFreeze";
const DET_OVER_WITHDRAW: &str = "StreamOverWithdrawalMissingVestedCap";
const DET_CANCEL_STEAL: &str = "CancelStreamStealsVestedRecipientFunds";
const DET_UNAUTHORIZED_CANCEL: &str = "UnauthorizedStreamCancellation";

const MAX_EXPR_DEPTH: usize = 28;
const MAX_STACK: usize = 128;
const MAX_MEM_OFFSET: u64 = 1 << 20;
const MAX_BLOCK_VISITS: usize = 24_000;
const MAX_BLOCKS: usize = 8_192;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (test-only selector verification)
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

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                st[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = st[x + 5 * y].rotate_left(KECCAK_ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let b1 = b[(x + 1) % 5 + 5 * y];
                let b2 = b[(x + 2) % 5 + 5 * y];
                st[idx] = b[idx] ^ ((!b1) & b2);
            }
        }
        st[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }
    for chunk in padded.chunks(RATE) {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            let arr: [u8; 8] = lane.try_into().unwrap();
            state[i] ^= u64::from_le_bytes(arr);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().take(4).enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    let mut sel = [0u8; 4];
    sel.copy_from_slice(&hash[..4]);
    sel
}

fn selector_hex(sel: &[u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

// ---------------------------------------------------------------------------
// Tiny bounded EVM bytecode assembler (test contracts only)
// ---------------------------------------------------------------------------

struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn label(&mut self, name: &str) {
        self.bytes.push(0x5b);
        self.labels.insert(name.to_string(), self.bytes.len() - 1);
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn push0(&mut self) {
        self.bytes.push(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.bytes.push(0x60);
        self.bytes.push(value);
    }

    fn push2(&mut self, value: u16) {
        self.bytes.push(0x61);
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.bytes.push(0x63);
        self.bytes.extend_from_slice(&value);
    }

    fn push_label(&mut self, name: &str) {
        let pos = self.bytes.len();
        self.bytes.push(0x61);
        self.bytes.push(0);
        self.bytes.push(0);
        self.fixups.push((pos + 1, name.to_string()));
    }

    fn dup(&mut self, n: usize) {
        self.op(0x7f + n as u8);
    }

    fn swap(&mut self, n: usize) {
        self.op(0x8f + n as u8);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = self
                .labels
                .get(&name)
                .copied()
                .unwrap_or_else(|| panic!("undefined label {name}"));
            let target = u16::try_from(target).expect("label offset fits in PUSH2");
            self.bytes[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.bytes
    }
}

const SLOT_RECIPIENT: u8 = 1;
const SLOT_DEPOSIT: u8 = 2;
const SLOT_TOKEN: u8 = 3;
const SLOT_START: u8 = 4;
const SLOT_STOP: u8 = 5;
const SLOT_WITHDRAWN: u8 = 6;
const SLOT_SENDER: u8 = 7;
const SLOT_STREAM: u8 = 8;
const SLOT_EXTRA: u8 = 9;

fn push_u8(as_: &mut Asm, value: u8) {
    if value == 0 {
        as_.push0();
    } else {
        as_.push1(value);
    }
}

fn load_arg(as_: &mut Asm, index: usize) {
    let offset = 4 + 32 * index;
    if offset <= u8::MAX as usize {
        as_.push1(offset as u8);
    } else {
        as_.push2(offset as u16);
    }
    as_.op(0x35); // CALLDATALOAD
}

fn load_slot(as_: &mut Asm, slot: u8) {
    push_u8(as_, slot);
    as_.op(0x54); // SLOAD
}

fn store_slot_from_arg(as_: &mut Asm, slot: u8, arg: usize) {
    load_arg(as_, arg);
    push_u8(as_, slot);
    as_.op(0x55); // SSTORE
}

fn emit_dispatcher(as_: &mut Asm, entries: &[([u8; 4], &str)]) {
    as_.push0();
    as_.op(0x35); // CALLDATALOAD
    as_.push1(0xe0);
    as_.op(0x1c); // SHR
    for (sel, label) in entries {
        as_.dup(1);
        as_.push4(*sel);
        as_.op(0x14); // EQ
        as_.push_label(label);
        as_.op(0x57); // JUMPI
    }
    as_.op(0x5f); // PUSH0
    as_.push0();
    as_.op(0xfd); // REVERT
}

fn emit_erc20_transfer_call(as_: &mut Asm, to_slot: Option<u8>, amount_arg: Option<usize>) {
    // memory[0x00] = transfer.selector << 224
    as_.push4(SEL_TRANSFER);
    as_.push1(0xe0);
    as_.op(0x1b); // SHL
    as_.push0();
    as_.op(0x52); // MSTORE
    // memory[0x04] = recipient
    if let Some(slot) = to_slot {
        load_slot(as_, slot);
    } else {
        as_.push0();
    }
    as_.push1(0x04);
    as_.op(0x52);
    // memory[0x24] = amount
    if let Some(arg) = amount_arg {
        load_arg(as_, arg);
    } else {
        as_.push0();
    }
    as_.push1(0x24);
    as_.op(0x52);
    // CALL(gas, token, 0, 0, 0x44, 0, 0)
    as_.push0(); // out size
    as_.push0(); // out offset
    as_.push1(0x44); // in size
    as_.push0(); // in offset
    as_.push0(); // value
    load_slot(as_, SLOT_TOKEN);
    as_.op(0x5a); // GAS
    as_.op(0xf1); // CALL
    as_.op(0x50); // POP
}

// ---------------------------------------------------------------------------
// Analyzer data types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlotTag {
    Recipient,
    Deposit,
    Token,
    StartTime,
    StopTime,
    Sender,
}

type SlotTags = BTreeMap<String, SlotTag>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Unknown,
    Const([u8; 32]),
    Caller,
    Origin,
    Timestamp,
    CallValue,
    Address,
    CalldataWord(usize),
    Sload(Box<Expr>),
    Tload(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Shl(Box<Expr>, Box<Expr>),
    Shr(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Keccak(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    StopGtStart,
    StopGeStart,
    StopNeStart,
    TimestampLtStart,
    TimestampGtStart,
    CallerIsSender,
    CallerIsRecipient,
    CallerIsSenderOrRecipient,
    AmountLeWithdrawable(String),
    SlotIsZero(String),
}

fn has_strict_duration_guard(facts: &BTreeSet<Fact>) -> bool {
    facts.contains(&Fact::StopGtStart)
        || (facts.contains(&Fact::StopGeStart) && facts.contains(&Fact::StopNeStart))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    SStore {
        pc: usize,
        key: Expr,
        value: Expr,
        facts: BTreeSet<Fact>,
    },
    TStore {
        pc: usize,
        key: Expr,
        value: Expr,
        facts: BTreeSet<Fact>,
    },
    Div {
        pc: usize,
        num: Expr,
        den: Expr,
        facts: BTreeSet<Fact>,
    },
    Transfer {
        pc: usize,
        to: Expr,
        amount: Expr,
        facts: BTreeSet<Fact>,
    },
}

impl Event {
    fn pc(&self) -> usize {
        match self {
            Event::SStore { pc, .. }
            | Event::TStore { pc, .. }
            | Event::Div { pc, .. }
            | Event::Transfer { pc, .. } => *pc,
        }
    }
}

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(tail))
}

fn is_zero_word(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
}

fn add_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn sub_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn bit_word_words(a: &[u8; 32], b: &[u8; 32], op: fn(u8, u8) -> u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = op(a[i], b[i]);
    }
    out
}

fn shl_word(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let byte_shift = s / 8;
    let bit_shift = s % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src < 32 {
            let mut value = word[src] << bit_shift;
            if bit_shift > 0 && src + 1 < 32 {
                value |= word[src + 1] >> (8 - bit_shift);
            }
            *slot = value;
        }
    }
    out
}

fn shr_word(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let byte_shift = s / 8;
    let bit_shift = s % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if i < byte_shift {
            continue;
        }
        let src = i - byte_shift;
        let mut value = word[src] >> bit_shift;
        if bit_shift > 0 && src > 0 {
            value |= word[src - 1] << (8 - bit_shift);
        }
        *slot = value;
    }
    out
}

fn expr_depth(expr: &Expr) -> usize {
    match expr {
        Expr::Unknown
        | Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::Timestamp
        | Expr::CallValue
        | Expr::Address
        | Expr::CalldataWord(_) => 0,
        Expr::Sload(a) | Expr::Tload(a) | Expr::IsZero(a) => 1 + expr_depth(a),
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Div(a, b)
        | Expr::Shl(a, b)
        | Expr::Shr(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Eq(a, b)
        | Expr::Keccak(a, b) => 1 + expr_depth(a).max(expr_depth(b)),
    }
}

fn capped(expr: Expr) -> Expr {
    if expr_depth(&expr) > MAX_EXPR_DEPTH {
        Expr::Unknown
    } else {
        expr
    }
}

fn mk_const_u64(value: u64) -> Expr {
    Expr::Const(word_from_u64(value))
}

fn mk_add(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => Expr::Const(add_words(x, y)),
        (Expr::Const(x), _) if is_zero_word(x) => b,
        (_, Expr::Const(y)) if is_zero_word(y) => a,
        _ => capped(Expr::Add(Box::new(a), Box::new(b))),
    }
}

fn mk_sub(a: Expr, b: Expr) -> Expr {
    if a == b {
        return mk_const_u64(0);
    }
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => Expr::Const(sub_words(x, y)),
        (_, Expr::Const(y)) if is_zero_word(y) => a,
        _ => capped(Expr::Sub(Box::new(a), Box::new(b))),
    }
}

fn mk_mul(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => {
            if let (Some(xv), Some(yv)) = (word_as_u64(x), word_as_u64(y)) {
                Expr::Const(word_from_u64(xv.wrapping_mul(yv)))
            } else {
                capped(Expr::Mul(Box::new(a), Box::new(b)))
            }
        }
        _ => capped(Expr::Mul(Box::new(a), Box::new(b))),
    }
}

fn mk_div(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => {
            if let Some(yv) = word_as_u64(y) {
                if yv == 0 {
                    return mk_const_u64(0);
                }
                if let Some(xv) = word_as_u64(x) {
                    return Expr::Const(word_from_u64(xv / yv));
                }
            }
            capped(Expr::Div(Box::new(a), Box::new(b)))
        }
        (_, Expr::Const(y)) if word_as_u64(y) == Some(1) => a,
        _ => capped(Expr::Div(Box::new(a), Box::new(b))),
    }
}

fn mk_gt(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => {
            let value = if x > y { 1 } else { 0 };
            mk_const_u64(value)
        }
        _ => capped(Expr::Gt(Box::new(a), Box::new(b))),
    }
}

fn mk_lt(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => {
            let value = if x < y { 1 } else { 0 };
            mk_const_u64(value)
        }
        _ => capped(Expr::Lt(Box::new(a), Box::new(b))),
    }
}

fn mk_eq(a: Expr, b: Expr) -> Expr {
    if a == b {
        return mk_const_u64(1);
    }
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => mk_const_u64(if x == y { 1 } else { 0 }),
        _ => capped(Expr::Eq(Box::new(a), Box::new(b))),
    }
}

fn mk_iszero(a: Expr) -> Expr {
    match a {
        Expr::Const(word) => mk_const_u64(if is_zero_word(&word) { 1 } else { 0 }),
        Expr::IsZero(inner) => Expr::IsZero(inner),
        other => capped(Expr::IsZero(Box::new(other))),
    }
}

fn mk_and(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => Expr::Const(bit_word_words(x, y, |p, q| p & q)),
        _ => capped(Expr::And(Box::new(a), Box::new(b))),
    }
}

fn mk_or(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => Expr::Const(bit_word_words(x, y, |p, q| p | q)),
        _ => capped(Expr::Or(Box::new(a), Box::new(b))),
    }
}

fn mk_xor(a: Expr, b: Expr) -> Expr {
    match (&a, &b) {
        (Expr::Const(x), Expr::Const(y)) => Expr::Const(bit_word_words(x, y, |p, q| p ^ q)),
        _ => capped(Expr::Xor(Box::new(a), Box::new(b))),
    }
}

fn mk_shl(value: Expr, shift: Expr) -> Expr {
    match (&value, &shift) {
        (Expr::Const(v), Expr::Const(s)) => {
            if let Some(sv) = word_as_u64(s) {
                Expr::Const(shl_word(v, sv))
            } else {
                mk_const_u64(0)
            }
        }
        _ => capped(Expr::Shl(Box::new(value), Box::new(shift))),
    }
}

fn mk_shr(value: Expr, shift: Expr) -> Expr {
    match (&value, &shift) {
        (Expr::Const(v), Expr::Const(s)) => {
            if let Some(sv) = word_as_u64(s) {
                Expr::Const(shr_word(v, sv))
            } else {
                mk_const_u64(0)
            }
        }
        _ => capped(Expr::Shr(Box::new(value), Box::new(shift))),
    }
}

fn expr_key(expr: &Expr) -> String {
    match expr {
        Expr::Unknown => "?".to_string(),
        Expr::Const(word) => format!("c{}", hex::encode(word)),
        Expr::Caller => "caller".to_string(),
        Expr::Origin => "origin".to_string(),
        Expr::Timestamp => "timestamp".to_string(),
        Expr::CallValue => "callvalue".to_string(),
        Expr::Address => "address".to_string(),
        Expr::CalldataWord(i) => format!("arg{i}"),
        Expr::Sload(k) => format!("sload({})", expr_key(k)),
        Expr::Tload(k) => format!("tload({})", expr_key(k)),
        Expr::Add(a, b) => format!("add({},{})", expr_key(a), expr_key(b)),
        Expr::Sub(a, b) => format!("sub({},{})", expr_key(a), expr_key(b)),
        Expr::Mul(a, b) => format!("mul({},{})", expr_key(a), expr_key(b)),
        Expr::Div(a, b) => format!("div({},{})", expr_key(a), expr_key(b)),
        Expr::Shl(a, b) => format!("shl({},{})", expr_key(a), expr_key(b)),
        Expr::Shr(a, b) => format!("shr({},{})", expr_key(a), expr_key(b)),
        Expr::And(a, b) => format!("and({},{})", expr_key(a), expr_key(b)),
        Expr::Or(a, b) => format!("or({},{})", expr_key(a), expr_key(b)),
        Expr::Xor(a, b) => format!("xor({},{})", expr_key(a), expr_key(b)),
        Expr::IsZero(a) => format!("iszero({})", expr_key(a)),
        Expr::Gt(a, b) => format!("gt({},{})", expr_key(a), expr_key(b)),
        Expr::Lt(a, b) => format!("lt({},{})", expr_key(a), expr_key(b)),
        Expr::Eq(a, b) => format!("eq({},{})", expr_key(a), expr_key(b)),
        Expr::Keccak(a, b) => format!("keccak({},{})", expr_key(a), expr_key(b)),
    }
}

fn strip_cast(expr: &Expr) -> &Expr {
    match expr {
        Expr::And(a, b) if matches!(**b, Expr::Const(_)) => strip_cast(a),
        Expr::And(a, b) if matches!(**a, Expr::Const(_)) => strip_cast(b),
        other => other,
    }
}

fn is_calldata_arg(expr: &Expr, index: usize) -> bool {
    matches!(strip_cast(expr), Expr::CalldataWord(i) if *i == index)
}

fn slot_tag_of(expr: &Expr, tags: &SlotTags) -> Option<SlotTag> {
    if let Expr::Sload(key) = strip_cast(expr) {
        return tags.get(&expr_key(key)).copied();
    }
    None
}

fn is_start_expr(expr: &Expr, tags: &SlotTags, allow_calldata: bool) -> bool {
    slot_tag_of(expr, tags) == Some(SlotTag::StartTime)
        || (allow_calldata && is_calldata_arg(expr, 3))
}

fn is_stop_expr(expr: &Expr, tags: &SlotTags, allow_calldata: bool) -> bool {
    slot_tag_of(expr, tags) == Some(SlotTag::StopTime)
        || (allow_calldata && is_calldata_arg(expr, 4))
}

fn is_deposit_expr(expr: &Expr, tags: &SlotTags) -> bool {
    slot_tag_of(expr, tags) == Some(SlotTag::Deposit) || is_calldata_arg(expr, 1)
}

fn is_sender_expr(expr: &Expr, tags: &SlotTags, allow_caller_sender: bool) -> bool {
    slot_tag_of(expr, tags) == Some(SlotTag::Sender)
        || (allow_caller_sender && matches!(strip_cast(expr), Expr::Caller))
}

fn is_recipient_expr(expr: &Expr, tags: &SlotTags, recipient_arg: Option<usize>) -> bool {
    slot_tag_of(expr, tags) == Some(SlotTag::Recipient)
        || recipient_arg.is_some_and(|idx| is_calldata_arg(expr, idx))
}

fn is_amount_expr(expr: &Expr, amount_arg: Option<usize>) -> bool {
    amount_arg.is_some_and(|idx| is_calldata_arg(expr, idx))
}

fn withdrawable_slot(expr: &Expr) -> Option<String> {
    if let Expr::Sub(a, b) = strip_cast(expr) {
        if matches!(strip_cast(a), Expr::Const(_)) {
            return None;
        }
        if let Expr::Sload(slot) = strip_cast(b) {
            return Some(expr_key(slot));
        }
    }
    None
}

fn is_stop_minus_start(expr: &Expr, tags: &SlotTags, allow_create_args: bool) -> bool {
    if let Expr::Sub(a, b) = strip_cast(expr) {
        return is_stop_expr(a, tags, allow_create_args)
            && is_start_expr(b, tags, allow_create_args);
    }
    false
}

fn expr_contains_timestamp(expr: &Expr) -> bool {
    match expr {
        Expr::Timestamp => true,
        Expr::Unknown
        | Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::CallValue
        | Expr::Address
        | Expr::CalldataWord(_) => false,
        Expr::Sload(a) | Expr::Tload(a) | Expr::IsZero(a) => expr_contains_timestamp(a),
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Div(a, b)
        | Expr::Shl(a, b)
        | Expr::Shr(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Eq(a, b)
        | Expr::Keccak(a, b) => expr_contains_timestamp(a) || expr_contains_timestamp(b),
    }
}

fn expr_mentions_calldata(expr: &Expr, index: usize) -> bool {
    match expr {
        Expr::CalldataWord(i) => *i == index,
        Expr::Unknown
        | Expr::Const(_)
        | Expr::Caller
        | Expr::Origin
        | Expr::Timestamp
        | Expr::CallValue
        | Expr::Address => false,
        Expr::Sload(a) | Expr::Tload(a) | Expr::IsZero(a) => expr_mentions_calldata(a, index),
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Div(a, b)
        | Expr::Shl(a, b)
        | Expr::Shr(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Gt(a, b)
        | Expr::Lt(a, b)
        | Expr::Eq(a, b)
        | Expr::Keccak(a, b) => {
            expr_mentions_calldata(a, index) || expr_mentions_calldata(b, index)
        }
    }
}

// ---------------------------------------------------------------------------
// Polarity-aware guard facts (NNF over comparisons)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Nnf {
    And(Vec<Nnf>),
    Or(Vec<Nnf>),
    Pos(Expr),
    Neg(Expr),
}

fn is_boolean_expr(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::IsZero(_) | Expr::Gt(_, _) | Expr::Lt(_, _) | Expr::And(_, _) | Expr::Or(_, _)
    )
}

fn to_nnf(expr: &Expr, truth: bool) -> Nnf {
    match expr {
        Expr::IsZero(inner) => to_nnf(inner, !truth),
        Expr::Eq(a, b) => {
            if matches!(**b, Expr::Const(_))
                && word_as_u64(match &**b {
                    Expr::Const(word) => word,
                    _ => unreachable!(),
                }) == Some(0)
                && is_boolean_expr(a)
            {
                to_nnf(a, !truth)
            } else if matches!(**a, Expr::Const(_))
                && word_as_u64(match &**a {
                    Expr::Const(word) => word,
                    _ => unreachable!(),
                }) == Some(0)
                && is_boolean_expr(b)
            {
                to_nnf(b, !truth)
            } else if truth {
                Nnf::Pos(expr.clone())
            } else {
                Nnf::Neg(expr.clone())
            }
        }
        Expr::And(a, b) => {
            if truth {
                Nnf::And(vec![to_nnf(a, true), to_nnf(b, true)])
            } else {
                Nnf::Or(vec![to_nnf(a, false), to_nnf(b, false)])
            }
        }
        Expr::Or(a, b) => {
            if truth {
                Nnf::Or(vec![to_nnf(a, true), to_nnf(b, true)])
            } else {
                Nnf::And(vec![to_nnf(a, false), to_nnf(b, false)])
            }
        }
        _ => {
            if truth {
                Nnf::Pos(expr.clone())
            } else {
                Nnf::Neg(expr.clone())
            }
        }
    }
}

struct FuncCtx<'a> {
    tags: &'a SlotTags,
    allow_create_args: bool,
    amount_arg: Option<usize>,
    recipient_arg: Option<usize>,
}

fn eq_caller_target(expr: &Expr, ctx: &FuncCtx<'_>) -> Option<SlotTag> {
    let Expr::Eq(a, b) = expr else {
        return None;
    };
    let (caller_like, target) = match (
        matches!(strip_cast(a), Expr::Caller),
        matches!(strip_cast(b), Expr::Caller),
    ) {
        (true, false) => (true, b.as_ref()),
        (false, true) => (true, a.as_ref()),
        _ => (false, expr),
    };
    if !caller_like {
        return None;
    }
    if is_sender_expr(target, ctx.tags, false) {
        Some(SlotTag::Sender)
    } else if is_recipient_expr(target, ctx.tags, ctx.recipient_arg) {
        Some(SlotTag::Recipient)
    } else {
        None
    }
}

fn eq_zero_sload_slot(expr: &Expr) -> Option<String> {
    let Expr::Eq(a, b) = expr else {
        return None;
    };
    if let Expr::Sload(key) = strip_cast(a)
        && const_zero(b)
    {
        return Some(expr_key(key));
    }
    if let Expr::Sload(key) = strip_cast(b)
        && const_zero(a)
    {
        return Some(expr_key(key));
    }
    None
}

fn classify_pos(expr: &Expr, ctx: &FuncCtx<'_>, out: &mut BTreeSet<Fact>) {
    match expr {
        Expr::Gt(a, b) => {
            if is_stop_expr(a, ctx.tags, ctx.allow_create_args)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                out.insert(Fact::StopGtStart);
            }
            if matches!(strip_cast(a), Expr::Timestamp)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                out.insert(Fact::TimestampGtStart);
            }
            if is_start_expr(a, ctx.tags, ctx.allow_create_args)
                && matches!(strip_cast(b), Expr::Timestamp)
            {
                out.insert(Fact::TimestampLtStart);
            }
        }
        Expr::Lt(a, b) => {
            if is_start_expr(a, ctx.tags, ctx.allow_create_args)
                && is_stop_expr(b, ctx.tags, ctx.allow_create_args)
            {
                out.insert(Fact::StopGtStart);
            }
            if is_amount_expr(a, ctx.amount_arg)
                && let Some(slot) = withdrawable_slot(b)
            {
                out.insert(Fact::AmountLeWithdrawable(slot));
            }
            if matches!(strip_cast(a), Expr::Timestamp)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                out.insert(Fact::TimestampLtStart);
            }
            if is_start_expr(a, ctx.tags, ctx.allow_create_args)
                && matches!(strip_cast(b), Expr::Timestamp)
            {
                out.insert(Fact::TimestampGtStart);
            }
        }
        Expr::Sub(a, b) => {
            if is_stop_expr(a, ctx.tags, ctx.allow_create_args)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                out.insert(Fact::StopNeStart);
            }
        }
        Expr::Eq(_, _) => {
            if let Some(slot) = eq_zero_sload_slot(expr) {
                out.insert(Fact::SlotIsZero(slot));
            }
            if let Some(target) = eq_caller_target(expr, ctx) {
                match target {
                    SlotTag::Sender => {
                        out.insert(Fact::CallerIsSender);
                    }
                    SlotTag::Recipient => {
                        out.insert(Fact::CallerIsRecipient);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn classify_neg(expr: &Expr, ctx: &FuncCtx<'_>, out: &mut BTreeSet<Fact>) {
    match expr {
        Expr::Gt(a, b) => {
            if is_amount_expr(a, ctx.amount_arg)
                && let Some(slot) = withdrawable_slot(b)
            {
                out.insert(Fact::AmountLeWithdrawable(slot));
            }
            if is_start_expr(a, ctx.tags, ctx.allow_create_args)
                && is_stop_expr(b, ctx.tags, ctx.allow_create_args)
            {
                // !(start > stop) implies start <= stop, i.e. stop >= start.
                out.insert(Fact::StopGeStart);
            }
            if is_start_expr(a, ctx.tags, ctx.allow_create_args)
                && matches!(strip_cast(b), Expr::Timestamp)
            {
                // !(start > timestamp) implies start <= timestamp.
                out.insert(Fact::TimestampGtStart);
            }
        }
        Expr::Lt(a, b) => {
            if let Some(slot) = withdrawable_slot(a)
                && is_amount_expr(b, ctx.amount_arg)
            {
                out.insert(Fact::AmountLeWithdrawable(slot));
            }
            if is_stop_expr(a, ctx.tags, ctx.allow_create_args)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                // !(stop < start) implies stop >= start (allows equal).
                out.insert(Fact::StopGeStart);
            }
            if matches!(strip_cast(a), Expr::Timestamp)
                && is_start_expr(b, ctx.tags, ctx.allow_create_args)
            {
                // !(timestamp < start) implies timestamp >= start.
                out.insert(Fact::TimestampGtStart);
            }
        }
        Expr::Eq(a, b) => {
            let is_pair = |x: &Expr, y: &Expr| {
                (is_stop_expr(x, ctx.tags, ctx.allow_create_args)
                    && is_start_expr(y, ctx.tags, ctx.allow_create_args))
                    || (is_start_expr(x, ctx.tags, ctx.allow_create_args)
                        && is_stop_expr(y, ctx.tags, ctx.allow_create_args))
            };
            if is_pair(a, b) {
                // !(stop == start) does not order the operands, but contributes
                // the non-zero-duration half of a strict guard when combined
                // with stop >= start.
                out.insert(Fact::StopNeStart);
            }
        }
        Expr::Sload(key) => {
            out.insert(Fact::SlotIsZero(expr_key(key)));
        }
        _ => {}
    }
}

fn collect_or_eqs(nnf: &Nnf, out: &mut Vec<Expr>) {
    match nnf {
        Nnf::Pos(expr) => out.push(expr.clone()),
        Nnf::Or(children) => {
            for child in children {
                collect_or_eqs(child, out);
            }
        }
        _ => {}
    }
}

fn collect_facts(nnf: &Nnf, ctx: &FuncCtx<'_>, out: &mut BTreeSet<Fact>) {
    match nnf {
        Nnf::And(children) => {
            for child in children {
                collect_facts(child, ctx, out);
            }
        }
        Nnf::Pos(expr) => classify_pos(expr, ctx, out),
        Nnf::Neg(expr) => classify_neg(expr, ctx, out),
        Nnf::Or(children) => {
            let mut eqs = Vec::new();
            collect_or_eqs(nnf, &mut eqs);
            let mut sender = false;
            let mut recipient = false;
            for eq in &eqs {
                match eq_caller_target(eq, ctx) {
                    Some(SlotTag::Sender) => sender = true,
                    Some(SlotTag::Recipient) => recipient = true,
                    _ => {}
                }
            }
            if sender && recipient {
                out.insert(Fact::CallerIsSenderOrRecipient);
            }
            let _ = children;
        }
    }
}

fn edge_facts(
    cond: &Expr,
    truth: bool,
    ctx: &FuncCtx<'_>,
    base: &BTreeSet<Fact>,
) -> BTreeSet<Fact> {
    let mut out = base.clone();
    let nnf = to_nnf(cond, truth);
    collect_facts(&nnf, ctx, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Bounded forward dataflow with fact intersection at joins
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct State {
    stack: Vec<Expr>,
    facts: BTreeSet<Fact>,
    mem: BTreeMap<u64, Expr>,
}

fn join_state(old: &State, incoming: &State) -> State {
    let facts = old.facts.intersection(&incoming.facts).cloned().collect();
    let stack = if old.stack.len() == incoming.stack.len() {
        old.stack
            .iter()
            .zip(incoming.stack.iter())
            .map(|(a, b)| if a == b { a.clone() } else { Expr::Unknown })
            .collect()
    } else {
        Vec::new()
    };
    let mut mem = BTreeMap::new();
    for (offset, value) in &old.mem {
        if incoming.mem.get(offset) == Some(value) {
            mem.insert(*offset, value.clone());
        }
    }
    State { stack, facts, mem }
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn push(stack: &mut Vec<Expr>, value: Expr) {
    if stack.len() >= MAX_STACK {
        stack.remove(0);
    }
    stack.push(value);
}

fn const_is_zero(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(word) if is_zero_word(word))
}

fn inspect_memory_word(state: &State, offset: u64) -> Expr {
    state.mem.get(&offset).cloned().unwrap_or(Expr::Unknown)
}

fn extract_selector(expr: &Expr) -> Option<[u8; 4]> {
    match expr {
        Expr::Const(word) if !is_zero_word(word) => {
            let first = [word[0], word[1], word[2], word[3]];
            if first.iter().all(|&b| b == 0) {
                None
            } else {
                Some(first)
            }
        }
        Expr::Shl(value, shift) => {
            let Expr::Const(s) = **shift else {
                return None;
            };
            if word_as_u64(&s) != Some(224) {
                return None;
            }
            let Expr::Const(w) = **value else {
                return None;
            };
            Some([w[28], w[29], w[30], w[31]])
        }
        _ => None,
    }
}

fn detect_transfer(
    pc: usize,
    state: &State,
    call_to: &Expr,
    value: &Expr,
    in_offset: &Expr,
    in_size: &Expr,
    facts: BTreeSet<Fact>,
) -> Option<Event> {
    if let Some(offset) = word_as_u64_const(in_offset)
        && let Some(selector) = extract_selector(&inspect_memory_word(state, offset))
        && (selector == SEL_TRANSFER || selector == SEL_TRANSFER_FROM)
    {
        let (to_delta, amount_delta) = if selector == SEL_TRANSFER {
            (4u64, 36u64)
        } else {
            (36u64, 68u64)
        };
        let _ = in_size;
        let to = inspect_memory_word(state, offset + to_delta);
        let amount = inspect_memory_word(state, offset + amount_delta);
        return Some(Event::Transfer {
            pc,
            to,
            amount,
            facts,
        });
    }
    if !const_is_zero(value) && !matches!(value, Expr::Unknown) {
        return Some(Event::Transfer {
            pc,
            to: call_to.clone(),
            amount: value.clone(),
            facts,
        });
    }
    None
}

fn word_as_u64_const(expr: &Expr) -> Option<u64> {
    let Expr::Const(word) = expr else {
        return None;
    };
    word_as_u64(word)
}

#[allow(clippy::too_many_lines)]
fn step_instruction(
    insn: &Instruction,
    state: &mut State,
    ctx: &FuncCtx<'_>,
    collect: &mut Option<&mut Vec<Event>>,
    jump_cond: &mut Option<Expr>,
) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f => push(&mut state.stack, mk_const_u64(0)),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            push(&mut state.stack, Expr::Const(word));
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80 + 1) as usize;
            let value = if state.stack.len() >= depth {
                state.stack[state.stack.len() - depth].clone()
            } else {
                Expr::Unknown
            };
            push(&mut state.stack, value);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop(&mut state.stack);
        }
        0x01 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_add(a, b));
        }
        0x02 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_mul(a, b));
        }
        0x03 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_sub(a, b));
        }
        0x04 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            if let Some(events) = collect.as_deref_mut() {
                events.push(Event::Div {
                    pc: insn.pc,
                    num: a.clone(),
                    den: b.clone(),
                    facts: state.facts.clone(),
                });
            }
            push(&mut state.stack, mk_div(a, b));
        }
        0x05 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_div(a, b));
        }
        0x06..=0x0b => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0x10 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_lt(a, b));
        }
        0x11 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_gt(a, b));
        }
        0x12 | 0x13 => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0x14 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_eq(a, b));
        }
        0x15 => {
            let a = pop(&mut state.stack);
            push(&mut state.stack, mk_iszero(a));
        }
        0x16 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_and(a, b));
        }
        0x17 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_or(a, b));
        }
        0x18 => {
            let a = pop(&mut state.stack);
            let b = pop(&mut state.stack);
            push(&mut state.stack, mk_xor(a, b));
        }
        0x19 | 0x1a | 0x1d | 0x1e => {
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0x1b => {
            let shift = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            push(&mut state.stack, mk_shl(value, shift));
        }
        0x1c => {
            let shift = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            push(&mut state.stack, mk_shr(value, shift));
        }
        0x20 => {
            let offset = pop(&mut state.stack);
            let size = pop(&mut state.stack);
            push(
                &mut state.stack,
                capped(Expr::Keccak(Box::new(offset), Box::new(size))),
            );
        }
        0x30 => push(&mut state.stack, Expr::Address),
        0x32 => push(&mut state.stack, Expr::Origin),
        0x33 => push(&mut state.stack, Expr::Caller),
        0x34 => push(&mut state.stack, Expr::CallValue),
        0x42 => push(&mut state.stack, Expr::Timestamp),
        0x35 => {
            let offset = pop(&mut state.stack);
            let value = if let Some(v) = word_as_u64_const(&offset) {
                if v >= 4 && (v - 4) % 32 == 0 {
                    Expr::CalldataWord(((v - 4) / 32) as usize)
                } else {
                    Expr::Unknown
                }
            } else {
                Expr::Unknown
            };
            push(&mut state.stack, value);
        }
        0x36 | 0x38 | 0x3a | 0x3d | 0x43 | 0x44 | 0x45 | 0x46 | 0x47 | 0x48 | 0x49 | 0x4a
        | 0x58 | 0x59 | 0x5a => push(&mut state.stack, Expr::Unknown),
        0x37 | 0x39 | 0x3c | 0x3e => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
        }
        0x3b | 0x3f | 0x40 | 0x41 | 0x31 => {
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0x51 => {
            let offset = pop(&mut state.stack);
            let value = word_as_u64_const(&offset)
                .map(|off| inspect_memory_word(state, off))
                .unwrap_or(Expr::Unknown);
            push(&mut state.stack, value);
        }
        0x52 => {
            let offset = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            if let Some(off) = word_as_u64_const(&offset)
                && off <= MAX_MEM_OFFSET
            {
                state.mem.insert(off, value);
            }
        }
        0x53 => {
            let offset = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            if let Some(off) = word_as_u64_const(&offset)
                && off <= MAX_MEM_OFFSET
            {
                state.mem.insert(off, value);
            }
        }
        0x54 => {
            let key = pop(&mut state.stack);
            push(&mut state.stack, Expr::Sload(Box::new(key)));
        }
        0x55 => {
            let key = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            if let Some(events) = collect.as_deref_mut() {
                events.push(Event::SStore {
                    pc: insn.pc,
                    key: key.clone(),
                    value,
                    facts: state.facts.clone(),
                });
            }
        }
        0x56 => {
            let _ = pop(&mut state.stack);
        }
        0x57 => {
            let dest = pop(&mut state.stack);
            let cond = pop(&mut state.stack);
            let _ = dest;
            *jump_cond = Some(cond);
        }
        0x5b => {}
        0x5c => {
            let key = pop(&mut state.stack);
            push(&mut state.stack, Expr::Tload(Box::new(key)));
        }
        0x5d => {
            let key = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            if let Some(events) = collect.as_deref_mut() {
                events.push(Event::TStore {
                    pc: insn.pc,
                    key,
                    value,
                    facts: state.facts.clone(),
                });
            }
        }
        0x5e => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
        }
        0xa0..=0xa4 => {
            let count = (byte - 0xa0) as usize + 2;
            for _ in 0..count {
                let _ = pop(&mut state.stack);
            }
        }
        0xf0 => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0xf1 => {
            let _gas = pop(&mut state.stack);
            let to = pop(&mut state.stack);
            let value = pop(&mut state.stack);
            let in_offset = pop(&mut state.stack);
            let in_size = pop(&mut state.stack);
            let _out_offset = pop(&mut state.stack);
            let _out_size = pop(&mut state.stack);
            if let Some(events) = collect.as_deref_mut()
                && let Some(event) = detect_transfer(
                    insn.pc,
                    state,
                    &to,
                    &value,
                    &in_offset,
                    &in_size,
                    state.facts.clone(),
                )
            {
                events.push(event);
            }
            push(&mut state.stack, Expr::Unknown);
        }
        0xf2 | 0xf4 | 0xfa => {
            let count = if byte == 0xf2 { 7 } else { 6 };
            for _ in 0..count {
                let _ = pop(&mut state.stack);
            }
            push(&mut state.stack, Expr::Unknown);
        }
        0xf3 | 0xfd => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
        }
        0xf5 => {
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            let _ = pop(&mut state.stack);
            push(&mut state.stack, Expr::Unknown);
        }
        0xfe => {}
        0xff => {
            let _ = pop(&mut state.stack);
        }
        _ => {
            let _ = ctx;
        }
    }
}

fn execute_block(
    insns: &[Instruction],
    blk: &BasicBlock,
    input: &State,
    ctx: &FuncCtx<'_>,
    mut collect: Option<&mut Vec<Event>>,
) -> Vec<(usize, State)> {
    let mut state = input.clone();
    let mut jump_cond = None;
    let slice = &insns[blk.insn_start..blk.insn_end];
    for insn in slice {
        step_instruction(insn, &mut state, ctx, &mut collect, &mut jump_cond);
    }
    let Some(last) = slice.last() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match last.opcode.byte {
        0x57 => {
            if let Some(cond) = jump_cond {
                for edge in &blk.edges {
                    let truth = match edge.kind {
                        evm_re::cfg::EdgeKind::ConditionalJumpTrue => true,
                        evm_re::cfg::EdgeKind::ConditionalJumpFalse => false,
                        _ => continue,
                    };
                    let facts = edge_facts(&cond, truth, ctx, &state.facts);
                    out.push((
                        edge.target_pc,
                        State {
                            stack: state.stack.clone(),
                            facts,
                            mem: state.mem.clone(),
                        },
                    ));
                }
            }
        }
        0x56 => {
            for edge in &blk.edges {
                out.push((
                    edge.target_pc,
                    State {
                        stack: state.stack.clone(),
                        facts: state.facts.clone(),
                        mem: state.mem.clone(),
                    },
                ));
            }
        }
        0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
        _ => {
            for edge in &blk.edges {
                out.push((
                    edge.target_pc,
                    State {
                        stack: state.stack.clone(),
                        facts: state.facts.clone(),
                        mem: state.mem.clone(),
                    },
                ));
            }
        }
    }
    out
}

struct FuncAnalysis {
    entry_pc: usize,
    events: Vec<Event>,
    reachable_blocks: usize,
}

fn analyze_function(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    ctx: &FuncCtx<'_>,
) -> FuncAnalysis {
    let mut in_states: BTreeMap<usize, State> = BTreeMap::new();
    in_states.insert(entry_pc, State::default());
    let mut queue = VecDeque::new();
    queue.push_back(entry_pc);
    let mut visits = 0usize;

    while let Some(pc) = queue.pop_front() {
        if visits >= MAX_BLOCK_VISITS || in_states.len() > MAX_BLOCKS {
            break;
        }
        visits += 1;
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let Some(state) = in_states.get(&pc).cloned() else {
            continue;
        };
        let outs = execute_block(insns, blk, &state, ctx, None);
        for (target, incoming) in outs {
            match in_states.get(&target) {
                None => {
                    in_states.insert(target, incoming);
                    queue.push_back(target);
                }
                Some(old) => {
                    let joined = join_state(old, &incoming);
                    if &joined != old {
                        in_states.insert(target, joined);
                        queue.push_back(target);
                    }
                }
            }
        }
    }

    let mut events = Vec::new();
    let mut reachable_blocks = 0usize;
    for (&pc, state) in &in_states {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        reachable_blocks += 1;
        let mut sink = Vec::new();
        let _ = execute_block(insns, blk, state, ctx, Some(&mut sink));
        events.extend(sink);
    }
    events.sort_by_key(Event::pc);
    FuncAnalysis {
        entry_pc,
        events,
        reachable_blocks,
    }
}

// ---------------------------------------------------------------------------
// Report & detector pipeline
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct StreamingFinding {
    detector: String,
    severity: String,
    selector: String,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct FunctionSummary {
    selector: String,
    name: String,
    entry_pc: usize,
    reachable_blocks: usize,
}

#[derive(Debug, Clone, Serialize)]
struct StreamingReport {
    schema_version: u32,
    codehash: String,
    functions: Vec<FunctionSummary>,
    findings: Vec<StreamingFinding>,
}

fn parse_selector(text: &str) -> Option<[u8; 4]> {
    let bytes = hex::decode(text.strip_prefix("0x")?).ok()?;
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(arr)
}

fn selector_name(sel: &[u8; 4]) -> Option<&'static str> {
    match *sel {
        SEL_CREATE_STREAM => Some("createStream"),
        SEL_WITHDRAW_FROM_STREAM => Some("withdrawFromStream"),
        SEL_WITHDRAW => Some("withdraw"),
        SEL_CANCEL_STREAM => Some("cancelStream"),
        SEL_CANCEL => Some("cancel"),
        SEL_BALANCE_OF_STREAM => Some("balanceOf"),
        SEL_WITHDRAWABLE_AMOUNT_OF => Some("withdrawableAmountOf"),
        _ => None,
    }
}

fn resolve_functions(
    core: &ContractAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<[u8; 4], usize> {
    let mut out = BTreeMap::new();
    for fun in &core.dispatch.functions {
        if let Some(sel) = parse_selector(&fun.selector) {
            out.entry(sel).or_insert(fun.entry_pc);
        }
    }
    if out.is_empty() {
        // Bounded fallback for simple dispatchers that the core pass did not classify.
        for pc in cfg.reachable_from(0, MAX_BLOCKS) {
            let Some(blk) = cfg.blocks.get(&pc) else {
                continue;
            };
            let slice = &insns[blk.insn_start..blk.insn_end];
            if slice.len() < 4 || slice.last().map(|i| i.opcode.byte) != Some(0x57) {
                continue;
            }
            let n = slice.len();
            if !slice[n - 2].opcode.is_push() {
                continue;
            }
            let Some(target) = slice[n - 2].imm_as_u64() else {
                continue;
            };
            let cmp_idx = n - 3;
            if slice[cmp_idx].opcode.byte != 0x14 {
                continue;
            }
            let mut found = None;
            for insn in slice[..cmp_idx].iter().rev().take(4) {
                if (0x60..=0x63).contains(&insn.opcode.byte) {
                    found = insn.imm_as_selector4();
                    break;
                }
            }
            if let Some(sel) = found {
                out.entry(sel).or_insert(target as usize);
            }
        }
    }
    out
}

fn calldata_arg_of_store(value: &Expr) -> Option<usize> {
    (0..=4).find(|&idx| is_calldata_arg(value, idx))
}

fn discover_slot_tags(analysis: &FuncAnalysis) -> SlotTags {
    let mut tags = SlotTags::new();
    for event in &analysis.events {
        let Event::SStore { key, value, .. } = event else {
            continue;
        };
        let key_str = expr_key(key);
        if matches!(strip_cast(value), Expr::Caller) {
            tags.insert(key_str, SlotTag::Sender);
            continue;
        }
        match calldata_arg_of_store(value) {
            Some(0) => {
                tags.insert(key_str, SlotTag::Recipient);
            }
            Some(1) => {
                tags.insert(key_str, SlotTag::Deposit);
            }
            Some(2) => {
                tags.insert(key_str, SlotTag::Token);
            }
            Some(3) => {
                tags.insert(key_str, SlotTag::StartTime);
            }
            Some(4) => {
                tags.insert(key_str, SlotTag::StopTime);
            }
            _ => {}
        }
    }
    tags
}

struct FunctionCtxSpec {
    allow_create_args: bool,
    amount_arg: Option<usize>,
    recipient_arg: Option<usize>,
}

fn ctx_spec_for(sel: &[u8; 4]) -> FunctionCtxSpec {
    if *sel == SEL_CREATE_STREAM {
        FunctionCtxSpec {
            allow_create_args: true,
            amount_arg: None,
            recipient_arg: None,
        }
    } else if *sel == SEL_WITHDRAW_FROM_STREAM {
        FunctionCtxSpec {
            allow_create_args: false,
            amount_arg: Some(1),
            recipient_arg: None,
        }
    } else if *sel == SEL_WITHDRAW {
        FunctionCtxSpec {
            allow_create_args: false,
            amount_arg: Some(2),
            recipient_arg: Some(1),
        }
    } else {
        FunctionCtxSpec {
            allow_create_args: false,
            amount_arg: None,
            recipient_arg: None,
        }
    }
}

fn is_stream_function(sel: &[u8; 4]) -> bool {
    matches!(
        *sel,
        SEL_CREATE_STREAM
            | SEL_WITHDRAW_FROM_STREAM
            | SEL_WITHDRAW
            | SEL_CANCEL_STREAM
            | SEL_CANCEL
            | SEL_BALANCE_OF_STREAM
            | SEL_WITHDRAWABLE_AMOUNT_OF
    )
}

fn is_create_selector(sel: &[u8; 4]) -> bool {
    *sel == SEL_CREATE_STREAM
}

fn is_withdraw_selector(sel: &[u8; 4]) -> bool {
    *sel == SEL_WITHDRAW_FROM_STREAM || *sel == SEL_WITHDRAW
}

fn is_cancel_selector(sel: &[u8; 4]) -> bool {
    *sel == SEL_CANCEL_STREAM || *sel == SEL_CANCEL
}

fn create_guards_stores(func: &FuncAnalysis, tags: &SlotTags) -> bool {
    let mut saw_start = false;
    let mut saw_stop = false;
    let mut all_guarded = true;
    for event in &func.events {
        let Event::SStore {
            key: _,
            value,
            facts,
            ..
        } = event
        else {
            continue;
        };
        let is_start = is_start_expr(value, tags, true);
        let is_stop = is_stop_expr(value, tags, true);
        if is_start {
            saw_start = true;
        }
        if is_stop {
            saw_stop = true;
        }
        if (is_start || is_stop) && !has_strict_duration_guard(facts) {
            all_guarded = false;
        }
    }
    saw_start && saw_stop && all_guarded
}

fn is_withdraw_increment(event: &Event, amount_arg: Option<usize>) -> Option<String> {
    let Event::SStore { key, value, .. } = event else {
        return None;
    };
    let Expr::Add(a, b) = strip_cast(value) else {
        return None;
    };
    let key_str = expr_key(key);
    let check_side = |side: &Expr, other: &Expr| -> bool {
        if let Expr::Sload(slot) = strip_cast(side) {
            return expr_key(slot) == key_str && is_amount_expr(other, amount_arg);
        }
        false
    };
    if check_side(a, b) || check_side(b, a) {
        Some(key_str)
    } else {
        None
    }
}

fn cancel_target_kind(expr: &Expr, tags: &SlotTags) -> Option<SlotTag> {
    match slot_tag_of(expr, tags) {
        Some(SlotTag::Sender) => Some(SlotTag::Sender),
        Some(SlotTag::Recipient) => Some(SlotTag::Recipient),
        _ => None,
    }
}

fn is_full_deposit_refund(amount: &Expr, tags: &SlotTags) -> bool {
    if is_deposit_expr(amount, tags) {
        return true;
    }
    if let Expr::Sub(a, b) = strip_cast(amount)
        && is_deposit_expr(a, tags)
        && !expr_contains_timestamp(b)
    {
        return true;
    }
    false
}

fn is_stream_related_slot(key: &Expr, tags: &SlotTags, create_slots: &BTreeSet<String>) -> bool {
    let key_str = expr_key(key);
    tags.contains_key(&key_str)
        || create_slots.contains(&key_str)
        || expr_mentions_calldata(key, 0)
        || matches!(strip_cast(key), Expr::Keccak(_, _))
}

fn is_cancel_marker(event: &Event, tags: &SlotTags, create_slots: &BTreeSet<String>) -> bool {
    let Event::SStore {
        key, value, facts, ..
    } = event
    else {
        return false;
    };
    if !is_stream_related_slot(key, tags, create_slots) {
        return false;
    }
    if const_zero(value) {
        return true;
    }
    // A cancel-flag set to 1 only prevents double-cancel if the same slot was
    // checked to be zero on the dominating path before the write.
    if const_one(value) {
        let key_str = expr_key(key);
        return facts
            .iter()
            .any(|fact| matches!(fact, Fact::SlotIsZero(slot) if slot == &key_str));
    }
    false
}

fn const_zero(expr: &Expr) -> bool {
    matches!(strip_cast(expr), Expr::Const(word) if is_zero_word(word))
}

fn const_one(expr: &Expr) -> bool {
    matches!(strip_cast(expr), Expr::Const(word) if word_as_u64(word) == Some(1))
}

fn push_finding(
    findings: &mut Vec<StreamingFinding>,
    detector: &str,
    severity: &str,
    selector: &[u8; 4],
    pc: usize,
    detail: &str,
) {
    findings.push(StreamingFinding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        selector: selector_hex(selector),
        pc,
        detail: detail.to_string(),
    });
}

fn analyze_streaming(bytecode: &[u8]) -> StreamingReport {
    let (core, insns, cfg) = analyze_bytecode(bytecode);
    let funcs = resolve_functions(&core, &insns, &cfg);

    let empty_tags = SlotTags::new();
    let mut slot_tags = SlotTags::new();
    let mut create_slots = BTreeSet::new();
    if let Some(&entry) = funcs.get(&SEL_CREATE_STREAM) {
        let spec = ctx_spec_for(&SEL_CREATE_STREAM);
        let ctx = FuncCtx {
            tags: &empty_tags,
            allow_create_args: spec.allow_create_args,
            amount_arg: spec.amount_arg,
            recipient_arg: spec.recipient_arg,
        };
        let create_pass = analyze_function(entry, &insns, &cfg, &ctx);
        slot_tags = discover_slot_tags(&create_pass);
        for event in &create_pass.events {
            if let Event::SStore { key, .. } = event {
                create_slots.insert(expr_key(key));
            }
        }
    }

    let mut analyses: BTreeMap<[u8; 4], FuncAnalysis> = BTreeMap::new();
    let mut functions = Vec::new();
    for (&sel, &entry) in &funcs {
        if !is_stream_function(&sel) {
            continue;
        }
        let spec = ctx_spec_for(&sel);
        let ctx = FuncCtx {
            tags: &slot_tags,
            allow_create_args: spec.allow_create_args,
            amount_arg: spec.amount_arg,
            recipient_arg: spec.recipient_arg,
        };
        let analysis = analyze_function(entry, &insns, &cfg, &ctx);
        functions.push(FunctionSummary {
            selector: selector_hex(&sel),
            name: selector_name(&sel).unwrap_or("unknown").to_string(),
            entry_pc: analysis.entry_pc,
            reachable_blocks: analysis.reachable_blocks,
        });
        analyses.insert(sel, analysis);
    }

    let mut findings = Vec::new();
    let create_guarded = funcs.contains_key(&SEL_CREATE_STREAM)
        && analyses
            .get(&SEL_CREATE_STREAM)
            .is_some_and(|f| create_guards_stores(f, &slot_tags));

    // Detector 1: zero-duration / division-by-zero freeze.
    if let Some(create) = analyses.get(&SEL_CREATE_STREAM) {
        let mut saw_start = false;
        let mut saw_stop = false;
        let mut unguarded_store = None;
        for event in &create.events {
            let Event::SStore {
                pc, value, facts, ..
            } = event
            else {
                continue;
            };
            let is_start = is_start_expr(value, &slot_tags, true);
            let is_stop = is_stop_expr(value, &slot_tags, true);
            if is_start {
                saw_start = true;
            }
            if is_stop {
                saw_stop = true;
            }
            if (is_start || is_stop)
                && !has_strict_duration_guard(facts)
                && unguarded_store.is_none()
            {
                unguarded_store = Some(*pc);
            }
        }
        if saw_start
            && saw_stop
            && let Some(pc) = unguarded_store
        {
            push_finding(
                &mut findings,
                DET_ZERO_DURATION,
                "High",
                &SEL_CREATE_STREAM,
                pc,
                "createStream stores start/stop without a dominating strict stopTime > startTime guard",
            );
        }
    }
    if !findings.iter().any(|f| f.detector == DET_ZERO_DURATION) {
        let mut div_hit: Option<(usize, [u8; 4])> = None;
        for (&sel, analysis) in &analyses {
            let allow_create = is_create_selector(&sel);
            for event in &analysis.events {
                let Event::Div { pc, den, facts, .. } = event else {
                    continue;
                };
                if !is_stop_minus_start(den, &slot_tags, allow_create) {
                    continue;
                }
                if has_strict_duration_guard(facts) {
                    continue;
                }
                let uses_stored_start_stop = matches!(strip_cast(den), Expr::Sub(a, b)
                    if slot_tag_of(a, &slot_tags) == Some(SlotTag::StopTime)
                        && slot_tag_of(b, &slot_tags) == Some(SlotTag::StartTime));
                if create_guarded && uses_stored_start_stop {
                    continue;
                }
                let candidate = (*pc, sel);
                if div_hit.is_none_or(|old| candidate < old) {
                    div_hit = Some(candidate);
                }
            }
        }
        if let Some((pc, sel)) = div_hit {
            push_finding(
                &mut findings,
                DET_ZERO_DURATION,
                "High",
                &sel,
                pc,
                "stream vesting divides by (stopTime - startTime) without a dominating strict duration guard",
            );
        }
    }

    // Detector 2: over-withdrawal missing vested cap / increment / caller guard.
    let mut withdraw_hit: Option<(usize, [u8; 4], &'static str)> = None;
    for (&sel, analysis) in &analyses {
        if !is_withdraw_selector(&sel) {
            continue;
        }
        let amount_arg = ctx_spec_for(&sel).amount_arg;
        let increments: BTreeSet<String> = analysis
            .events
            .iter()
            .filter_map(|e| is_withdraw_increment(e, amount_arg))
            .collect();
        for event in &analysis.events {
            let Event::Transfer { pc, to, facts, .. } = event else {
                continue;
            };
            let transfers_to_recipient = slot_tag_of(to, &slot_tags) == Some(SlotTag::Recipient);
            let caller_ok = facts.contains(&Fact::CallerIsRecipient)
                || (facts.contains(&Fact::CallerIsSenderOrRecipient) && transfers_to_recipient);
            let cap_ok = facts.iter().any(|fact| match fact {
                Fact::AmountLeWithdrawable(slot) => increments.contains(slot),
                _ => false,
            });
            if !(caller_ok && cap_ok) {
                let reason = if !caller_ok && !cap_ok {
                    "withdraw transfers without CALLER == recipient (or sender||recipient paying the recipient) guard and without a dominating amount <= vested - withdrawn cap plus same-slot withdrawn increment"
                } else if !caller_ok {
                    "withdraw transfers without a dominating CALLER == recipient guard (sender||recipient only permitted when paying the stream recipient)"
                } else {
                    "withdraw transfers without a dominating amount <= vested - withdrawn cap backed by a same-slot withdrawn increment"
                };
                let candidate = (*pc, sel, reason);
                if withdraw_hit.is_none_or(|old| candidate.0 < old.0) {
                    withdraw_hit = Some(candidate);
                }
            }
        }
    }
    if let Some((pc, sel, reason)) = withdraw_hit {
        push_finding(
            &mut findings,
            DET_OVER_WITHDRAW,
            "Critical",
            &sel,
            pc,
            reason,
        );
    }

    // Detectors 3 & 4: cancel-stream vested theft and unauthorized cancellation.
    let mut cancel_steal_hit: Option<(usize, [u8; 4])> = None;
    let mut unauthorized_hit: Option<(usize, [u8; 4])> = None;
    for (&sel, analysis) in &analyses {
        if !is_cancel_selector(&sel) {
            continue;
        }
        let has_mark = analysis
            .events
            .iter()
            .any(|event| is_cancel_marker(event, &slot_tags, &create_slots));
        let mut full_sender_refund: Option<usize> = None;
        let mut inverted_pre_start_refund: Option<usize> = None;
        let mut unmarked_payout: Option<usize> = None;
        for event in &analysis.events {
            let Event::Transfer {
                pc,
                to,
                amount,
                facts,
            } = event
            else {
                continue;
            };
            if !facts.contains(&Fact::TimestampLtStart) && unmarked_payout.is_none() {
                unmarked_payout = Some(*pc);
            }
            match cancel_target_kind(to, &slot_tags) {
                Some(SlotTag::Sender)
                    if is_full_deposit_refund(amount, &slot_tags)
                        && !facts.contains(&Fact::TimestampLtStart) =>
                {
                    full_sender_refund = Some(*pc);
                    if facts.contains(&Fact::TimestampGtStart) {
                        inverted_pre_start_refund = Some(*pc);
                    }
                }
                _ => {}
            }
        }
        if let Some(pc) = inverted_pre_start_refund {
            // An inverted post-start guard remains unsafe even if the stream is
            // deleted after paying out the full deposit.
            cancel_steal_hit = Some((pc, sel));
        } else if !has_mark {
            if let Some(pc) = full_sender_refund {
                cancel_steal_hit = Some((pc, sel));
            } else if let Some(pc) = unmarked_payout {
                // Even a correct vested/unvested split can be drained by repeated
                // cancellation when the stream is never deleted or marked cancelled.
                cancel_steal_hit = Some((pc, sel));
            }
        }

        for event in &analysis.events {
            let facts = match event {
                Event::SStore { facts, .. }
                | Event::TStore { facts, .. }
                | Event::Transfer { facts, .. } => facts,
                Event::Div { .. } => continue,
            };
            let authorized = facts.contains(&Fact::CallerIsSender)
                || facts.contains(&Fact::CallerIsSenderOrRecipient);
            if !authorized {
                let pc = event.pc();
                if unauthorized_hit.is_none_or(|old| pc < old.0) {
                    unauthorized_hit = Some((pc, sel));
                }
            }
        }
    }
    if let Some((pc, sel)) = cancel_steal_hit {
        push_finding(
            &mut findings,
            DET_CANCEL_STEAL,
            "High",
            &sel,
            pc,
            "cancelStream refunds the full stream deposit to the sender without a vested/unvested split, pre-start guard, or stream deletion",
        );
    }
    if let Some((pc, sel)) = unauthorized_hit {
        push_finding(
            &mut findings,
            DET_UNAUTHORIZED_CANCEL,
            "Critical",
            &sel,
            pc,
            "cancelStream mutates state or transfers funds without a dominating CALLER == sender or CALLER == sender || recipient guard",
        );
    }

    findings
        .sort_by(|a, b| (&a.detector, &a.selector, a.pc).cmp(&(&b.detector, &b.selector, b.pc)));
    functions.sort_by(|a, b| a.selector.cmp(&b.selector));

    StreamingReport {
        schema_version: 1,
        codehash: core.codehash,
        functions,
        findings,
    }
}

fn finding_names(report: &StreamingReport) -> BTreeSet<String> {
    report.findings.iter().map(|f| f.detector.clone()).collect()
}

fn has_finding(report: &StreamingReport, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

// ---------------------------------------------------------------------------
// Contract fixtures built from reusable assembly emitters
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum StartStopGuard {
    Missing,
    StrictGt,
    GeAllowsEqual,
    InvertedGt,
    StrictLt,
    GeAndNonZero,
    StartGteTimestampOnly,
}

#[derive(Clone, Copy)]
struct CreateCfg {
    guard: StartStopGuard,
    division_before_guard: bool,
}

impl Default for CreateCfg {
    fn default() -> Self {
        Self {
            guard: StartStopGuard::StrictGt,
            division_before_guard: false,
        }
    }
}

fn emit_stop_minus_start(as_: &mut Asm) {
    load_arg(as_, 3);
    load_arg(as_, 4);
    as_.op(0x03); // SUB: stop - start
}

fn emit_create_body(as_: &mut Asm, revert: &str, cfg: CreateCfg) {
    emit_create_body_with_extra_zero(as_, revert, cfg, None);
}

fn emit_create_body_with_extra_zero(
    as_: &mut Asm,
    revert: &str,
    cfg: CreateCfg,
    extra_zero_slot: Option<u8>,
) {
    if cfg.division_before_guard {
        // duration = stop - start, then 1 / duration (DIV with zero denominator when equal)
        emit_stop_minus_start(as_);
        as_.push1(1);
        as_.op(0x04); // DIV: top=1, second=duration
        as_.op(0x50); // POP
    }
    match cfg.guard {
        StartStopGuard::Missing => {}
        StartStopGuard::StrictGt => {
            // require(stopTime > startTime)
            load_arg(as_, 3);
            load_arg(as_, 4);
            as_.op(0x11); // GT: stop > start
            as_.op(0x15); // ISZERO
            as_.push_label(revert);
            as_.op(0x57);
        }
        StartStopGuard::GeAllowsEqual => {
            // if (stopTime < startTime) revert (allows zero duration!)
            load_arg(as_, 3);
            load_arg(as_, 4);
            as_.op(0x10); // LT: stop < start
            as_.push_label(revert);
            as_.op(0x57);
        }
        StartStopGuard::InvertedGt => {
            // if (stopTime > startTime) revert (inverted polarity)
            load_arg(as_, 3);
            load_arg(as_, 4);
            as_.op(0x11);
            as_.push_label(revert);
            as_.op(0x57);
        }
        StartStopGuard::StrictLt => {
            // require(startTime < stopTime): LT(top=start, second=stop)
            load_arg(as_, 4);
            load_arg(as_, 3);
            as_.op(0x10);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        StartStopGuard::GeAndNonZero => {
            // if (stopTime < startTime) revert
            load_arg(as_, 3);
            load_arg(as_, 4);
            as_.op(0x10);
            as_.push_label(revert);
            as_.op(0x57);
            // if (stopTime - startTime == 0) revert
            emit_stop_minus_start(as_);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        StartStopGuard::StartGteTimestampOnly => {
            // if (startTime < block.timestamp) revert (no stopTime ordering)
            as_.op(0x42); // TIMESTAMP
            load_arg(as_, 3); // startTime
            as_.op(0x10); // LT: startTime < timestamp
            as_.push_label(revert);
            as_.op(0x57);
        }
    }
    store_slot_from_arg(as_, SLOT_RECIPIENT, 0);
    store_slot_from_arg(as_, SLOT_DEPOSIT, 1);
    store_slot_from_arg(as_, SLOT_TOKEN, 2);
    store_slot_from_arg(as_, SLOT_START, 3);
    store_slot_from_arg(as_, SLOT_STOP, 4);
    as_.op(0x33); // CALLER
    push_u8(as_, SLOT_SENDER);
    as_.op(0x55);
    // active-stream flag
    as_.push1(1);
    push_u8(as_, SLOT_STREAM);
    as_.op(0x55);
    if let Some(slot) = extra_zero_slot {
        as_.push0();
        push_u8(as_, slot);
        as_.op(0x55);
    }
    as_.op(0x00);
}

#[derive(Clone, Copy)]
enum RecipientGuard {
    Missing,
    Storage,
    AddrArg(usize),
    Origin,
    SenderOrRecipient,
}

#[derive(Clone, Copy)]
enum CapGuard {
    Missing,
    GtAmountWithdrawable,
    LtWithdrawableAmount,
    StrictLtAmountWithdrawable,
    InvertedPolarity,
    RevertWhenAmountLtWithdrawable,
}

#[derive(Clone, Copy)]
enum IncrementKind {
    Proper(u8),
    MismatchedSlot(u8, u8),
    WriteOnly(u8),
    TransientTstore(u8),
    Missing,
}

#[derive(Clone, Copy)]
enum WithdrawTransfer {
    Erc20,
    Erc20ToSender,
    Eth,
}

#[derive(Clone, Copy)]
struct WithdrawCfg {
    caller_guard: RecipientGuard,
    cap_guard: CapGuard,
    increment: IncrementKind,
    transfer: WithdrawTransfer,
}

impl Default for WithdrawCfg {
    fn default() -> Self {
        Self {
            caller_guard: RecipientGuard::Storage,
            cap_guard: CapGuard::GtAmountWithdrawable,
            increment: IncrementKind::Proper(SLOT_WITHDRAWN),
            transfer: WithdrawTransfer::Erc20,
        }
    }
}

fn emit_raw_vested(as_: &mut Asm) {
    // vested = deposit * (block.timestamp - start) / (stop - start)
    load_slot(as_, SLOT_START);
    as_.op(0x42); // TIMESTAMP
    as_.op(0x03); // SUB: timestamp - start
    load_slot(as_, SLOT_DEPOSIT);
    as_.op(0x02); // MUL: deposit * elapsed
    load_slot(as_, SLOT_START);
    load_slot(as_, SLOT_STOP);
    as_.op(0x03); // SUB: stop - start
    as_.swap(1);
    as_.op(0x04); // DIV: numerator / duration
}

fn emit_withdrawable(as_: &mut Asm, withdrawn_slot: u8) {
    emit_raw_vested(as_);
    load_slot(as_, withdrawn_slot);
    as_.swap(1);
    as_.op(0x03); // SUB: vested - withdrawn
}

fn emit_withdraw_body(as_: &mut Asm, revert: &str, cfg: WithdrawCfg, amount_arg: usize) {
    match cfg.caller_guard {
        RecipientGuard::Missing => {}
        RecipientGuard::Storage => {
            // require(msg.sender == recipient)
            as_.op(0x33);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        RecipientGuard::AddrArg(idx) => {
            as_.op(0x33);
            load_arg(as_, idx);
            as_.op(0x14);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        RecipientGuard::Origin => {
            as_.op(0x32); // ORIGIN
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        RecipientGuard::SenderOrRecipient => {
            as_.op(0x33);
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.op(0x33);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14);
            as_.op(0x17); // OR
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
    }

    let cap_slot = match cfg.increment {
        IncrementKind::Proper(slot)
        | IncrementKind::WriteOnly(slot)
        | IncrementKind::TransientTstore(slot) => slot,
        IncrementKind::MismatchedSlot(guard_slot, _) => guard_slot,
        IncrementKind::Missing => SLOT_WITHDRAWN,
    };

    match cfg.cap_guard {
        CapGuard::Missing => {}
        CapGuard::GtAmountWithdrawable => {
            // if (amount > withdrawable) revert
            emit_withdrawable(as_, cap_slot);
            load_arg(as_, amount_arg);
            as_.op(0x11); // GT
            as_.push_label(revert);
            as_.op(0x57);
        }
        CapGuard::LtWithdrawableAmount => {
            // if (withdrawable < amount) revert
            emit_withdrawable(as_, cap_slot);
            load_arg(as_, amount_arg);
            as_.swap(1);
            as_.op(0x10); // LT: withdrawable < amount
            as_.push_label(revert);
            as_.op(0x57);
        }
        CapGuard::StrictLtAmountWithdrawable => {
            // require(amount < withdrawable)
            emit_withdrawable(as_, cap_slot);
            load_arg(as_, amount_arg);
            as_.op(0x10); // LT: amount < withdrawable
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        CapGuard::InvertedPolarity => {
            // if (amount <= withdrawable) revert (inverted!)
            emit_withdrawable(as_, cap_slot);
            load_arg(as_, amount_arg);
            as_.op(0x11); // GT
            as_.op(0x15); // ISZERO => amount <= withdrawable
            as_.push_label(revert);
            as_.op(0x57);
        }
        CapGuard::RevertWhenAmountLtWithdrawable => {
            // if (amount < withdrawable) revert (inverted: allows over-withdrawal)
            emit_withdrawable(as_, cap_slot);
            load_arg(as_, amount_arg);
            as_.op(0x10); // LT: amount < withdrawable
            as_.push_label(revert);
            as_.op(0x57);
        }
    }

    match cfg.increment {
        IncrementKind::Proper(slot) => {
            load_slot(as_, slot);
            load_arg(as_, amount_arg);
            as_.op(0x01);
            push_u8(as_, slot);
            as_.op(0x55);
        }
        IncrementKind::MismatchedSlot(_guard_slot, write_slot) => {
            load_slot(as_, write_slot);
            load_arg(as_, amount_arg);
            as_.op(0x01);
            push_u8(as_, write_slot);
            as_.op(0x55);
        }
        IncrementKind::WriteOnly(slot) => {
            load_arg(as_, amount_arg);
            push_u8(as_, slot);
            as_.op(0x55);
        }
        IncrementKind::TransientTstore(slot) => {
            load_slot(as_, slot);
            load_arg(as_, amount_arg);
            as_.op(0x01);
            push_u8(as_, slot);
            as_.op(0x5d); // TSTORE
        }
        IncrementKind::Missing => {}
    }

    match cfg.transfer {
        WithdrawTransfer::Erc20 => {
            emit_erc20_transfer_call(as_, Some(SLOT_RECIPIENT), Some(amount_arg));
        }
        WithdrawTransfer::Erc20ToSender => {
            emit_erc20_transfer_call(as_, Some(SLOT_SENDER), Some(amount_arg));
        }
        WithdrawTransfer::Eth => {
            // CALL(gas, recipient, amount, 0, 0, 0, 0)
            as_.push0();
            as_.push0();
            as_.push0();
            as_.push0();
            load_arg(as_, amount_arg);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x5a);
            as_.op(0xf1);
            as_.op(0x50);
        }
    }
    as_.op(0x00);
}

#[derive(Clone, Copy)]
enum CallerGuard {
    Missing,
    SenderOnly,
    SenderOrRecipient,
    SenderOrRecipientReversed,
    OriginOnly,
    InvertedSender,
    DeMorganAndNot,
}

#[derive(Clone, Copy)]
enum CancelPayout {
    FullDepositToSender,
    DepositMinusWithdrawnToSender,
    SplitVestedUnvested,
    FullDepositWithPreStart,
    FullDepositWithInvertedPreStart,
    FullDepositWithMark,
}

#[derive(Clone, Copy)]
struct CancelCfg {
    caller_guard: CallerGuard,
    payout: CancelPayout,
    mark_cancel: bool,
}

impl Default for CancelCfg {
    fn default() -> Self {
        Self {
            caller_guard: CallerGuard::SenderOrRecipient,
            payout: CancelPayout::SplitVestedUnvested,
            mark_cancel: true,
        }
    }
}

fn emit_cancel_guard(as_: &mut Asm, revert: &str, guard: CallerGuard) {
    match guard {
        CallerGuard::Missing => {}
        CallerGuard::SenderOnly => {
            as_.op(0x33);
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        CallerGuard::SenderOrRecipient => {
            as_.op(0x33);
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.op(0x33);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14);
            as_.op(0x17); // OR
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        CallerGuard::SenderOrRecipientReversed => {
            // OR(EQ(sender, caller), EQ(recipient, caller)) with reversed operands
            as_.op(0x33); // CALLER
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14); // EQ(sload(sender), caller)
            as_.op(0x33);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14); // EQ(sload(recipient), caller)
            as_.op(0x17); // OR
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        CallerGuard::DeMorganAndNot => {
            // if (caller != sender && caller != recipient) revert
            as_.op(0x33);
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.op(0x15);
            as_.op(0x33);
            load_slot(as_, SLOT_RECIPIENT);
            as_.op(0x14);
            as_.op(0x15);
            as_.op(0x16); // AND
            as_.push_label(revert);
            as_.op(0x57);
        }
        CallerGuard::OriginOnly => {
            as_.op(0x32); // ORIGIN
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.op(0x15);
            as_.push_label(revert);
            as_.op(0x57);
        }
        CallerGuard::InvertedSender => {
            // if (caller == sender) revert (inverted polarity)
            as_.op(0x33);
            load_slot(as_, SLOT_SENDER);
            as_.op(0x14);
            as_.push_label(revert);
            as_.op(0x57);
        }
    }
}

fn emit_transfer_sender_amount(as_: &mut Asm, amount_from_memory: bool) {
    // memory[0x24] already holds amount when amount_from_memory is true.
    as_.push4(SEL_TRANSFER);
    as_.push1(0xe0);
    as_.op(0x1b);
    as_.push0();
    as_.op(0x52);
    load_slot(as_, SLOT_SENDER);
    as_.push1(0x04);
    as_.op(0x52);
    if !amount_from_memory {
        as_.push0();
        as_.push1(0x24);
        as_.op(0x52);
    }
    as_.push0();
    as_.push0();
    as_.push1(0x44);
    as_.push0();
    as_.push0();
    load_slot(as_, SLOT_TOKEN);
    as_.op(0x5a);
    as_.op(0xf1);
    as_.op(0x50);
}

fn emit_cancel_body(as_: &mut Asm, revert: &str, cfg: CancelCfg) {
    emit_cancel_guard(as_, revert, cfg.caller_guard);

    if matches!(cfg.payout, CancelPayout::FullDepositWithPreStart) {
        // require(block.timestamp < startTime)
        load_slot(as_, SLOT_START);
        as_.op(0x42);
        as_.op(0x10); // LT: timestamp < start
        as_.op(0x15);
        as_.push_label(revert);
        as_.op(0x57);
    }
    if matches!(cfg.payout, CancelPayout::FullDepositWithInvertedPreStart) {
        // require(block.timestamp > startTime) (inverted polarity!)
        load_slot(as_, SLOT_START);
        as_.op(0x42);
        as_.op(0x11); // GT: timestamp > start
        as_.op(0x15);
        as_.push_label(revert);
        as_.op(0x57);
    }

    match cfg.payout {
        CancelPayout::FullDepositToSender
        | CancelPayout::FullDepositWithPreStart
        | CancelPayout::FullDepositWithInvertedPreStart
        | CancelPayout::FullDepositWithMark => {
            load_slot(as_, SLOT_DEPOSIT);
            as_.push1(0x24);
            as_.op(0x52);
            emit_transfer_sender_amount(as_, true);
        }
        CancelPayout::DepositMinusWithdrawnToSender => {
            load_slot(as_, SLOT_DEPOSIT);
            load_slot(as_, SLOT_WITHDRAWN);
            as_.swap(1);
            as_.op(0x03); // deposit - withdrawn
            as_.push1(0x24);
            as_.op(0x52);
            emit_transfer_sender_amount(as_, true);
        }
        CancelPayout::SplitVestedUnvested => {
            // recipient gets vested
            emit_raw_vested(as_);
            as_.push1(0x24);
            as_.op(0x52);
            as_.push4(SEL_TRANSFER);
            as_.push1(0xe0);
            as_.op(0x1b);
            as_.push0();
            as_.op(0x52);
            load_slot(as_, SLOT_RECIPIENT);
            as_.push1(0x04);
            as_.op(0x52);
            as_.push0();
            as_.push0();
            as_.push1(0x44);
            as_.push0();
            as_.push0();
            load_slot(as_, SLOT_TOKEN);
            as_.op(0x5a);
            as_.op(0xf1);
            as_.op(0x50);
            // sender gets deposit - vested
            emit_raw_vested(as_);
            load_slot(as_, SLOT_DEPOSIT);
            as_.op(0x03); // deposit - vested
            as_.push1(0x24);
            as_.op(0x52);
            emit_transfer_sender_amount(as_, true);
        }
    }

    if cfg.mark_cancel || matches!(cfg.payout, CancelPayout::FullDepositWithMark) {
        as_.push0();
        push_u8(as_, SLOT_STREAM);
        as_.op(0x55);
    }
    as_.op(0x00);
}

fn build_contract(
    create: Option<CreateCfg>,
    withdraw: Option<(WithdrawCfg, usize)>,
    cancel: Option<CancelCfg>,
) -> Vec<u8> {
    let mut as_ = Asm::new();
    let mut entries: Vec<([u8; 4], &str)> = Vec::new();
    if create.is_some() {
        entries.push((SEL_CREATE_STREAM, "create"));
    }
    if withdraw.is_some() {
        entries.push((SEL_WITHDRAW_FROM_STREAM, "withdraw"));
    }
    if cancel.is_some() {
        entries.push((SEL_CANCEL_STREAM, "cancel"));
    }
    emit_dispatcher(&mut as_, &entries);
    if let Some(cfg) = create {
        as_.label("create");
        emit_create_body(&mut as_, "revert", cfg);
    }
    if let Some((cfg, amount_arg)) = withdraw {
        as_.label("withdraw");
        emit_withdraw_body(&mut as_, "revert", cfg, amount_arg);
    }
    if let Some(cfg) = cancel {
        as_.label("cancel");
        emit_cancel_body(&mut as_, "revert", cfg);
    }
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    as_.finish()
}

fn clean_contract() -> Vec<u8> {
    build_contract(
        Some(CreateCfg::default()),
        Some((WithdrawCfg::default(), 1)),
        Some(CancelCfg::default()),
    )
}

fn append_cbor_tail(mut code: Vec<u8>, cbor_payload: &[u8]) -> Vec<u8> {
    let len = cbor_payload.len() as u16;
    code.extend_from_slice(cbor_payload);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak256_known_vectors_and_exact_selectors() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        selector_of("transfer(address,uint256)"),
        [0xa9, 0x05, 0x9c, 0xbb]
    );
    assert_eq!(
        selector_of("transferFrom(address,address,uint256)"),
        [0x23, 0xb8, 0x72, 0xdd]
    );
    assert_eq!(
        selector_of("createStream(address,uint256,address,uint256,uint256)"),
        SEL_CREATE_STREAM
    );
    assert_eq!(
        selector_of("withdrawFromStream(uint256,uint256)"),
        SEL_WITHDRAW_FROM_STREAM
    );
    assert_eq!(
        selector_of("withdraw(uint256,address,uint128)"),
        SEL_WITHDRAW
    );
    assert_eq!(selector_of("cancelStream(uint256)"), SEL_CANCEL_STREAM);
    assert_eq!(selector_of("cancel(uint256)"), SEL_CANCEL);
    assert_eq!(
        selector_of("balanceOf(uint256,address)"),
        SEL_BALANCE_OF_STREAM
    );
    assert_eq!(
        selector_of("withdrawableAmountOf(uint256)"),
        SEL_WITHDRAWABLE_AMOUNT_OF
    );
}

#[test]
fn selector_constants_match_evm_re_keccak() {
    for sig in [
        "createStream(address,uint256,address,uint256,uint256)",
        "withdrawFromStream(uint256,uint256)",
        "withdraw(uint256,address,uint128)",
        "cancelStream(uint256)",
        "cancel(uint256)",
        "balanceOf(uint256,address)",
        "withdrawableAmountOf(uint256)",
        "transfer(address,uint256)",
        "transferFrom(address,address,uint256)",
    ] {
        let hash = evm_re::keccak256_hex(sig.as_bytes());
        assert_eq!(&hash[..10], &selector_hex(&selector_of(sig)));
    }
    assert_eq!(selector_hex(&SEL_CREATE_STREAM), "0xcc1b4bf6");
}

#[test]
fn clean_sablier_style_contract_has_no_findings() {
    let report = analyze_streaming(&clean_contract());
    assert!(
        report.findings.is_empty(),
        "expected no findings, got {:?}",
        report.findings
    );
    let names: Vec<&str> = report.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["cancelStream", "withdrawFromStream", "createStream"]
    );
}

#[test]
fn missing_zero_duration_guard_is_high() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::Missing,
            division_before_guard: false,
        }),
        Some((WithdrawCfg::default(), 1)),
        Some(CancelCfg::default()),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_ZERO_DURATION));
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_ZERO_DURATION)
        .unwrap();
    assert_eq!(f.severity, "High");
    assert_eq!(f.selector, "0xcc1b4bf6");
}

#[test]
fn ge_guard_allowing_equal_duration_is_still_high() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::GeAllowsEqual,
            division_before_guard: false,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_ZERO_DURATION));
}

#[test]
fn inverted_duration_guard_polarity_is_high() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::InvertedGt,
            division_before_guard: false,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_ZERO_DURATION));
}

#[test]
fn strict_lt_duration_guard_variant_is_clean() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::StrictLt,
            division_before_guard: false,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_ZERO_DURATION));
}

#[test]
fn vesting_division_before_guard_triggers_zero_duration() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::StrictGt,
            division_before_guard: true,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_ZERO_DURATION));
}

#[test]
fn over_withdrawal_missing_cap_guard_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::Missing,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_OVER_WITHDRAW)
        .unwrap();
    assert_eq!(f.severity, "Critical");
}

#[test]
fn over_withdrawal_inverted_cap_polarity_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::InvertedPolarity,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_mismatched_withdrawn_slot_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                increment: IncrementKind::MismatchedSlot(SLOT_WITHDRAWN, SLOT_EXTRA),
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_write_only_increment_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                increment: IncrementKind::WriteOnly(SLOT_WITHDRAWN),
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_transient_tstore_increment_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                increment: IncrementKind::TransientTstore(SLOT_WITHDRAWN),
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_missing_withdrawn_update_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                increment: IncrementKind::Missing,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_missing_caller_recipient_guard_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::Missing,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_lt_withdrawable_amount_variant_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::LtWithdrawableAmount,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_strict_safe_variant_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::StrictLtAmountWithdrawable,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_eth_call_is_detected() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::Missing,
                transfer: WithdrawTransfer::Eth,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn withdraw_selector_alias_with_addr_arg_guard_is_covered() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[(SEL_CREATE_STREAM, "create"), (SEL_WITHDRAW, "withdraw")],
    );
    as_.label("create");
    emit_create_body(&mut as_, "revert", CreateCfg::default());
    as_.label("withdraw");
    emit_withdraw_body(
        &mut as_,
        "revert",
        WithdrawCfg {
            caller_guard: RecipientGuard::AddrArg(1),
            ..WithdrawCfg::default()
        },
        2,
    );
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(!has_finding(&report, DET_OVER_WITHDRAW));
    assert!(report.functions.iter().any(|f| f.name == "withdraw"));
}

#[test]
fn cancel_full_deposit_refund_to_sender_is_high() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositToSender,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_CANCEL_STEAL));
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_CANCEL_STEAL)
        .unwrap();
    assert_eq!(f.severity, "High");
}

#[test]
fn cancel_deposit_minus_withdrawn_refund_is_still_high() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::DepositMinusWithdrawnToSender,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_CANCEL_STEAL));
}

#[test]
fn cancel_split_vested_unvested_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOrRecipient,
            payout: CancelPayout::SplitVestedUnvested,
            mark_cancel: true,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_CANCEL_STEAL));
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_pre_start_full_refund_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositWithPreStart,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_CANCEL_STEAL));
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_marked_deleted_full_refund_does_not_flag_steal() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositWithMark,
            mark_cancel: true,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_CANCEL_STEAL));
}

#[test]
fn cancel_missing_caller_guard_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::Missing,
            payout: CancelPayout::SplitVestedUnvested,
            mark_cancel: true,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_UNAUTHORIZED_CANCEL));
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_UNAUTHORIZED_CANCEL)
        .unwrap();
    assert_eq!(f.severity, "Critical");
}

#[test]
fn cancel_sender_only_guard_is_authorized() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            ..CancelCfg::default()
        }),
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_sender_or_recipient_compound_guard_is_authorized() {
    let code = build_contract(Some(CreateCfg::default()), None, Some(CancelCfg::default()));
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_demorgan_and_not_guard_is_authorized() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::DeMorganAndNot,
            ..CancelCfg::default()
        }),
    );
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_origin_guard_is_not_authorized() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::OriginOnly,
            ..CancelCfg::default()
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_inverted_caller_guard_is_not_authorized() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::InvertedSender,
            ..CancelCfg::default()
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn decoy_guard_in_unrelated_function_does_not_authorize_cancel() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[
            (SEL_CREATE_STREAM, "create"),
            (SEL_CANCEL_STREAM, "cancel"),
            (SEL_WITHDRAWABLE_AMOUNT_OF, "decoy"),
        ],
    );
    as_.label("create");
    emit_create_body(&mut as_, "revert", CreateCfg::default());
    as_.label("cancel");
    emit_cancel_body(
        &mut as_,
        "revert",
        CancelCfg {
            caller_guard: CallerGuard::Missing,
            payout: CancelPayout::SplitVestedUnvested,
            mark_cancel: true,
        },
    );
    as_.label("decoy");
    as_.op(0x33);
    load_slot(&mut as_, SLOT_SENDER);
    as_.op(0x14);
    as_.op(0x15);
    as_.push_label("revert");
    as_.op(0x57);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn non_dominating_branch_guard_is_not_authorized() {
    let mut as_ = Asm::new();
    emit_dispatcher(&mut as_, &[(SEL_CANCEL_STREAM, "cancel")]);
    as_.label("cancel");
    as_.op(0x33);
    load_slot(&mut as_, SLOT_SENDER);
    as_.op(0x14);
    as_.push_label("guarded");
    as_.op(0x57);
    // unguarded fallthrough branch still mutates stream state
    as_.push0();
    push_u8(&mut as_, SLOT_STREAM);
    as_.op(0x55);
    as_.op(0x00);
    as_.label("guarded");
    as_.push0();
    push_u8(&mut as_, SLOT_STREAM);
    as_.op(0x55);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cbor_metadata_anti_spoof_is_stripped() {
    let mut payload = vec![0xa1, 0x65, b's', b'o', b'l', b'c', 0x43, 1, 2, 3];
    // Append unreachable opcode-like bytes inside the CBOR payload.
    payload.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0x00, 0x55, 0x00]);
    let code = append_cbor_tail(clean_contract(), &payload);
    let report = analyze_streaming(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn data_section_and_unreachable_dead_code_are_ignored() {
    let mut code = clean_contract();
    // Append a second, unreachable dispatcher + vulnerable body after STOP.
    let mut dead = Asm::new();
    emit_dispatcher(&mut dead, &[(SEL_CREATE_STREAM, "dead_create")]);
    dead.label("dead_create");
    emit_create_body(
        &mut dead,
        "revert",
        CreateCfg {
            guard: StartStopGuard::Missing,
            division_before_guard: false,
        },
    );
    dead.label("revert");
    dead.push0();
    dead.push0();
    dead.op(0xfd);
    code.extend_from_slice(&dead.finish());
    let report = analyze_streaming(&code);
    assert!(!has_finding(&report, DET_ZERO_DURATION));
}

#[test]
fn truncated_and_empty_bytecode_do_not_panic() {
    for code in [
        Vec::<u8>::new(),
        vec![0x60],
        vec![0x63, 0xcc, 0x1b],
        vec![0x7f, 1, 2, 3],
        vec![0x5b, 0x5b, 0x56],
    ] {
        let report = analyze_streaming(&code);
        assert_eq!(report.schema_version, 1);
        let _ = serde_json::to_string(&report).unwrap();
    }
}

#[test]
fn report_json_is_deterministic_and_well_formed() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::Missing,
            division_before_guard: false,
        }),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::Missing,
                ..WithdrawCfg::default()
            },
            1,
        )),
        Some(CancelCfg {
            caller_guard: CallerGuard::Missing,
            payout: CancelPayout::FullDepositToSender,
            mark_cancel: false,
        }),
    );
    let a = serde_json::to_string_pretty(&analyze_streaming(&code)).unwrap();
    let b = serde_json::to_string_pretty(&analyze_streaming(&code)).unwrap();
    assert_eq!(a, b);
    let value: serde_json::Value = serde_json::from_str(&a).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert!(value["codehash"].as_str().unwrap().starts_with("0x"));
    let names = finding_names(&analyze_streaming(&code));
    assert!(names.contains(DET_ZERO_DURATION));
    assert!(names.contains(DET_OVER_WITHDRAW));
    assert!(names.contains(DET_CANCEL_STEAL));
    assert!(names.contains(DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn combined_vulnerable_contract_reports_all_four_detectors() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::Missing,
            division_before_guard: false,
        }),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::Missing,
                cap_guard: CapGuard::Missing,
                increment: IncrementKind::WriteOnly(SLOT_WITHDRAWN),
                transfer: WithdrawTransfer::Erc20,
            },
            1,
        )),
        Some(CancelCfg {
            caller_guard: CallerGuard::Missing,
            payout: CancelPayout::FullDepositToSender,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    let names = finding_names(&report);
    assert_eq!(names.len(), 4);
    assert!(names.contains(DET_ZERO_DURATION));
    assert!(names.contains(DET_OVER_WITHDRAW));
    assert!(names.contains(DET_CANCEL_STEAL));
    assert!(names.contains(DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn adversarial_24kib_bytecode_stays_bounded_under_one_second() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[
            (SEL_WITHDRAWABLE_AMOUNT_OF, "withdrawable"),
            (SEL_CANCEL_STREAM, "cancel"),
        ],
    );
    as_.label("withdrawable");
    // Long reachable chain of tiny blocks (~24 KiB total with dispatcher/other body).
    let mut prev = "withdrawable".to_string();
    for i in 0..3400 {
        let next = format!("n{i}");
        as_.push0();
        as_.op(0x50); // POP
        as_.push_label(&next);
        as_.op(0x56); // JUMP
        as_.label(&next);
        prev = next;
    }
    let _ = prev;
    as_.op(0x00);
    as_.label("cancel");
    as_.push0();
    push_u8(&mut as_, SLOT_STREAM);
    as_.op(0x55);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let mut code = as_.finish();
    assert!(code.len() >= 20_000, "adversarial fixture too small");
    while code.len() + 4 <= 24 * 1024 {
        // Append unreachable data up to ~24 KiB (still under EIP-170 size cap).
        code.extend_from_slice(&[0x5b, 0x60, 0x00, 0x00]);
    }
    assert!(code.len() <= 24 * 1024);
    let start = Instant::now();
    let report = analyze_streaming(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "analysis took too long: {elapsed:?}"
    );
    let _ = serde_json::to_string(&report).unwrap();
}

#[test]
fn function_summaries_include_names_and_selectors() {
    let report = analyze_streaming(&clean_contract());
    let selectors: BTreeMap<String, String> = report
        .functions
        .iter()
        .map(|f| (f.name.clone(), f.selector.clone()))
        .collect();
    assert_eq!(selectors["createStream"], "0xcc1b4bf6");
    assert_eq!(selectors["withdrawFromStream"], "0x7a9b2c6c");
    assert_eq!(selectors["cancelStream"], "0x6db9241b");
}

#[test]
fn timestamp_only_create_guard_still_flags_zero_duration() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::StartGteTimestampOnly,
            division_before_guard: false,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(
        has_finding(&report, DET_ZERO_DURATION),
        "startTime >= timestamp alone does not guarantee stopTime > startTime"
    );
}

#[test]
fn combined_ge_and_nonzero_duration_guards_are_clean() {
    let code = build_contract(
        Some(CreateCfg {
            guard: StartStopGuard::GeAndNonZero,
            division_before_guard: false,
        }),
        None,
        None,
    );
    let report = analyze_streaming(&code);
    assert!(report.findings.is_empty(), "got {:?}", report.findings);
}

#[test]
fn over_withdrawal_missing_only_caller_guard_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::Missing,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_OVER_WITHDRAW)
        .expect("missing CALLER == recipient must still flag");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn over_withdrawal_origin_caller_guard_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::Origin,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_transient_tstore_only_increment_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                increment: IncrementKind::TransientTstore(SLOT_WITHDRAWN),
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_OVER_WITHDRAW)
        .expect("transient TSTORE must not satisfy persistent withdrawn increment");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn over_withdrawal_revert_when_amount_lt_withdrawable_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                cap_guard: CapGuard::RevertWhenAmountLtWithdrawable,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_compound_guard_paying_recipient_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::SenderOrRecipient,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(report.findings.is_empty(), "got {:?}", report.findings);
}

#[test]
fn over_withdrawal_compound_guard_paying_sender_is_critical() {
    let code = build_contract(
        Some(CreateCfg::default()),
        Some((
            WithdrawCfg {
                caller_guard: RecipientGuard::SenderOrRecipient,
                transfer: WithdrawTransfer::Erc20ToSender,
                ..WithdrawCfg::default()
            },
            1,
        )),
        None,
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn over_withdrawal_guards_after_call_are_not_dominating() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[
            (SEL_CREATE_STREAM, "create"),
            (SEL_WITHDRAW_FROM_STREAM, "withdraw"),
        ],
    );
    as_.label("create");
    emit_create_body(&mut as_, "revert", CreateCfg::default());
    as_.label("withdraw");
    // Transfer happens before the caller/cap guards, so they do not dominate it.
    emit_erc20_transfer_call(&mut as_, Some(SLOT_RECIPIENT), Some(1));
    as_.op(0x33);
    load_slot(&mut as_, SLOT_RECIPIENT);
    as_.op(0x14);
    as_.op(0x15);
    as_.push_label("revert");
    as_.op(0x57);
    emit_withdrawable(&mut as_, SLOT_WITHDRAWN);
    load_arg(&mut as_, 1);
    as_.op(0x11);
    as_.push_label("revert");
    as_.op(0x57);
    load_slot(&mut as_, SLOT_WITHDRAWN);
    load_arg(&mut as_, 1);
    as_.op(0x01);
    push_u8(&mut as_, SLOT_WITHDRAWN);
    as_.op(0x55);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn decoy_withdraw_caller_guard_in_unrelated_function_does_not_authorize_withdraw() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[
            (SEL_CREATE_STREAM, "create"),
            (SEL_WITHDRAW_FROM_STREAM, "withdraw"),
            (SEL_WITHDRAWABLE_AMOUNT_OF, "decoy"),
        ],
    );
    as_.label("create");
    emit_create_body(&mut as_, "revert", CreateCfg::default());
    as_.label("withdraw");
    emit_withdraw_body(
        &mut as_,
        "revert",
        WithdrawCfg {
            caller_guard: RecipientGuard::Missing,
            ..WithdrawCfg::default()
        },
        1,
    );
    as_.label("decoy");
    as_.op(0x33);
    load_slot(&mut as_, SLOT_RECIPIENT);
    as_.op(0x14);
    as_.op(0x15);
    as_.push_label("revert");
    as_.op(0x57);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(has_finding(&report, DET_OVER_WITHDRAW));
}

#[test]
fn cancel_inverted_pre_start_guard_full_refund_is_high() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositWithInvertedPreStart,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_CANCEL_STEAL));
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_inverted_pre_start_guard_with_stream_deletion_still_flags() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositWithInvertedPreStart,
            mark_cancel: true,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(has_finding(&report, DET_CANCEL_STEAL));
}

#[test]
fn cancel_split_without_deletion_or_cancel_flag_is_high() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOrRecipient,
            payout: CancelPayout::SplitVestedUnvested,
            mark_cancel: false,
        }),
    );
    let report = analyze_streaming(&code);
    let f = report
        .findings
        .iter()
        .find(|f| f.detector == DET_CANCEL_STEAL)
        .expect("split cancel without stream deletion is double-cancel vulnerable");
    assert_eq!(f.severity, "High");
    assert!(!has_finding(&report, DET_UNAUTHORIZED_CANCEL));
}

#[test]
fn cancel_reversed_operand_compound_guard_is_authorized() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOrRecipientReversed,
            ..CancelCfg::default()
        }),
    );
    let report = analyze_streaming(&code);
    assert!(report.findings.is_empty(), "got {:?}", report.findings);
}

#[test]
fn cancel_pre_start_full_refund_with_stream_deletion_is_clean() {
    let code = build_contract(
        Some(CreateCfg::default()),
        None,
        Some(CancelCfg {
            caller_guard: CallerGuard::SenderOnly,
            payout: CancelPayout::FullDepositWithPreStart,
            mark_cancel: true,
        }),
    );
    let report = analyze_streaming(&code);
    assert!(report.findings.is_empty(), "got {:?}", report.findings);
}

#[test]
fn cancel_cancelled_flag_one_with_zero_check_is_clean() {
    let mut as_ = Asm::new();
    emit_dispatcher(
        &mut as_,
        &[(SEL_CREATE_STREAM, "create"), (SEL_CANCEL_STREAM, "cancel")],
    );
    as_.label("create");
    emit_create_body_with_extra_zero(&mut as_, "revert", CreateCfg::default(), Some(SLOT_EXTRA));
    as_.label("cancel");
    emit_cancel_guard(&mut as_, "revert", CallerGuard::SenderOnly);
    // require(cancelled == 0): revert when the flag is non-zero.
    load_slot(&mut as_, SLOT_EXTRA);
    as_.push_label("revert");
    as_.op(0x57);
    load_slot(&mut as_, SLOT_DEPOSIT);
    as_.push1(0x24);
    as_.op(0x52);
    emit_transfer_sender_amount(&mut as_, true);
    as_.push1(1);
    push_u8(&mut as_, SLOT_EXTRA);
    as_.op(0x55);
    as_.op(0x00);
    as_.label("revert");
    as_.push0();
    as_.push0();
    as_.op(0xfd);
    let report = analyze_streaming(&as_.finish());
    assert!(report.findings.is_empty(), "got {:?}", report.findings);
}
