//! Stage-3 research prototype: ERC-20 allowance semantics, infinite-approval sentinel,
//! USDT approve-trap and DeFi router/vault residual-approval security analyzer.
//!
//! This test file is intentionally self-contained and makes no changes under `src/`.
//! Every 4-byte selector is verified against a self-contained Keccak-256 implementation.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Instant;

const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_ALLOWANCE: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
const SEL_INCREASE_ALLOWANCE: [u8; 4] = [0x39, 0x50, 0x93, 0x51];
const SEL_DECREASE_ALLOWANCE: [u8; 4] = [0xa4, 0x57, 0xc2, 0xd7];
const SEL_PERMIT: [u8; 4] = [0xd5, 0x05, 0xac, 0xcf];

const ZERO_WORD: [u8; 32] = [0u8; 32];
const MAX_WORD: [u8; 32] = [0xffu8; 32];

const DET_USDT_TRAP: &str = "UsdtNonZeroToNonZeroApproveTrap";
const DET_MISSING_DECREMENT: &str = "TransferFromMissingAllowanceDecrement";
const DET_UNCHECKED_APPROVE: &str = "UncheckedApproveReturnValue";
const DET_INFINITE_UNTRUSTED: &str = "InfiniteApprovalToUntrustedCalldataSpender";

const MAX_STEPS: usize = 80_000;
const MAX_TERMINALS: usize = 1_024;
const MAX_FRONTIER: usize = 2_048;
const MAX_FACTS: usize = 128;
const MAX_MEM_WORDS: usize = 128;
const MAX_STORES: usize = 256;
const MAX_SLODES: usize = 128;
const MAX_EXPR_DEPTH: usize = 24;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (Keccak padding 0x01, not SHA3 padding 0x06)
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
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for (x, slot) in c.iter_mut().enumerate() {
            *slot = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    while offset + RATE <= input.len() {
        absorb_block(&mut state, &input[offset..offset + RATE]);
        keccak_f1600(&mut state);
        offset += RATE;
    }
    let mut tail = [0u8; RATE];
    let rem = input.len() - offset;
    tail[..rem].copy_from_slice(&input[offset..]);
    tail[rem] ^= 0x01;
    tail[RATE - 1] ^= 0x80;
    absorb_block(&mut state, &tail);
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for (lane, chunk) in block.chunks_exact(8).enumerate() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(chunk);
        state[lane] ^= u64::from_le_bytes(bytes);
    }
}

fn keccak_selector(signature: &str) -> [u8; 4] {
    let digest = keccak256(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

// ---------------------------------------------------------------------------
// 256-bit word helpers
// ---------------------------------------------------------------------------

fn w_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn w_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn w_to_u64(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(buf))
}

fn w_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn w_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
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

fn w_not(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &b) in a.iter().enumerate() {
        out[i] = !b;
    }
    out
}

fn w_and(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn w_or(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn w_xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn w_shl(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src < 32 {
            let mut b = value[src].wrapping_shl(bit_shift);
            if bit_shift > 0 && src + 1 < 32 {
                b |= value[src + 1] >> (8 - bit_shift);
            }
            *slot = b;
        }
    }
    out
}

fn w_shr(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = (shift % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if i >= byte_shift {
            let src = i - byte_shift;
            let mut b = value[src].wrapping_shr(bit_shift);
            if bit_shift > 0 && src > 0 {
                b |= value[src - 1] << (8 - bit_shift);
            }
            *slot = b;
        }
    }
    out
}

fn w_cmp(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    a.cmp(b)
}

fn w_bool(v: bool) -> [u8; 32] {
    w_u64(u64::from(v))
}

fn addr_word(last_byte: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    for b in &mut w[12..] {
        *b = last_byte;
    }
    w
}

// ---------------------------------------------------------------------------
// Abstract expression / symbolic value tracking
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Expr {
    Const([u8; 32]),
    Top,
    Caller,
    Address,
    CallValue,
    CallDataSize,
    Calldata(u32),
    CalldataDyn,
    RetDataSize(usize),
    RetWord(usize),
    CallStatus(usize),
    Sload(Box<Expr>),
    MemWord(u32),
    Keccak(Vec<Expr>),
    Unary(u8, Box<Expr>),
    Binary(u8, Box<Expr>, Box<Expr>),
}

fn expr_depth(e: &Expr) -> usize {
    match e {
        Expr::Sload(inner) | Expr::Unary(_, inner) => 1 + expr_depth(inner),
        Expr::Binary(_, a, b) => 1 + expr_depth(a).max(expr_depth(b)),
        Expr::Keccak(words) => 1 + words.iter().map(expr_depth).max().unwrap_or(0),
        _ => 1,
    }
}

fn expr_contains(e: &Expr, pred: &impl Fn(&Expr) -> bool) -> bool {
    if pred(e) {
        return true;
    }
    match e {
        Expr::Sload(inner) | Expr::Unary(_, inner) => expr_contains(inner, pred),
        Expr::Binary(_, a, b) => expr_contains(a, pred) || expr_contains(b, pred),
        Expr::Keccak(words) => words.iter().any(|w| expr_contains(w, pred)),
        _ => false,
    }
}

fn expr_contains_calldata(e: &Expr) -> bool {
    expr_contains(e, &|x| matches!(x, Expr::Calldata(_) | Expr::CalldataDyn))
}

fn expr_contains_calldata_offset(e: &Expr, offset: u32) -> bool {
    expr_contains(e, &|x| matches!(x, Expr::Calldata(o) if *o == offset))
}

fn expr_contains_caller(e: &Expr) -> bool {
    expr_contains(e, &|x| matches!(x, Expr::Caller))
}

fn expr_contains_sload(e: &Expr) -> bool {
    expr_contains(e, &|x| matches!(x, Expr::Sload(_)))
}

fn expr_contains_subexpr(haystack: &Expr, needle: &Expr) -> bool {
    expr_contains(haystack, &|x| x == needle)
}

fn expr_is_const_zero(e: &Expr) -> bool {
    matches!(e, Expr::Const(w) if w_is_zero(w))
}

fn expr_is_max(e: &Expr) -> bool {
    match e {
        Expr::Const(w) => *w == MAX_WORD,
        Expr::Unary(0x19, inner) => expr_is_const_zero(inner),
        _ => false,
    }
}

fn expr_as_u64(e: &Expr) -> Option<u64> {
    match e {
        Expr::Const(w) => w_to_u64(w),
        _ => None,
    }
}

fn expr_as_u32(e: &Expr) -> Option<u32> {
    expr_as_u64(e).and_then(|v| u32::try_from(v).ok())
}

fn mk_unary(op: u8, a: Expr) -> Expr {
    if op == 0x15 {
        // ISZERO
        return match a {
            Expr::Const(w) => Expr::Const(w_bool(w_is_zero(&w))),
            Expr::Unary(0x15, inner) => *inner,
            other => Expr::Unary(op, Box::new(other)),
        };
    }
    if op == 0x19 {
        // NOT
        return match a {
            Expr::Const(w) => Expr::Const(w_not(&w)),
            Expr::Unary(0x19, inner) => *inner,
            other => Expr::Unary(op, Box::new(other)),
        };
    }
    if expr_depth(&a) > MAX_EXPR_DEPTH {
        return Expr::Top;
    }
    Expr::Unary(op, Box::new(a))
}

fn eval_const_binary(op: u8, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    match op {
        0x01 => Some(w_add(a, b)),
        0x02 => {
            let x = w_to_u64(a)?;
            let y = w_to_u64(b)?;
            Some(w_u64(x.wrapping_mul(y)))
        }
        0x03 => Some(w_sub(a, b)),
        0x04 => {
            let x = w_to_u64(a)?;
            let y = w_to_u64(b)?;
            Some(w_u64(x.checked_div(y).unwrap_or(0)))
        }
        0x06 => {
            let x = w_to_u64(a)?;
            let y = w_to_u64(b)?;
            Some(w_u64(x.checked_rem(y).unwrap_or(0)))
        }
        0x10 => Some(w_bool(w_cmp(a, b).is_lt())),
        0x11 => Some(w_bool(w_cmp(a, b).is_gt())),
        0x14 => Some(w_bool(a == b)),
        0x16 => Some(w_and(a, b)),
        0x17 => Some(w_or(a, b)),
        0x18 => Some(w_xor(a, b)),
        0x1a => {
            let idx = w_to_u64(a)? as usize;
            if idx < 32 {
                Some(w_u64(u64::from(b[idx])))
            } else {
                Some(ZERO_WORD)
            }
        }
        0x1b => Some(w_shl(b, w_to_u64(a)?)),
        0x1c => Some(w_shr(b, w_to_u64(a)?)),
        _ => None,
    }
}

fn mk_binary(op: u8, a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(wa), Expr::Const(wb)) = (&a, &b)
        && let Some(result) = eval_const_binary(op, wa, wb)
    {
        return Expr::Const(result);
    }
    match op {
        0x01 => {
            // ADD
            if expr_is_const_zero(&a) {
                return b;
            }
            if expr_is_const_zero(&b) {
                return a;
            }
        }
        0x03 => {
            // SUB: top - second
            if expr_is_const_zero(&b) {
                return a;
            }
        }
        0x14 => {
            // EQ
            if a == b {
                return Expr::Const(w_u64(1));
            }
        }
        0x16 => {
            // AND
            if matches!(&a, Expr::Const(w) if *w == MAX_WORD) {
                return b;
            }
            if matches!(&b, Expr::Const(w) if *w == MAX_WORD) {
                return a;
            }
            if expr_is_const_zero(&a) || expr_is_const_zero(&b) {
                return Expr::Const(ZERO_WORD);
            }
        }
        0x17 => {
            // OR
            if expr_is_const_zero(&a) {
                return b;
            }
            if expr_is_const_zero(&b) {
                return a;
            }
        }
        0x18 => {
            // XOR
            if expr_is_const_zero(&a) {
                return b;
            }
            if expr_is_const_zero(&b) {
                return a;
            }
            if a == b {
                return Expr::Const(ZERO_WORD);
            }
        }
        0x1b | 0x1c if expr_is_const_zero(&a) => return b,
        _ => {}
    }
    if expr_depth(&a).max(expr_depth(&b)) > MAX_EXPR_DEPTH {
        return Expr::Top;
    }
    Expr::Binary(op, Box::new(a), Box::new(b))
}

fn eval_shift_unary(op: u8, a: Expr) -> Expr {
    // Kept separate to document shift operand order: top is the shift amount.
    mk_unary(op, a)
}

// ---------------------------------------------------------------------------
// Bounded, reachable-only symbolic path exploration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct StoreEvent {
    key_expr_debug: String,
    value_expr_debug: String,
    #[serde(skip)]
    key: Expr,
    #[serde(skip)]
    value: Expr,
    pc: usize,
}

#[derive(Clone, Debug)]
struct CallRecord {
    id: usize,
    pc: usize,
    selector: Option<[u8; 4]>,
    target: Expr,
    spender: Expr,
    amount: Expr,
    facts: Vec<Expr>,
}

#[derive(Clone, Debug)]
struct State {
    stack: Vec<Expr>,
    mem: BTreeMap<u32, Expr>,
    facts: Vec<Expr>,
    stores: Vec<StoreEvent>,
    calls: Vec<CallRecord>,
    last_call: Option<usize>,
}

impl State {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            facts: Vec::new(),
            stores: Vec::new(),
            calls: Vec::new(),
            last_call: None,
        }
    }

    fn push(&mut self, e: Expr) {
        self.stack.push(e);
        if self.stack.len() > 256 {
            let drop = self.stack.len() - 256;
            self.stack.drain(0..drop);
        }
    }

    fn pop(&mut self) -> Expr {
        self.stack.pop().unwrap_or(Expr::Top)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalKind {
    Success,
    Revert,
}

fn push_fact(facts: &mut Vec<Expr>, fact: Expr) {
    if facts.contains(&fact) {
        return;
    }
    if facts.len() >= MAX_FACTS {
        facts.remove(0);
    }
    facts.push(fact);
}

fn mem_write(mem: &mut BTreeMap<u32, Expr>, off: u32, val: Expr) {
    if off > 0x4000 {
        return;
    }
    if !mem.contains_key(&off)
        && mem.len() >= MAX_MEM_WORDS
        && let Some(first) = mem.keys().next().copied()
    {
        mem.remove(&first);
    }
    mem.insert(off, val);
}

fn mem_read(mem: &BTreeMap<u32, Expr>, off: u32) -> Expr {
    mem.get(&off).cloned().unwrap_or(Expr::MemWord(off))
}

fn selector_from_word(expr: &Expr) -> Option<[u8; 4]> {
    let Expr::Const(w) = expr else {
        return None;
    };
    if w[..4].iter().any(|&b| b != 0) {
        return Some([w[0], w[1], w[2], w[3]]);
    }
    None
}

fn selector_from_low_word(expr: &Expr) -> Option<[u8; 4]> {
    let Expr::Const(w) = expr else {
        return None;
    };
    if w[..28].iter().all(|&b| b == 0) && w[28..].iter().any(|&b| b != 0) {
        return Some([w[28], w[29], w[30], w[31]]);
    }
    None
}

fn parse_call_arguments(
    mem: &BTreeMap<u32, Expr>,
    args_off: u32,
    args_size: &Expr,
) -> (Option<[u8; 4]>, Expr, Expr) {
    let selector_at_off = selector_from_word(&mem_read(mem, args_off));
    let selector_before_off = if args_off >= 28 {
        mem.get(&(args_off - 28)).and_then(selector_from_low_word)
    } else {
        None
    };
    let selector = selector_at_off.or(selector_before_off);
    let packed_slot_present = mem.contains_key(&args_off.saturating_add(4))
        || mem.contains_key(&args_off.saturating_add(36));
    let aligned_slot_present = mem.contains_key(&args_off.saturating_add(32))
        || mem.contains_key(&args_off.saturating_add(64));
    let selector_before_only = selector_before_off.is_some() && selector_at_off.is_none();
    let packed = if selector_before_only || (packed_slot_present && !aligned_slot_present) {
        true
    } else if aligned_slot_present && !packed_slot_present {
        false
    } else if matches!(expr_as_u32(args_size), Some(68)) {
        true
    } else if matches!(expr_as_u32(args_size), Some(100)) {
        false
    } else {
        packed_slot_present
    };
    let (spender_off, amount_off) = if packed {
        (args_off.saturating_add(4), args_off.saturating_add(36))
    } else {
        (args_off.saturating_add(32), args_off.saturating_add(64))
    };
    let spender = mem_read(mem, spender_off);
    let amount = mem_read(mem, amount_off);
    (selector, spender, amount)
}

fn expr_to_diag(e: &Expr) -> String {
    match e {
        Expr::Const(w) => format!("const:{}", hex_prefix(w)),
        Expr::Top => "top".to_string(),
        Expr::Caller => "caller".to_string(),
        Expr::Address => "address".to_string(),
        Expr::CallValue => "callvalue".to_string(),
        Expr::CallDataSize => "calldatasize".to_string(),
        Expr::Calldata(o) => format!("calldata@{o}"),
        Expr::CalldataDyn => "calldata".to_string(),
        Expr::RetDataSize(id) => format!("retdatasize#{id}"),
        Expr::RetWord(id) => format!("retword#{id}"),
        Expr::CallStatus(id) => format!("callstatus#{id}"),
        Expr::Sload(k) => format!("sload({})", expr_to_diag(k)),
        Expr::MemWord(o) => format!("mem@{o:#x}"),
        Expr::Keccak(words) => {
            let inner: Vec<String> = words.iter().map(expr_to_diag).collect();
            format!("keccak({})", inner.join(","))
        }
        Expr::Unary(op, a) => format!("u{op:02x}({})", expr_to_diag(a)),
        Expr::Binary(op, a, b) => format!("b{op:02x}({}, {})", expr_to_diag(a), expr_to_diag(b)),
    }
}

fn hex_prefix(w: &[u8; 32]) -> String {
    let mut s = String::with_capacity(12);
    for b in &w[..6] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn apply_instruction(insn: &Instruction, state: &mut State, next_pc: Option<usize>) -> StepOutcome {
    let byte = insn.opcode.byte;
    match byte {
        0x00 => return StepOutcome::Terminal(TerminalKind::Success),
        0xf3 => return StepOutcome::Terminal(TerminalKind::Success),
        0xfd => return StepOutcome::Terminal(TerminalKind::Revert),
        0xfe | 0xff => return StepOutcome::Stop,
        0x50 => {
            let _ = state.pop();
        }
        0x5b => {} // JUMPDEST
        0x5f => state.push(Expr::Const(ZERO_WORD)),
        0x60..=0x7f => {
            let w = insn.imm_as_word32().unwrap_or(ZERO_WORD);
            state.push(Expr::Const(w));
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            let v = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Top
            };
            state.push(v);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x30 => state.push(Expr::Address),
        0x33 => state.push(Expr::Caller),
        0x34 => state.push(Expr::CallValue),
        0x35 => {
            let off = state.pop();
            let value = match expr_as_u32(&off) {
                Some(o) => Expr::Calldata(o),
                None => Expr::CalldataDyn,
            };
            state.push(value);
        }
        0x36 => state.push(Expr::CallDataSize),
        0x39 | 0x3e => {
            // CODECOPY / RETURNDATACOPY: destOffset top, offset next, size next
            let dest = state.pop();
            let src = state.pop();
            let size = state.pop();
            let _ = src;
            let _ = size;
            if byte == 0x3e
                && let Some(dest_off) = expr_as_u32(&dest)
            {
                let id = state.last_call.unwrap_or(usize::MAX);
                mem_write(&mut state.mem, dest_off, Expr::RetWord(id));
            }
        }
        0x37 => {
            // CALLDATACOPY: destOffset top, offset next, size next
            let dest = state.pop();
            let src = state.pop();
            let size = state.pop();
            if let (Some(dest_off), Some(src_off)) = (expr_as_u32(&dest), expr_as_u32(&src)) {
                let words = expr_as_u32(&size).map(|s| (s / 32).min(8)).unwrap_or(1);
                for i in 0..words {
                    mem_write(
                        &mut state.mem,
                        dest_off + i * 32,
                        Expr::Calldata(src_off + i * 32),
                    );
                }
            }
        }
        0x51 => {
            let off = state.pop();
            let value = match expr_as_u32(&off) {
                Some(o) => mem_read(&state.mem, o),
                None => Expr::Top,
            };
            state.push(value);
        }
        0x52 => {
            let off = state.pop();
            let val = state.pop();
            if let Some(o) = expr_as_u32(&off) {
                mem_write(&mut state.mem, o, val);
            }
        }
        0x53 => {
            let _off = state.pop();
            let _val = state.pop();
        }
        0x54 => {
            let key = state.pop();
            let result = Expr::Sload(Box::new(key));
            if state.stores.len() < MAX_SLODES {
                // stored in facts via expressions; no separate list needed beyond stores cap
            }
            state.push(result);
        }
        0x55 => {
            let key = state.pop();
            let value = state.pop();
            let ev = StoreEvent {
                key_expr_debug: expr_to_diag(&key),
                value_expr_debug: expr_to_diag(&value),
                key,
                value,
                pc: insn.pc,
            };
            if state.stores.len() >= MAX_STORES {
                state.stores.remove(0);
            }
            state.stores.push(ev);
        }
        0x20 => {
            let off = state.pop();
            let size = state.pop();
            let words = match (expr_as_u32(&off), expr_as_u32(&size)) {
                (Some(o), Some(s)) => {
                    let count = ((s / 32).min(8)) as usize;
                    let mut ws = Vec::with_capacity(count);
                    for i in 0..count {
                        ws.push(mem_read(&state.mem, o + (i as u32) * 32));
                    }
                    ws
                }
                _ => vec![Expr::Top],
            };
            state.push(Expr::Keccak(words));
        }
        0x3d => {
            let id = state.last_call.unwrap_or(usize::MAX);
            state.push(Expr::RetDataSize(id));
        }
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x16
        | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
            let a = state.pop();
            let b = state.pop();
            let expr = if byte == 0x0a {
                Expr::Top
            } else if byte == 0x12 || byte == 0x13 || byte == 0x1d {
                // signed comparisons / SAR kept symbolic
                if expr_depth(&a).max(expr_depth(&b)) > MAX_EXPR_DEPTH {
                    Expr::Top
                } else {
                    Expr::Binary(byte, Box::new(a), Box::new(b))
                }
            } else {
                mk_binary(byte, a, b)
            };
            state.push(expr);
        }
        0x15 | 0x19 => {
            let a = state.pop();
            state.push(mk_unary(byte, a));
        }
        0xf1 | 0xfa => {
            // CALL / STATICCALL
            let gas = state.pop();
            let target = state.pop();
            let value = if byte == 0xf1 {
                state.pop()
            } else {
                Expr::Const(ZERO_WORD)
            };
            let args_off = state.pop();
            let args_size = state.pop();
            let ret_off = state.pop();
            let ret_size = state.pop();
            let _ = (gas, value);
            let id = state.calls.len();
            let (selector, spender, amount) = if let Some(off) = expr_as_u32(&args_off) {
                parse_call_arguments(&state.mem, off, &args_size)
            } else {
                (None, Expr::Top, Expr::Top)
            };
            if let Some(ret_off) = expr_as_u32(&ret_off) {
                let nonzero_ret = expr_as_u32(&ret_size).map(|s| s > 0).unwrap_or(true);
                if nonzero_ret {
                    mem_write(&mut state.mem, ret_off, Expr::RetWord(id));
                }
            }
            state.calls.push(CallRecord {
                id,
                pc: insn.pc,
                selector,
                target,
                spender,
                amount,
                facts: state.facts.clone(),
            });
            state.last_call = Some(id);
            state.push(Expr::CallStatus(id));
        }
        _ => {
            if insn.opcode.is_terminator {
                return StepOutcome::Stop;
            }
            for _ in 0..insn.opcode.inputs {
                let _ = state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.push(Expr::Top);
            }
        }
    }
    match next_pc {
        Some(next) => StepOutcome::Next(next),
        None => StepOutcome::Stop,
    }
}

enum StepOutcome {
    Next(usize),
    Stop,
    Terminal(TerminalKind),
}

fn analyze_paths(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    visit: &mut impl FnMut(TerminalKind, usize, &State),
) {
    let mut pc_to_idx: BTreeMap<usize, usize> = BTreeMap::new();
    for (i, insn) in insns.iter().enumerate() {
        pc_to_idx.insert(insn.pc, i);
    }
    if !pc_to_idx.contains_key(&entry_pc) {
        return;
    }
    let mut work: Vec<(usize, State)> = vec![(entry_pc, State::new())];
    let mut steps = 0usize;
    let mut terminals = 0usize;

    'outer: while let Some((start_pc, start_state)) = work.pop() {
        let mut pc = start_pc;
        let mut state = start_state;
        loop {
            if steps >= MAX_STEPS || terminals >= MAX_TERMINALS {
                break 'outer;
            }
            steps += 1;
            let Some(&idx) = pc_to_idx.get(&pc) else {
                break;
            };
            let insn = &insns[idx];
            let next_pc = insns.get(idx + 1).map(|i| i.pc);
            let byte = insn.opcode.byte;

            if byte == 0x56 || byte == 0x57 {
                let dest = state.pop();
                let target = expr_as_u32(&dest)
                    .map(|x| x as usize)
                    .filter(|t| pc_idx_valid(cfg, &pc_to_idx, *t));
                if byte == 0x56 {
                    if let Some(target) = target {
                        pc = target;
                        continue;
                    }
                    break;
                }
                let cond = state.pop();
                let cond_const = expr_as_u64(&cond);
                let mut take_true = cond_const != Some(0);
                let mut take_false = cond_const.is_none() || cond_const == Some(0);
                if state.facts.contains(&cond) {
                    take_true = true;
                    take_false = false;
                } else if facts_assert_zero(&state.facts, &cond) {
                    take_true = false;
                    take_false = true;
                }
                if let Some(target) = target {
                    if take_true {
                        let mut ts = state.clone();
                        push_fact(&mut ts.facts, cond.clone());
                        if work.len() + 1 >= MAX_FRONTIER {
                            break 'outer;
                        }
                        work.push((target, ts));
                    }
                    if take_false && let Some(next) = next_pc {
                        let mut fs = state.clone();
                        push_fact(&mut fs.facts, mk_unary(0x15, cond.clone()));
                        if work.len() + 1 >= MAX_FRONTIER {
                            break 'outer;
                        }
                        work.push((next, fs));
                    }
                } else if take_false && let Some(next) = next_pc {
                    push_fact(&mut state.facts, mk_unary(0x15, cond));
                    pc = next;
                    continue;
                }
                break;
            }

            match apply_instruction(insn, &mut state, next_pc) {
                StepOutcome::Next(next) => {
                    pc = next;
                }
                StepOutcome::Stop => break,
                StepOutcome::Terminal(kind) => {
                    terminals += 1;
                    visit(kind, insn.pc, &state);
                    break;
                }
            }
        }
    }
}

fn pc_idx_valid(cfg: &ControlFlowGraph, pc_to_idx: &BTreeMap<usize, usize>, target: usize) -> bool {
    cfg.valid_jumpdests.contains(&target) && pc_to_idx.contains_key(&target)
}

// ---------------------------------------------------------------------------
// Facts / polarity helpers
// ---------------------------------------------------------------------------

fn fact_is_nonzero_const(e: &Expr) -> bool {
    match e {
        Expr::Const(w) => !w_is_zero(w),
        _ => false,
    }
}

fn facts_assert_nonzero(facts: &[Expr], target: &Expr) -> bool {
    facts.iter().any(|f| match f {
        Expr::Unary(0x15, inner) => match inner.as_ref() {
            Expr::Binary(0x14, a, b) => {
                (expr_is_const_zero(a) && **b == *target)
                    || (expr_is_const_zero(b) && **a == *target)
            }
            _ => false,
        },
        Expr::Binary(0x14, a, b) => {
            (fact_is_nonzero_const(a) && **b == *target)
                || (fact_is_nonzero_const(b) && **a == *target)
        }
        other => *other == *target,
    })
}

fn facts_assert_zero(facts: &[Expr], target: &Expr) -> bool {
    facts.iter().any(|f| match f {
        Expr::Unary(0x15, inner) => **inner == *target,
        Expr::Binary(0x14, a, b) => {
            (expr_is_const_zero(a) && **b == *target) || (expr_is_const_zero(b) && **a == *target)
        }
        _ => false,
    })
}

fn fact_asserts_kind_nonzero(facts: &[Expr], pred: &impl Fn(&Expr) -> bool) -> bool {
    facts.iter().any(|f| match f {
        Expr::Unary(0x15, _) => false,
        Expr::Binary(0x14, a, b) => {
            (fact_is_nonzero_const(a) && pred(b)) || (fact_is_nonzero_const(b) && pred(a))
        }
        other => pred(other),
    })
}

fn facts_assert_eq(facts: &[Expr], lhs: &Expr, rhs: &Expr) -> bool {
    facts
        .iter()
        .any(|f| matches!(f, Expr::Binary(0x14, a, b) if (**a == *lhs && **b == *rhs) || (**a == *rhs && **b == *lhs)))
}

// ---------------------------------------------------------------------------
// Detector evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Finding {
    detector: String,
    severity: String,
    variant: String,
    pc: usize,
    detail: String,
}

fn add_finding(
    out: &mut Vec<Finding>,
    detector: &str,
    severity: &str,
    variant: &str,
    pc: usize,
    detail: &str,
) {
    out.push(Finding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        variant: variant.to_string(),
        pc,
        detail: detail.to_string(),
    });
}

fn detect_token_usdt_trap(st: &State, terminal_pc: usize, out: &mut Vec<Finding>) {
    let amount_nonzero =
        fact_asserts_kind_nonzero(&st.facts, &|e| expr_contains_calldata_offset(e, 36));
    let existing_nonzero = fact_asserts_kind_nonzero(&st.facts, &|e| matches!(e, Expr::Sload(_)));
    if amount_nonzero && existing_nonzero {
        add_finding(
            out,
            DET_USDT_TRAP,
            "Medium",
            "token",
            terminal_pc,
            "approve reverts when existing allowance and new amount are both non-zero",
        );
    }
}

fn is_allowance_key(key: &Expr) -> bool {
    expr_contains_caller(key)
}

fn is_balance_update_store(store: &StoreEvent) -> bool {
    !is_allowance_key(&store.key)
        && (expr_contains_calldata_offset(&store.value, 68)
            || expr_contains_calldata_offset(&store.key, 68))
}

fn is_allowance_decrement_store(store: &StoreEvent) -> bool {
    if !is_allowance_key(&store.key) || !expr_contains_sload(&store.value) {
        return false;
    }
    if !expr_contains_calldata_offset(&store.value, 68) {
        return false;
    }
    matches!(
        &store.value,
        Expr::Binary(0x03, top, _second) if expr_contains_sload(top)
    )
}

fn is_sload(e: &Expr) -> bool {
    matches!(e, Expr::Sload(_))
}

fn is_not_sload(e: &Expr) -> bool {
    matches!(e, Expr::Unary(0x19, inner) if is_sload(inner))
}

fn fact_implies_allowed_max(f: &Expr) -> bool {
    match f {
        Expr::Binary(0x14, a, b) => {
            (is_sload(a) && expr_is_max(b))
                || (is_sload(b) && expr_is_max(a))
                || (is_not_sload(a) && expr_is_const_zero(b))
                || (is_not_sload(b) && expr_is_const_zero(a))
        }
        Expr::Unary(0x15, inner) => is_not_sload(inner),
        _ => false,
    }
}

fn facts_imply_allowed_max(facts: &[Expr]) -> bool {
    facts.iter().any(fact_implies_allowed_max)
}

fn facts_imply_from_caller(facts: &[Expr]) -> bool {
    let from = Expr::Calldata(4);
    facts_assert_eq(facts, &from, &Expr::Caller)
}

fn detect_transfer_from_missing_decrement(st: &State, terminal_pc: usize, out: &mut Vec<Finding>) {
    let balance_store = st.stores.iter().find(|s| is_balance_update_store(s));
    let Some(balance_store) = balance_store else {
        return;
    };
    let decrement = st.stores.iter().any(is_allowance_decrement_store);
    if decrement {
        return;
    }
    if facts_imply_allowed_max(&st.facts) || facts_imply_from_caller(&st.facts) {
        return;
    }
    add_finding(
        out,
        DET_MISSING_DECREMENT,
        "Critical",
        "token",
        terminal_pc,
        "transferFrom updates balances without decrementing finite allowance[from][caller]",
    );
    let _ = balance_store;
}

fn has_owner_guard(facts: &[Expr]) -> bool {
    facts.iter().any(|f| {
        let Expr::Binary(0x14, a, b) = f else {
            return false;
        };
        let caller_lhs = matches!(**a, Expr::Caller) && !matches!(**b, Expr::Caller);
        let caller_rhs = matches!(**b, Expr::Caller) && !matches!(**a, Expr::Caller);
        if !caller_lhs && !caller_rhs {
            return false;
        }
        let other = if caller_lhs { b } else { a };
        if expr_contains_calldata(other) {
            return false;
        }
        matches!(
            **other,
            Expr::Const(_) | Expr::Sload(_) | Expr::MemWord(_) | Expr::Keccak(_)
        )
    })
}

fn has_allowlist_guard(facts: &[Expr], spender: &Expr) -> bool {
    let matches_spender = |key: &Expr| {
        expr_contains_subexpr(key, spender)
            || (matches!(spender, Expr::Calldata(o) if expr_contains_calldata_offset(key, *o)))
    };
    facts.iter().any(|f| {
        if matches!(f, Expr::Unary(0x15, _)) {
            return false;
        }
        match f {
            Expr::Sload(key) => matches_spender(key),
            Expr::Binary(0x14, a, b) => {
                if let Expr::Sload(key) = &**a {
                    fact_is_nonzero_const(b) && matches_spender(key)
                } else if let Expr::Sload(key) = &**b {
                    fact_is_nonzero_const(a) && matches_spender(key)
                } else {
                    false
                }
            }
            _ => false,
        }
    })
}

fn evaluate_consumer_path(st: &State, terminal_pc: usize, out: &mut Vec<Finding>) {
    for (idx, call) in st.calls.iter().enumerate() {
        if call.selector != Some(SEL_APPROVE) {
            continue;
        }
        let status_expr = Expr::CallStatus(call.id);
        let ret_expr = Expr::RetWord(call.id);
        let ret_size_expr = Expr::RetDataSize(call.id);
        let status_ok = facts_assert_nonzero(&st.facts, &status_expr);
        let ret_ok = facts_assert_nonzero(&st.facts, &ret_expr)
            || facts_assert_zero(&st.facts, &ret_size_expr);
        if !status_ok || !ret_ok {
            let inverted = facts_assert_zero(&st.facts, &status_expr)
                || facts_assert_zero(&st.facts, &ret_expr);
            let variant = if inverted {
                "inverted_polarity"
            } else {
                "unchecked"
            };
            add_finding(
                out,
                DET_UNCHECKED_APPROVE,
                "High",
                variant,
                terminal_pc,
                "external approve CALL does not validate both CALL status and returned bool",
            );
        }

        if !expr_is_const_zero(&call.amount) {
            let reset_before = st.calls[..idx].iter().any(|prev| {
                let same_target = prev.target == call.target;
                let same_spender = prev.spender == call.spender;
                if !same_target || !same_spender {
                    return false;
                }
                (prev.selector == Some(SEL_APPROVE) && expr_is_const_zero(&prev.amount))
                    || prev.selector == Some(SEL_INCREASE_ALLOWANCE)
            });
            if !reset_before {
                add_finding(
                    out,
                    DET_USDT_TRAP,
                    "High",
                    "consumer",
                    call.pc,
                    "external non-zero approve without prior approve(spender,0) or increaseAllowance",
                );
            }
        }

        if expr_is_max(&call.amount)
            && expr_contains_calldata(&call.spender)
            && !has_owner_guard(&call.facts)
            && !has_allowlist_guard(&call.facts, &call.spender)
        {
            add_finding(
                out,
                DET_INFINITE_UNTRUSTED,
                "High",
                "consumer",
                call.pc,
                "infinite approve to calldata-controlled spender without onlyOwner or allowlist guard",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatcher / function entry discovery
// ---------------------------------------------------------------------------

fn parse_selector_hex(s: &str) -> Option<[u8; 4]> {
    let hex = s.strip_prefix("0x")?;
    if hex.len() != 8 {
        return None;
    }
    let mut out = [0u8; 4];
    for i in 0..4 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn discover_functions(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeMap<[u8; 4], usize> {
    let reachable = cfg.reachable_from(0, 4096);
    let mut funcs = BTreeMap::new();
    for (i, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != 0x63 {
            continue;
        }
        let Some(sel) = insn.imm_as_selector4() else {
            continue;
        };
        let mut saw_eq = false;
        let end = (i + 7).min(insns.len());
        for j in i + 1..end {
            let b = insns[j].opcode.byte;
            if b == 0x14 {
                saw_eq = true;
            }
            if saw_eq && b == 0x57 && j > 0 && insns[j - 1].opcode.is_push() {
                if let Some(target) = insns[j - 1]
                    .imm_as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    && cfg.valid_jumpdests.contains(&target)
                    && reachable.contains(&target)
                {
                    funcs.entry(sel).or_insert(target);
                }
                break;
            }
        }
    }
    funcs
}

// ---------------------------------------------------------------------------
// Report and top-level analyzer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct Report {
    schema: &'static str,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    findings: Vec<Finding>,
}

fn analyze_contract(raw: &[u8]) -> Report {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw);
    let mut findings = Vec::new();

    if !insns.is_empty() {
        // Consumer-side detectors from the public entry point.
        analyze_paths(&insns, &cfg, 0, &mut |kind, pc, st| {
            if kind == TerminalKind::Success {
                evaluate_consumer_path(st, pc, &mut findings);
            }
        });
    }

    let reachable = cfg.reachable_from(0, 4096);
    let mut funcs = discover_functions(&insns, &cfg);
    for f in &analysis.dispatch.functions {
        if let Some(sel) = parse_selector_hex(&f.selector)
            && reachable.contains(&f.entry_pc)
        {
            funcs.entry(sel).or_insert(f.entry_pc);
        }
    }

    if let Some(&entry) = funcs.get(&SEL_APPROVE) {
        let mut local = Vec::new();
        analyze_paths(&insns, &cfg, entry, &mut |kind, pc, st| {
            if kind == TerminalKind::Revert {
                detect_token_usdt_trap(st, pc, &mut local);
            }
        });
        findings.extend(local);
    }

    if let Some(&entry) = funcs.get(&SEL_TRANSFER_FROM) {
        let mut local = Vec::new();
        analyze_paths(&insns, &cfg, entry, &mut |kind, pc, st| {
            if kind == TerminalKind::Success {
                detect_transfer_from_missing_decrement(st, pc, &mut local);
            }
        });
        findings.extend(local);
    }

    findings.sort();
    findings.dedup();

    Report {
        schema: "evm-atlas.erc20-allowance-research.v1",
        raw_len: raw.len(),
        exec_len: analysis.exec_len,
        metadata_stripped: analysis.metadata.is_some(),
        findings,
    }
}

fn report_json(raw: &[u8]) -> String {
    serde_json::to_string_pretty(&analyze_contract(raw)).expect("report serializes")
}

// ---------------------------------------------------------------------------
// Bytecode assembler for hand-crafted fixtures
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

    fn push_u64(&mut self, v: u64) {
        if v == 0 {
            self.op(0x5f);
            return;
        }
        let bytes = v.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let sig = &bytes[start..];
        self.op(0x5f + sig.len() as u8);
        self.code.extend_from_slice(sig);
    }

    fn push_word(&mut self, w: [u8; 32]) {
        let start = w.iter().position(|&b| b != 0).unwrap_or(32);
        if start == 32 {
            self.op(0x5f);
            return;
        }
        let sig = &w[start..];
        self.op(0x5f + sig.len() as u8);
        self.code.extend_from_slice(sig);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(self.labels.insert(name.to_string(), pc).is_none());
        self.op(0x5b);
    }

    fn jump(&mut self, label: &str) {
        self.op(0x61);
        let at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((at, label.to_string()));
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.op(0x61);
        let at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((at, label.to_string()));
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[at] = bytes[0];
            self.code[at + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_return_true(a: &mut Asm) {
    a.push_u64(1);
    a.push_u64(0);
    a.op(0x52); // mstore(0, 1)
    a.push_u64(0x20);
    a.push_u64(0);
    a.op(0xf3); // return(0, 32)
}

fn emit_revert_block(a: &mut Asm, label: &str) {
    a.label(label);
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);
}

/// allowance[owner][spender] mapping slot 1:
/// keccak(spender . keccak(owner . 1)); owner = CALLER, spender = calldata[4].
fn emit_allowance_key_approve(a: &mut Asm) {
    a.op(0x33); // CALLER
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(1);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // h1 = keccak(caller, 1)
    a.push_u64(4);
    a.op(0x35); // calldata[4] = spender
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // key = keccak(spender, h1)
}

/// allowance[from][CALLER] mapping slot 1; from = calldata[4].
fn emit_allowance_key_transfer_from(a: &mut Asm) {
    a.push_u64(4);
    a.op(0x35);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(1);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // h1 = keccak(from, 1)
    a.push_u64(0x20);
    a.op(0x52);
    a.op(0x33); // CALLER
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // key = keccak(caller, h1)
}

/// Vyper nested mapping order: keccak(keccak(slot . from) . CALLER).
fn emit_allowance_key_transfer_from_vyper(a: &mut Asm) {
    a.push_u64(1);
    a.push_u64(0);
    a.op(0x52); // mem[0] = slot 1
    a.push_u64(4);
    a.op(0x35);
    a.push_u64(0x20);
    a.op(0x52); // mem[0x20] = from
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // inner = keccak(slot . from)
    a.push_u64(0);
    a.op(0x52); // mem[0] = inner
    a.op(0x33);
    a.push_u64(0x20);
    a.op(0x52); // mem[0x20] = CALLER
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // key = keccak(inner . CALLER)
}

/// balance[address_arg] mapping slot 0.
fn emit_balance_key(a: &mut Asm, calldata_off: u64) {
    a.push_u64(calldata_off);
    a.op(0x35);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20);
}

/// allowedSpenders[calldata[4]] mapping slot 7.
fn emit_allowlist_key(a: &mut Asm) {
    a.push_u64(4);
    a.op(0x35);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(7);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20);
}

fn emit_dispatcher(a: &mut Asm, entries: &[([u8; 4], &str)]) {
    a.push_u64(4);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // LT: calldatasize < 4
    a.jumpi("fallback");
    a.op(0x5f);
    a.op(0x35); // calldata[0]
    a.push_u64(0xe0);
    a.op(0x1c); // SHR 224
    for &(sel, label) in entries {
        a.op(0x80); // DUP1
        a.push4(sel);
        a.op(0x14); // EQ
        a.jumpi(label);
    }
    a.jump("fallback");
}

fn emit_approve_clean_body(a: &mut Asm, label: &str) {
    a.label(label);
    emit_allowance_key_approve(a);
    a.push_u64(0x24);
    a.op(0x35); // amount
    a.op(0x90); // SWAP1 -> [value, key]
    a.op(0x55); // SSTORE
    emit_return_true(a);
}

fn emit_approve_usdt_trap_body(a: &mut Asm, label: &str, store_label: &str) {
    a.label(label);
    a.push_u64(0x24);
    a.op(0x35);
    a.push_u64(0x80);
    a.op(0x52); // mem[0x80] = amount
    a.push_u64(0x24);
    a.op(0x35);
    a.op(0x15); // ISZERO(amount)
    a.jumpi(store_label);
    emit_allowance_key_approve(a);
    a.op(0x54); // SLOAD existing
    a.op(0x15); // ISZERO(existing)
    a.jumpi(store_label);
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd); // revert when both non-zero
    a.label(store_label);
    emit_allowance_key_approve(a);
    a.push_u64(0x80);
    a.op(0x51); // MLOAD amount
    a.op(0x90);
    a.op(0x55); // SSTORE allowance = amount
    emit_return_true(a);
}

#[derive(Clone, Copy)]
enum TransferFromKind {
    Clean,
    CleanNotPush0,
    CleanNotPush1Zero,
    CleanIsZeroNot,
    CleanVyper,
    InvertedMaxSkip,
    NoDecrement,
    CheckNoWrite,
    MaxOnlyNoDecrement,
}

fn emit_transfer_from_finite_decrement(a: &mut Asm, sentinel: u8, vyper: bool) {
    if vyper {
        emit_allowance_key_transfer_from_vyper(a);
    } else {
        emit_allowance_key_transfer_from(a);
    }
    a.push_u64(0x100);
    a.op(0x52);
    a.push_u64(0x100);
    a.op(0x51);
    a.op(0x54); // allowed
    a.push_u64(0x120);
    a.op(0x52);
    a.push_u64(0x120);
    a.op(0x51);
    match sentinel {
        0 => {
            a.push_word(MAX_WORD);
            a.op(0x14); // EQ(allowed, max)
        }
        1 => {
            a.op(0x5f);
            a.op(0x19);
            a.op(0x14); // EQ(allowed, NOT(PUSH0))
        }
        2 => {
            a.op(0x60);
            a.op(0x00);
            a.op(0x19);
            a.op(0x14); // EQ(allowed, NOT(PUSH1 0))
        }
        _ => {
            a.op(0x19);
            a.op(0x15); // ISZERO(NOT(allowed))
        }
    }
    a.jumpi("balances");
    a.push_u64(4);
    a.op(0x35); // from
    a.op(0x33); // CALLER
    a.op(0x14);
    a.jumpi("balances");
    a.push_u64(0x44);
    a.op(0x35); // amount
    a.push_u64(0x120);
    a.op(0x51); // allowed
    a.op(0x10); // allowed < amount
    a.jumpi("revert");
    a.push_u64(0x44);
    a.op(0x35); // amount
    a.push_u64(0x120);
    a.op(0x51); // allowed
    a.op(0x03); // SUB: allowed - amount
    a.push_u64(0x100);
    a.op(0x51);
    a.op(0x55);
}

fn emit_transfer_from_body(a: &mut Asm, label: &str, kind: TransferFromKind) {
    a.label(label);
    a.push_u64(4);
    a.op(0x35);
    a.push_u64(0xa0);
    a.op(0x52); // mem[0xa0] = from
    a.push_u64(0x24);
    a.op(0x35);
    a.push_u64(0xc0);
    a.op(0x52); // mem[0xc0] = to
    a.push_u64(0x44);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x52); // mem[0xe0] = amount

    match kind {
        TransferFromKind::Clean => emit_transfer_from_finite_decrement(a, 0, false),
        TransferFromKind::CleanNotPush0 => emit_transfer_from_finite_decrement(a, 1, false),
        TransferFromKind::CleanNotPush1Zero => emit_transfer_from_finite_decrement(a, 2, false),
        TransferFromKind::CleanIsZeroNot => emit_transfer_from_finite_decrement(a, 3, false),
        TransferFromKind::CleanVyper => emit_transfer_from_finite_decrement(a, 0, true),
        TransferFromKind::InvertedMaxSkip => {
            emit_allowance_key_transfer_from(a);
            a.push_u64(0x100);
            a.op(0x52);
            a.push_u64(0x100);
            a.op(0x51);
            a.op(0x54); // allowed
            a.push_u64(0x120);
            a.op(0x52);
            a.push_u64(0x120);
            a.op(0x51);
            a.push_word(MAX_WORD);
            a.op(0x14);
            a.op(0x15);
            a.jumpi("balances"); // inverted: finite allowances skip decrement
            a.jump("balances");
        }
        TransferFromKind::NoDecrement => {}
        TransferFromKind::CheckNoWrite => {
            emit_allowance_key_transfer_from(a);
            a.push_u64(0x100);
            a.op(0x52);
            a.push_u64(0x100);
            a.op(0x51);
            a.op(0x54);
            a.push_u64(0x120);
            a.op(0x52);
            a.push_u64(0x44);
            a.op(0x35);
            a.push_u64(0x120);
            a.op(0x51);
            a.op(0x10); // allowed < amount
            a.jumpi("revert");
        }
        TransferFromKind::MaxOnlyNoDecrement => {
            emit_allowance_key_transfer_from(a);
            a.push_u64(0x100);
            a.op(0x52);
            a.push_u64(0x100);
            a.op(0x51);
            a.op(0x54);
            a.push_u64(0x120);
            a.op(0x52);
            a.push_u64(0x120);
            a.op(0x51);
            a.push_word(MAX_WORD);
            a.op(0x14);
            a.jumpi("balances");
            // finite path checks allowed >= amount but never writes SUB(allowed, amount)
            a.push_u64(0x44);
            a.op(0x35);
            a.push_u64(0x120);
            a.op(0x51);
            a.op(0x10);
            a.jumpi("revert");
        }
    }

    a.label("balances");
    emit_balance_key(a, 4);
    a.push_u64(0x140);
    a.op(0x52);
    a.push_u64(0x140);
    a.op(0x51);
    a.op(0x54);
    a.push_u64(0x160);
    a.op(0x52);
    a.push_u64(0x44);
    a.op(0x35);
    a.push_u64(0x160);
    a.op(0x51);
    a.op(0x10);
    a.jumpi("revert");
    a.push_u64(0x44);
    a.op(0x35);
    a.push_u64(0x160);
    a.op(0x51);
    a.op(0x03);
    a.push_u64(0x140);
    a.op(0x51);
    a.op(0x55);
    emit_balance_key(a, 0x24);
    a.push_u64(0x180);
    a.op(0x52);
    a.push_u64(0x180);
    a.op(0x51);
    a.op(0x54);
    a.push_u64(0x44);
    a.op(0x35);
    a.op(0x01);
    a.push_u64(0x180);
    a.op(0x51);
    a.op(0x55);
    emit_return_true(a);
}

fn build_token(approve_trap: bool, transfer: TransferFromKind) -> Vec<u8> {
    let mut a = Asm::new();
    let approve_label = "approve_entry";
    let transfer_label = "transfer_entry";
    emit_dispatcher(
        &mut a,
        &[
            (SEL_APPROVE, approve_label),
            (SEL_TRANSFER_FROM, transfer_label),
        ],
    );
    emit_revert_block(&mut a, "revert");
    emit_revert_block(&mut a, "fallback");
    if approve_trap {
        emit_approve_usdt_trap_body(&mut a, approve_label, "approve_store");
    } else {
        emit_approve_clean_body(&mut a, approve_label);
    }
    emit_transfer_from_body(&mut a, transfer_label, transfer);
    a.finish()
}

// Consumer bytecode helpers.

fn emit_store_selector_word(a: &mut Asm, sel: [u8; 4], mem_off: u64) {
    a.push4(sel);
    a.push_u64(0xe0);
    a.op(0x1b); // SHL -> selector in high 4 bytes
    a.push_u64(mem_off);
    a.op(0x52);
}

fn emit_store_approve_selector(a: &mut Asm, mem_off: u64) {
    emit_store_selector_word(a, SEL_APPROVE, mem_off);
}

/// `MSTORE(argsOffset - 28, PUSH4 selector)` right-aligns the selector at `argsOffset`.
fn emit_store_selector_packed_push4(a: &mut Asm, sel: [u8; 4], args_off: u64) {
    a.push4(sel);
    a.push_u64(args_off - 28);
    a.op(0x52);
}

/// `MSTORE(argsOffset, PUSH32 selector || zeros)` left-aligns the selector at `argsOffset`.
fn emit_store_selector_packed_word(a: &mut Asm, sel: [u8; 4], args_off: u64) {
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&sel);
    emit_mstore_word(a, args_off, word);
}

fn emit_mstore_word(a: &mut Asm, mem_off: u64, word: [u8; 32]) {
    a.push_word(word);
    a.push_u64(mem_off);
    a.op(0x52);
}

fn emit_mstore_not_push0(a: &mut Asm, mem_off: u64) {
    a.op(0x5f);
    a.op(0x19); // NOT(PUSH0) == U256::MAX
    a.push_u64(mem_off);
    a.op(0x52);
}

fn emit_mstore_not_push1_zero(a: &mut Asm, mem_off: u64) {
    a.op(0x60);
    a.op(0x00);
    a.op(0x19); // NOT(PUSH1 0) == U256::MAX
    a.push_u64(mem_off);
    a.op(0x52);
}

fn emit_mstore_calldataload(a: &mut Asm, calldata_off: u64, mem_off: u64) {
    a.push_u64(calldata_off);
    a.op(0x35);
    a.push_u64(mem_off);
    a.op(0x52);
}

fn emit_call_token(
    a: &mut Asm,
    token: [u8; 32],
    args_off: u64,
    args_size: u64,
    ret_off: u64,
    ret_size: u64,
) {
    a.push_u64(ret_size);
    a.push_u64(ret_off);
    a.push_u64(args_size);
    a.push_u64(args_off);
    a.push_u64(0); // value
    a.push_word(token);
    a.op(0x5a); // GAS
    a.op(0xf1); // CALL
}

fn emit_check_status(a: &mut Asm, revert_label: &str) {
    a.op(0x15); // ISZERO(status)
    a.jumpi(revert_label);
}

fn emit_check_bool_direct(a: &mut Asm, ret_off: u64, revert_label: &str) {
    a.push_u64(ret_off);
    a.op(0x51);
    a.op(0x15);
    a.jumpi(revert_label);
}

fn emit_check_safe_erc20(a: &mut Asm, ret_off: u64, ok_label: &str, revert_label: &str) {
    a.op(0x3d); // RETURNDATASIZE
    a.op(0x15);
    a.jumpi(ok_label);
    a.push_u64(0x20); // size
    a.push_u64(0); // data offset
    a.push_u64(ret_off); // dest offset (top)
    a.op(0x3e); // RETURNDATACOPY
    a.push_u64(ret_off);
    a.op(0x51);
    a.op(0x15);
    a.jumpi(revert_label);
    a.label(ok_label);
}

/// Consumer template: single external approve call.
/// spender_source: Calldata(4) when true, else immutable ROUTER word.
/// amount_kind: 0 => Calldata(36), 1 => U256::MAX, 2 => zero, 3 => NOT(PUSH0),
/// 4 => NOT(PUSH1 0), 5 => finite 100.
fn build_single_approve_consumer(
    spender_from_calldata: bool,
    amount_kind: u8,
    check_mode: u8, // 0 = strict, 1 = safeerc20, 2 = skip status, 3 = skip bool, 4 = inverted bool
    reset_first: bool,
    guard: u8, // 0 none, 1 onlyOwner, 2 allowlist
) -> Vec<u8> {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    if guard == 1 {
        a.op(0x33); // CALLER
        a.push_word(addr_word(0x33));
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
    } else if guard == 2 {
        emit_allowlist_key(&mut a);
        a.op(0x54);
        a.op(0x15);
        a.jumpi("revert");
    }
    emit_store_approve_selector(&mut a, 0x80);
    if spender_from_calldata {
        emit_mstore_calldataload(&mut a, 4, 0xa0);
    } else {
        emit_mstore_word(&mut a, 0xa0, addr_word(0x22));
    }
    if reset_first {
        emit_mstore_word(&mut a, 0xc0, ZERO_WORD);
        emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
        emit_check_status(&mut a, "revert");
        emit_check_bool_direct(&mut a, 0x100, "revert");
    }
    match amount_kind {
        0 => emit_mstore_calldataload(&mut a, 0x24, 0xc0),
        1 => emit_mstore_word(&mut a, 0xc0, MAX_WORD),
        2 => emit_mstore_word(&mut a, 0xc0, ZERO_WORD),
        3 => emit_mstore_not_push0(&mut a, 0xc0),
        4 => emit_mstore_not_push1_zero(&mut a, 0xc0),
        5 => emit_mstore_word(&mut a, 0xc0, w_u64(100)),
        _ => emit_mstore_word(&mut a, 0xc0, ZERO_WORD),
    }
    match check_mode {
        1 => {
            emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0);
            emit_check_status(&mut a, "revert");
            emit_check_safe_erc20(&mut a, 0x100, "safe_ok", "revert");
        }
        2 => {
            emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
            a.op(0x50); // POP status (unchecked!)
            emit_check_bool_direct(&mut a, 0x100, "revert");
        }
        3 => {
            emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
            emit_check_status(&mut a, "revert");
            a.op(0x50); // discard status? no, keep result unused without bool check
        }
        4 => {
            emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
            emit_check_status(&mut a, "revert");
            // inverted polarity: accept when bool == 0
            a.push_u64(0x100);
            a.op(0x51);
            a.op(0x15);
            a.jumpi("ok");
        }
        _ => {
            emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
            emit_check_status(&mut a, "revert");
            emit_check_bool_direct(&mut a, 0x100, "revert");
        }
    }
    a.label("ok");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    a.finish()
}

/// SafeERC20 forceApprove consumer: approve(spender, 0) then approve(spender, amount),
/// both with status + SafeERC20 return-bool validation. Spender is immutable router.
fn build_force_approve_consumer_with_spender(spender_from_calldata: bool) -> Vec<u8> {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    if spender_from_calldata {
        // Add onlyOwner guard so infinite-approval detector is not triggered by this control.
        a.op(0x33);
        a.push_word(addr_word(0x33));
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
    }
    emit_store_approve_selector(&mut a, 0x80);
    if spender_from_calldata {
        emit_mstore_calldataload(&mut a, 4, 0xa0);
    } else {
        emit_mstore_word(&mut a, 0xa0, addr_word(0x22));
    }
    // First approve(spender, 0)
    emit_mstore_word(&mut a, 0xc0, ZERO_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0);
    emit_check_status(&mut a, "revert");
    emit_check_safe_erc20(&mut a, 0x100, "after_zero", "revert");
    // Second approve(spender, MAX or calldata amount)
    emit_mstore_word(&mut a, 0xc0, MAX_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0);
    emit_check_status(&mut a, "revert");
    emit_check_safe_erc20(&mut a, 0x100, "ok", "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    a.finish()
}

/// Packed-ABI consumer with selector at argsOffset and spender/amount at +4/+36.
fn build_packed_single_approve_consumer(
    selector_style: u8, // 1 => MSTORE(args-28, PUSH4), 2 => MSTORE(args, PUSH32)
    spender_from_calldata: bool,
    amount_kind: u8,
    guard: u8,
) -> Vec<u8> {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    let args_off = 0x80u64;
    if guard == 1 {
        a.op(0x33);
        a.push_word(addr_word(0x33));
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
    } else if guard == 2 {
        emit_allowlist_key(&mut a);
        a.op(0x54);
        a.op(0x15);
        a.jumpi("revert");
    }
    if selector_style == 1 {
        emit_store_selector_packed_push4(&mut a, SEL_APPROVE, args_off);
    } else {
        emit_store_selector_packed_word(&mut a, SEL_APPROVE, args_off);
    }
    if spender_from_calldata {
        emit_mstore_calldataload(&mut a, 4, args_off + 4);
    } else {
        emit_mstore_word(&mut a, args_off + 4, addr_word(0x22));
    }
    match amount_kind {
        0 => emit_mstore_calldataload(&mut a, 0x24, args_off + 36),
        1 => emit_mstore_word(&mut a, args_off + 36, MAX_WORD),
        2 => emit_mstore_word(&mut a, args_off + 36, ZERO_WORD),
        3 => emit_mstore_not_push0(&mut a, args_off + 36),
        4 => emit_mstore_not_push1_zero(&mut a, args_off + 36),
        5 => emit_mstore_word(&mut a, args_off + 36, w_u64(100)),
        _ => emit_mstore_word(&mut a, args_off + 36, ZERO_WORD),
    }
    emit_call_token(&mut a, token, args_off, 0x44, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    a.finish()
}

fn build_packed_zero_revocation_consumer(selector_style: u8, use_push1_zero: bool) -> Vec<u8> {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    let args_off = 0x80u64;
    if selector_style == 1 {
        emit_store_selector_packed_push4(&mut a, SEL_APPROVE, args_off);
    } else {
        emit_store_selector_packed_word(&mut a, SEL_APPROVE, args_off);
    }
    emit_mstore_word(&mut a, args_off + 4, addr_word(0x22));
    if use_push1_zero {
        a.op(0x60);
        a.op(0x00);
        a.push_u64(args_off + 36);
        a.op(0x52);
    } else {
        a.op(0x5f);
        a.push_u64(args_off + 36);
        a.op(0x52);
    }
    emit_call_token(&mut a, token, args_off, 0x44, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    a.finish()
}

/// Reversed forceApprove-like ordering: approve(spender, nonzero) then approve(spender, 0).
fn build_packed_reversed_approve_consumer(selector_style: u8) -> Vec<u8> {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    let args_off = 0x80u64;
    if selector_style == 1 {
        emit_store_selector_packed_push4(&mut a, SEL_APPROVE, args_off);
    } else {
        emit_store_selector_packed_word(&mut a, SEL_APPROVE, args_off);
    }
    emit_mstore_word(&mut a, args_off + 4, addr_word(0x22));
    // First approve(spender, calldata amount)
    emit_mstore_calldataload(&mut a, 0x24, args_off + 36);
    emit_call_token(&mut a, token, args_off, 0x44, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    // Then approve(spender, 0)
    a.op(0x5f);
    a.push_u64(args_off + 36);
    a.op(0x52);
    emit_call_token(&mut a, token, args_off, 0x44, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    a.finish()
}

// ---------------------------------------------------------------------------
// Metadata/CBOR fixture helper
// ---------------------------------------------------------------------------

fn append_cbor_metadata(code: &[u8], payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 255);
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64]); // text(4)
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58);
    cbor.push(payload.len() as u8);
    cbor.extend_from_slice(payload);
    cbor.extend_from_slice(&[0x64]); // text(4)
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43); // bytes(3)
    cbor.extend_from_slice(&[0, 8, 38]);
    let mut out = code.to_vec();
    out.extend_from_slice(&cbor);
    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    out
}

fn has_detector(report: &Report, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

fn findings_of<'a>(report: &'a Report, detector: &str) -> Vec<&'a Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_verifies_all_erc20_allowance_selectors() {
    let cases = [
        ("approve(address,uint256)", SEL_APPROVE, "095ea7b3"),
        (
            "transferFrom(address,address,uint256)",
            SEL_TRANSFER_FROM,
            "23b872dd",
        ),
        ("allowance(address,address)", SEL_ALLOWANCE, "dd62ed3e"),
        (
            "increaseAllowance(address,uint256)",
            SEL_INCREASE_ALLOWANCE,
            "39509351",
        ),
        (
            "decreaseAllowance(address,uint256)",
            SEL_DECREASE_ALLOWANCE,
            "a457c2d7",
        ),
        (
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            SEL_PERMIT,
            "d505accf",
        ),
    ];
    for (sig, expected, hex) in cases {
        let sel = keccak_selector(sig);
        assert_eq!(sel, expected, "selector mismatch for {sig}");
        assert_eq!(hex::encode(sel), hex);
        let evm_hash = evm_re::keccak256_hex(sig.as_bytes());
        assert_eq!(&evm_hash[2..10], hex);
    }
}

#[test]
fn keccak_known_vectors() {
    assert_eq!(
        evm_re::keccak256_hex(b""),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn clean_erc20_token_has_no_allowance_findings() {
    let code = build_token(false, TransferFromKind::Clean);
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn usdt_token_approve_nonzero_trap_flags_medium() {
    let code = build_token(true, TransferFromKind::Clean);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_USDT_TRAP);
    assert_eq!(f.len(), 1, "{:?}", report.findings);
    assert_eq!(f[0].severity, "Medium");
    assert_eq!(f[0].variant, "token");
    assert!(!has_detector(&report, DET_MISSING_DECREMENT));
}

#[test]
fn usdt_token_requires_both_existing_and_amount_nonzero_polarity() {
    // approve variant that reverts only when amount != 0 AND existing == 0:
    // a polarity-inverted check must not be reported as the USDT non-zero trap.
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &[(SEL_APPROVE, "approve_entry")]);
    emit_revert_block(&mut a, "revert");
    emit_revert_block(&mut a, "fallback");
    a.label("approve_entry");
    a.push_u64(0x24);
    a.op(0x35);
    a.op(0x15);
    a.jumpi("store"); // amount == 0 -> store
    emit_allowance_key_approve(&mut a);
    a.op(0x54); // existing
    a.op(0x15); // ISZERO(existing): existing == 0
    a.jumpi("revert_now");
    a.jump("store");
    a.label("revert_now");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);
    a.label("store");
    emit_allowance_key_approve(&mut a);
    a.push_u64(0x24);
    a.op(0x35);
    a.op(0x90);
    a.op(0x55);
    emit_return_true(&mut a);
    let code = a.finish();
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_USDT_TRAP),
        "{:?}",
        report.findings
    );
}

#[test]
fn transfer_from_clean_sentinel_and_finite_decrement_is_clean() {
    let code = build_token(false, TransferFromKind::Clean);
    let report = analyze_contract(&code);
    assert!(!has_detector(&report, DET_MISSING_DECREMENT));
}

#[test]
fn transfer_from_never_decrements_flags_critical() {
    let code = build_token(false, TransferFromKind::NoDecrement);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_MISSING_DECREMENT);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert_eq!(f[0].severity, "Critical");
}

#[test]
fn transfer_from_checks_allowance_without_writeback_flags_critical() {
    let code = build_token(false, TransferFromKind::CheckNoWrite);
    let report = analyze_contract(&code);
    assert!(
        has_detector(&report, DET_MISSING_DECREMENT),
        "{:?}",
        report.findings
    );
}

#[test]
fn transfer_from_max_sentinel_skip_but_no_finite_decrement_flags_critical() {
    let code = build_token(false, TransferFromKind::MaxOnlyNoDecrement);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_MISSING_DECREMENT);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert_eq!(f[0].severity, "Critical");
}

#[test]
fn checked_strict_approve_consumer_has_no_unchecked_approve() {
    let code = build_single_approve_consumer(false, 0, 0, false, 0);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_UNCHECKED_APPROVE),
        "{:?}",
        report.findings
    );
}

#[test]
fn safe_erc20_returndata_size_zero_or_bool_check_is_accepted() {
    let code = build_single_approve_consumer(false, 0, 1, false, 0);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_UNCHECKED_APPROVE),
        "{:?}",
        report.findings
    );
}

#[test]
fn unchecked_approve_missing_status_flags_high() {
    let code = build_single_approve_consumer(false, 0, 2, false, 0);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_UNCHECKED_APPROVE);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert_eq!(f[0].severity, "High");
}

#[test]
fn unchecked_approve_missing_return_bool_flags_high() {
    let code = build_single_approve_consumer(false, 0, 3, false, 0);
    let report = analyze_contract(&code);
    assert!(
        has_detector(&report, DET_UNCHECKED_APPROVE),
        "{:?}",
        report.findings
    );
}

#[test]
fn unchecked_approve_inverted_bool_polarity_flags_high() {
    let code = build_single_approve_consumer(false, 0, 4, false, 0);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_UNCHECKED_APPROVE);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert!(f.iter().any(|x| x.variant == "inverted_polarity"));
}

#[test]
fn consumer_nonzero_approve_without_reset_flags_high() {
    let code = build_single_approve_consumer(false, 0, 0, false, 0);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_USDT_TRAP);
    assert_eq!(f.len(), 1, "{:?}", report.findings);
    assert_eq!(f[0].severity, "High");
    assert_eq!(f[0].variant, "consumer");
}

#[test]
fn safe_erc20_force_approve_reset_then_approve_is_clean() {
    let code = build_force_approve_consumer_with_spender(false);
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn approve_zero_revocation_only_is_clean() {
    let code = build_single_approve_consumer(false, 2, 0, false, 0);
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn infinite_approval_to_calldata_spender_without_guard_flags_high() {
    let code = build_single_approve_consumer(true, 1, 0, false, 0);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_INFINITE_UNTRUSTED);
    assert_eq!(f.len(), 1, "{:?}", report.findings);
    assert_eq!(f[0].severity, "High");
    assert_eq!(f[0].variant, "consumer");
}

#[test]
fn infinite_approval_to_immutable_router_is_not_flagged() {
    let code = build_single_approve_consumer(false, 1, 0, false, 0);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn infinite_approval_only_owner_guard_is_not_flagged() {
    let code = build_single_approve_consumer(true, 1, 0, false, 1);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn infinite_approval_allowlist_guard_is_not_flagged() {
    let code = build_single_approve_consumer(true, 1, 0, false, 2);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn only_owner_guard_with_force_approve_has_zero_findings() {
    let code = build_force_approve_consumer_with_spender(true);
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unreachable_code_after_stop_is_not_analyzed() {
    // Vulnerable token body placed after an immediate STOP must not produce findings.
    let vulnerable = build_token(true, TransferFromKind::NoDecrement);
    let mut code = vec![0x5b, 0x00]; // JUMPDEST, STOP
    code.extend_from_slice(&vulnerable);
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_metadata_tail_cannot_inject_findings() {
    let clean = build_token(false, TransferFromKind::Clean);
    let vulnerable_payload = build_token(true, TransferFromKind::NoDecrement);
    let with_meta = append_cbor_metadata(&clean, &vulnerable_payload);
    let report = analyze_contract(&with_meta);
    assert!(report.metadata_stripped);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.exec_len < report.raw_len);
}

#[test]
fn cbor_metadata_tail_does_not_change_findings_or_spoof_codehash() {
    let vulnerable = build_token(true, TransferFromKind::Clean);
    let meta_payload = build_single_approve_consumer(true, 1, 0, false, 0);
    let with_meta = append_cbor_metadata(&vulnerable, &meta_payload);
    let r1 = analyze_contract(&vulnerable);
    let r2 = analyze_contract(&with_meta);
    assert_eq!(r1.findings, r2.findings);
    assert!(r2.metadata_stripped);
    // Disassembling the stripped executable slice excludes metadata bytes.
    let (exec, meta) = evm_re::metadata::strip_metadata(&with_meta);
    assert!(meta.is_some());
    let insns = evm_re::disasm::disassemble(exec);
    assert_eq!(insns.len(), evm_re::disasm::disassemble(&vulnerable).len());
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let code = build_single_approve_consumer(true, 1, 0, false, 0);
    let j1 = report_json(&code);
    let j2 = report_json(&code);
    assert_eq!(j1, j2);
    let report = analyze_contract(&code);
    let mut sorted = report.findings.clone();
    sorted.sort();
    assert_eq!(report.findings, sorted);
    let parsed: serde_json::Value = serde_json::from_str(&j1).unwrap();
    assert_eq!(parsed["schema"], "evm-atlas.erc20-allowance-research.v1");
    assert!(parsed["findings"].is_array());
}

#[test]
fn adversarial_24kib_straight_line_completes_within_latency_bound() {
    let mut code = Vec::with_capacity(24 * 1024 + 64);
    code.push(0x5b); // JUMPDEST
    while code.len() < 24 * 1024 {
        // PUSH0, POP (2 bytes each pair)
        code.extend_from_slice(&[0x5f, 0x50]);
    }
    // Append a vulnerable-looking tail after STOP (unreachable).
    code.pop();
    code.push(0x00); // STOP
    let tail = build_single_approve_consumer(true, 1, 0, false, 0);
    code.extend_from_slice(&tail);
    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "elapsed={elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_24kib_branch_heavy_completes_within_latency_bound() {
    let mut a = Asm::new();
    a.label("entry");
    let mut idx = 0usize;
    while a.code.len() < 24 * 1024 - 64 {
        // Unknown calldata condition branches; bounded frontier must keep this fast.
        a.push_u64(4);
        a.op(0x35); // CALLDATALOAD(4)
        a.op(0x15);
        a.jumpi("entry");
        a.op(0x5f);
        a.op(0x50);
        idx += 1;
        if idx > 4000 {
            break;
        }
    }
    a.op(0x00);
    let code = a.finish();
    assert!(code.len() >= 24 * 1024 - 128);
    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "elapsed={elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_24kib_deep_expression_no_stack_overflow_or_slowdown() {
    let mut a = Asm::new();
    a.label("entry");
    a.op(0x5f);
    while a.code.len() < 24 * 1024 {
        a.push_u64(1);
        a.op(0x01); // ADD
    }
    a.op(0x50);
    a.op(0x00);
    let code = a.finish();
    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "elapsed={elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn token_and_consumer_selectors_are_distinguished() {
    let token = build_token(true, TransferFromKind::Clean);
    let consumer = build_single_approve_consumer(false, 0, 0, false, 0);
    let tr = analyze_contract(&token);
    let cr = analyze_contract(&consumer);
    assert_eq!(
        findings_of(&tr, DET_USDT_TRAP)
            .iter()
            .map(|f| f.variant.as_str())
            .collect::<Vec<_>>(),
        vec!["token"]
    );
    assert_eq!(
        findings_of(&cr, DET_USDT_TRAP)
            .iter()
            .map(|f| f.variant.as_str())
            .collect::<Vec<_>>(),
        vec!["consumer"]
    );
}

#[test]
fn selector_dispatch_reaches_approve_and_transfer_from_entries() {
    let code = build_token(true, TransferFromKind::NoDecrement);
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(&code);
    let funcs = discover_functions(&insns, &cfg);
    assert!(funcs.contains_key(&SEL_APPROVE));
    assert!(funcs.contains_key(&SEL_TRANSFER_FROM));
    assert!(analysis.exec_len == code.len());
}

#[test]
fn report_serializes_expected_detector_fields() {
    let code = build_single_approve_consumer(true, 1, 2, false, 0);
    let json = report_json(&code);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let findings = value["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["detector"] == DET_UNCHECKED_APPROVE)
    );
    assert!(findings.iter().any(|f| f["detector"] == DET_USDT_TRAP));
    assert!(
        findings
            .iter()
            .any(|f| f["detector"] == DET_INFINITE_UNTRUSTED)
    );
    for f in findings {
        assert!(f["severity"].is_string());
        assert!(f["variant"].is_string());
        assert!(f["pc"].is_number());
    }
}

#[test]
fn empty_and_malformed_bytecode_are_safe() {
    for raw in [vec![], vec![0xfe], vec![0xff], vec![0x5b; 64]] {
        let report = analyze_contract(&raw);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn zero_and_shift_word_helpers_match_evm_operand_order() {
    let one = w_u64(1);
    assert_eq!(w_shl(&one, 8), w_u64(256));
    assert_eq!(w_shr(&w_u64(256), 8), one);
    assert_eq!(w_sub(&w_u64(7), &w_u64(5)), w_u64(2));
    assert_eq!(w_add(&MAX_WORD, &one), ZERO_WORD);
    assert_eq!(w_not(&ZERO_WORD), MAX_WORD);
    // Selector extraction: shl(224, selector) then shr(224, word)
    let sel = [0x09, 0x5e, 0xa7, 0xb3];
    let mut raw = [0u8; 32];
    raw[28..].copy_from_slice(&sel);
    let shifted = w_shl(&raw, 224);
    assert_eq!(selector_from_word(&Expr::Const(shifted)), Some(sel));
    assert_eq!(w_shr(&shifted, 224), raw);
}

#[test]
fn eval_shift_unary_is_documented_noop_wrapper() {
    // Ensure the helper used to document unary handling stays exercised.
    let e = eval_shift_unary(0x15, Expr::Const(ZERO_WORD));
    assert_eq!(e, Expr::Const(w_u64(1)));
}

#[test]
fn transfer_from_max_sentinel_idioms_not_push0_not_push1_iszero_not_are_clean() {
    for kind in [
        TransferFromKind::CleanNotPush0,
        TransferFromKind::CleanNotPush1Zero,
        TransferFromKind::CleanIsZeroNot,
    ] {
        let report = analyze_contract(&build_token(false, kind));
        assert!(
            report.findings.is_empty(),
            "unexpected findings for sentinel variant: {:?}",
            report.findings
        );
    }
}

#[test]
fn transfer_from_vyper_nested_allowance_mapping_is_clean() {
    let report = analyze_contract(&build_token(false, TransferFromKind::CleanVyper));
    assert!(
        !has_detector(&report, DET_MISSING_DECREMENT),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn transfer_from_inverted_max_polarity_flags_critical() {
    let report = analyze_contract(&build_token(false, TransferFromKind::InvertedMaxSkip));
    let f = findings_of(&report, DET_MISSING_DECREMENT);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert_eq!(f[0].severity, "Critical");
}

#[test]
fn consumer_calling_external_transfer_from_is_not_flagged_as_token() {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    emit_dispatcher(&mut a, &[([0x12, 0x34, 0x56, 0x78], "swap")]);
    emit_revert_block(&mut a, "fallback");
    a.label("swap");
    emit_store_selector_packed_word(&mut a, SEL_TRANSFER_FROM, 0x80);
    emit_mstore_calldataload(&mut a, 4, 0x84);
    emit_mstore_calldataload(&mut a, 0x24, 0xa4);
    emit_mstore_calldataload(&mut a, 0x44, 0xc4);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
    emit_check_status(&mut a, "fallback");
    emit_check_bool_direct(&mut a, 0x100, "fallback");
    emit_return_true(&mut a);
    let report = analyze_contract(&a.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn packed_selector_encodings_parse_zero_revocation_with_push0_and_push1() {
    for selector_style in [1u8, 2] {
        for use_push1_zero in [false, true] {
            let code = build_packed_zero_revocation_consumer(selector_style, use_push1_zero);
            let report = analyze_contract(&code);
            assert!(
                report.findings.is_empty(),
                "style={selector_style} push1_zero={use_push1_zero}: {:?}",
                report.findings
            );
        }
    }
}

#[test]
fn reversed_approve_amount_before_zero_still_flags_usdt_trap() {
    for selector_style in [1u8, 2] {
        let code = build_packed_reversed_approve_consumer(selector_style);
        let report = analyze_contract(&code);
        let f = findings_of(&report, DET_USDT_TRAP);
        assert_eq!(f.len(), 1, "style={selector_style}: {:?}", report.findings);
        assert_eq!(f[0].severity, "High");
        assert_eq!(f[0].variant, "consumer");
    }
}

#[test]
fn safe_erc20_returndata_or_bool_clean_but_status_only_flags() {
    let clean = build_single_approve_consumer(false, 0, 1, false, 0);
    let clean_report = analyze_contract(&clean);
    assert!(
        !has_detector(&clean_report, DET_UNCHECKED_APPROVE),
        "{:?}",
        clean_report.findings
    );

    let status_only = build_single_approve_consumer(false, 0, 3, false, 0);
    let status_only_report = analyze_contract(&status_only);
    let f = findings_of(&status_only_report, DET_UNCHECKED_APPROVE);
    assert!(!f.is_empty(), "{:?}", status_only_report.findings);
    assert_eq!(f[0].severity, "High");
}

#[test]
fn unchecked_approve_bool_only_mload_check_still_flags_high() {
    let code = build_single_approve_consumer(false, 0, 2, false, 0);
    let report = analyze_contract(&code);
    let f = findings_of(&report, DET_UNCHECKED_APPROVE);
    assert!(!f.is_empty(), "{:?}", report.findings);
    assert_eq!(f[0].severity, "High");
}

#[test]
fn infinite_approval_not_push0_and_not_push1_sentinels_to_calldata_spender_flag() {
    for (selector_style, amount_kind) in [(1u8, 3u8), (2, 4)] {
        let code = build_packed_single_approve_consumer(selector_style, true, amount_kind, 0);
        let report = analyze_contract(&code);
        let f = findings_of(&report, DET_INFINITE_UNTRUSTED);
        assert_eq!(
            f.len(),
            1,
            "style={selector_style} amount={amount_kind}: {:?}",
            report.findings
        );
        assert_eq!(f[0].severity, "High");
        assert_eq!(f[0].variant, "consumer");
    }
}

#[test]
fn infinite_approval_finite_100_to_calldata_spender_is_not_flagged() {
    let code = build_single_approve_consumer(true, 5, 0, true, 0);
    let report = analyze_contract(&code);
    assert!(
        !has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn infinite_approval_origin_owner_guard_is_rejected() {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    a.op(0x32); // ORIGIN
    a.push_word(addr_word(0x33));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("revert");
    emit_store_approve_selector(&mut a, 0x80);
    emit_mstore_calldataload(&mut a, 4, 0xa0);
    emit_mstore_word(&mut a, 0xc0, MAX_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    let report = analyze_contract(&a.finish());
    assert!(
        has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn infinite_approval_inverted_owner_polarity_is_rejected() {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    a.op(0x33); // CALLER
    a.push_word(addr_word(0x33));
    a.op(0x14);
    a.jumpi("revert"); // inverted: reverts for the owner, allows everyone else
    emit_store_approve_selector(&mut a, 0x80);
    emit_mstore_calldataload(&mut a, 4, 0xa0);
    emit_mstore_word(&mut a, 0xc0, MAX_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    let report = analyze_contract(&a.finish());
    assert!(
        has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn infinite_approval_unrelated_function_owner_guard_is_rejected() {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    emit_dispatcher(
        &mut a,
        &[
            ([0xde, 0xad, 0xbe, 0xef], "other"),
            ([0x12, 0x34, 0x56, 0x78], "spend"),
        ],
    );
    emit_revert_block(&mut a, "fallback");
    a.label("other");
    a.op(0x33);
    a.push_word(addr_word(0x33));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("fallback");
    emit_return_true(&mut a);
    a.label("spend");
    emit_store_approve_selector(&mut a, 0x80);
    emit_mstore_calldataload(&mut a, 4, 0xa0);
    emit_mstore_word(&mut a, 0xc0, MAX_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
    emit_check_status(&mut a, "fallback");
    emit_check_bool_direct(&mut a, 0x100, "fallback");
    emit_return_true(&mut a);
    let report = analyze_contract(&a.finish());
    assert!(
        has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}

#[test]
fn unreachable_data_and_cbor_payload_allowance_selectors_never_flag() {
    let mut data = Vec::new();
    data.extend_from_slice(&SEL_APPROVE);
    data.extend_from_slice(&SEL_TRANSFER_FROM);
    data.extend_from_slice(&[0xff; 32]);
    let mut code = vec![0x5b, 0x00]; // JUMPDEST, STOP
    code.extend_from_slice(&data);
    code.extend_from_slice(&build_token(true, TransferFromKind::NoDecrement));
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let clean = build_token(false, TransferFromKind::Clean);
    let mut payload = Vec::new();
    payload.extend_from_slice(&SEL_APPROVE);
    payload.extend_from_slice(&SEL_TRANSFER_FROM);
    payload.extend_from_slice(&[0xff; 64]);
    let with_meta = append_cbor_metadata(&clean, &payload);
    let meta_report = analyze_contract(&with_meta);
    assert!(meta_report.metadata_stripped);
    assert!(
        meta_report.findings.is_empty(),
        "{:?}",
        meta_report.findings
    );
}

#[test]
fn adversarial_24kib_data_section_allowance_selectors_ignored_within_latency_bound() {
    let mut code = vec![0x5b, 0x00]; // JUMPDEST, STOP
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&SEL_APPROVE);
        code.extend_from_slice(&SEL_TRANSFER_FROM);
        code.extend_from_slice(&[0xff; 24]);
    }
    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "elapsed={elapsed:?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn infinite_approval_post_call_decoy_owner_guard_does_not_suppress() {
    let mut a = Asm::new();
    let token = addr_word(0x11);
    emit_store_approve_selector(&mut a, 0x80);
    emit_mstore_calldataload(&mut a, 4, 0xa0);
    emit_mstore_word(&mut a, 0xc0, MAX_WORD);
    emit_call_token(&mut a, token, 0x80, 0x64, 0x100, 0x20);
    emit_check_status(&mut a, "revert");
    emit_check_bool_direct(&mut a, 0x100, "revert");
    // Owner check placed after the unguarded approve call.
    a.op(0x33);
    a.push_word(addr_word(0x33));
    a.op(0x14);
    a.op(0x15);
    a.jumpi("revert");
    emit_return_true(&mut a);
    emit_revert_block(&mut a, "revert");
    let report = analyze_contract(&a.finish());
    assert!(
        has_detector(&report, DET_INFINITE_UNTRUSTED),
        "{:?}",
        report.findings
    );
}
