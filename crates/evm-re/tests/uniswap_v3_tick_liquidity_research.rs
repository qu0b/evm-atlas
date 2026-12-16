//! Stage-3 research prototype: Concentrated-Liquidity AMM (Uniswap v3 / Algebra / Pancake v3)
//! callback auth, spot/TWAP window, swap price-limit/slippage, and signed-delta security analyzer.
//!
//! This file is intentionally self-contained in the test target (zero edits to `evm-re/src`).
//! It reuses `evm_re::{analyze_bytecode, cfg, disasm}` for metadata stripping, disassembly and
//! static CFG construction, then applies bounded, reachable-only, polarity-aware detectors.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------------------------
// Keccak-verified selectors and canonical Uniswap v3 constants
// ---------------------------------------------------------------------------------------------

const SEL_SWAP_CALLBACK: [u8; 4] = [0xfa, 0x46, 0x1e, 0x33];
const SEL_MINT_CALLBACK: [u8; 4] = [0xd3, 0x48, 0x79, 0x97];
const SEL_FLASH_CALLBACK: [u8; 4] = [0xe9, 0xcb, 0xaf, 0xb0];
const SEL_SLOT0: [u8; 4] = [0x38, 0x50, 0xc7, 0xbd];
const SEL_OBSERVE: [u8; 4] = [0x88, 0x3b, 0xdb, 0xfd];
const SEL_SWAP: [u8; 4] = [0x12, 0x8a, 0xcb, 0x08];
const SEL_MINT: [u8; 4] = [0x3c, 0x8a, 0x7d, 0x8d];
const SEL_GET_POOL: [u8; 4] = [0x16, 0x98, 0xee, 0x82];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];

const FACTORY: [u8; 20] = [
    0x1f, 0x98, 0x43, 0x1c, 0x8a, 0xd9, 0x85, 0x23, 0x63, 0x1a, 0xe4, 0xa5, 0x9f, 0x26, 0x73, 0x46,
    0xea, 0x31, 0xf9, 0x84,
];

const POOL_INIT_CODE_HASH: [u8; 32] = [
    0xe3, 0x4f, 0x19, 0x9b, 0x19, 0xb2, 0xb4, 0xf4, 0x7f, 0x68, 0x44, 0x26, 0x19, 0xd5, 0x55, 0x52,
    0x7d, 0x24, 0x4f, 0x78, 0xa3, 0x29, 0x7e, 0xa8, 0x93, 0x25, 0xf8, 0x43, 0xf8, 0x7b, 0x8b, 0x54,
];

const MIN_SQRT_RATIO: u128 = 4_295_128_739;
const MAX_SQRT_RATIO_HEX: &str = "fffd8963efd1fc6a506488495d951d5263988d26";

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn selector4(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn hex_word(input: &str) -> [u8; 32] {
    let clean = input.strip_prefix("0x").unwrap_or(input);
    let padded = if clean.len() % 2 == 1 {
        format!("0{clean}")
    } else {
        clean.to_string()
    };
    let decoded = hex::decode(padded).expect("valid hex word");
    assert!(decoded.len() <= 32);
    let mut out = [0u8; 32];
    out[32 - decoded.len()..].copy_from_slice(&decoded);
    out
}

fn max_sqrt_ratio_word() -> [u8; 32] {
    hex_word(MAX_SQRT_RATIO_HEX)
}

fn min_sqrt_ratio_plus_one_word() -> [u8; 32] {
    hex_word(&format!("{:x}", MIN_SQRT_RATIO + 1))
}

fn max_sqrt_ratio_minus_one_word() -> [u8; 32] {
    let mut w = max_sqrt_ratio_word();
    // subtract one from the 256-bit big-endian word
    for byte in w.iter_mut().rev() {
        if *byte == 0 {
            *byte = 0xff;
        } else {
            *byte -= 1;
            break;
        }
    }
    w
}

fn min_sqrt_ratio_word() -> [u8; 32] {
    hex_word(&format!("{:x}", MIN_SQRT_RATIO))
}

fn is_extreme_sqrt_limit(word: &[u8; 32]) -> bool {
    *word == min_sqrt_ratio_word()
        || *word == min_sqrt_ratio_plus_one_word()
        || *word == max_sqrt_ratio_word()
        || *word == max_sqrt_ratio_minus_one_word()
}

// ---------------------------------------------------------------------------------------------
// Report types (deterministic serialization)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Detector {
    UnprotectedUniswapV3Callback,
    ManipulableSpotSlot0OrZeroWindowTwap,
    UnboundedSqrtPriceLimitOrZeroSlippageSwap,
    UncheckedSignedDeltaOverflowOrMissingZeroCheck,
}

impl Detector {
    fn severity(self) -> Severity {
        match self {
            Detector::UnprotectedUniswapV3Callback => Severity::Critical,
            Detector::ManipulableSpotSlot0OrZeroWindowTwap => Severity::High,
            Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap => Severity::High,
            Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck => Severity::Medium,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Detector::UnprotectedUniswapV3Callback => "UnprotectedUniswapV3Callback",
            Detector::ManipulableSpotSlot0OrZeroWindowTwap => {
                "ManipulableSpotSlot0OrZeroWindowTwap"
            }
            Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap => {
                "UnboundedSqrtPriceLimitOrZeroSlippageSwap"
            }
            Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck => {
                "UncheckedSignedDeltaOverflowOrMissingZeroCheck"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    detector: Detector,
    detector_name: String,
    severity: Severity,
    function_selector: String,
    pc: usize,
    evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SecurityReport {
    schema: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    function_count: usize,
    findings: Vec<Finding>,
}

impl SecurityReport {
    fn to_deterministic_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serialize security report")
    }

    fn has_detector(&self, detector: Detector) -> bool {
        self.findings.iter().any(|f| f.detector == detector)
    }
}

// ---------------------------------------------------------------------------------------------
// Symbolic values and block simulation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Slt,
    Sgt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Unknown,
    Const {
        bytes: [u8; 32],
        push_len: u8,
    },
    Caller,
    Origin,
    CalldataLoad(Option<u64>),
    Sload {
        key: Box<Val>,
        key_has_caller: bool,
    },
    Eq(Box<Val>, Box<Val>),
    Not(Box<Val>),
    IsZero(Box<Val>),
    Cmp {
        op: CmpOp,
        a: Box<Val>,
        b: Box<Val>,
    },
    Bin {
        op: u8,
        a: Box<Val>,
        b: Box<Val>,
    },
    Keccak {
        has_init_hash: bool,
        has_ff: bool,
        has_factory: bool,
        has_caller: bool,
    },
    ExternalCall {
        selector: Option<[u8; 4]>,
        is_get_pool: bool,
    },
    Delta(u64),
    SwapOutput(u64),
}

impl Val {
    fn from_u64(v: u64) -> Self {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&v.to_be_bytes());
        Val::Const { bytes, push_len: 0 }
    }

    fn as_u64(&self) -> Option<u64> {
        let Val::Const { bytes, .. } = self else {
            return None;
        };
        if bytes[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&bytes[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    fn as_const(&self) -> Option<[u8; 32]> {
        match self {
            Val::Const { bytes, .. } => Some(*bytes),
            _ => None,
        }
    }

    fn is_zero(&self) -> bool {
        matches!(self, Val::Const { bytes, .. } if bytes.iter().all(|&b| b == 0))
    }
}

fn contains_caller(v: &Val) -> bool {
    match v {
        Val::Caller => true,
        Val::Sload {
            key,
            key_has_caller,
        } => *key_has_caller || contains_caller(key),
        Val::Eq(a, b) | Val::Bin { a, b, .. } | Val::Cmp { a, b, .. } => {
            contains_caller(a) || contains_caller(b)
        }
        Val::Not(a) | Val::IsZero(a) => contains_caller(a),
        Val::Keccak { has_caller, .. } => *has_caller,
        _ => false,
    }
}

fn contains_origin(v: &Val) -> bool {
    match v {
        Val::Origin => true,
        Val::Sload { key, .. } => contains_origin(key),
        Val::Eq(a, b) | Val::Bin { a, b, .. } | Val::Cmp { a, b, .. } => {
            contains_origin(a) || contains_origin(b)
        }
        Val::Not(a) | Val::IsZero(a) => contains_origin(a),
        _ => false,
    }
}

fn contains_init_hash(v: &Val) -> bool {
    match v {
        Val::Const { bytes, .. } => *bytes == POOL_INIT_CODE_HASH,
        Val::Eq(a, b) | Val::Bin { a, b, .. } | Val::Cmp { a, b, .. } => {
            contains_init_hash(a) || contains_init_hash(b)
        }
        Val::Not(a) | Val::IsZero(a) => contains_init_hash(a),
        Val::Keccak { has_init_hash, .. } => *has_init_hash,
        _ => false,
    }
}

fn binary_op_const(op: u8, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    match op {
        0x01 => {
            // ADD top a + next b (commutative)
            let mut carry = 0u16;
            for i in (0..32).rev() {
                let s = u16::from(a[i]) + u16::from(b[i]) + carry;
                out[i] = s as u8;
                carry = s >> 8;
            }
        }
        0x03 => {
            // SUB: a - b where a is top
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
                if d < 0 {
                    out[i] = (d + 256) as u8;
                    borrow = 1;
                } else {
                    out[i] = d as u8;
                    borrow = 0;
                }
            }
        }
        0x16 => {
            for i in 0..32 {
                out[i] = a[i] & b[i];
            }
        }
        0x17 => {
            for i in 0..32 {
                out[i] = a[i] | b[i];
            }
        }
        0x18 => {
            for i in 0..32 {
                out[i] = a[i] ^ b[i];
            }
        }
        0x1b => {
            // SHL: top a is shift, next b is value
            let shift = a
                .iter()
                .rev()
                .take(8)
                .fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
            if a[..24].iter().any(|&x| x != 0) || shift >= 256 {
                return Some(out);
            }
            let s = shift as usize;
            for bit in s..256 {
                let src_bit = bit - s;
                let byte = 31 - bit / 8;
                let src_byte = 31 - src_bit / 8;
                let bit_in = 7 - (src_bit % 8);
                if (b[src_byte] >> bit_in) & 1 == 1 {
                    out[byte] |= 1 << (7 - (bit % 8));
                }
            }
        }
        0x1c => {
            // SHR: top a is shift, next b is value
            let shift = a
                .iter()
                .rev()
                .take(8)
                .fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
            if a[..24].iter().any(|&x| x != 0) || shift >= 256 {
                return Some(out);
            }
            let s = shift as usize;
            for bit in 0..(256 - s) {
                let src_bit = bit + s;
                let byte = 31 - bit / 8;
                let src_byte = 31 - src_bit / 8;
                let bit_in = 7 - (src_bit % 8);
                if (b[src_byte] >> bit_in) & 1 == 1 {
                    out[byte] |= 1 << (7 - (bit % 8));
                }
            }
        }
        _ => return None,
    }
    Some(out)
}

fn const_compare_unsigned(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    a.cmp(b)
}

fn const_compare_signed(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    let a_neg = a[0] & 0x80 != 0;
    let b_neg = b[0] & 0x80 != 0;
    match (a_neg, b_neg) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.cmp(b),
    }
}

fn apply_iszero(v: Val) -> Val {
    match v {
        Val::Const { bytes, .. } => Val::from_u64(u64::from(bytes.iter().all(|&b| b == 0))),
        Val::Not(inner) => *inner,
        Val::Eq(..) | Val::Cmp { .. } | Val::IsZero(..) => Val::Not(Box::new(v)),
        Val::Bin { op, a, b } if op == 0x03 || op == 0x18 => Val::Eq(a, b),
        Val::Sload { .. } | Val::Caller | Val::Origin | Val::CalldataLoad(_) => {
            Val::IsZero(Box::new(v))
        }
        other => Val::IsZero(Box::new(other)),
    }
}

#[derive(Debug, Clone, Default)]
struct MemState {
    words: BTreeMap<u64, Val>,
    const_bytes: BTreeMap<u64, u8>,
}

impl MemState {
    fn store_word(&mut self, offset: u64, val: Val) {
        for i in 0..32u64 {
            self.const_bytes.remove(&offset.saturating_add(i));
        }
        if let Val::Const { bytes, .. } = &val {
            for (i, byte) in bytes.iter().enumerate() {
                self.const_bytes
                    .insert(offset.saturating_add(i as u64), *byte);
            }
        }
        self.words.insert(offset, val);
    }

    fn store_byte(&mut self, offset: u64, val: Val) {
        self.const_bytes.remove(&offset);
        if let Val::Const { bytes, .. } = &val {
            self.const_bytes.insert(offset, bytes[31]);
        }
        self.words.remove(&offset);
    }

    fn clear_range(&mut self, offset: u64, len: u64) {
        let end = offset.saturating_add(len);
        self.const_bytes.retain(|&k, _| k < offset || k >= end);
        let stale: Vec<u64> = self
            .words
            .keys()
            .copied()
            .filter(|&k| k >= offset && k < end)
            .collect();
        for k in stale {
            self.words.remove(&k);
        }
    }

    fn read_word(&self, offset: u64) -> Val {
        if let Some(v) = self.words.get(&offset) {
            return v.clone();
        }
        let mut bytes = [0u8; 32];
        for i in 0..32u64 {
            let Some(b) = self.const_bytes.get(&offset.saturating_add(i)) else {
                return Val::Unknown;
            };
            bytes[i as usize] = *b;
        }
        Val::Const { bytes, push_len: 0 }
    }

    fn read_4bytes(&self, offset: u64) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        for i in 0..4u64 {
            out[i as usize] = *self.const_bytes.get(&offset.saturating_add(i))?;
        }
        Some(out)
    }

    fn preimage_flags(&self, offset: u64, size: u64) -> (bool, bool, bool, bool) {
        let mut has_init_hash = false;
        let mut has_ff = false;
        let mut has_factory = false;
        let mut has_caller = false;
        let end = offset.saturating_add(size);
        for (i, b) in &self.const_bytes {
            if *i >= offset && *i < end && *b == 0xff {
                has_ff = true;
            }
        }
        // detect factory address bytes inside const memory
        for word_off in self.words.keys().copied() {
            if word_off + 32 <= offset || word_off >= end {
                continue;
            }
            if let Some(val) = self.words.get(&word_off) {
                if contains_init_hash(val) {
                    has_init_hash = true;
                }
                if contains_caller(val) {
                    has_caller = true;
                }
                if let Val::Const { bytes, .. } = val
                    && bytes.windows(FACTORY.len()).any(|w| w == FACTORY)
                {
                    has_factory = true;
                }
            }
        }
        // also scan const byte stream for factory
        if end >= offset.saturating_add(FACTORY.len() as u64) {
            for start in offset..=end - FACTORY.len() as u64 {
                let mut ok = true;
                for (j, expected) in FACTORY.iter().enumerate() {
                    if self.const_bytes.get(&(start + j as u64)) != Some(expected) {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    has_factory = true;
                    break;
                }
            }
        }
        if size == 0 {
            // empty preimage cannot carry any binding material
        }
        (has_init_hash, has_ff, has_factory, has_caller)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallKind {
    Call,
    StaticCall,
}

#[derive(Debug, Clone)]
struct CallSite {
    pc: usize,
    kind: CallKind,
    selector: Option<[u8; 4]>,
    args: Vec<Val>,
    observe_windows: Option<Vec<u64>>,
}

#[derive(Debug, Clone)]
struct JumpiInfo {
    cond: Val,
    last_cmp_pc: Option<usize>,
}

#[derive(Debug, Clone, Default)]
struct BlockSim {
    sstores: Vec<usize>,
    calls: Vec<CallSite>,
    jumpis: Vec<JumpiInfo>,
    has_effect_opcode: bool,
    pushed_consts: Vec<[u8; 32]>,
}

fn pop(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn read_mem_word_or_unknown(mem: &MemState, offset: Val) -> Val {
    let Some(off) = offset.as_u64() else {
        return Val::Unknown;
    };
    mem.read_word(off)
}

fn parse_observe_windows(mem: &MemState, in_offset: u64, args: &[Val]) -> Option<Vec<u64>> {
    let array_offset = args.first()?.as_u64()?;
    if array_offset > 0x4000 {
        return None;
    }
    let len_pos = in_offset.saturating_add(4).saturating_add(array_offset);
    let len = mem.read_word(len_pos).as_u64()?;
    if len > 16 {
        return None;
    }
    let mut windows = Vec::with_capacity(len as usize);
    for i in 0..len {
        let elem_pos = len_pos.saturating_add(32).saturating_add(i * 32);
        windows.push(mem.read_word(elem_pos).as_u64()?);
    }
    Some(windows)
}

fn inspect_call(pc: usize, kind: CallKind, mem: &MemState, in_offset: Val) -> CallSite {
    let base = in_offset.as_u64();
    let selector = base.and_then(|b| mem.read_4bytes(b));
    let mut args = Vec::new();
    if let Some(b) = base {
        for i in 0..6u64 {
            args.push(mem.read_word(b.saturating_add(4).saturating_add(i * 32)));
        }
    }
    let observe_windows = if selector == Some(SEL_OBSERVE) {
        base.and_then(|b| parse_observe_windows(mem, b, &args))
    } else {
        None
    };
    CallSite {
        pc,
        kind,
        selector,
        args,
        observe_windows,
    }
}

fn simulate_block(insns: &[Instruction], block: &evm_re::cfg::BasicBlock) -> BlockSim {
    let mut sim = BlockSim::default();
    let mut stack: Vec<Val> = Vec::new();
    let mut mem = MemState::default();
    let mut last_cmp_pc: Option<usize> = None;

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Val::Const {
                bytes: [0u8; 32],
                push_len: 1,
            }),
            0x60..=0x7f => {
                if let Some(bytes) = insn.imm_as_word32() {
                    if bytes == POOL_INIT_CODE_HASH || is_extreme_sqrt_limit(&bytes) {
                        sim.pushed_consts.push(bytes);
                    }
                    stack.push(Val::Const {
                        bytes,
                        push_len: insn.immediate.len() as u8,
                    });
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x50 => {
                let _ = pop(&mut stack);
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let val = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x30 => stack.push(Val::Unknown),
            0x32 => stack.push(Val::Origin),
            0x33 => stack.push(Val::Caller),
            0x35 => {
                let off = pop(&mut stack);
                let off_u64 = off.as_u64();
                match off_u64 {
                    Some(4) | Some(36) => stack.push(Val::Delta(off_u64.unwrap_or(0))),
                    Some(0) => stack.push(Val::Unknown),
                    _ => stack.push(Val::CalldataLoad(off_u64)),
                }
            }
            0x52 => {
                let off = pop(&mut stack);
                let val = pop(&mut stack);
                if let Some(o) = off.as_u64() {
                    mem.store_word(o, val);
                }
            }
            0x53 => {
                let off = pop(&mut stack);
                let val = pop(&mut stack);
                if let Some(o) = off.as_u64() {
                    mem.store_byte(o, val);
                }
            }
            0x51 => {
                let off = pop(&mut stack);
                stack.push(read_mem_word_or_unknown(&mem, off));
            }
            0x20 => {
                let off = pop(&mut stack);
                let size = pop(&mut stack);
                let flags = if let (Some(o), Some(s)) = (off.as_u64(), size.as_u64()) {
                    mem.preimage_flags(o, s)
                } else {
                    (false, false, false, false)
                };
                stack.push(Val::Keccak {
                    has_init_hash: flags.0,
                    has_ff: flags.1,
                    has_factory: flags.2,
                    has_caller: flags.3,
                });
            }
            0x54 => {
                let key = pop(&mut stack);
                let key_has_caller = contains_caller(&key);
                stack.push(Val::Sload {
                    key: Box::new(key),
                    key_has_caller,
                });
            }
            0x55 => {
                let _slot = pop(&mut stack);
                let _val = pop(&mut stack);
                sim.sstores.push(insn.pc);
            }
            0x14 => {
                let a = pop(&mut stack);
                let b_val = pop(&mut stack);
                let folded = match (&a, &b_val) {
                    (Val::Const { bytes: ab, .. }, Val::Const { bytes: bb, .. }) => {
                        Some(Val::from_u64(u64::from(ab == bb)))
                    }
                    _ => None,
                };
                stack.push(folded.unwrap_or_else(|| Val::Eq(Box::new(a), Box::new(b_val))));
            }
            0x15 => {
                let a = pop(&mut stack);
                stack.push(apply_iszero(a));
            }
            0x10..=0x13 => {
                last_cmp_pc = Some(insn.pc);
                let a = pop(&mut stack);
                let b_val = pop(&mut stack);
                let op = match b {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    0x12 => CmpOp::Slt,
                    _ => CmpOp::Sgt,
                };
                if let (Val::Const { bytes: ab, .. }, Val::Const { bytes: bb, .. }) = (&a, &b_val) {
                    // EVM comparison semantics: operands are (top, second) and the
                    // operator computes `top OP second`, i.e. `a OP b` here.
                    let ord = match op {
                        CmpOp::Lt | CmpOp::Gt => const_compare_unsigned(ab, bb),
                        CmpOp::Slt | CmpOp::Sgt => const_compare_signed(ab, bb),
                    };
                    let truth = match op {
                        CmpOp::Lt | CmpOp::Slt => ord == std::cmp::Ordering::Less,
                        CmpOp::Gt | CmpOp::Sgt => ord == std::cmp::Ordering::Greater,
                    };
                    stack.push(Val::from_u64(u64::from(truth)));
                } else {
                    stack.push(Val::Cmp {
                        op,
                        a: Box::new(a),
                        b: Box::new(b_val),
                    });
                }
            }
            0x01 | 0x03 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                let a = pop(&mut stack);
                let b_val = pop(&mut stack);
                if let (Val::Const { bytes: ab, .. }, Val::Const { bytes: bb, .. }) = (&a, &b_val)
                    && let Some(bytes) = binary_op_const(b, ab, bb)
                {
                    stack.push(Val::Const { bytes, push_len: 0 });
                } else {
                    stack.push(Val::Bin {
                        op: b,
                        a: Box::new(a),
                        b: Box::new(b_val),
                    });
                }
            }
            0x37 | 0x5e => {
                // CALLDATACOPY / MCOPY: clear conservatively when offset/size known
                let _dest = pop(&mut stack);
                let _src = pop(&mut stack);
                let size = pop(&mut stack);
                if let Some(s) = size.as_u64()
                    && let Some(d) = _dest.as_u64()
                {
                    mem.clear_range(d, s);
                }
            }
            0xf1 => {
                sim.has_effect_opcode = true;
                let _gas = pop(&mut stack);
                let _addr = pop(&mut stack);
                let _value = pop(&mut stack);
                let in_offset = pop(&mut stack);
                let _in_size = pop(&mut stack);
                let ret_offset = pop(&mut stack);
                let ret_size = pop(&mut stack);
                let call = inspect_call(insn.pc, CallKind::Call, &mem, in_offset.clone());
                if let Some(r) = ret_offset.as_u64() {
                    if call.selector == Some(SEL_SWAP) {
                        mem.store_word(r, Val::SwapOutput(0));
                        if ret_size.as_u64().unwrap_or(0) >= 64 {
                            mem.store_word(r.saturating_add(32), Val::SwapOutput(1));
                        }
                    } else {
                        mem.store_word(r, Val::Unknown);
                    }
                }
                sim.calls.push(call);
                stack.push(Val::Unknown);
            }
            0xfa => {
                let _gas = pop(&mut stack);
                let _addr = pop(&mut stack);
                let in_offset = pop(&mut stack);
                let _in_size = pop(&mut stack);
                let ret_offset = pop(&mut stack);
                let _ret_size = pop(&mut stack);
                let call = inspect_call(insn.pc, CallKind::StaticCall, &mem, in_offset.clone());
                if let Some(r) = ret_offset.as_u64() {
                    let ret_val = if call.selector == Some(SEL_GET_POOL) {
                        Val::ExternalCall {
                            selector: call.selector,
                            is_get_pool: true,
                        }
                    } else {
                        Val::Unknown
                    };
                    mem.store_word(r, ret_val);
                }
                sim.calls.push(call);
                stack.push(Val::Unknown);
            }
            0xf4 => {
                sim.has_effect_opcode = true;
                for _ in 0..6 {
                    let _ = pop(&mut stack);
                }
                stack.push(Val::Unknown);
            }
            0xf0 | 0xf5 => {
                sim.has_effect_opcode = true;
                let n = insn.opcode.inputs as usize;
                for _ in 0..n {
                    let _ = pop(&mut stack);
                }
                stack.push(Val::Unknown);
            }
            0xa0..=0xa4 => {
                sim.has_effect_opcode = true;
                let n = insn.opcode.inputs as usize;
                for _ in 0..n {
                    let _ = pop(&mut stack);
                }
            }
            0xff => {
                sim.has_effect_opcode = true;
                let _ = pop(&mut stack);
            }
            0x57 => {
                let dest = pop(&mut stack);
                let cond = pop(&mut stack);
                let _ = dest;
                sim.jumpis.push(JumpiInfo { cond, last_cmp_pc });
            }
            0x56 => {
                let _ = pop(&mut stack);
            }
            0x00 | 0xf3 | 0xfd | 0xfe => {}
            _ => {
                // Generic stack effect for arithmetic/environment opcodes we do not model.
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                for _ in 0..inputs {
                    let _ = pop(&mut stack);
                }
                for _ in 0..outputs {
                    stack.push(Val::Unknown);
                }
            }
        }
    }
    sim
}

// ---------------------------------------------------------------------------------------------
// Guards, dominance, and reachability
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AuthGuard {
    block_pc: usize,
    authorized_target: usize,
    unauthorized_target: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaCheckKind {
    /// A complete signed check that rejects non-positive (<= 0 or < 1) int256 values.
    SignedPositive,
    /// `ISZERO(SHR(255, delta))`: top bit clear, i.e. a non-negative int256.
    SignBitNonNegative,
    /// Unsigned nonzero check such as `GT(delta, 0)`. Insufficient on its own
    /// because `int256(-1)` is `U256::MAX`.
    UnsignedNonZero,
}

#[derive(Debug, Clone)]
struct PositivityGuard {
    block_pc: usize,
    delta_offset: u64,
    kind: DeltaCheckKind,
    authorized_target: usize,
    unauthorized_target: usize,
}

#[derive(Debug, Clone)]
struct SlippageGuard {
    block_pc: usize,
    cmp_pc: usize,
    rejects_low_output: bool,
}

fn block_is_revert(cfg: &ControlFlowGraph, pc: usize) -> bool {
    cfg.blocks
        .get(&pc)
        .map(|b| b.ends_with_revert)
        .unwrap_or(false)
}

fn negate_val(v: Val) -> Val {
    match v {
        Val::Not(inner) => *inner,
        other => Val::Not(Box::new(other)),
    }
}

fn is_pool_identity(v: &Val) -> Option<&'static str> {
    match v {
        Val::Const { bytes, push_len } if (15..=20).contains(push_len) => {
            if bytes[..12].iter().all(|&b| b == 0) && bytes[12..].iter().any(|&b| b != 0) {
                Some("PUSH15..PUSH20 constant pool")
            } else {
                None
            }
        }
        Val::Sload { .. } => Some("SLOAD expectedPool"),
        Val::Keccak {
            has_init_hash,
            has_ff,
            has_factory,
            ..
        } if *has_init_hash || (*has_ff && *has_factory) => Some("CREATE2 pool derivation"),
        Val::ExternalCall { is_get_pool, .. } if *is_get_pool => Some("factory getPool STATICCALL"),
        _ => None,
    }
}

fn is_allowed_mapping_sload(v: &Val) -> bool {
    matches!(
        v,
        Val::Sload {
            key_has_caller: true,
            ..
        }
    )
}

fn recognize_pool_auth(pred: &Val) -> Option<&'static str> {
    if contains_origin(pred) {
        return None;
    }
    match pred {
        Val::Eq(a, b) => {
            if matches!(a.as_ref(), Val::Caller)
                && let Some(kind) = is_pool_identity(b)
            {
                return Some(kind);
            }
            if matches!(b.as_ref(), Val::Caller)
                && let Some(kind) = is_pool_identity(a)
            {
                return Some(kind);
            }
            None
        }
        Val::Not(inner) => match inner.as_ref() {
            Val::IsZero(x) if is_allowed_mapping_sload(x) => Some("allowedPools[CALLER] mapping"),
            _ => None,
        },
        _ => None,
    }
}

fn delta_checks_from_val(pred: &Val) -> Vec<(u64, DeltaCheckKind)> {
    match pred {
        Val::Not(inner) => match inner.as_ref() {
            // `NOT(ISZERO(x))` is the boolean `x != 0` predicate.
            Val::IsZero(inner2) => delta_checks_from_val(inner2),
            // `!(delta < 1)` signed is `delta >= 1`, which implies `delta > 0`.
            Val::Cmp {
                op: CmpOp::Slt,
                a,
                b,
            } => match (a.as_ref(), b.as_u64()) {
                (Val::Delta(off), Some(1)) => vec![(*off, DeltaCheckKind::SignedPositive)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        },
        Val::Cmp {
            op: CmpOp::Sgt,
            a,
            b,
        } => match (a.as_ref(), b.as_ref()) {
            // Only signed SGT(delta, 0) is a complete check here. Unsigned GT is
            // NOT accepted.
            (Val::Delta(off), other) if other.is_zero() => {
                vec![(*off, DeltaCheckKind::SignedPositive)]
            }
            _ => Vec::new(),
        },
        Val::Cmp {
            op: CmpOp::Slt,
            a,
            b,
        } => match (a.as_ref(), b.as_ref()) {
            (other, Val::Delta(off)) if other.is_zero() => {
                vec![(*off, DeltaCheckKind::SignedPositive)]
            }
            _ => Vec::new(),
        },
        // Conjunction: combine partial checks, e.g. sign-bit clear AND unsigned > 0.
        Val::Bin { op: 0x16, a, b } => {
            let mut checks = delta_checks_from_val(a);
            checks.extend(delta_checks_from_val(b));
            checks
        }
        _ => Vec::new(),
    }
}

fn sign_bit_nonnegative(v: &Val) -> Option<u64> {
    let Val::IsZero(inner) = v else {
        return None;
    };
    let Val::Bin { op: 0x1c, a, b } = inner.as_ref() else {
        return None;
    };
    if a.as_u64() == Some(255)
        && let Val::Delta(off) = b.as_ref()
    {
        return Some(*off);
    }
    None
}

fn unsigned_nonzero_delta(v: &Val) -> Option<u64> {
    match v {
        Val::Cmp {
            op: CmpOp::Gt,
            a,
            b,
        } => match (a.as_ref(), b.as_ref()) {
            (Val::Delta(off), other) if other.is_zero() => Some(*off),
            _ => None,
        },
        Val::Cmp {
            op: CmpOp::Lt,
            a,
            b,
        } => match (a.as_ref(), b.as_ref()) {
            (other, Val::Delta(off)) if other.is_zero() => Some(*off),
            _ => None,
        },
        _ => None,
    }
}

fn recognize_delta_checks(pred: &Val) -> Vec<(u64, DeltaCheckKind)> {
    let mut out = Vec::new();
    // Unwrap `NOT(ISZERO(x))` so the inner conjunction/value is examined.
    let normalized = match pred {
        Val::Not(inner) if matches!(inner.as_ref(), Val::IsZero(_)) => {
            if let Val::IsZero(inner2) = inner.as_ref() {
                inner2.as_ref()
            } else {
                pred
            }
        }
        other => other,
    };
    out.extend(delta_checks_from_val(normalized));
    if let Val::Bin { op: 0x16, a, b } = normalized {
        if let Some(off) = sign_bit_nonnegative(a) {
            out.push((off, DeltaCheckKind::SignBitNonNegative));
        }
        if let Some(off) = sign_bit_nonnegative(b) {
            out.push((off, DeltaCheckKind::SignBitNonNegative));
        }
        if let Some(off) = unsigned_nonzero_delta(a) {
            out.push((off, DeltaCheckKind::UnsignedNonZero));
        }
        if let Some(off) = unsigned_nonzero_delta(b) {
            out.push((off, DeltaCheckKind::UnsignedNonZero));
        }
    }
    // Also recognize the partials directly when they appear as standalone guards.
    if let Some(off) = sign_bit_nonnegative(normalized) {
        out.push((off, DeltaCheckKind::SignBitNonNegative));
    }
    if let Some(off) = unsigned_nonzero_delta(normalized) {
        out.push((off, DeltaCheckKind::UnsignedNonZero));
    }
    out.sort_by_key(|(off, kind)| (*off, *kind as u8));
    out.dedup();
    out
}

fn cmp_rejects_low_output(cond: &Val) -> bool {
    let (base, negated) = match cond {
        Val::Not(inner) => (inner.as_ref(), true),
        other => (other, false),
    };
    let Val::Cmp { op, a, b } = base else {
        return false;
    };
    let a_out = matches!(a.as_ref(), Val::SwapOutput(_));
    let b_out = matches!(b.as_ref(), Val::SwapOutput(_));
    if a_out == b_out {
        // Fall back to treating an unknown non-constant operand as the swap output
        // when provenance was lost (e.g. output passed through arithmetic).
        let a_const = a.as_const().is_some();
        let b_const = b.as_const().is_some();
        if a_const == b_const {
            return false;
        }
        let a_is_out = !a_const;
        let low_when_cmp_true = match op {
            CmpOp::Lt | CmpOp::Slt => a_is_out,
            CmpOp::Gt | CmpOp::Sgt => !a_is_out,
        };
        return if negated {
            !low_when_cmp_true
        } else {
            low_when_cmp_true
        };
    }
    // For a OP b: Lt/Slt true means a < b; Gt/Sgt true means a > b.
    let low_when_cmp_true = match op {
        CmpOp::Lt | CmpOp::Slt => a_out,
        CmpOp::Gt | CmpOp::Sgt => b_out,
    };
    if negated {
        !low_when_cmp_true
    } else {
        low_when_cmp_true
    }
}

fn classify_guards(
    cfg: &ControlFlowGraph,
    block_pc: usize,
    sim: &BlockSim,
    auth_guards: &mut Vec<AuthGuard>,
    pos_guards: &mut Vec<PositivityGuard>,
    slippage_guards: &mut Vec<SlippageGuard>,
) {
    let Some(block) = cfg.blocks.get(&block_pc) else {
        return;
    };
    let true_target = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    let false_target = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);

    for jumpi in &sim.jumpis {
        let Some(dest) = true_target else {
            continue;
        };
        let false_dest = false_target.unwrap_or(dest);
        let true_revert = block_is_revert(cfg, dest);
        let false_revert = block_is_revert(cfg, false_dest);

        let true_pred = jumpi.cond.clone();
        let false_pred = negate_val(jumpi.cond.clone());

        if !true_revert {
            if recognize_pool_auth(&true_pred).is_some() {
                auth_guards.push(AuthGuard {
                    block_pc,
                    authorized_target: dest,
                    unauthorized_target: false_dest,
                });
            }
            for (off, kind) in recognize_delta_checks(&true_pred) {
                pos_guards.push(PositivityGuard {
                    block_pc,
                    delta_offset: off,
                    kind,
                    authorized_target: dest,
                    unauthorized_target: false_dest,
                });
            }
        }
        if !false_revert {
            if recognize_pool_auth(&false_pred).is_some() {
                auth_guards.push(AuthGuard {
                    block_pc,
                    authorized_target: false_dest,
                    unauthorized_target: dest,
                });
            }
            for (off, kind) in recognize_delta_checks(&false_pred) {
                pos_guards.push(PositivityGuard {
                    block_pc,
                    delta_offset: off,
                    kind,
                    authorized_target: false_dest,
                    unauthorized_target: dest,
                });
            }
        }
        if let Some(cmp_pc) = jumpi.last_cmp_pc
            && (true_revert || false_revert)
        {
            let revert_cond = if true_revert != false_revert {
                if true_revert {
                    Some(&true_pred)
                } else {
                    Some(&false_pred)
                }
            } else {
                None
            };
            let rejects_low_output = revert_cond.map(cmp_rejects_low_output).unwrap_or(false);
            slippage_guards.push(SlippageGuard {
                block_pc,
                cmp_pc,
                rejects_low_output,
            });
        }
    }
}

fn compute_dominators(
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    reachable: &BTreeSet<usize>,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        preds.entry(b).or_default();
    }
    for &b in reachable {
        if let Some(block) = cfg.blocks.get(&b) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().insert(b);
                }
            }
        }
    }
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &b in reachable {
        if b == entry_pc {
            let mut set = BTreeSet::new();
            set.insert(b);
            dom.insert(b, set);
        } else {
            dom.insert(b, reachable.clone());
        }
    }
    let mut changed = true;
    let mut iterations = 0usize;
    while changed && iterations < reachable.len().max(1) + 4 {
        changed = false;
        iterations += 1;
        for &b in reachable {
            if b == entry_pc {
                continue;
            }
            let pred_list = preds.get(&b).cloned().unwrap_or_default();
            let mut new_set: Option<BTreeSet<usize>> = None;
            for p in pred_list {
                if let Some(pd) = dom.get(&p) {
                    new_set = Some(match new_set {
                        None => pd.clone(),
                        Some(acc) => acc.intersection(pd).copied().collect(),
                    });
                }
            }
            let mut result = new_set.unwrap_or_default();
            result.insert(b);
            if dom.get(&b) != Some(&result) {
                dom.insert(b, result);
                changed = true;
            }
        }
    }
    dom
}

fn reachable_blocks_from(
    cfg: &ControlFlowGraph,
    start_pc: usize,
    max_blocks: usize,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    if !cfg.blocks.contains_key(&start_pc) {
        return visited;
    }
    let mut queue = VecDeque::new();
    visited.insert(start_pc);
    queue.push_back(start_pc);
    while let Some(pc) = queue.pop_front() {
        if visited.len() >= max_blocks {
            break;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    visited
}

fn guard_dominates_sink(
    cfg: &ControlFlowGraph,
    dom: &BTreeMap<usize, BTreeSet<usize>>,
    reach_cache: &mut BTreeMap<usize, BTreeSet<usize>>,
    guard_block: usize,
    authorized_target: usize,
    unauthorized_target: usize,
    sink_block: usize,
) -> bool {
    let dominates = guard_block == sink_block
        || dom
            .get(&sink_block)
            .map(|d| d.contains(&guard_block))
            .unwrap_or(false);
    if !dominates {
        return false;
    }
    let auth_reach = reach_cache
        .entry(authorized_target)
        .or_insert_with(|| reachable_blocks_from(cfg, authorized_target, 512));
    if !auth_reach.contains(&sink_block) {
        return false;
    }
    let unauth_reach = reach_cache
        .entry(unauthorized_target)
        .or_insert_with(|| reachable_blocks_from(cfg, unauthorized_target, 512));
    !unauth_reach.contains(&sink_block)
}

// ---------------------------------------------------------------------------------------------
// Function region analysis
// ---------------------------------------------------------------------------------------------

const MAX_FUNCTION_BLOCKS: usize = 512;
const MAX_TOTAL_BLOCKS_SCANNED: usize = 2048;

struct FunctionRegion<'a> {
    selector: [u8; 4],
    entry_pc: usize,
    cfg: &'a ControlFlowGraph,
    reachable: BTreeSet<usize>,
    sims: BTreeMap<usize, BlockSim>,
    dom: BTreeMap<usize, BTreeSet<usize>>,
    auth_guards: Vec<AuthGuard>,
    pos_guards: Vec<PositivityGuard>,
    slippage_guards: Vec<SlippageGuard>,
}

fn build_function_region<'a>(
    selector: [u8; 4],
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &'a ControlFlowGraph,
) -> FunctionRegion<'a> {
    let reachable = cfg.reachable_from(entry_pc, MAX_FUNCTION_BLOCKS);
    let mut sims = BTreeMap::new();
    let mut auth_guards = Vec::new();
    let mut pos_guards = Vec::new();
    let mut slippage_guards = Vec::new();
    for &block_pc in &reachable {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            let sim = simulate_block(insns, block);
            classify_guards(
                cfg,
                block_pc,
                &sim,
                &mut auth_guards,
                &mut pos_guards,
                &mut slippage_guards,
            );
            sims.insert(block_pc, sim);
        }
    }
    let dom = compute_dominators(cfg, entry_pc, &reachable);
    FunctionRegion {
        selector,
        entry_pc,
        cfg,
        reachable,
        sims,
        dom,
        auth_guards,
        pos_guards,
        slippage_guards,
    }
}

fn discover_functions(
    analysis: &evm_re::ContractAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<[u8; 4], usize> {
    let mut out = BTreeMap::new();
    for func in &analysis.dispatch.functions {
        let hex_sel = func.selector.strip_prefix("0x").unwrap_or(&func.selector);
        if let Ok(bytes) = hex::decode(hex_sel)
            && bytes.len() == 4
        {
            out.entry([bytes[0], bytes[1], bytes[2], bytes[3]])
                .or_insert(func.entry_pc);
        }
    }
    if !out.is_empty() {
        return out;
    }
    // Fallback for minimal hand-written dispatchers: scan only blocks reachable from PC 0.
    let reachable = cfg.reachable_from(0, MAX_TOTAL_BLOCKS_SCANNED);
    for block_pc in reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        for (i, insn) in slice.iter().enumerate() {
            if insn.opcode.byte != 0x63 {
                continue;
            }
            let Some(sel) = insn.imm_as_selector4() else {
                continue;
            };
            let mut saw_eq = false;
            for next in slice.iter().skip(i + 1).take(12) {
                if next.opcode.byte == 0x14 {
                    saw_eq = true;
                }
                if next.opcode.byte == 0x57 && saw_eq {
                    if let Some(prev) = slice.get(i..).and_then(|s| {
                        s.windows(2)
                            .find(|w| w[1].pc == next.pc && w[0].opcode.is_push())
                            .map(|w| &w[0])
                    }) && let Some(target) = prev.imm_as_u64()
                        && let Ok(pc) = usize::try_from(target)
                        && cfg.valid_jumpdests.contains(&pc)
                    {
                        out.entry(sel).or_insert(pc);
                    }
                    break;
                }
            }
        }
    }
    out
}

fn detect_unprotected_callback(region: &FunctionRegion<'_>, findings: &mut Vec<Finding>) {
    if region.selector != SEL_SWAP_CALLBACK
        && region.selector != SEL_MINT_CALLBACK
        && region.selector != SEL_FLASH_CALLBACK
    {
        return;
    }
    let mut reach_cache: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let selector_hex = format!("0x{}", hex::encode(region.selector));

    for (&block_pc, sim) in &region.sims {
        for &sink_pc in &sim.sstores {
            let protected = region.auth_guards.iter().any(|g| {
                guard_dominates_sink(
                    region.cfg,
                    &region.dom,
                    &mut reach_cache,
                    g.block_pc,
                    g.authorized_target,
                    g.unauthorized_target,
                    block_pc,
                )
            });
            if !protected {
                findings.push(Finding {
                    detector: Detector::UnprotectedUniswapV3Callback,
                    detector_name: Detector::UnprotectedUniswapV3Callback.as_str().to_string(),
                    severity: Detector::UnprotectedUniswapV3Callback.severity(),
                    function_selector: selector_hex.clone(),
                    pc: sink_pc,
                    evidence: "SSTORE sink in v3 callback has no dominating CALLER pool-auth guard"
                        .to_string(),
                });
            }
        }
        for call in &sim.calls {
            let is_token_transfer = call.kind == CallKind::Call
                && matches!(call.selector, Some(s) if s == SEL_TRANSFER || s == SEL_TRANSFER_FROM);
            if !is_token_transfer {
                continue;
            }
            let protected = region.auth_guards.iter().any(|g| {
                guard_dominates_sink(
                    region.cfg,
                    &region.dom,
                    &mut reach_cache,
                    g.block_pc,
                    g.authorized_target,
                    g.unauthorized_target,
                    block_pc,
                )
            });
            if !protected {
                let what = if call.selector == Some(SEL_TRANSFER_FROM) {
                    "transferFrom"
                } else {
                    "transfer"
                };
                findings.push(Finding {
                    detector: Detector::UnprotectedUniswapV3Callback,
                    detector_name: Detector::UnprotectedUniswapV3Callback.as_str().to_string(),
                    severity: Detector::UnprotectedUniswapV3Callback.severity(),
                    function_selector: selector_hex.clone(),
                    pc: call.pc,
                    evidence: format!(
                        "ERC-20 {what} CALL sink in v3 callback has no dominating CALLER pool-auth guard"
                    ),
                });
            }
        }
    }
}

fn detect_spot_or_zero_window(region: &FunctionRegion<'_>, findings: &mut Vec<Finding>) {
    let mut has_effect = false;
    let mut slot0_calls = Vec::new();
    let mut short_observe_pcs = Vec::new();
    let mut has_proper_twap = false;
    let mut has_chainlink = false;
    let mut first_short_window: Option<u64> = None;

    for sim in region.sims.values() {
        if !sim.sstores.is_empty() || sim.has_effect_opcode {
            has_effect = true;
        }
        for call in &sim.calls {
            if call.kind == CallKind::Call {
                has_effect = true;
            }
            if call.selector == Some(SEL_SLOT0) {
                slot0_calls.push(call.pc);
            }
            if call.selector == Some(SEL_OBSERVE) {
                let is_proper = call
                    .observe_windows
                    .as_ref()
                    .map(|w| {
                        if w.len() < 2 {
                            return false;
                        }
                        let max = w.iter().copied().max().unwrap_or(0);
                        let min = w.iter().copied().min().unwrap_or(0);
                        max.saturating_sub(min) >= 600
                    })
                    .unwrap_or(false);
                let is_short = !is_proper;
                if is_proper {
                    has_proper_twap = true;
                }
                if is_short {
                    short_observe_pcs.push(call.pc);
                    if first_short_window.is_none() {
                        first_short_window = call
                            .observe_windows
                            .as_ref()
                            .and_then(|w| w.iter().copied().max());
                    }
                }
            }
            if call.selector == Some(SEL_LATEST_ROUND_DATA) {
                has_chainlink = true;
            }
        }
    }

    if !has_effect || has_proper_twap || has_chainlink {
        return;
    }
    if !slot0_calls.is_empty() || !short_observe_pcs.is_empty() {
        let selector_hex = format!("0x{}", hex::encode(region.selector));
        let pc = slot0_calls
            .first()
            .copied()
            .or_else(|| short_observe_pcs.first().copied())
            .unwrap_or(region.entry_pc);
        let evidence = if !slot0_calls.is_empty() {
            "state-mutating/value-transfer function prices via slot0() without >=600s TWAP observe or Chainlink latestRoundData"
                .to_string()
        } else {
            format!(
                "state-mutating/value-transfer function calls observe(uint32[]) with short/zero window (max={}s) without >=600s TWAP or Chainlink latestRoundData",
                first_short_window.unwrap_or(0)
            )
        };
        findings.push(Finding {
            detector: Detector::ManipulableSpotSlot0OrZeroWindowTwap,
            detector_name: "ManipulableSpotSlot0OrZeroWindowTwap".to_string(),
            severity: Severity::High,
            function_selector: selector_hex,
            pc,
            evidence,
        });
    }
}

fn has_post_swap_slippage_check(
    region: &FunctionRegion<'_>,
    swap_block: usize,
    swap_pc: usize,
) -> bool {
    // Explore forward from the swap block tracking whether every path to a
    // normal (non-reverting) exit has passed a correctly-polarized slippage
    // guard. A guard sitting on only one branch does not protect the other.
    let mut visited: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, bool)> = VecDeque::new();
    queue.push_back((swap_block, false));
    while let Some((block_pc, seen_guard)) = queue.pop_front() {
        if !visited.insert((block_pc, seen_guard)) {
            continue;
        }
        if visited.len() > MAX_FUNCTION_BLOCKS * 2 {
            return false;
        }
        let guard_here = region.slippage_guards.iter().any(|g| {
            g.block_pc == block_pc
                && g.rejects_low_output
                && !(block_pc == swap_block && g.cmp_pc <= swap_pc)
        });
        let seen_guard = seen_guard || guard_here;
        let Some(block) = region.cfg.blocks.get(&block_pc) else {
            continue;
        };
        let next_blocks: Vec<usize> = block
            .edges
            .iter()
            .map(|e| e.target_pc)
            .filter(|t| region.reachable.contains(t))
            .collect();
        if next_blocks.is_empty() {
            // Reverting paths undo the swap and are safe; a normal exit without
            // a guard is not.
            if !block.ends_with_revert && !seen_guard {
                return false;
            }
            continue;
        }
        for target in next_blocks {
            queue.push_back((target, seen_guard));
        }
    }
    true
}

fn call_has_extreme_limit(region: &FunctionRegion<'_>, block_pc: usize, call: &CallSite) -> bool {
    if let Some(arg) = call.args.get(3) {
        // If the fourth ABI word is resolved to a concrete value, trust it.
        // Dynamic/calldata limits are caller-supplied and must not be treated as
        // hardcoded extreme limits even if unrelated constants appear in the block.
        return arg
            .as_const()
            .map(|word| is_extreme_sqrt_limit(&word))
            .unwrap_or(false);
    }
    // Fallback only when memory construction was not statically resolved at all.
    region
        .sims
        .get(&block_pc)
        .map(|sim| sim.pushed_consts.iter().any(is_extreme_sqrt_limit))
        .unwrap_or(false)
}

fn detect_unbounded_swap(region: &FunctionRegion<'_>, findings: &mut Vec<Finding>) {
    for (&block_pc, sim) in &region.sims {
        for call in &sim.calls {
            if call.selector != Some(SEL_SWAP) || call.kind != CallKind::Call {
                continue;
            }
            if !call_has_extreme_limit(region, block_pc, call) {
                continue;
            }
            if has_post_swap_slippage_check(region, block_pc, call.pc) {
                continue;
            }
            findings.push(Finding {
                detector: Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap,
                detector_name: Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap.as_str().to_string(),
                severity: Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap.severity(),
                function_selector: format!("0x{}", hex::encode(region.selector)),
                pc: call.pc,
                evidence:
                    "swap() passes hardcoded MIN_SQRT_RATIO+1/MAX_SQRT_RATIO-1 price limit without a post-swap amountOutMin slippage guard"
                        .to_string(),
            });
        }
    }
}

fn detect_unchecked_delta(region: &FunctionRegion<'_>, findings: &mut Vec<Finding>) {
    if region.selector != SEL_SWAP_CALLBACK {
        return;
    }
    let mut reach_cache: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (&block_pc, sim) in &region.sims {
        for call in &sim.calls {
            if call.kind != CallKind::Call {
                continue;
            }
            if call.selector != Some(SEL_TRANSFER) && call.selector != Some(SEL_TRANSFER_FROM) {
                continue;
            }
            let amount_index = if call.selector == Some(SEL_TRANSFER) {
                1
            } else {
                2
            };
            let Some(amount_val) = call.args.get(amount_index) else {
                continue;
            };
            let delta_off = match amount_val {
                Val::Delta(off) => Some(*off),
                _ => None,
            };
            let Some(delta_off) = delta_off else {
                continue;
            };
            let mut dominates = |kind: DeltaCheckKind| {
                region.pos_guards.iter().any(|g| {
                    g.delta_offset == delta_off
                        && g.kind == kind
                        && guard_dominates_sink(
                            region.cfg,
                            &region.dom,
                            &mut reach_cache,
                            g.block_pc,
                            g.authorized_target,
                            g.unauthorized_target,
                            block_pc,
                        )
                })
            };
            let guarded = dominates(DeltaCheckKind::SignedPositive)
                || (dominates(DeltaCheckKind::SignBitNonNegative)
                    && dominates(DeltaCheckKind::UnsignedNonZero));
            if !guarded {
                findings.push(Finding {
                    detector: Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck,
                    detector_name: Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck.as_str().to_string(),
                    severity: Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck.severity(),
                    function_selector: format!("0x{}", hex::encode(region.selector)),
                    pc: call.pc,
                    evidence: format!(
                        "int256 callback delta calldata[{}] flows into ERC-20 transfer without dominating SGT(delta,0)/SLT(0,delta) check",
                        delta_off
                    ),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------------------------

fn analyze_concentrated_liquidity(raw: &[u8]) -> SecurityReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw);
    let functions = discover_functions(&analysis, &insns, &cfg);
    let mut findings = Vec::new();

    for (&selector, &entry_pc) in &functions {
        let region = build_function_region(selector, entry_pc, &insns, &cfg);
        detect_unprotected_callback(&region, &mut findings);
        detect_spot_or_zero_window(&region, &mut findings);
        detect_unbounded_swap(&region, &mut findings);
        detect_unchecked_delta(&region, &mut findings);
    }

    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.detector.cmp(&b.detector))
            .then_with(|| a.function_selector.cmp(&b.function_selector))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    findings.dedup();

    SecurityReport {
        schema: "evm-atlas.concentrated-liquidity-research.v1".to_string(),
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        metadata_stripped: analysis.metadata.is_some(),
        function_count: functions.len(),
        findings,
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal test assembler & shared bytecode builders
// ---------------------------------------------------------------------------------------------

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

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn push_slice(&mut self, data: &[u8]) {
        assert!(!data.is_empty() && data.len() <= 32);
        self.bytes.push(0x5f + data.len() as u8);
        self.bytes.extend_from_slice(data);
    }

    fn push_u64(&mut self, value: u64) {
        let be = value.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_slice(&be[first..]);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push32(&mut self, word: [u8; 32]) {
        self.push_slice(&word);
    }

    fn push20(&mut self, word: [u8; 20]) {
        self.push_slice(&word);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.push_slice(&sel);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61); // PUSH2
        let pos = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn label(&mut self, name: &str) {
        self.op(0x5b); // JUMPDEST
        self.labels.insert(name.to_string(), self.bytes.len() - 1);
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn mstore_u64(&mut self, offset: u64, value: u64) {
        self.push_u64(value);
        self.push_u64(offset);
        self.op(0x52);
    }

    fn mstore_word(&mut self, offset: u64, word: [u8; 32]) {
        self.push32(word);
        self.push_u64(offset);
        self.op(0x52);
    }

    fn store_selector(&mut self, offset: u64, sel: [u8; 4]) {
        self.mstore_word(offset, selector_word(sel));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in &self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("missing label {name}"));
            assert!(target <= u16::MAX as usize, "label pc exceeds PUSH2 range");
            let be = (target as u16).to_be_bytes();
            self.bytes[*pos] = be[0];
            self.bytes[*pos + 1] = be[1];
        }
        self.bytes
    }
}

fn selector_word(sel: [u8; 4]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&sel);
    word
}

type TestBody = Box<dyn FnOnce(&mut Asm)>;
type TestFnSpec = ([u8; 4], &'static str, TestBody);

fn dispatch_contract(functions: Vec<TestFnSpec>) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(4);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // LT: calldatasize < 4
    a.jumpi("fallback");
    a.push0();
    a.op(0x35); // CALLDATALOAD(0)
    a.push_u64(0xe0);
    a.op(0x1c); // SHR(224)
    for (idx, (sel, _, _)) in functions.iter().enumerate() {
        a.op(0x80); // DUP1
        a.push4(*sel);
        a.op(0x14); // EQ
        a.jumpi(&format!("fn_{idx}"));
    }
    a.jump("fallback");
    a.label("fallback");
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    for (idx, (_, _, body)) in functions.into_iter().enumerate() {
        a.label(&format!("fn_{idx}"));
        body(&mut a);
    }
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    a.finish()
}

fn emit_call(a: &mut Asm, in_offset: u64, in_size: u64, ret_offset: u64, ret_size: u64) {
    a.push_u64(ret_size);
    a.push_u64(ret_offset);
    a.push_u64(in_size);
    a.push_u64(in_offset);
    a.push0(); // value
    a.push20([0x11; 20]); // token / target address
    a.op(0x5a); // GAS
    a.op(0xf1); // CALL
    a.op(0x50); // POP success
}

fn emit_staticcall(a: &mut Asm, in_offset: u64, in_size: u64, ret_offset: u64, ret_size: u64) {
    a.push_u64(ret_size);
    a.push_u64(ret_offset);
    a.push_u64(in_size);
    a.push_u64(in_offset);
    a.push20([0x22; 20]); // pool / factory address
    a.op(0x5a); // GAS
    a.op(0xfa); // STATICCALL
    a.op(0x50); // POP success
}

fn emit_require_caller_eq_const(a: &mut Asm, pool: [u8; 20]) {
    a.op(0x33); // CALLER
    a.push20(pool);
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO
    a.jumpi("revert");
}

fn emit_require_origin_eq_const(a: &mut Asm, pool: [u8; 20]) {
    a.op(0x32); // ORIGIN
    a.push20(pool);
    a.op(0x14);
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_caller_ne_const(a: &mut Asm, pool: [u8; 20]) {
    // require(msg.sender != pool): EQ, ISZERO (ne), ISZERO (require), JUMPI revert
    a.op(0x33);
    a.push20(pool);
    a.op(0x14);
    a.op(0x15);
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_sload_eq_caller(a: &mut Asm) {
    a.push_u64(0);
    a.op(0x54); // SLOAD(0) = expectedPool
    a.op(0x33); // CALLER
    a.op(0x14); // EQ
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_create2_pool(a: &mut Asm) {
    // Memory preimage [0x00..0x60) = init hash || 0xff || factory
    a.push32(POOL_INIT_CODE_HASH);
    a.push0();
    a.op(0x52);
    a.push_u64(0xff);
    a.push_u64(0x20);
    a.op(0x52);
    a.push20(FACTORY);
    a.push_u64(0x40);
    a.op(0x52);
    a.push_u64(0x60);
    a.push0();
    a.op(0x20); // KECCAK256(0, 0x60)
    a.op(0x33); // CALLER
    a.op(0x14); // derived == CALLER
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_allowed_mapping(a: &mut Asm) {
    // mapping[msg.sender] at slot 0: mstore(0, caller); mstore(0x20, 0); keccak(0,0x40); sload
    a.op(0x33);
    a.push0();
    a.op(0x52);
    a.push0();
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push0();
    a.op(0x20); // KECCAK256
    a.op(0x54); // SLOAD(keccak(caller, slot))
    a.op(0x15); // ISZERO -> jump revert if zero
    a.jumpi("revert");
}

fn emit_require_get_pool_caller(a: &mut Asm) {
    a.store_selector(0, SEL_GET_POOL);
    emit_staticcall(a, 0, 0x64, 0x100, 0x20);
    a.push_u64(0x100);
    a.op(0x51); // MLOAD(0x100) = pool returned by factory.getPool
    a.op(0x33); // CALLER
    a.op(0x14);
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_positive_sgt(a: &mut Asm, delta_offset: u64) {
    // SGT(delta, 0): push 0, push delta, SGT
    a.push0();
    a.push_u64(delta_offset);
    a.op(0x35); // CALLDATALOAD(delta)
    a.op(0x13); // SGT(delta, 0)
    a.op(0x15); // require
    a.jumpi("revert");
}

fn emit_require_positive_slt(a: &mut Asm, delta_offset: u64) {
    // SLT(0, delta): push delta, push 0, SLT
    a.push_u64(delta_offset);
    a.op(0x35);
    a.push0();
    a.op(0x12); // SLT(0, delta)
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_positive_gt_unsigned(a: &mut Asm, delta_offset: u64) {
    // UNSIGNED GT(delta, 0): int256(-1) == U256::MAX passes this!
    a.push0();
    a.push_u64(delta_offset);
    a.op(0x35);
    a.op(0x11); // GT(delta, 0) unsigned
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_negative_slt(a: &mut Asm, delta_offset: u64) {
    // require(delta < 0) signed: SLT(delta, 0), inverted polarity.
    a.push0();
    a.push_u64(delta_offset);
    a.op(0x35);
    a.op(0x12); // SLT(delta, 0)
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_slt_one_negated(a: &mut Asm, delta_offset: u64) {
    // require(!(delta < 1)): SLT(delta, 1), ISZERO, require ISZERO, JUMPI revert.
    a.push_u64(1);
    a.push_u64(delta_offset);
    a.op(0x35);
    a.op(0x12); // SLT(delta, 1)
    a.op(0x15); // ISZERO -> delta >= 1
    a.op(0x15); // require
    a.jumpi("revert");
}

fn emit_require_sign_bit_only(a: &mut Asm, delta_offset: u64) {
    // Sign bit clear alone still allows delta == 0 and must not clear the finding.
    a.push_u64(delta_offset);
    a.op(0x35);
    a.push_u64(255);
    a.op(0x1c); // SHR(255, delta)
    a.op(0x15); // ISZERO -> non-negative
    a.op(0x15); // require
    a.jumpi("revert");
}

fn emit_require_sign_bit_and_gt(a: &mut Asm, delta_offset: u64) {
    // require(iszero(shr(255, delta)) && gt(delta, 0))
    a.push_u64(delta_offset);
    a.op(0x35);
    a.push_u64(255);
    a.op(0x1c); // SHR(255, delta)
    a.op(0x15); // ISZERO: sign bit clear
    a.push0();
    a.push_u64(delta_offset);
    a.op(0x35);
    a.op(0x11); // GT(delta, 0) unsigned
    a.op(0x16); // AND
    a.op(0x15); // require
    a.jumpi("revert");
}

fn emit_require_allowed_mapping_vyper(a: &mut Asm) {
    // Vyper key order: keccak256(slot . caller) at slot 0.
    a.push0();
    a.push0();
    a.op(0x52); // mstore(0, 0) slot
    a.op(0x33); // CALLER
    a.push_u64(0x20);
    a.op(0x52); // mstore(0x20, caller)
    a.push_u64(0x40);
    a.push0();
    a.op(0x20); // KECCAK256(0, 0x40)
    a.op(0x54); // SLOAD
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_require_caller_eq_push15(a: &mut Asm, addr15: [u8; 15]) {
    a.op(0x33);
    a.push_slice(&addr15); // PUSH15 immutable pool with leading zero bytes
    a.op(0x14);
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_sstore_dummy(a: &mut Asm) {
    a.push_u64(1);
    a.push_u64(0);
    a.op(0x55);
}

fn emit_erc20_transfer_delta(a: &mut Asm, delta_offset: u64) {
    a.store_selector(0, SEL_TRANSFER);
    a.push20([0x33; 20]);
    a.push_u64(4);
    a.op(0x52);
    a.push_u64(delta_offset);
    a.op(0x35); // CALLDATALOAD(delta)
    a.push_u64(0x24);
    a.op(0x52);
    emit_call(a, 0, 0x44, 0, 0);
}

fn emit_erc20_transfer_from_delta(a: &mut Asm, delta_offset: u64) {
    a.store_selector(0, SEL_TRANSFER_FROM);
    a.push20([0x33; 20]);
    a.push_u64(4);
    a.op(0x52);
    a.push20([0x44; 20]);
    a.push_u64(0x24);
    a.op(0x52);
    a.push_u64(delta_offset);
    a.op(0x35);
    a.push_u64(0x44);
    a.op(0x52);
    emit_call(a, 0, 0x64, 0, 0);
}

fn emit_slot0_call(a: &mut Asm) {
    a.store_selector(0, SEL_SLOT0);
    emit_staticcall(a, 0, 4, 0x100, 0x100);
}

fn emit_observe_call(a: &mut Asm, windows: &[u64]) {
    a.store_selector(0, SEL_OBSERVE);
    a.mstore_u64(4, 0x20);
    a.mstore_u64(0x24, windows.len() as u64);
    for (i, w) in windows.iter().enumerate() {
        a.mstore_u64(0x44 + (i as u64) * 0x20, *w);
    }
    let in_size = 4 + 32 * 2 + 32 * windows.len() as u64;
    emit_staticcall(a, 0, in_size, 0x200, 0x100);
}

fn emit_latest_round_data_call(a: &mut Asm) {
    a.store_selector(0, SEL_LATEST_ROUND_DATA);
    emit_staticcall(a, 0, 4, 0x200, 0x80);
}

fn emit_swap_call(a: &mut Asm, limit_word: [u8; 32]) {
    a.store_selector(0, SEL_SWAP);
    a.mstore_u64(4, 0x1234); // recipient
    a.mstore_u64(0x24, 0); // zeroForOne
    a.mstore_u64(0x44, 0x1000); // amountSpecified
    a.mstore_word(0x64, limit_word); // sqrtPriceLimitX96
    a.mstore_u64(0x84, 0xa0); // bytes data offset
    emit_call(a, 0, 0xa4, 0x200, 0x40);
}

fn emit_swap_call_dynamic_limit(a: &mut Asm, calldata_offset: u64) {
    a.store_selector(0, SEL_SWAP);
    a.mstore_u64(4, 0x1234);
    a.mstore_u64(0x24, 0);
    a.mstore_u64(0x44, 0x1000);
    // sqrtPriceLimitX96 comes from caller calldata, not a hardcoded extreme.
    a.push_u64(calldata_offset);
    a.op(0x35);
    a.push_u64(0x64);
    a.op(0x52);
    a.mstore_u64(0x84, 0xa0);
    emit_call(a, 0, 0xa4, 0x200, 0x40);
}

fn emit_post_swap_slippage_guard(a: &mut Asm) {
    // require(amountOut > amountOutMin): LT(min, out) -> ISZERO -> JUMPI revert
    a.push_u64(0x200);
    a.op(0x51); // MLOAD amountOut
    a.push_u64(0x1234);
    a.op(0x10); // LT (min < out)
    a.op(0x15);
    a.jumpi("revert");
}

fn emit_inverted_post_swap_slippage_guard(a: &mut Asm) {
    // WRONG polarity: revert when amountOut > amountOutMin.
    a.push_u64(0x1234);
    a.push_u64(0x200);
    a.op(0x51); // MLOAD amountOut (top)
    a.op(0x11); // GT(out, minOut)
    a.jumpi("revert");
}

fn append_cbor_metadata(code: &mut Vec<u8>, payload: &[u8]) {
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    if payload.len() <= 23 {
        cbor.push(0x40 + payload.len() as u8);
    } else {
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
    }
    cbor.extend_from_slice(payload);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
}

const TEST_POOL: [u8; 20] = [0xab; 20];

fn single_fn_contract(sel: [u8; 4], body: impl FnOnce(&mut Asm) + 'static) -> Vec<u8> {
    dispatch_contract(vec![(sel, "fn", Box::new(body))])
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn keccak_verifies_all_callback_and_pool_selectors() {
    assert_eq!(
        selector4("uniswapV3SwapCallback(int256,int256,bytes)"),
        SEL_SWAP_CALLBACK
    );
    assert_eq!(
        selector4("uniswapV3MintCallback(uint256,uint256,bytes)"),
        SEL_MINT_CALLBACK
    );
    assert_eq!(
        selector4("uniswapV3FlashCallback(uint256,uint256,bytes)"),
        SEL_FLASH_CALLBACK
    );
    assert_eq!(selector4("slot0()"), SEL_SLOT0);
    assert_eq!(selector4("observe(uint32[])"), SEL_OBSERVE);
    assert_eq!(
        selector4("swap(address,bool,int256,uint160,bytes)"),
        SEL_SWAP
    );
    assert_eq!(
        selector4("mint(address,int24,int24,uint128,bytes)"),
        SEL_MINT
    );
    assert_eq!(selector4("getPool(address,address,uint24)"), SEL_GET_POOL);
    assert_eq!(selector4("transfer(address,uint256)"), SEL_TRANSFER);
    assert_eq!(
        selector4("transferFrom(address,address,uint256)"),
        SEL_TRANSFER_FROM
    );
    assert_eq!(selector4("latestRoundData()"), SEL_LATEST_ROUND_DATA);
    assert_eq!(SEL_SWAP_CALLBACK, [0xfa, 0x46, 0x1e, 0x33]);
    assert_eq!(SEL_MINT_CALLBACK, [0xd3, 0x48, 0x79, 0x97]);
    assert_eq!(SEL_FLASH_CALLBACK, [0xe9, 0xcb, 0xaf, 0xb0]);
    assert_eq!(SEL_SLOT0, [0x38, 0x50, 0xc7, 0xbd]);
    assert_eq!(SEL_OBSERVE, [0x88, 0x3b, 0xdb, 0xfd]);
    assert_eq!(SEL_SWAP, [0x12, 0x8a, 0xcb, 0x08]);
    assert_eq!(SEL_MINT, [0x3c, 0x8a, 0x7d, 0x8d]);
}

#[test]
fn canonical_uniswap_v3_constants_match_spec() {
    assert_eq!(
        hex::encode(FACTORY),
        "1f98431c8ad98523631ae4a59f267346ea31f984"
    );
    assert_eq!(
        hex::encode(POOL_INIT_CODE_HASH),
        "e34f199b19b2b4f47f68442619d555527d244f78a3297ea89325f843f87b8b54"
    );
    assert_eq!(MIN_SQRT_RATIO, 4_295_128_739);
    assert_eq!(
        hex::encode(max_sqrt_ratio_word()),
        "000000000000000000000000fffd8963efd1fc6a506488495d951d5263988d26"
    );
    assert_eq!(
        hex::encode(min_sqrt_ratio_plus_one_word()),
        "00000000000000000000000000000000000000000000000000000001000276a4"
    );
    assert_eq!(
        hex::encode(max_sqrt_ratio_minus_one_word()),
        "000000000000000000000000fffd8963efd1fc6a506488495d951d5263988d25"
    );
    assert!(is_extreme_sqrt_limit(&max_sqrt_ratio_word()));
    assert!(!is_extreme_sqrt_limit(&hex_word(
        "0000000000000000000000000000000000000000000000000000000000000001"
    )));
    assert!(is_extreme_sqrt_limit(&min_sqrt_ratio_plus_one_word()));
    assert!(is_extreme_sqrt_limit(&max_sqrt_ratio_minus_one_word()));
}

#[test]
fn unprotected_swap_callback_sstore_is_critical() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.detector == Detector::UnprotectedUniswapV3Callback)
            .map(|f| f.severity),
        Some(Severity::Critical)
    );
}

#[test]
fn unprotected_mint_callback_transfer_is_critical() {
    let code = single_fn_contract(SEL_MINT_CALLBACK, |a| {
        a.store_selector(0, SEL_TRANSFER);
        a.push20([0x33; 20]);
        a.push_u64(4);
        a.op(0x52);
        a.push_u64(100);
        a.push_u64(0x24);
        a.op(0x52);
        emit_call(a, 0, 0x44, 0, 0);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn unprotected_flash_callback_transfer_is_critical() {
    let code = single_fn_contract(SEL_FLASH_CALLBACK, |a| {
        a.store_selector(0, SEL_TRANSFER_FROM);
        a.push20([0x33; 20]);
        a.push_u64(4);
        a.op(0x52);
        a.push20([0x44; 20]);
        a.push_u64(0x24);
        a.op(0x52);
        a.push_u64(1);
        a.push_u64(0x44);
        a.op(0x52);
        emit_call(a, 0, 0x64, 0, 0);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

fn swap_callback_with_guard(
    guard: impl FnOnce(&mut Asm) + 'static,
    transfer_delta: u64,
) -> Vec<u8> {
    single_fn_contract(SEL_SWAP_CALLBACK, move |a| {
        guard(a);
        emit_erc20_transfer_delta(a, transfer_delta);
        a.op(0x00);
    })
}

#[test]
fn create2_pool_guard_blocks_unprotected_callback_finding() {
    let code = swap_callback_with_guard(emit_require_create2_pool, 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn sload_expected_pool_guard_blocks_callback_finding() {
    let code = swap_callback_with_guard(emit_require_sload_eq_caller, 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn push20_constant_pool_guard_blocks_callback_finding() {
    let code = swap_callback_with_guard(|a| emit_require_caller_eq_const(a, TEST_POOL), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn allowed_pools_caller_mapping_guard_blocks_callback_finding() {
    let code = swap_callback_with_guard(emit_require_allowed_mapping, 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn factory_get_pool_staticcall_guard_blocks_callback_finding() {
    let code = swap_callback_with_guard(emit_require_get_pool_caller, 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn origin_guard_is_rejected() {
    let code = swap_callback_with_guard(|a| emit_require_origin_eq_const(a, TEST_POOL), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn inverted_polarity_guard_is_rejected() {
    let code = swap_callback_with_guard(|a| emit_require_caller_ne_const(a, TEST_POOL), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn non_dominating_guard_after_sink_is_rejected() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_sstore_dummy(a);
        emit_require_caller_eq_const(a, TEST_POOL);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn spot_slot0_in_state_mutating_function_is_high() {
    let code = single_fn_contract([0x11, 0x22, 0x33, 0x44], |a| {
        emit_slot0_call(a);
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.detector == Detector::ManipulableSpotSlot0OrZeroWindowTwap)
            .map(|f| f.severity),
        Some(Severity::High)
    );
}

#[test]
fn read_only_view_slot0_quote_has_no_false_positive() {
    let code = single_fn_contract([0x55, 0x66, 0x77, 0x88], |a| {
        emit_slot0_call(a);
        a.push_u64(0x100);
        a.op(0x51);
        a.push0();
        a.op(0x52);
        a.push_u64(0x20);
        a.push0();
        a.op(0xf3); // RETURN
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
}

#[test]
fn short_observe_window_in_mutating_function_is_high() {
    let code = single_fn_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_observe_call(a, &[30, 0]);
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
}

#[test]
fn single_point_zero_window_observe_is_high() {
    let code = single_fn_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_observe_call(a, &[0]);
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
}

#[test]
fn proper_600s_plus_twap_observe_has_no_false_positive() {
    let code = single_fn_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_observe_call(a, &[1800, 0]);
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
}

#[test]
fn chainlink_secondary_oracle_exempts_slot0() {
    let code = single_fn_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_slot0_call(a);
        emit_latest_round_data_call(a);
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap));
}

#[test]
fn unbounded_min_plus_one_sqrt_limit_without_slippage_is_high() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.detector == Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap)
            .map(|f| f.severity),
        Some(Severity::High)
    );
}

#[test]
fn unbounded_max_minus_one_sqrt_limit_without_slippage_is_high() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, max_sqrt_ratio_minus_one_word());
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn extreme_sqrt_limit_with_post_swap_slippage_guard_is_clean() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        emit_post_swap_slippage_guard(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn bounded_sqrt_limit_swap_without_slippage_guard_is_not_flagged() {
    let bounded = hex_word("0000000000000000000000000000000000010000000000000000000000000000");
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], move |a| {
        emit_swap_call(a, bounded);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn unchecked_delta_transfer_in_swap_callback_is_medium() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_erc20_transfer_delta(a, 4);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
    assert_eq!(
        report
            .findings
            .iter()
            .find(|f| f.detector == Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck)
            .map(|f| f.severity),
        Some(Severity::Medium)
    );
}

#[test]
fn unchecked_delta_transfer_from_second_arg_is_medium() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_erc20_transfer_from_delta(a, 36);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn guarded_sgt_delta_callback_is_clean_for_delta_detector() {
    let code = swap_callback_with_guard(|a| emit_require_positive_sgt(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn guarded_slt_delta_callback_is_clean_for_delta_detector() {
    let code = swap_callback_with_guard(|a| emit_require_positive_slt(a, 36), 36);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn clean_v3_router_with_all_guards_has_zero_findings() {
    let code = dispatch_contract(vec![
        (
            SEL_SWAP_CALLBACK,
            "callback",
            Box::new(|a| {
                emit_require_create2_pool(a);
                emit_require_positive_sgt(a, 4);
                emit_erc20_transfer_delta(a, 4);
                a.op(0x00);
            }),
        ),
        (
            [0xca, 0xfe, 0xba, 0xbe],
            "swap",
            Box::new(|a| {
                emit_swap_call(a, min_sqrt_ratio_plus_one_word());
                emit_post_swap_slippage_guard(a);
                a.op(0x00);
            }),
        ),
        (
            [0xde, 0xad, 0xbe, 0xef],
            "viewQuote",
            Box::new(|a| {
                emit_slot0_call(a);
                a.push0();
                a.push0();
                a.op(0xf3);
            }),
        ),
    ]);
    let report = analyze_concentrated_liquidity(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert_eq!(report.function_count, 3);
}

#[test]
fn cbor_metadata_with_fake_selectors_and_sinks_cannot_spoof() {
    let mut code = single_fn_contract([0xaa, 0xbb, 0xcc, 0xdd], |a| {
        a.op(0x00);
    });
    let mut fake = Vec::new();
    {
        let mut a = Asm::new();
        a.push4(SEL_SWAP_CALLBACK);
        a.push20(TEST_POOL);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
        emit_sstore_dummy(&mut a);
        a.op(0x00);
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd);
        let bytes = a.finish();
        fake.extend_from_slice(&bytes);
    }
    append_cbor_metadata(&mut code, &fake);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.metadata_stripped);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn unreachable_data_section_with_fake_callback_cannot_spoof() {
    let mut code = single_fn_contract([0xaa, 0xbb, 0xcc, 0xdd], |a| {
        a.op(0x00);
    });
    let fake = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    code.extend_from_slice(&fake);
    let report = analyze_concentrated_liquidity(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn deterministic_json_report_is_stable_and_key_ordered() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_sstore_dummy(a);
        emit_erc20_transfer_delta(a, 4);
        emit_spot_sink(a);
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        a.op(0x00);
    });
    let r1 = analyze_concentrated_liquidity(&code);
    let r2 = analyze_concentrated_liquidity(&code);
    let j1 = r1.to_deterministic_json();
    let j2 = r2.to_deterministic_json();
    assert_eq!(j1, j2);
    assert!(j1.find("\"schema\"") < j1.find("\"codehash\""));
    assert!(j1.find("\"findings\"") > j1.find("\"function_count\""));
    let parsed: serde_json::Value = serde_json::from_str(&j1).expect("valid JSON");
    assert_eq!(
        parsed["findings"].as_array().map(Vec::len),
        Some(r1.findings.len())
    );
}

fn emit_spot_sink(a: &mut Asm) {
    emit_slot0_call(a);
    emit_sstore_dummy(a);
}

#[test]
fn adversarial_24kib_reachable_bytecode_stays_under_one_second() {
    let code = single_fn_contract([0x31, 0x41, 0x59, 0x26], |a| {
        for i in 0..5200u64 {
            a.op(0x5b); // JUMPDEST
            a.push_u64(i % 1024);
            a.op(0x50); // POP
        }
        a.op(0x00);
    });
    assert!(code.len() >= 24 * 1024, "got {} bytes", code.len());
    let started = std::time::Instant::now();
    let report = analyze_concentrated_liquidity(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn adversarial_24kib_guard_flood_stays_under_one_second() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        for _ in 0..800 {
            emit_require_caller_eq_const(a, TEST_POOL);
        }
        emit_erc20_transfer_delta(a, 4);
        a.op(0x00);
    });
    assert!(code.len() >= 20 * 1024, "got {} bytes", code.len());
    let started = std::time::Instant::now();
    let report = analyze_concentrated_liquidity(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {elapsed:?}"
    );
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

// ---------------------------------------------------------------------------------------------
// Red-team audit regressions: signedness, pool-vs-consumer, anti-decoy, slippage, data sections
// ---------------------------------------------------------------------------------------------

#[test]
fn unsigned_gt_delta_guard_still_flags_signedness_finding() {
    // int256(-1) == U256::MAX passes unsigned GT(delta, 0), so this guard MUST NOT clear.
    let code = swap_callback_with_guard(|a| emit_require_positive_gt_unsigned(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn inverted_negative_slt_delta_guard_still_flags_signedness_finding() {
    // require(delta < 0) admits negative int256 values; must still flag.
    let code = swap_callback_with_guard(|a| emit_require_negative_slt(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn slt_one_negated_guard_clears_signedness_finding() {
    // require(!(delta < 1)) -> signed delta >= 1 -> positive.
    let code = swap_callback_with_guard(|a| emit_require_slt_one_negated(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn sign_bit_and_unsigned_gt_guard_clears_signedness_finding() {
    // iszero(shr(255, delta)) && gt(delta, 0) rejects negatives AND zero.
    let code = swap_callback_with_guard(|a| emit_require_sign_bit_and_gt(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn sign_bit_only_guard_still_flags_missing_zero_check() {
    let code = swap_callback_with_guard(|a| emit_require_sign_bit_only(a, 4), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UncheckedSignedDeltaOverflowOrMissingZeroCheck));
}

#[test]
fn pool_implementing_slot0_is_not_flagged_as_spot_consumer() {
    let code = dispatch_contract(vec![
        (
            SEL_SLOT0,
            "slot0",
            Box::new(|a| {
                a.push0();
                a.op(0x54); // SLOAD sqrtPriceX96
                a.push0();
                a.op(0x52);
                a.push_u64(0x20);
                a.push0();
                a.op(0xf3); // RETURN
            }),
        ),
        (
            [0xde, 0xad, 0xbe, 0xef],
            "swapMutation",
            Box::new(|a| {
                emit_sstore_dummy(a);
                a.store_selector(0, SEL_TRANSFER);
                a.push20([0x33; 20]);
                a.push_u64(4);
                a.op(0x52);
                a.push_u64(100);
                a.push_u64(0x24);
                a.op(0x52);
                emit_call(a, 0, 0x44, 0, 0);
                a.op(0x00);
            }),
        ),
    ]);
    let report = analyze_concentrated_liquidity(&code);
    assert!(
        !report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap),
        "pool implementing slot0() must not be treated as a slot0 consumer: {:?}",
        report.findings
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn decoy_pool_init_code_hash_without_caller_compare_still_flags_callback() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        // Compute CREATE2-style pool hash but compare against a constant, not CALLER.
        a.push32(POOL_INIT_CODE_HASH);
        a.push0();
        a.op(0x52);
        a.push_u64(0xff);
        a.push_u64(0x20);
        a.op(0x52);
        a.push20(FACTORY);
        a.push_u64(0x40);
        a.op(0x52);
        a.push_u64(0x60);
        a.push0();
        a.op(0x20); // KECCAK256
        a.push20(TEST_POOL);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
        emit_erc20_transfer_delta(a, 4);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn decoy_pool_init_code_hash_constant_without_compare_still_flags_callback() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        // Init hash sits in code but is never bound to CALLER at all.
        a.push32(POOL_INIT_CODE_HASH);
        a.push0();
        a.op(0x52);
        emit_erc20_transfer_delta(a, 4);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn vyper_mapping_key_order_allowed_pools_guard_blocks_callback_finding() {
    let code = swap_callback_with_guard(emit_require_allowed_mapping_vyper, 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn push15_immutable_pool_guard_blocks_callback_finding() {
    let addr15 = [0xcd; 15];
    let code = swap_callback_with_guard(move |a| emit_require_caller_eq_push15(a, addr15), 4);
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn guard_after_erc20_call_sink_still_flags_callback() {
    let code = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_erc20_transfer_delta(a, 4);
        emit_require_caller_eq_const(a, TEST_POOL);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnprotectedUniswapV3Callback));
}

#[test]
fn user_supplied_calldata_sqrt_limit_clears_unbounded_swap_finding() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        // Unrelated extreme constant in the same block must not taint a dynamic limit.
        a.push32(max_sqrt_ratio_word());
        a.op(0x50);
        emit_swap_call_dynamic_limit(a, 0x84);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(!report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn inverted_post_swap_slippage_polarity_still_flags() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        emit_inverted_post_swap_slippage_guard(a);
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn non_dominating_post_swap_slippage_branch_still_flags() {
    let code = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        a.push0();
        a.jumpi("no_guard");
        emit_post_swap_slippage_guard(a);
        a.jump("exit");
        a.label("no_guard");
        a.op(0x00);
        a.label("exit");
        a.op(0x00);
    });
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.has_detector(Detector::UnboundedSqrtPriceLimitOrZeroSlippageSwap));
}

#[test]
fn insufficient_twap_windows_below_600s_all_flag() {
    for windows in [vec![300u64, 0], vec![1800u64], vec![0u64, 0]] {
        let windows_for_body = windows.clone();
        let code = single_fn_contract([0x12, 0x34, 0x56, 0x78], move |a| {
            emit_observe_call(a, &windows_for_body);
            emit_sstore_dummy(a);
            a.op(0x00);
        });
        let report = analyze_concentrated_liquidity(&code);
        assert!(
            report.has_detector(Detector::ManipulableSpotSlot0OrZeroWindowTwap),
            "windows={windows:?} should flag"
        );
    }
}

#[test]
fn cbor_and_unreachable_data_with_all_selectors_cannot_spoof() {
    let mut code = single_fn_contract([0xaa, 0xbb, 0xcc, 0xdd], |a| {
        a.op(0x00);
    });
    let fake_callback = single_fn_contract(SEL_SWAP_CALLBACK, |a| {
        emit_sstore_dummy(a);
        emit_erc20_transfer_delta(a, 4);
        a.op(0x00);
    });
    let fake_spot = single_fn_contract(SEL_SLOT0, |a| {
        emit_sstore_dummy(a);
        a.op(0x00);
    });
    let fake_swap = single_fn_contract([0x21, 0x22, 0x23, 0x24], |a| {
        emit_swap_call(a, min_sqrt_ratio_plus_one_word());
        a.op(0x00);
    });
    code.extend_from_slice(&fake_callback);
    code.extend_from_slice(&fake_spot);
    code.extend_from_slice(&fake_swap);
    let mut payload = Vec::new();
    payload.extend_from_slice(&SEL_SWAP_CALLBACK);
    payload.extend_from_slice(&SEL_SLOT0);
    payload.extend_from_slice(&SEL_SWAP);
    append_cbor_metadata(&mut code, &payload);
    let report = analyze_concentrated_liquidity(&code);
    assert!(report.metadata_stripped);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}
