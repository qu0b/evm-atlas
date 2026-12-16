//! Stage-3 research prototype: Next-Generation Pull-Oracle Security Analyzer.
//!
//! Standalone integration test module that audits contracts consuming modern
//! pull-based price oracles (Pyth `getPriceUnsafe` / confidence / exponent,
//! RedStone trailing-calldata packages, and Chronicle `tryReadWithAge`).
//! It reuses public `evm-re` APIs and is deliberately conflict-free with
//! `crates/evm-re/src/` workstream changes.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Keccak-verified pull-oracle selectors and RedStone magic marker
// ---------------------------------------------------------------------------

const SEL_PYTH_GET_PRICE_UNSAFE: [u8; 4] = [0x96, 0x83, 0x4a, 0xd3];
const SEL_PYTH_GET_PRICE: [u8; 4] = [0x31, 0xd9, 0x8b, 0x3f];
const SEL_PYTH_GET_PRICE_NO_OLDER_THAN: [u8; 4] = [0xa4, 0xae, 0x35, 0xe0];
const SEL_PYTH_GET_EMA_PRICE_NO_OLDER_THAN: [u8; 4] = [0x71, 0x1a, 0x2e, 0x28];
const SEL_PYTH_UPDATE_PRICE_FEEDS: [u8; 4] = [0xef, 0x9e, 0x5e, 0x28];

const SEL_CHRONICLE_READ_WITH_AGE: [u8; 4] = [0x39, 0x3e, 0x5e, 0xde];
const SEL_CHRONICLE_TRY_READ_WITH_AGE: [u8; 4] = [0xce, 0xed, 0x3e, 0xf2];

// Issue-specified alias spellings retained for compatibility with payloads
// generated from the research brief; canonical values are Keccak-verified below.
const ALIAS_PYTH_GET_PRICE_UNSAFE: [u8; 4] = [0x96, 0xb5, 0xa7, 0x55];
const ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN: [u8; 4] = [0x95, 0x2b, 0x34, 0x61];
const ALIAS_PYTH_GET_EMA_PRICE_NO_OLDER_THAN: [u8; 4] = [0x51, 0xa0, 0x51, 0x84];
const ALIAS_CHRONICLE_READ_WITH_AGE: [u8; 4] = [0x82, 0xb2, 0x70, 0x35];
const ALIAS_CHRONICLE_TRY_READ_WITH_AGE: [u8; 4] = [0x46, 0x98, 0x3f, 0x3e];

/// RedStone canonical 9-byte trailing calldata magic marker.
const REDSTONE_MAGIC: [u8; 9] = [0x00, 0x00, 0x02, 0xed, 0x57, 0x01, 0x1e, 0x00, 0x00];

fn keccak4(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

/// Decode and analyze a `0x`-prefixed or bare hex bytecode string.
pub fn analyze_pull_oracle_hex(input: &str) -> Result<PullOracleReport, String> {
    let raw = decode_hex_bytecode(input).map_err(|err| err.to_string())?;
    Ok(analyze_pull_oracle_risks(&raw))
}

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    High,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub detector: String,
    pub severity: Severity,
    pub function_selector: String,
    pub entry_pc: usize,
    pub pc: usize,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullOracleReport {
    pub schema_version: u32,
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub findings: Vec<Finding>,
    pub overall_severity: Option<Severity>,
}

// ---------------------------------------------------------------------------
// Internal selector & oracle model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum OracleSelectorKind {
    PythGetPriceUnsafe,
    PythGetPrice,
    PythGetPriceNoOlderThan,
    PythGetEmaPriceNoOlderThan,
    PythUpdatePriceFeeds,
    ChronicleReadWithAge,
    ChronicleTryReadWithAge,
}

impl OracleSelectorKind {
    fn from_selector(sel: [u8; 4]) -> Option<Self> {
        match sel {
            SEL_PYTH_GET_PRICE_UNSAFE | ALIAS_PYTH_GET_PRICE_UNSAFE => {
                Some(Self::PythGetPriceUnsafe)
            }
            SEL_PYTH_GET_PRICE => Some(Self::PythGetPrice),
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN | ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN => {
                Some(Self::PythGetPriceNoOlderThan)
            }
            SEL_PYTH_GET_EMA_PRICE_NO_OLDER_THAN | ALIAS_PYTH_GET_EMA_PRICE_NO_OLDER_THAN => {
                Some(Self::PythGetEmaPriceNoOlderThan)
            }
            SEL_PYTH_UPDATE_PRICE_FEEDS => Some(Self::PythUpdatePriceFeeds),
            SEL_CHRONICLE_READ_WITH_AGE | ALIAS_CHRONICLE_READ_WITH_AGE => {
                Some(Self::ChronicleReadWithAge)
            }
            SEL_CHRONICLE_TRY_READ_WITH_AGE | ALIAS_CHRONICLE_TRY_READ_WITH_AGE => {
                Some(Self::ChronicleTryReadWithAge)
            }
            _ => None,
        }
    }

    fn is_pyth_price(self) -> bool {
        matches!(
            self,
            Self::PythGetPriceUnsafe
                | Self::PythGetPrice
                | Self::PythGetPriceNoOlderThan
                | Self::PythGetEmaPriceNoOlderThan
        )
    }

    fn is_chronicle(self) -> bool {
        matches!(
            self,
            Self::ChronicleReadWithAge | Self::ChronicleTryReadWithAge
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetKind {
    Pyth(OracleSelectorKind),
    Chronicle(OracleSelectorKind),
    Ecrecover,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RetRegion {
    start: u64,
    size: u64,
    call_pc: usize,
    kind: RetKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    SignExtend,
    Exp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Sym {
    Unknown,
    Const {
        bytes: Vec<u8>,
        push_width: usize,
    },
    Timestamp,
    CallDataSize,
    Caller,
    Origin,
    CallValue,
    Address,
    CallDataLoad(Box<Sym>),
    MemoryLoad(Box<Sym>),
    StorageLoad(Box<Sym>),
    Keccak {
        offset: Box<Sym>,
        size: Box<Sym>,
    },
    MappingSlot {
        key: Box<Sym>,
        base: Box<Sym>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Sym>,
        rhs: Box<Sym>,
    },
    Cmp {
        op: CmpOp,
        lhs: Box<Sym>,
        rhs: Box<Sym>,
    },
    IsZero(Box<Sym>),
    Not(Box<Sym>),
    OracleWord {
        call_pc: usize,
        selector: OracleSelectorKind,
        word: u32,
    },
    CallStatus {
        call_pc: usize,
    },
    EcrecoverWord {
        call_pc: usize,
    },
}

fn normalize_const(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn const_from_u64(value: u64) -> Sym {
    if value == 0 {
        return Sym::Const {
            bytes: Vec::new(),
            push_width: 0,
        };
    }
    Sym::Const {
        bytes: value.to_be_bytes().to_vec(),
        push_width: 0,
    }
}

fn const_u64(sym: &Sym) -> Option<u64> {
    let Sym::Const { bytes, .. } = sym else {
        return None;
    };
    if bytes.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Some(u64::from_be_bytes(buf))
}

fn is_zero_const(sym: &Sym) -> bool {
    matches!(sym, Sym::Const { bytes, .. } if bytes.is_empty())
}

fn contains_timestamp(sym: &Sym) -> bool {
    match sym {
        Sym::Timestamp => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_timestamp(a),
        Sym::Keccak { offset, size } => contains_timestamp(offset) || contains_timestamp(size),
        Sym::MappingSlot { key, base } => contains_timestamp(key) || contains_timestamp(base),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_timestamp(lhs) || contains_timestamp(rhs)
        }
        _ => false,
    }
}

fn contains_oracle_word(sym: &Sym) -> bool {
    match sym {
        Sym::OracleWord { .. } => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_oracle_word(a),
        Sym::Keccak { offset, size } => contains_oracle_word(offset) || contains_oracle_word(size),
        Sym::MappingSlot { key, base } => contains_oracle_word(key) || contains_oracle_word(base),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_oracle_word(lhs) || contains_oracle_word(rhs)
        }
        _ => false,
    }
}

fn contains_ecrecover_word(sym: &Sym) -> bool {
    match sym {
        Sym::EcrecoverWord { .. } => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_ecrecover_word(a),
        Sym::Keccak { offset, size } => {
            contains_ecrecover_word(offset) || contains_ecrecover_word(size)
        }
        Sym::MappingSlot { key, base } => {
            contains_ecrecover_word(key) || contains_ecrecover_word(base)
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_ecrecover_word(lhs) || contains_ecrecover_word(rhs)
        }
        _ => false,
    }
}

fn find_ecrecover_word(sym: &Sym) -> Option<usize> {
    match sym {
        Sym::EcrecoverWord { call_pc } => Some(*call_pc),
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => find_ecrecover_word(a),
        Sym::Keccak { offset, size } => find_ecrecover_word(offset).or(find_ecrecover_word(size)),
        Sym::MappingSlot { key, base } => find_ecrecover_word(key).or(find_ecrecover_word(base)),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            find_ecrecover_word(lhs).or(find_ecrecover_word(rhs))
        }
        _ => None,
    }
}

fn contains_call_status(sym: &Sym) -> bool {
    match sym {
        Sym::CallStatus { .. } => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_call_status(a),
        Sym::Keccak { offset, size } => contains_call_status(offset) || contains_call_status(size),
        Sym::MappingSlot { key, base } => contains_call_status(key) || contains_call_status(base),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_call_status(lhs) || contains_call_status(rhs)
        }
        _ => false,
    }
}

fn contains_mul(sym: &Sym) -> bool {
    match sym {
        Sym::Binary { op: BinOp::Mul, .. } => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_mul(a),
        Sym::Keccak { offset, size } => contains_mul(offset) || contains_mul(size),
        Sym::MappingSlot { key, base } => contains_mul(key) || contains_mul(base),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_mul(lhs) || contains_mul(rhs)
        }
        _ => false,
    }
}

fn find_pyth_word(sym: &Sym, word: u32) -> Option<usize> {
    match sym {
        Sym::OracleWord {
            call_pc,
            selector,
            word: w,
        } if selector.is_pyth_price() && *w == word => Some(*call_pc),
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => find_pyth_word(a, word),
        Sym::Keccak { offset, size } => find_pyth_word(offset, word).or(find_pyth_word(size, word)),
        Sym::MappingSlot { key, base } => find_pyth_word(key, word).or(find_pyth_word(base, word)),
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            find_pyth_word(lhs, word).or(find_pyth_word(rhs, word))
        }
        _ => None,
    }
}

fn find_chronicle_word(sym: &Sym, selector: OracleSelectorKind, word: u32) -> Option<usize> {
    match sym {
        Sym::OracleWord {
            call_pc,
            selector: s,
            word: w,
        } if *s == selector && *w == word => Some(*call_pc),
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => find_chronicle_word(a, selector, word),
        Sym::Keccak { offset, size } => find_chronicle_word(offset, selector, word)
            .or(find_chronicle_word(size, selector, word)),
        Sym::MappingSlot { key, base } => {
            find_chronicle_word(key, selector, word).or(find_chronicle_word(base, selector, word))
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            find_chronicle_word(lhs, selector, word).or(find_chronicle_word(rhs, selector, word))
        }
        _ => None,
    }
}

fn find_any_trailing_calldata(sym: &Sym) -> bool {
    match sym {
        Sym::CallDataLoad(off) => is_trailing_offset(off) || find_any_trailing_calldata(off),
        Sym::MemoryLoad(a) | Sym::StorageLoad(a) | Sym::IsZero(a) | Sym::Not(a) => {
            find_any_trailing_calldata(a)
        }
        Sym::Keccak { offset, size } => {
            find_any_trailing_calldata(offset) || find_any_trailing_calldata(size)
        }
        Sym::MappingSlot { key, base } => {
            find_any_trailing_calldata(key) || find_any_trailing_calldata(base)
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            find_any_trailing_calldata(lhs) || find_any_trailing_calldata(rhs)
        }
        _ => false,
    }
}

fn contains_calldata_size(sym: &Sym) -> bool {
    match sym {
        Sym::CallDataSize => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_calldata_size(a),
        Sym::Keccak { offset, size } => {
            contains_calldata_size(offset) || contains_calldata_size(size)
        }
        Sym::MappingSlot { key, base } => {
            contains_calldata_size(key) || contains_calldata_size(base)
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_calldata_size(lhs) || contains_calldata_size(rhs)
        }
        _ => false,
    }
}

fn is_trailing_offset(sym: &Sym) -> bool {
    match sym {
        Sym::Binary { op: BinOp::Sub, .. } => contains_calldata_size(sym),
        Sym::Binary {
            lhs,
            rhs,
            op: BinOp::Add | BinOp::And | BinOp::Or | BinOp::Shl | BinOp::Shr,
        } => {
            contains_calldata_size(lhs) && contains_calldata_size(rhs)
                || (contains_calldata_size(lhs) && !contains_runtime_value(rhs))
                || (contains_calldata_size(rhs) && !contains_runtime_value(lhs))
        }
        _ => false,
    }
}

fn contains_runtime_value(sym: &Sym) -> bool {
    match sym {
        Sym::Timestamp
        | Sym::CallDataSize
        | Sym::Caller
        | Sym::Origin
        | Sym::CallValue
        | Sym::Address
        | Sym::OracleWord { .. }
        | Sym::CallStatus { .. }
        | Sym::EcrecoverWord { .. } => true,
        Sym::CallDataLoad(a)
        | Sym::MemoryLoad(a)
        | Sym::StorageLoad(a)
        | Sym::IsZero(a)
        | Sym::Not(a) => contains_runtime_value(a),
        Sym::Keccak { offset, size } => {
            contains_runtime_value(offset) || contains_runtime_value(size)
        }
        Sym::MappingSlot { key, base } => {
            contains_runtime_value(key) || contains_runtime_value(base)
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            contains_runtime_value(lhs) || contains_runtime_value(rhs)
        }
        Sym::Unknown | Sym::Const { .. } => false,
    }
}

fn is_authorized_signer_source(sym: &Sym) -> bool {
    match sym {
        // PUSH15..PUSH20 / padded address constants. Track the raw PUSH width so
        // leading-zero addresses are not collapsed below the threshold.
        Sym::Const { bytes, push_width } => *push_width >= 15 || bytes.len() >= 15,
        Sym::StorageLoad(_) | Sym::MappingSlot { .. } | Sym::Keccak { .. } => true,
        Sym::CallDataLoad(a) | Sym::MemoryLoad(a) | Sym::IsZero(a) | Sym::Not(a) => {
            matches!(sym, Sym::StorageLoad(_)) || is_authorized_signer_source(a)
        }
        Sym::Binary { lhs, rhs, .. } | Sym::Cmp { lhs, rhs, .. } => {
            is_authorized_signer_source(lhs) || is_authorized_signer_source(rhs)
        }
        _ => false,
    }
}

fn is_threshold_like(sym: &Sym) -> bool {
    !contains_timestamp(sym)
        && !contains_oracle_word(sym)
        && !contains_ecrecover_word(sym)
        && !contains_call_status(sym)
        && !find_any_trailing_calldata(sym)
}

fn fold_binary(op: BinOp, a: &Sym, b: &Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_u64(a), const_u64(b)) {
        let folded = match op {
            BinOp::Add => x.checked_add(y),
            BinOp::Sub => x.checked_sub(y),
            BinOp::Mul => x.checked_mul(y),
            BinOp::Div => x.checked_div(y),
            BinOp::Mod => x.checked_rem(y),
            BinOp::And => Some(x & y),
            BinOp::Or => Some(x | y),
            BinOp::Xor => Some(x ^ y),
            BinOp::Shl => {
                let shift = u32::try_from(y).ok();
                shift.and_then(|s| x.checked_shl(s))
            }
            BinOp::Shr => {
                let shift = u32::try_from(y).ok();
                shift.and_then(|s| x.checked_shr(s))
            }
            BinOp::Sar | BinOp::SignExtend | BinOp::Exp => None,
        };
        if let Some(value) = folded {
            return const_from_u64(value);
        }
    }
    Sym::Binary {
        op,
        lhs: Box::new(a.clone()),
        rhs: Box::new(b.clone()),
    }
}

fn make_binary(op: BinOp, a: &Sym, b: &Sym) -> Sym {
    match op {
        BinOp::Sub if a == b => Sym::Const {
            bytes: Vec::new(),
            push_width: 0,
        },
        BinOp::And if is_zero_const(a) || is_zero_const(b) => Sym::Const {
            bytes: Vec::new(),
            push_width: 0,
        },
        BinOp::Mul if is_zero_const(a) || is_zero_const(b) => Sym::Const {
            bytes: Vec::new(),
            push_width: 0,
        },
        _ => fold_binary(op, a, b),
    }
}

// ---------------------------------------------------------------------------
// Bounded abstract interpreter
// ---------------------------------------------------------------------------

const MAX_FUNC_BLOCKS: usize = 2048;
const MAX_DATAFLOW_STEPS: usize = 24_000;
const MAX_BLOCK_VISITS: u8 = 6;
const MAX_STACK: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    stack: Vec<Sym>,
    mem: BTreeMap<u64, Sym>,
    ret_regions: Vec<RetRegion>,
    pending_selector: Option<OracleSelectorKind>,
}

fn pop_sym(stack: &mut Vec<Sym>) -> Sym {
    stack.pop().unwrap_or(Sym::Unknown)
}

fn push_sym(stack: &mut Vec<Sym>, value: Sym) {
    if stack.len() >= MAX_STACK {
        stack.remove(0);
    }
    stack.push(value);
}

fn join_sym(a: &Sym, b: &Sym) -> Sym {
    if a == b { a.clone() } else { Sym::Unknown }
}

fn clear_mem_range(state: &mut State, start: u64, end: u64) {
    let keys: Vec<u64> = state.mem.range(start..end).map(|(k, _)| *k).collect();
    for key in keys {
        state.mem.remove(&key);
    }
    state
        .ret_regions
        .retain(|region| region.start + region.size <= start || region.start >= end);
}

fn join_states(a: &State, b: &State) -> State {
    let len = a.stack.len().max(b.stack.len());
    let mut stack = Vec::with_capacity(len);
    for idx in 0..len {
        let av = if idx < a.stack.len() {
            &a.stack[idx]
        } else {
            &Sym::Unknown
        };
        let bv = if idx < b.stack.len() {
            &b.stack[idx]
        } else {
            &Sym::Unknown
        };
        stack.push(join_sym(av, bv));
    }
    let mut mem = BTreeMap::new();
    for (k, v) in &a.mem {
        if b.mem.get(k) == Some(v) {
            mem.insert(*k, v.clone());
        }
    }
    let mut ret_regions = Vec::new();
    for region in &a.ret_regions {
        if b.ret_regions.iter().any(|other| other == region) {
            ret_regions.push(region.clone());
        }
    }
    let pending_selector = if a.pending_selector == b.pending_selector {
        a.pending_selector
    } else {
        None
    };
    State {
        stack,
        mem,
        ret_regions,
        pending_selector,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GuardKind {
    PythPublishTimeFreshness { call_pc: usize },
    PythPositivePrice { call_pc: usize },
    PythConfidenceRatio { call_pc: usize },
    RedstoneSigner { call_pc: usize },
    RedstoneTimestampFreshness,
    ChronicleIsValid { call_pc: usize },
    ChronicleAgeFreshness { call_pc: usize },
    CallSuccess { call_pc: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Guard {
    kind: GuardKind,
    block_pc: usize,
    pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleCallSite {
    pc: usize,
    block_pc: usize,
    selector: OracleSelectorKind,
    ret_offset: Option<u64>,
    ret_size: Option<u64>,
    max_age: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EcrecoverSite {
    pc: usize,
    block_pc: usize,
    ret_offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrailingLoad {
    pc: usize,
    block_pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawBranch {
    block_pc: usize,
    pc: usize,
    cond: Sym,
}

#[derive(Clone, Debug, Default)]
struct BlockEffects {
    oracle_calls: Vec<OracleCallSite>,
    ecrecover_calls: Vec<EcrecoverSite>,
    trailing_loads: Vec<TrailingLoad>,
    branches: Vec<RawBranch>,
    marker_pcs: Vec<usize>,
    sink: bool,
    sink_pcs: Vec<usize>,
    state_mutating: bool,
    value_bearing: bool,
}

#[derive(Clone, Debug, Default)]
struct Collected {
    oracle_calls: Vec<OracleCallSite>,
    ecrecover_calls: Vec<EcrecoverSite>,
    trailing_loads: Vec<TrailingLoad>,
    branches: Vec<RawBranch>,
    marker_pcs: Vec<usize>,
    sink_blocks: BTreeSet<usize>,
    sink_pcs: BTreeMap<usize, Vec<usize>>,
    state_mutating: bool,
    value_bearing: bool,
}

fn ret_region_symbol(region: &RetRegion, offset: u64) -> Sym {
    let word = ((offset.saturating_sub(region.start)) / 0x20) as u32;
    match region.kind {
        RetKind::Pyth(selector) => Sym::OracleWord {
            call_pc: region.call_pc,
            selector,
            word,
        },
        RetKind::Chronicle(selector) => Sym::OracleWord {
            call_pc: region.call_pc,
            selector,
            word,
        },
        RetKind::Ecrecover => Sym::EcrecoverWord {
            call_pc: region.call_pc,
        },
        RetKind::Other => Sym::Unknown,
    }
}

fn find_ret_region(regions: &[RetRegion], offset: u64) -> Option<&RetRegion> {
    regions
        .iter()
        .rev()
        .find(|region| offset >= region.start && offset < region.start + region.size)
}

fn pop_call_args(stack: &mut Vec<Sym>, with_value: bool) -> (Sym, Sym, Sym, Sym, Sym, Sym) {
    let gas = pop_sym(stack);
    let addr = pop_sym(stack);
    if with_value {
        let _value = pop_sym(stack);
    }
    let args_offset = pop_sym(stack);
    let args_size = pop_sym(stack);
    let ret_offset = pop_sym(stack);
    let ret_size = pop_sym(stack);
    (gas, addr, args_offset, args_size, ret_offset, ret_size)
}

fn simulate_block(
    insns: &[Instruction],
    block: &evm_re::cfg::BasicBlock,
    block_pc: usize,
    in_state: &State,
    mut out_effects: Option<&mut BlockEffects>,
) -> State {
    let mut state = in_state.clone();
    for insn in &insns[block.insn_start..block.insn_end] {
        let op = insn.opcode.byte;
        let on_op = |effect: &mut BlockEffects| {
            let sink_op = matches!(
                op,
                0x55 | 0x5d | 0x00 | 0xf3 | 0xa0..=0xa4 | 0xf0 | 0xf2 | 0xf4 | 0xf5 | 0xff
            ) || op == 0x34;
            if sink_op {
                effect.sink = true;
                effect.sink_pcs.push(insn.pc);
            }
            effect.state_mutating |= matches!(
                op,
                0x55 | 0x5d | 0xa0..=0xa4 | 0xf0 | 0xf2 | 0xf4 | 0xf5 | 0xff
            );
            if op == 0x34 {
                effect.value_bearing = true;
            }
        };
        if let Some(effects) = out_effects.as_deref_mut() {
            on_op(effects);
        }

        match op {
            0x5f => push_sym(
                &mut state.stack,
                Sym::Const {
                    bytes: Vec::new(),
                    push_width: 0,
                },
            ),
            0x60..=0x7f => {
                if insn.immediate.len() >= 4 {
                    let mut sel = [0u8; 4];
                    sel.copy_from_slice(&insn.immediate[..4]);
                    if let Some(kind) = OracleSelectorKind::from_selector(sel) {
                        state.pending_selector = Some(kind);
                    }
                }
                if let Some(effects) = out_effects.as_deref_mut()
                    && insn
                        .immediate
                        .windows(REDSTONE_MAGIC.len())
                        .any(|window| window == REDSTONE_MAGIC)
                {
                    effects.marker_pcs.push(insn.pc);
                }
                push_sym(
                    &mut state.stack,
                    Sym::Const {
                        bytes: normalize_const(&insn.immediate),
                        push_width: insn.immediate.len(),
                    },
                );
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let value = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Sym::Unknown
                };
                push_sym(&mut state.stack, value);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_sym(&mut state.stack);
            }
            0x01 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Add, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x02 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Mul, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x03 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Sub, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x04 | 0x05 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Div, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x06 | 0x07 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Mod, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x0a => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Exp, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x0b => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = if contains_oracle_word(&b) || contains_ecrecover_word(&b) {
                    b
                } else if contains_oracle_word(&a) || contains_ecrecover_word(&a) {
                    a
                } else {
                    make_binary(BinOp::SignExtend, &a, &b)
                };
                push_sym(&mut state.stack, v);
            }
            0x10..=0x14 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let cmp_op = match op {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    0x12 => CmpOp::Slt,
                    0x13 => CmpOp::Sgt,
                    _ => CmpOp::Eq,
                };
                if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                    let result = match cmp_op {
                        CmpOp::Lt | CmpOp::Slt => x < y,
                        CmpOp::Gt | CmpOp::Sgt => x > y,
                        CmpOp::Eq => x == y,
                    };
                    push_sym(&mut state.stack, const_from_u64(u64::from(result)));
                } else {
                    push_sym(
                        &mut state.stack,
                        Sym::Cmp {
                            op: cmp_op,
                            lhs: Box::new(a),
                            rhs: Box::new(b),
                        },
                    );
                }
            }
            0x15 => {
                let a = pop_sym(&mut state.stack);
                let v = if is_zero_const(&a) {
                    const_from_u64(1)
                } else if matches!(&a, Sym::Const { .. }) {
                    const_from_u64(0)
                } else {
                    Sym::IsZero(Box::new(a))
                };
                push_sym(&mut state.stack, v);
            }
            0x16 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::And, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x17 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Or, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x18 => {
                let a = pop_sym(&mut state.stack);
                let b = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Xor, &a, &b);
                push_sym(&mut state.stack, v);
            }
            0x19 => {
                let a = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::Not(Box::new(a)));
            }
            0x1a => {
                let _ = pop_sym(&mut state.stack);
                let _ = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::Unknown);
            }
            0x1b => {
                let shift = pop_sym(&mut state.stack);
                let value = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Shl, &value, &shift);
                push_sym(&mut state.stack, v);
            }
            0x1c => {
                let shift = pop_sym(&mut state.stack);
                let value = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Shr, &value, &shift);
                push_sym(&mut state.stack, v);
            }
            0x1d => {
                let shift = pop_sym(&mut state.stack);
                let value = pop_sym(&mut state.stack);
                let v = make_binary(BinOp::Sar, &value, &shift);
                push_sym(&mut state.stack, v);
            }
            0x20 => {
                let offset = pop_sym(&mut state.stack);
                let size = pop_sym(&mut state.stack);
                let v = if let (Some(off), Some(sz)) = (const_u64(&offset), const_u64(&size))
                    && sz == 0x40
                {
                    let key = state.mem.get(&off).cloned().unwrap_or(Sym::Unknown);
                    let base = state
                        .mem
                        .get(&(off.saturating_add(0x20)))
                        .cloned()
                        .unwrap_or(Sym::Unknown);
                    if key != Sym::Unknown || base != Sym::Unknown {
                        Sym::MappingSlot {
                            key: Box::new(key),
                            base: Box::new(base),
                        }
                    } else {
                        Sym::Keccak {
                            offset: Box::new(offset),
                            size: Box::new(size),
                        }
                    }
                } else {
                    Sym::Keccak {
                        offset: Box::new(offset),
                        size: Box::new(size),
                    }
                };
                push_sym(&mut state.stack, v);
            }
            0x30 => push_sym(&mut state.stack, Sym::Address),
            0x32 => push_sym(&mut state.stack, Sym::Origin),
            0x33 => push_sym(&mut state.stack, Sym::Caller),
            0x34 => push_sym(&mut state.stack, Sym::CallValue),
            0x35 => {
                let offset = pop_sym(&mut state.stack);
                let trailing = is_trailing_offset(&offset);
                if trailing && let Some(effects) = out_effects.as_deref_mut() {
                    effects.trailing_loads.push(TrailingLoad {
                        pc: insn.pc,
                        block_pc,
                    });
                }
                push_sym(&mut state.stack, Sym::CallDataLoad(Box::new(offset)));
            }
            0x31 | 0x3b | 0x3f | 0x40 | 0x49 => {
                let _ = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::Unknown);
            }
            0x36 => push_sym(&mut state.stack, Sym::CallDataSize),
            0x37 | 0x39 | 0x5e => {
                let dest = pop_sym(&mut state.stack);
                let _src = pop_sym(&mut state.stack);
                let size = pop_sym(&mut state.stack);
                if let (Some(dest), Some(size)) = (const_u64(&dest), const_u64(&size)) {
                    clear_mem_range(&mut state, dest, dest.saturating_add(size));
                }
            }
            0x3e => {
                // RETURNDATACOPY(destOffset, dataOffset, size): mirror the
                // symbolic return-data words of the most recent call into memory.
                let dest = pop_sym(&mut state.stack);
                let src = pop_sym(&mut state.stack);
                let size = pop_sym(&mut state.stack);
                if let (Some(dest), Some(src), Some(size)) =
                    (const_u64(&dest), const_u64(&src), const_u64(&size))
                {
                    let copy_bytes = size.min(0x2000);
                    let mut writes: Vec<(u64, Sym)> = Vec::new();
                    if let Some(last) = state.ret_regions.last().cloned() {
                        let mut copied = 0u64;
                        while copied < copy_bytes && writes.len() < 256 {
                            let model_off = last.start.saturating_add(src).saturating_add(copied);
                            if model_off < last.start
                                || model_off >= last.start.saturating_add(last.size)
                            {
                                break;
                            }
                            let sym = ret_region_symbol(&last, model_off);
                            writes.push((dest.saturating_add(copied), sym));
                            copied = copied.saturating_add(0x20);
                        }
                    }
                    clear_mem_range(&mut state, dest, dest.saturating_add(size));
                    for (off, sym) in writes {
                        state.mem.insert(off, sym);
                    }
                }
            }
            0x3c => {
                for _ in 0..4 {
                    let _ = pop_sym(&mut state.stack);
                }
            }
            0x38 | 0x3a | 0x3d | 0x41 | 0x43..=0x48 | 0x4a => {
                push_sym(&mut state.stack, Sym::Unknown);
            }
            0x42 => push_sym(&mut state.stack, Sym::Timestamp),
            0x51 => {
                let offset = pop_sym(&mut state.stack);
                let v = if let Some(off) = const_u64(&offset) {
                    if let Some(stored) = state.mem.get(&off) {
                        stored.clone()
                    } else if let Some(region) = find_ret_region(&state.ret_regions, off) {
                        ret_region_symbol(region, off)
                    } else {
                        Sym::MemoryLoad(Box::new(offset))
                    }
                } else {
                    Sym::MemoryLoad(Box::new(offset))
                };
                push_sym(&mut state.stack, v);
            }
            0x52 => {
                let offset = pop_sym(&mut state.stack);
                let value = pop_sym(&mut state.stack);
                if let Some(off) = const_u64(&offset) {
                    clear_mem_range(&mut state, off, off.saturating_add(0x20));
                    state.mem.insert(off, value);
                }
            }
            0x53 => {
                let _offset = pop_sym(&mut state.stack);
                let _value = pop_sym(&mut state.stack);
            }
            0x54 => {
                let key = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::StorageLoad(Box::new(key)));
            }
            0x55 => {
                let _key = pop_sym(&mut state.stack);
                let _value = pop_sym(&mut state.stack);
            }
            0x56 => {
                let _dest = pop_sym(&mut state.stack);
            }
            0x57 => {
                let _dest = pop_sym(&mut state.stack);
                let cond = pop_sym(&mut state.stack);
                if let Some(effects) = out_effects.as_deref_mut() {
                    effects.branches.push(RawBranch {
                        block_pc,
                        pc: insn.pc,
                        cond,
                    });
                }
            }
            0x58..=0x5a => {
                // PC, MSIZE, GAS push a single runtime scalar.
                push_sym(&mut state.stack, Sym::Unknown);
            }
            0x5c => {
                let key = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::StorageLoad(Box::new(key)));
            }
            0x5d => {
                let _key = pop_sym(&mut state.stack);
                let _value = pop_sym(&mut state.stack);
            }
            0xa0..=0xa4 => {
                let topics = (op - 0xa0) as usize;
                let _ = pop_sym(&mut state.stack);
                let _ = pop_sym(&mut state.stack);
                for _ in 0..topics {
                    let _ = pop_sym(&mut state.stack);
                }
            }
            0xf0 | 0xf5 => {
                let _ = pop_sym(&mut state.stack);
                let _ = pop_sym(&mut state.stack);
                let _ = pop_sym(&mut state.stack);
                push_sym(&mut state.stack, Sym::Unknown);
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let with_value = matches!(op, 0xf1 | 0xf2);
                let (_gas, addr, args_off, _args_size, ret_offset, ret_size) =
                    pop_call_args(&mut state.stack, with_value);
                let pending = state.pending_selector.take();
                let addr_const = const_u64(&addr);
                let ret_off_u64 = const_u64(&ret_offset);
                let explicit_ret_size = const_u64(&ret_size);
                // When retSize is 0 (typical before RETURNDATACOPY) keep a
                // generous symbolic window for the return-data buffer.
                let ret_size_u64 = explicit_ret_size.filter(|v| *v > 0).unwrap_or(0x100);
                let mut handled_oracle = false;
                let mut handled_ecrecover = false;

                if let Some(selector) = pending {
                    handled_oracle = true;
                    let max_age = if matches!(
                        selector,
                        OracleSelectorKind::PythGetPriceNoOlderThan
                            | OracleSelectorKind::PythGetEmaPriceNoOlderThan
                    ) {
                        const_u64(&args_off).and_then(|off| {
                            state.mem.get(&off.saturating_add(0x24)).and_then(const_u64)
                        })
                    } else {
                        None
                    };
                    if let Some(effects) = out_effects.as_deref_mut() {
                        effects.oracle_calls.push(OracleCallSite {
                            pc: insn.pc,
                            block_pc,
                            selector,
                            ret_offset: ret_off_u64,
                            ret_size: explicit_ret_size,
                            max_age,
                        });
                    }
                    if let Some(start) = ret_off_u64 {
                        if explicit_ret_size.is_some_and(|v| v > 0) {
                            clear_mem_range(
                                &mut state,
                                start,
                                start.saturating_add(explicit_ret_size.unwrap_or(0)),
                            );
                        }
                        let kind = if selector.is_pyth_price() {
                            RetKind::Pyth(selector)
                        } else if selector.is_chronicle() {
                            RetKind::Chronicle(selector)
                        } else {
                            RetKind::Other
                        };
                        state.ret_regions.push(RetRegion {
                            start,
                            size: ret_size_u64,
                            call_pc: insn.pc,
                            kind,
                        });
                    }
                } else if matches!(op, 0xf1 | 0xfa) && addr_const == Some(1) {
                    handled_ecrecover = true;
                    if let Some(effects) = out_effects.as_deref_mut() {
                        effects.ecrecover_calls.push(EcrecoverSite {
                            pc: insn.pc,
                            block_pc,
                            ret_offset: ret_off_u64,
                        });
                    }
                    if let Some(start) = ret_off_u64 {
                        if explicit_ret_size.is_some_and(|v| v > 0) {
                            clear_mem_range(
                                &mut state,
                                start,
                                start.saturating_add(explicit_ret_size.unwrap_or(0)),
                            );
                        }
                        state.ret_regions.push(RetRegion {
                            start,
                            size: ret_size_u64,
                            call_pc: insn.pc,
                            kind: RetKind::Ecrecover,
                        });
                    }
                }

                if let Some(effects) = out_effects.as_deref_mut()
                    && op == 0xf1
                    && !handled_oracle
                    && !handled_ecrecover
                {
                    effects.value_bearing = true;
                    effects.state_mutating = true;
                    effects.sink = true;
                    effects.sink_pcs.push(insn.pc);
                }
                push_sym(&mut state.stack, Sym::CallStatus { call_pc: insn.pc });
            }
            0xf3 => {
                let _offset = pop_sym(&mut state.stack);
                let _size = pop_sym(&mut state.stack);
            }
            0xfd => {
                let _offset = pop_sym(&mut state.stack);
                let _size = pop_sym(&mut state.stack);
            }
            0xff => {
                let _beneficiary = pop_sym(&mut state.stack);
            }
            _ => {}
        }
    }
    state
}

// ---------------------------------------------------------------------------
// Guard classification & polarity analysis
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct GuardCandidate {
    kind: GuardKind,
    raw_bad_when_true: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreshnessSubject {
    PythPublishTime(usize),
    ChronicleAge(usize),
    RedstoneCalldata,
}

fn recognize_freshness_delta(sym: &Sym) -> Option<FreshnessSubject> {
    let Sym::Binary {
        op: BinOp::Sub,
        lhs,
        rhs,
    } = sym
    else {
        return None;
    };
    if !matches!(**lhs, Sym::Timestamp) {
        return None;
    }
    if let Some(call_pc) = find_pyth_word(rhs, 3) {
        return Some(FreshnessSubject::PythPublishTime(call_pc));
    }
    if let Some(call_pc) = find_chronicle_word(rhs, OracleSelectorKind::ChronicleTryReadWithAge, 2)
    {
        return Some(FreshnessSubject::ChronicleAge(call_pc));
    }
    if let Some(call_pc) = find_chronicle_word(rhs, OracleSelectorKind::ChronicleReadWithAge, 1) {
        return Some(FreshnessSubject::ChronicleAge(call_pc));
    }
    if find_any_trailing_calldata(rhs) && !contains_timestamp(rhs) {
        return Some(FreshnessSubject::RedstoneCalldata);
    }
    None
}

fn classify_cmp(op: CmpOp, lhs: &Sym, rhs: &Sym) -> Vec<GuardCandidate> {
    let mut out = Vec::new();

    // Pyth signed positive price check: SGT(price, 0) or SLT(0, price).
    let lprice = find_pyth_word(lhs, 0);
    let rprice = find_pyth_word(rhs, 0);
    if let Some(call_pc) = lprice
        && is_zero_const(rhs)
        && op == CmpOp::Sgt
    {
        out.push(GuardCandidate {
            kind: GuardKind::PythPositivePrice { call_pc },
            raw_bad_when_true: false,
        });
    }
    if let Some(call_pc) = rprice
        && is_zero_const(lhs)
        && op == CmpOp::Slt
    {
        out.push(GuardCandidate {
            kind: GuardKind::PythPositivePrice { call_pc },
            raw_bad_when_true: false,
        });
    }
    // SLT(price, 1) is true for signed price <= 0 (bad); under ISZERO it is
    // the equivalent strict positivity guard.
    if let Some(call_pc) = lprice
        && const_u64(rhs) == Some(1)
        && op == CmpOp::Slt
    {
        out.push(GuardCandidate {
            kind: GuardKind::PythPositivePrice { call_pc },
            raw_bad_when_true: true,
        });
    }

    // Freshness/staleness delta checks: SUB(TIMESTAMP, ts) vs maxAge.
    let ldelta = recognize_freshness_delta(lhs);
    let rdelta = recognize_freshness_delta(rhs);
    if ldelta.is_some() ^ rdelta.is_some() {
        let (subject, delta_is_lhs) = if let Some(subject) = ldelta {
            (subject, true)
        } else {
            (rdelta.expect("xor guarantees rhs subject"), false)
        };
        let threshold = if delta_is_lhs { rhs } else { lhs };
        if is_threshold_like(threshold) {
            let is_gt = matches!(op, CmpOp::Gt | CmpOp::Sgt);
            let is_lt = matches!(op, CmpOp::Lt | CmpOp::Slt);
            let bad = if delta_is_lhs {
                if is_gt {
                    Some(true) // age > maxAge
                } else if is_lt {
                    Some(false) // age < maxAge (fresh) is safe
                } else {
                    None
                }
            } else if is_lt {
                Some(true) // maxAge < age
            } else if is_gt {
                Some(false) // maxAge > age (fresh) is safe
            } else {
                None
            };
            if let Some(raw_bad_when_true) = bad {
                let kind = match subject {
                    FreshnessSubject::PythPublishTime(call_pc) => {
                        GuardKind::PythPublishTimeFreshness { call_pc }
                    }
                    FreshnessSubject::ChronicleAge(call_pc) => {
                        GuardKind::ChronicleAgeFreshness { call_pc }
                    }
                    FreshnessSubject::RedstoneCalldata => GuardKind::RedstoneTimestampFreshness,
                };
                out.push(GuardCandidate {
                    kind,
                    raw_bad_when_true,
                });
            }
        }
    }

    // Pyth confidence ratio check: MUL(conf, k) vs price (or price vs MUL(conf, k)).
    let lconf = find_pyth_word(lhs, 1);
    let rconf = find_pyth_word(rhs, 1);
    let lp = find_pyth_word(lhs, 0);
    let rp = find_pyth_word(rhs, 0);
    if contains_mul(lhs) || contains_mul(rhs) {
        if let (Some(cpc), Some(ppc)) = (lconf, rp)
            && cpc == ppc
        {
            let bad = match op {
                CmpOp::Gt | CmpOp::Sgt => Some(true),
                CmpOp::Lt | CmpOp::Slt => Some(false),
                CmpOp::Eq => None,
            };
            if let Some(raw_bad_when_true) = bad {
                out.push(GuardCandidate {
                    kind: GuardKind::PythConfidenceRatio { call_pc: cpc },
                    raw_bad_when_true,
                });
            }
        } else if let (Some(cpc), Some(ppc)) = (rconf, lp)
            && cpc == ppc
        {
            let bad = match op {
                CmpOp::Lt | CmpOp::Slt => Some(true),  // price < conf*k
                CmpOp::Gt | CmpOp::Sgt => Some(false), // price > conf*k safe
                CmpOp::Eq => None,
            };
            if let Some(raw_bad_when_true) = bad {
                out.push(GuardCandidate {
                    kind: GuardKind::PythConfidenceRatio { call_pc: cpc },
                    raw_bad_when_true,
                });
            }
        }
    }

    // Chronicle tryReadWithAge word0 isValid bool comparisons.
    let lchron = find_chronicle_word(lhs, OracleSelectorKind::ChronicleTryReadWithAge, 0);
    let rchron = find_chronicle_word(rhs, OracleSelectorKind::ChronicleTryReadWithAge, 0);
    if let Some(cpc) = lchron
        && is_zero_const(rhs)
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::ChronicleIsValid { call_pc: cpc },
                raw_bad_when_true: true,
            }),
            CmpOp::Gt | CmpOp::Sgt => out.push(GuardCandidate {
                kind: GuardKind::ChronicleIsValid { call_pc: cpc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }
    if let Some(cpc) = rchron
        && is_zero_const(lhs)
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::ChronicleIsValid { call_pc: cpc },
                raw_bad_when_true: true,
            }),
            CmpOp::Lt | CmpOp::Slt => out.push(GuardCandidate {
                kind: GuardKind::ChronicleIsValid { call_pc: cpc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }

    // ecrecover recovered signer == authorized signer.
    let le = find_ecrecover_word(lhs);
    let re = find_ecrecover_word(rhs);
    if let Some(call_pc) = le
        && is_authorized_signer_source(rhs)
        && op == CmpOp::Eq
    {
        out.push(GuardCandidate {
            kind: GuardKind::RedstoneSigner { call_pc },
            raw_bad_when_true: false,
        });
    }
    if let Some(call_pc) = re
        && is_authorized_signer_source(lhs)
        && op == CmpOp::Eq
    {
        out.push(GuardCandidate {
            kind: GuardKind::RedstoneSigner { call_pc },
            raw_bad_when_true: false,
        });
    }

    // Allowlist mapping membership: SLOAD(keccak(recovered, slot)) or compare to 0.
    if let Some(call_pc) = find_ecrecover_word(lhs)
        && is_zero_const(rhs)
        && matches!(lhs, Sym::StorageLoad(_))
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::RedstoneSigner { call_pc },
                raw_bad_when_true: true,
            }),
            CmpOp::Gt | CmpOp::Sgt => out.push(GuardCandidate {
                kind: GuardKind::RedstoneSigner { call_pc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }
    if let Some(call_pc) = find_ecrecover_word(rhs)
        && is_zero_const(lhs)
        && matches!(rhs, Sym::StorageLoad(_))
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::RedstoneSigner { call_pc },
                raw_bad_when_true: true,
            }),
            CmpOp::Lt | CmpOp::Slt => out.push(GuardCandidate {
                kind: GuardKind::RedstoneSigner { call_pc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }

    // Pull-oracle STATICCALL/CALL success status comparisons.
    let lstatus = match lhs {
        Sym::CallStatus { call_pc } => Some(*call_pc),
        _ => None,
    };
    let rstatus = match rhs {
        Sym::CallStatus { call_pc } => Some(*call_pc),
        _ => None,
    };
    if let Some(cpc) = lstatus
        && is_zero_const(rhs)
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::CallSuccess { call_pc: cpc },
                raw_bad_when_true: true,
            }),
            CmpOp::Gt | CmpOp::Sgt => out.push(GuardCandidate {
                kind: GuardKind::CallSuccess { call_pc: cpc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }
    if let Some(cpc) = rstatus
        && is_zero_const(lhs)
    {
        match op {
            CmpOp::Eq => out.push(GuardCandidate {
                kind: GuardKind::CallSuccess { call_pc: cpc },
                raw_bad_when_true: true,
            }),
            CmpOp::Lt | CmpOp::Slt => out.push(GuardCandidate {
                kind: GuardKind::CallSuccess { call_pc: cpc },
                raw_bad_when_true: false,
            }),
            _ => {}
        }
    }
    if let Some(cpc) = lstatus
        && let Sym::Const { bytes, .. } = rhs
        && !bytes.is_empty()
        && op == CmpOp::Eq
    {
        out.push(GuardCandidate {
            kind: GuardKind::CallSuccess { call_pc: cpc },
            raw_bad_when_true: false,
        });
    }
    if let Some(cpc) = rstatus
        && let Sym::Const { bytes, .. } = lhs
        && !bytes.is_empty()
        && op == CmpOp::Eq
    {
        out.push(GuardCandidate {
            kind: GuardKind::CallSuccess { call_pc: cpc },
            raw_bad_when_true: false,
        });
    }

    out
}

fn classify_condition(cond: &Sym) -> Vec<GuardCandidate> {
    match cond {
        Sym::IsZero(inner) | Sym::Not(inner) => classify_condition(inner)
            .into_iter()
            .map(|mut candidate| {
                candidate.raw_bad_when_true = !candidate.raw_bad_when_true;
                candidate
            })
            .collect(),
        Sym::Cmp { op, lhs, rhs } => classify_cmp(*op, lhs, rhs),
        Sym::OracleWord {
            call_pc,
            selector: OracleSelectorKind::ChronicleTryReadWithAge,
            word: 0,
        } => vec![GuardCandidate {
            kind: GuardKind::ChronicleIsValid { call_pc: *call_pc },
            raw_bad_when_true: false,
        }],
        Sym::CallStatus { call_pc } => vec![GuardCandidate {
            kind: GuardKind::CallSuccess { call_pc: *call_pc },
            raw_bad_when_true: false,
        }],
        Sym::StorageLoad(_) => {
            if let Some(call_pc) = find_ecrecover_word(cond) {
                vec![GuardCandidate {
                    kind: GuardKind::RedstoneSigner { call_pc },
                    raw_bad_when_true: false,
                }]
            } else {
                Vec::new()
            }
        }
        Sym::Binary {
            op: BinOp::Xor | BinOp::Sub,
            lhs,
            rhs,
        } => {
            let le = find_ecrecover_word(lhs);
            let re = find_ecrecover_word(rhs);
            let call_pc = if let Some(call_pc) = le
                && is_authorized_signer_source(rhs)
            {
                Some(call_pc)
            } else if let Some(call_pc) = re
                && is_authorized_signer_source(lhs)
            {
                Some(call_pc)
            } else {
                None
            };
            if let Some(call_pc) = call_pc {
                // XOR/SUB(recovered, signer) is truthy on mismatch.
                vec![GuardCandidate {
                    kind: GuardKind::RedstoneSigner { call_pc },
                    raw_bad_when_true: true,
                }]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn is_revert_path(cfg: &ControlFlowGraph, start_pc: usize, reachable: &BTreeSet<usize>) -> bool {
    let mut cur = start_pc;
    let mut seen = BTreeSet::new();
    for _ in 0..8 {
        if !seen.insert(cur) || !reachable.contains(&cur) {
            return false;
        }
        let Some(block) = cfg.blocks.get(&cur) else {
            return false;
        };
        if block.ends_with_revert {
            return true;
        }
        if block.ends_with_return || block.ends_with_stop {
            return false;
        }
        if block.edges.len() != 1 {
            return false;
        }
        let edge = &block.edges[0];
        if !matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough) {
            return false;
        }
        cur = edge.target_pc;
    }
    false
}

fn collect_guards(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    branches: &[RawBranch],
) -> Vec<Guard> {
    let mut guards = BTreeSet::new();
    for branch in branches {
        let Some(block) = cfg.blocks.get(&branch.block_pc) else {
            continue;
        };
        let true_pc = block
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::ConditionalJumpTrue)
            .map(|edge| edge.target_pc);
        let false_pc = block
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::ConditionalJumpFalse)
            .map(|edge| edge.target_pc);
        let true_rev = true_pc
            .map(|pc| is_revert_path(cfg, pc, reachable))
            .unwrap_or(false);
        let false_rev = false_pc
            .map(|pc| is_revert_path(cfg, pc, reachable))
            .unwrap_or(false);
        if true_rev == false_rev {
            continue;
        }
        for candidate in classify_condition(&branch.cond) {
            let valid = if candidate.raw_bad_when_true {
                true_rev && !false_rev
            } else {
                false_rev && !true_rev
            };
            if valid {
                guards.insert(Guard {
                    kind: candidate.kind,
                    block_pc: branch.block_pc,
                    pc: branch.pc,
                });
            }
        }
    }
    guards.into_iter().collect()
}

fn downstream_sink_blocks(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    start_block: usize,
    sink_blocks: &BTreeSet<usize>,
) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if reachable.contains(&start_block) {
        visited.insert(start_block);
        queue.push_back(start_block);
    }
    while let Some(pc) = queue.pop_front() {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    let mut sinks: Vec<usize> = visited
        .into_iter()
        .filter(|pc| sink_blocks.contains(pc))
        .collect();
    if sinks.is_empty() {
        sinks.push(start_block);
    } else {
        sinks.sort_unstable();
    }
    sinks
}

/// Return true iff every sink instruction is only reachable from `entry_pc`
/// after the guard branch at `(guard_block, guard_pc)`.
fn guard_dominates_all_sinks(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    entry_pc: usize,
    guard_block: usize,
    guard_pc: usize,
    sinks: &[usize],
    sink_pcs: &BTreeMap<usize, Vec<usize>>,
) -> bool {
    let sink_set: BTreeSet<usize> = sinks.iter().copied().collect();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if reachable.contains(&entry_pc) {
        visited.insert(entry_pc);
        queue.push_back(entry_pc);
    }
    while let Some(pc) = queue.pop_front() {
        if pc == guard_block {
            // A sink executed earlier in the same basic block is not guarded.
            if sink_pcs
                .get(&pc)
                .is_some_and(|pcs| pcs.iter().any(|sink_pc| *sink_pc < guard_pc))
            {
                return false;
            }
            continue;
        }
        if sink_set.contains(&pc) {
            return false;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    true
}

fn guard_matches(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    entry_pc: usize,
    guards: &[Guard],
    sinks: &[usize],
    sink_pcs: &BTreeMap<usize, Vec<usize>>,
    predicate: impl Fn(&GuardKind) -> bool,
) -> bool {
    guards.iter().any(|guard| {
        predicate(&guard.kind)
            && guard_dominates_all_sinks(
                cfg,
                reachable,
                entry_pc,
                guard.block_pc,
                guard.pc,
                sinks,
                sink_pcs,
            )
    })
}

// ---------------------------------------------------------------------------
// Per-function detector orchestration
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    function_selector: &str,
    findings: &mut Vec<Finding>,
) {
    let reachable = cfg.reachable_from(entry_pc, MAX_FUNC_BLOCKS);
    if reachable.is_empty() {
        return;
    }

    // Bounded abstract dataflow to obtain per-block entry states.
    let mut in_states: BTreeMap<usize, State> = BTreeMap::new();
    let mut visits: BTreeMap<usize, u8> = BTreeMap::new();
    let mut queue = VecDeque::new();
    in_states.insert(entry_pc, State::default());
    queue.push_back(entry_pc);
    let mut steps = 0usize;

    while let Some(block_pc) = queue.pop_front() {
        steps += 1;
        if steps > MAX_DATAFLOW_STEPS {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(in_state) = in_states.get(&block_pc).cloned() else {
            continue;
        };
        let out_state = simulate_block(insns, block, block_pc, &in_state, None);
        for edge in &block.edges {
            let target = edge.target_pc;
            if !reachable.contains(&target) || !cfg.blocks.contains_key(&target) {
                continue;
            }
            let merged = match in_states.get(&target) {
                Some(existing) => join_states(existing, &out_state),
                None => out_state.clone(),
            };
            let changed = in_states.get(&target) != Some(&merged);
            if changed {
                in_states.insert(target, merged);
                let count = visits.entry(target).or_insert(0);
                if *count < MAX_BLOCK_VISITS {
                    *count += 1;
                    queue.push_back(target);
                }
            }
        }
    }

    // Final pass over each reachable block to collect calls, markers and branches.
    let mut collected = Collected::default();
    for &block_pc in &reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let in_state = in_states.get(&block_pc).cloned().unwrap_or_default();
        let mut effects = BlockEffects::default();
        let _ = simulate_block(insns, block, block_pc, &in_state, Some(&mut effects));
        collected.oracle_calls.extend(effects.oracle_calls);
        collected.ecrecover_calls.extend(effects.ecrecover_calls);
        collected.trailing_loads.extend(effects.trailing_loads);
        collected.branches.extend(effects.branches);
        collected.marker_pcs.extend(effects.marker_pcs);
        collected.state_mutating |= effects.state_mutating;
        collected.value_bearing |= effects.value_bearing;
        if effects.sink && !block.ends_with_revert {
            collected.sink_blocks.insert(block_pc);
            let pcs = collected.sink_pcs.entry(block_pc).or_default();
            pcs.extend(effects.sink_pcs);
            pcs.sort_unstable();
            pcs.dedup();
        }
    }

    collected.oracle_calls.sort_by_key(|c| c.pc);
    collected.oracle_calls.dedup_by_key(|c| c.pc);
    collected.ecrecover_calls.sort_by_key(|c| c.pc);
    collected.ecrecover_calls.dedup_by_key(|c| c.pc);
    collected.trailing_loads.sort_by_key(|c| c.pc);
    collected.trailing_loads.dedup_by_key(|c| c.pc);
    collected.branches.sort_by_key(|b| b.pc);
    collected.branches.dedup_by_key(|b| b.pc);
    collected.marker_pcs.sort_unstable();
    collected.marker_pcs.dedup();

    let guards = collect_guards(cfg, &reachable, &collected.branches);

    // Detector 1: PythUnsafeOrUncheckedStaleness (Critical)
    for call in &collected.oracle_calls {
        match call.selector {
            OracleSelectorKind::PythGetPriceUnsafe => {
                let sinks =
                    downstream_sink_blocks(cfg, &reachable, call.block_pc, &collected.sink_blocks);
                let fresh_ok = guard_matches(
                    cfg,
                    &reachable,
                    entry_pc,
                    &guards,
                    &sinks,
                    &collected.sink_pcs,
                    |kind| {
                        matches!(
                            kind,
                            GuardKind::PythPublishTimeFreshness { call_pc }
                                if *call_pc == call.pc
                        )
                    },
                );
                let positive_ok = guard_matches(
                    cfg,
                    &reachable,
                    entry_pc,
                    &guards,
                    &sinks,
                    &collected.sink_pcs,
                    |kind| {
                        matches!(
                            kind,
                            GuardKind::PythPositivePrice { call_pc } if *call_pc == call.pc
                        )
                    },
                );
                if !fresh_ok || !positive_ok {
                    let mut missing = Vec::new();
                    if !fresh_ok {
                        missing.push("publishTime freshness check");
                    }
                    if !positive_ok {
                        missing.push("signed positive price check");
                    }
                    findings.push(Finding {
                        detector: "PythUnsafeOrUncheckedStaleness".to_string(),
                        severity: Severity::Critical,
                        function_selector: function_selector.to_string(),
                        entry_pc,
                        pc: call.pc,
                        reason: format!("getPriceUnsafe missing {}", missing.join(" and ")),
                    });
                }
            }
            OracleSelectorKind::PythGetPrice => {
                let sinks =
                    downstream_sink_blocks(cfg, &reachable, call.block_pc, &collected.sink_blocks);
                let positive_ok = guard_matches(
                    cfg,
                    &reachable,
                    entry_pc,
                    &guards,
                    &sinks,
                    &collected.sink_pcs,
                    |kind| {
                        matches!(
                            kind,
                            GuardKind::PythPositivePrice { call_pc } if *call_pc == call.pc
                        )
                    },
                );
                if !positive_ok {
                    findings.push(Finding {
                        detector: "PythUnsafeOrUncheckedStaleness".to_string(),
                        severity: Severity::Critical,
                        function_selector: function_selector.to_string(),
                        entry_pc,
                        pc: call.pc,
                        reason: format!(
                            "{} missing signed positive price check",
                            selector_name(call.selector)
                        ),
                    });
                }
            }
            OracleSelectorKind::PythGetPriceNoOlderThan
            | OracleSelectorKind::PythGetEmaPriceNoOlderThan => {
                let sinks =
                    downstream_sink_blocks(cfg, &reachable, call.block_pc, &collected.sink_blocks);
                let positive_ok = guard_matches(
                    cfg,
                    &reachable,
                    entry_pc,
                    &guards,
                    &sinks,
                    &collected.sink_pcs,
                    |kind| {
                        matches!(
                            kind,
                            GuardKind::PythPositivePrice { call_pc } if *call_pc == call.pc
                        )
                    },
                );
                let bad_max_age = call.max_age.filter(|age| *age == 0 || *age > 86_400);
                if !positive_ok || bad_max_age.is_some() {
                    let mut missing = Vec::new();
                    if !positive_ok {
                        missing.push("signed positive price check".to_string());
                    }
                    if let Some(age) = bad_max_age {
                        missing.push(format!(
                            "bounded maxAge freshness check (hardcoded maxAge={age})"
                        ));
                    }
                    findings.push(Finding {
                        detector: "PythUnsafeOrUncheckedStaleness".to_string(),
                        severity: Severity::Critical,
                        function_selector: function_selector.to_string(),
                        entry_pc,
                        pc: call.pc,
                        reason: format!(
                            "{} missing {}",
                            selector_name(call.selector),
                            missing.join(" and ")
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    // Detector 2: PythMissingConfidenceRatioCheck (High)
    let uses_pyth_price = collected
        .oracle_calls
        .iter()
        .any(|call| call.selector.is_pyth_price());
    if uses_pyth_price && (collected.state_mutating || collected.value_bearing) {
        for call in &collected.oracle_calls {
            if !call.selector.is_pyth_price() {
                continue;
            }
            let sinks =
                downstream_sink_blocks(cfg, &reachable, call.block_pc, &collected.sink_blocks);
            let conf_ok = guard_matches(
                cfg,
                &reachable,
                entry_pc,
                &guards,
                &sinks,
                &collected.sink_pcs,
                |kind| {
                    matches!(
                        kind,
                        GuardKind::PythConfidenceRatio { call_pc } if *call_pc == call.pc
                    )
                },
            );
            if !conf_ok {
                findings.push(Finding {
                    detector: "PythMissingConfidenceRatioCheck".to_string(),
                    severity: Severity::High,
                    function_selector: function_selector.to_string(),
                    entry_pc,
                    pc: call.pc,
                    reason: format!(
                        "state-mutating function consumes {} Price without confidence ratio check",
                        selector_name(call.selector)
                    ),
                });
            }
        }
    }

    // Detector 3: RedstoneMissingTimestampOrSignerCheck (Critical)
    if let (Some(&marker_pc), Some(trailing)) = (
        collected.marker_pcs.first(),
        collected.trailing_loads.first(),
    ) {
        let signer_ok = collected.ecrecover_calls.iter().any(|ec| {
            let sinks =
                downstream_sink_blocks(cfg, &reachable, ec.block_pc, &collected.sink_blocks);
            guard_matches(
                cfg,
                &reachable,
                entry_pc,
                &guards,
                &sinks,
                &collected.sink_pcs,
                |kind| {
                    matches!(
                        kind,
                        GuardKind::RedstoneSigner { call_pc } if *call_pc == ec.pc
                    )
                },
            )
        });
        let sinks =
            downstream_sink_blocks(cfg, &reachable, trailing.block_pc, &collected.sink_blocks);
        let timestamp_ok = guard_matches(
            cfg,
            &reachable,
            entry_pc,
            &guards,
            &sinks,
            &collected.sink_pcs,
            |kind| matches!(kind, GuardKind::RedstoneTimestampFreshness),
        );
        if !signer_ok || !timestamp_ok {
            let mut missing = Vec::new();
            if !signer_ok {
                missing.push("authorized signer check via ecrecover");
            }
            if !timestamp_ok {
                missing.push("RedStone timestamp freshness check");
            }
            findings.push(Finding {
                detector: "RedstoneMissingTimestampOrSignerCheck".to_string(),
                severity: Severity::Critical,
                function_selector: function_selector.to_string(),
                entry_pc,
                pc: trailing.pc.min(marker_pc),
                reason: format!(
                    "RedStone trailing calldata missing {}",
                    missing.join(" and ")
                ),
            });
        }
    }

    // Detector 4: ChronicleOrPullOracleUncheckedValidityOrStatus (High)
    for call in &collected.oracle_calls {
        let sinks = downstream_sink_blocks(cfg, &reachable, call.block_pc, &collected.sink_blocks);
        if call.selector == OracleSelectorKind::ChronicleTryReadWithAge {
            let valid_ok = guard_matches(
                cfg,
                &reachable,
                entry_pc,
                &guards,
                &sinks,
                &collected.sink_pcs,
                |kind| {
                    matches!(
                        kind,
                        GuardKind::ChronicleIsValid { call_pc } if *call_pc == call.pc
                    )
                },
            );
            let age_ok = guard_matches(
                cfg,
                &reachable,
                entry_pc,
                &guards,
                &sinks,
                &collected.sink_pcs,
                |kind| {
                    matches!(
                        kind,
                        GuardKind::ChronicleAgeFreshness { call_pc } if *call_pc == call.pc
                    )
                },
            );
            if !valid_ok || !age_ok {
                let mut missing = Vec::new();
                if !valid_ok {
                    missing.push("isValid flag check");
                }
                if !age_ok {
                    missing.push("age freshness check");
                }
                findings.push(Finding {
                    detector: "ChronicleOrPullOracleUncheckedValidityOrStatus".to_string(),
                    severity: Severity::High,
                    function_selector: function_selector.to_string(),
                    entry_pc,
                    pc: call.pc,
                    reason: format!("tryReadWithAge missing {}", missing.join(" and ")),
                });
            }
        } else if call.selector == OracleSelectorKind::ChronicleReadWithAge {
            // readWithAge() returns (value, age): reverts internally when
            // invalid, so it only needs an age freshness check (not isValid).
            let age_ok = guard_matches(
                cfg,
                &reachable,
                entry_pc,
                &guards,
                &sinks,
                &collected.sink_pcs,
                |kind| {
                    matches!(
                        kind,
                        GuardKind::ChronicleAgeFreshness { call_pc } if *call_pc == call.pc
                    )
                },
            );
            if !age_ok {
                findings.push(Finding {
                    detector: "ChronicleOrPullOracleUncheckedValidityOrStatus".to_string(),
                    severity: Severity::High,
                    function_selector: function_selector.to_string(),
                    entry_pc,
                    pc: call.pc,
                    reason: "readWithAge missing age freshness check".to_string(),
                });
            }
        }
        let status_ok = guard_matches(
            cfg,
            &reachable,
            entry_pc,
            &guards,
            &sinks,
            &collected.sink_pcs,
            |kind| {
                matches!(
                    kind,
                    GuardKind::CallSuccess { call_pc } if *call_pc == call.pc
                )
            },
        );
        if !status_ok {
            findings.push(Finding {
                detector: "ChronicleOrPullOracleUncheckedValidityOrStatus".to_string(),
                severity: Severity::High,
                function_selector: function_selector.to_string(),
                entry_pc,
                pc: call.pc,
                reason: format!(
                    "{} STATICCALL/CALL return status is unchecked",
                    selector_name(call.selector)
                ),
            });
        }
    }
}

fn selector_name(selector: OracleSelectorKind) -> &'static str {
    match selector {
        OracleSelectorKind::PythGetPriceUnsafe => "getPriceUnsafe(bytes32)",
        OracleSelectorKind::PythGetPrice => "getPrice(bytes32)",
        OracleSelectorKind::PythGetPriceNoOlderThan => "getPriceNoOlderThan(bytes32,uint256)",
        OracleSelectorKind::PythGetEmaPriceNoOlderThan => "getEmaPriceNoOlderThan(bytes32,uint256)",
        OracleSelectorKind::PythUpdatePriceFeeds => "updatePriceFeeds(bytes[])",
        OracleSelectorKind::ChronicleReadWithAge => "readWithAge()",
        OracleSelectorKind::ChronicleTryReadWithAge => "tryReadWithAge()",
    }
}

// ---------------------------------------------------------------------------
// Public entrypoint
// ---------------------------------------------------------------------------

/// Run the pull-oracle security analyzer over raw runtime bytecode.
pub fn analyze_pull_oracle_risks(raw_bytecode: &[u8]) -> PullOracleReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let mut findings = Vec::new();

    if analysis.dispatch.functions.is_empty() {
        analyze_function(&insns, &cfg, 0, "fallback", &mut findings);
    } else {
        for function in &analysis.dispatch.functions {
            analyze_function(
                &insns,
                &cfg,
                function.entry_pc,
                &function.selector,
                &mut findings,
            );
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.detector.cmp(&b.detector))
            .then_with(|| a.function_selector.cmp(&b.function_selector))
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    findings.dedup();
    let overall_severity = findings.first().map(|finding| finding.severity);

    PullOracleReport {
        schema_version: 1,
        codehash: analysis.codehash,
        raw_len: raw_bytecode.len(),
        exec_len: analysis.exec_len,
        findings,
        overall_severity,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler helpers
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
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

    fn push(&mut self, immediate: &[u8]) {
        assert!((1..=32).contains(&immediate.len()));
        self.code.push(0x5f + immediate.len() as u8);
        self.code.extend_from_slice(immediate);
    }

    fn push_u8(&mut self, value: u8) {
        self.push(&[value]);
    }

    fn push_uint(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        self.push(&bytes[first..]);
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.push(&value);
    }

    fn push9(&mut self, value: [u8; 9]) {
        self.push(&value);
    }

    fn push20(&mut self, value: [u8; 20]) {
        self.push(&value);
    }

    fn push2_label(&mut self, label: &'static str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.fixups.push((pos, label));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn jumpdest(&mut self, label: &'static str) {
        self.labels.insert(label, self.code.len());
        self.op(0x5b);
    }

    fn emit_dispatch(&mut self, entries: &[([u8; 4], &'static str)]) {
        self.op(0x5f);
        self.op(0x35);
        self.push_u8(0xe0);
        self.op(0x1c);
        for (selector, label) in entries {
            self.op(0x80);
            self.push4(*selector);
            self.op(0x14);
            self.push2_label(label);
            self.op(0x57);
        }
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label {label}"));
            let bytes = u16::try_from(target).expect("label pc exceeds PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&bytes.to_be_bytes());
        }
        self.code
    }
}

fn single_body_contract(selector: [u8; 4], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.emit_dispatch(&[(selector, "body")]);
    asm.jumpdest("body");
    body(&mut asm);
    asm.finish()
}

fn emit_resolved_revert(asm: &mut Asm, label: &'static str) {
    asm.jumpdest(label);
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xfd);
}

fn emit_selector_call(
    asm: &mut Asm,
    selector: [u8; 4],
    ret_offset: u8,
    ret_size: u8,
    target: [u8; 20],
    check_status: bool,
    revert_label: &'static str,
) {
    // Build minimal calldata with the protocol selector.
    asm.push4(selector);
    asm.push_u8(0xe0);
    asm.op(0x1b);
    asm.op(0x5f);
    asm.op(0x52);
    // STATICCALL(gas, target, argsOffset, argsSize, retOffset, retSize).
    asm.push_u8(ret_size);
    asm.push_u8(ret_offset);
    asm.push_u8(0x04);
    asm.op(0x5f);
    asm.push20(target);
    asm.op(0x5a);
    asm.op(0xfa);
    if check_status {
        asm.op(0x15); // ISZERO(status)
        asm.push2_label(revert_label);
        asm.op(0x57);
    } else {
        asm.op(0x50); // POP status
    }
}

fn emit_mload(asm: &mut Asm, offset: u8) {
    asm.push_u8(offset);
    asm.op(0x51);
}

fn emit_positive_price_guard(asm: &mut Asm, price_offset: u8, revert_label: &'static str) {
    asm.push_u8(0);
    emit_mload(asm, price_offset);
    asm.op(0x13); // SGT(price, 0)
    asm.op(0x15); // ISZERO
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_staleness_guard(
    asm: &mut Asm,
    publish_time_offset: u8,
    max_age: u8,
    revert_label: &'static str,
) {
    asm.push_u8(max_age);
    emit_mload(asm, publish_time_offset);
    asm.op(0x42); // TIMESTAMP
    asm.op(0x03); // SUB -> timestamp - publishTime
    asm.op(0x11); // GT(age, maxAge)
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_confidence_guard(
    asm: &mut Asm,
    price_offset: u8,
    conf_offset: u8,
    ratio: u8,
    revert_label: &'static str,
) {
    emit_mload(asm, price_offset);
    asm.push_u8(ratio);
    emit_mload(asm, conf_offset);
    asm.op(0x02); // MUL(conf, ratio)
    asm.op(0x11); // GT(conf*ratio, price)
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_chronicle_body(
    asm: &mut Asm,
    valid: bool,
    age: bool,
    status: bool,
    revert_label: &'static str,
) {
    emit_selector_call(
        asm,
        SEL_CHRONICLE_TRY_READ_WITH_AGE,
        0x80,
        0x60,
        [0xbb; 20],
        status,
        revert_label,
    );
    if valid {
        emit_mload(asm, 0x80);
        asm.op(0x15);
        asm.push2_label(revert_label);
        asm.op(0x57);
    }
    if age {
        emit_staleness_guard(asm, 0xc0, 0x3c, revert_label);
    }
}

fn emit_pyth_sink(asm: &mut Asm) {
    asm.push_u8(1);
    asm.op(0x5f);
    asm.op(0x55); // SSTORE(slot 0, value 1)
    asm.op(0x5f);
    asm.op(0x5f);
    asm.op(0xf3);
}

fn emit_redstone_payload_probe(asm: &mut Asm) {
    // Load trailing 9-byte magic marker via CALLDATALOAD(SUB(CALLDATASIZE, 9))
    // and SHR 184, then compare against the canonical RedStone marker.
    asm.push_u8(9);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x03); // SUB -> calldatasize - 9
    asm.op(0x35); // CALLDATALOAD
    asm.push_u8(184);
    asm.op(0x1c); // SHR(load, 184)
    asm.push9(REDSTONE_MAGIC);
    asm.op(0x14); // EQ
    asm.op(0x50); // POP (marker presence probe)
}

fn emit_redstone_timestamp_guard(asm: &mut Asm, revert_label: &'static str) {
    // Timestamp word sits 32 bytes before the 9-byte trailing marker.
    asm.push_u8(0x3c); // maxAge = 60
    asm.push_u8(41);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x03); // SUB -> calldatasize - 41
    asm.op(0x35); // CALLDATALOAD -> extracted timestamp
    asm.op(0x42); // TIMESTAMP
    asm.op(0x03); // SUB -> timestamp - extracted
    asm.op(0x11); // GT(age, maxAge)
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_ecrecover_call(asm: &mut Asm, ret_offset: u8, status: bool, revert_label: &'static str) {
    asm.push_u8(0x20);
    asm.push_u8(ret_offset);
    asm.op(0x5f);
    asm.push_u8(0x80);
    asm.push_u8(1);
    asm.op(0x5a);
    asm.op(0xfa);
    if status {
        asm.op(0x15);
        asm.push2_label(revert_label);
        asm.op(0x57);
    } else {
        asm.op(0x50);
    }
}

fn emit_ecrecover_signer_guard(asm: &mut Asm, ret_offset: u8, revert_label: &'static str) {
    emit_mload(asm, ret_offset);
    asm.push20([0xaa; 20]);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_pyth_no_older_with_max_age(
    asm: &mut Asm,
    selector: [u8; 4],
    max_age: u64,
    ret_offset: u8,
    ret_size: u8,
    revert_label: &'static str,
) {
    // selector at mem[0x00], price id at mem[0x04], maxAge at mem[0x24].
    asm.push4(selector);
    asm.push_u8(0xe0);
    asm.op(0x1b);
    asm.op(0x5f);
    asm.op(0x52);
    asm.push20([0x11; 20]);
    asm.push_u8(0x04);
    asm.op(0x52);
    asm.push_uint(max_age);
    asm.push_u8(0x24);
    asm.op(0x52);
    asm.push_u8(ret_size);
    asm.push_u8(ret_offset);
    asm.push_u8(0x44);
    asm.op(0x5f);
    asm.push20([0x11; 20]);
    asm.op(0x5a);
    asm.op(0xfa);
    asm.op(0x15);
    asm.push2_label(revert_label);
    asm.op(0x57);
}

fn emit_returndatacopy(asm: &mut Asm, dest: u8, src: u8, size: u8) {
    // Stack for RETURNDATACOPY expects destOffset on top.
    asm.push_u8(size);
    asm.push_u8(src);
    asm.push_u8(dest);
    asm.op(0x3e);
}

// ---------------------------------------------------------------------------
// Tests: selector & magic constants
// ---------------------------------------------------------------------------

#[test]
fn selector_and_magic_constants_match_keccak() {
    let selectors: [(&str, [u8; 4]); 7] = [
        ("getPriceUnsafe(bytes32)", SEL_PYTH_GET_PRICE_UNSAFE),
        ("getPrice(bytes32)", SEL_PYTH_GET_PRICE),
        (
            "getPriceNoOlderThan(bytes32,uint256)",
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
        ),
        (
            "getEmaPriceNoOlderThan(bytes32,uint256)",
            SEL_PYTH_GET_EMA_PRICE_NO_OLDER_THAN,
        ),
        ("updatePriceFeeds(bytes[])", SEL_PYTH_UPDATE_PRICE_FEEDS),
        ("readWithAge()", SEL_CHRONICLE_READ_WITH_AGE),
        ("tryReadWithAge()", SEL_CHRONICLE_TRY_READ_WITH_AGE),
    ];
    for (signature, expected) in selectors {
        assert_eq!(
            keccak4(signature),
            expected,
            "selector mismatch for {signature}"
        );
    }
    assert_eq!(REDSTONE_MAGIC.len(), 9);
    assert_eq!(hex::encode(REDSTONE_MAGIC), "000002ed57011e0000");
}

#[test]
fn empty_and_benign_bytecode_is_clean() {
    let report = analyze_pull_oracle_risks(&[]);
    assert!(report.findings.is_empty());
    assert_eq!(report.overall_severity, None);

    let benign = single_body_contract([0x18, 0x16, 0x0d, 0xdd], |a| {
        a.op(0x5f);
        a.op(0x00);
    });
    let report = analyze_pull_oracle_risks(&benign);
    assert!(report.findings.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: Pyth detectors & negative controls
// ---------------------------------------------------------------------------

#[test]
fn pyth_clean_get_price_no_older_than_with_positive_and_conf_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn pyth_clean_get_price_unsafe_with_publish_time_positive_and_conf_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_staleness_guard(a, 0xe0, 0x3c, "rev");
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn pyth_get_price_unsafe_missing_publish_time_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness" && f.severity == Severity::Critical
    }));
    assert_eq!(report.overall_severity, Some(Severity::Critical));
}

#[test]
fn pyth_get_price_unsafe_missing_signed_positive_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_staleness_guard(a, 0xe0, 0x3c, "rev");
        // Unsigned GT(price, 0) must NOT satisfy the signed int64 check.
        a.push_u8(0);
        emit_mload(a, 0x80);
        a.op(0x11); // GT unsigned
        a.op(0x15);
        a.push2_label("rev");
        a.op(0x57);
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness"
            && f.severity == Severity::Critical
            && f.reason.contains("positive")
    }));
}

#[test]
fn pyth_get_price_unsafe_inverted_staleness_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        // Inverted polarity: age < maxAge reverts.
        a.push_u8(0x3c);
        emit_mload(a, 0xe0);
        a.op(0x42);
        a.op(0x03);
        a.op(0x10); // LT(age, maxAge)
        a.push2_label("rev");
        a.op(0x57);
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness" && f.reason.contains("freshness")
    }));
}

#[test]
fn pyth_get_price_no_older_than_missing_positive_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness" && f.severity == Severity::Critical
    }));
}

#[test]
fn pyth_ema_missing_positive_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_EMA_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness" && f.severity == Severity::Critical
    }));
}

#[test]
fn pyth_missing_confidence_ratio_in_state_mutating_function_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythMissingConfidenceRatioCheck" && f.severity == Severity::High
    }));
    assert_eq!(report.overall_severity, Some(Severity::High));
}

#[test]
fn pyth_inverted_confidence_guard_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        // Inverted: revert when conf*ratio < price (a fresh/safe condition).
        emit_mload(a, 0x80);
        a.push_u8(5);
        emit_mload(a, 0xa0);
        a.op(0x02); // MUL(conf, ratio)
        a.op(0x10); // LT(conf*ratio, price)
        a.push2_label("rev");
        a.op(0x57);
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythMissingConfidenceRatioCheck" && f.severity == Severity::High
    }));
}

#[test]
fn pyth_read_only_view_quote_without_conf_is_not_flagged() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_mload(a, 0x80);
        a.op(0x5f);
        a.op(0x52);
        a.push_u8(0x20);
        a.op(0x5f);
        a.op(0xf3); // RETURN
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| { f.detector == "PythMissingConfidenceRatioCheck" }),
        "view quote false positive: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.detector != "PythUnsafeOrUncheckedStaleness")
    );
}

#[test]
fn pyth_clean_slt_zero_price_alternative_form_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        // SLT(0, price) == 0 < price signed.
        emit_mload(a, 0x80);
        a.push_u8(0);
        a.op(0x12);
        a.op(0x15);
        a.push2_label("rev");
        a.op(0x57);
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: Chronicle detector & unchecked status
// ---------------------------------------------------------------------------

#[test]
fn chronicle_clean_try_read_with_age_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_chronicle_body(a, true, true, true, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn chronicle_missing_is_valid_check_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_chronicle_body(a, false, true, true, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.severity == Severity::High
            && f.reason.contains("isValid")
    }));
}

#[test]
fn chronicle_missing_age_freshness_check_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_chronicle_body(a, true, false, true, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.severity == Severity::High
            && f.reason.contains("age")
    }));
}

#[test]
fn chronicle_inverted_is_valid_check_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_CHRONICLE_TRY_READ_WITH_AGE,
            0x80,
            0x60,
            [0xbb; 20],
            true,
            "rev",
        );
        // Inverted: ISZERO(isValid) jumps to OK path, valid falls into REVERT.
        emit_mload(a, 0x80);
        a.op(0x15);
        a.push2_label("ok_path");
        a.op(0x57);
        a.op(0x5f);
        a.op(0x5f);
        a.op(0xfd);
        a.jumpdest("ok_path");
        emit_staleness_guard(a, 0xc0, 0x3c, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.reason.contains("isValid")
    }));
}

#[test]
fn pyth_unchecked_call_status_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            false,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.severity == Severity::High
            && f.reason.contains("status")
    }));
}

#[test]
fn pyth_inverted_call_status_guard_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        // Build call manually: status is truthy on success, yet jumps to REVERT.
        asm_pyth_call_no_status_check(a, SEL_PYTH_GET_PRICE_NO_OLDER_THAN);
        a.push2_label("rev");
        a.op(0x57); // JUMPI on raw status: success -> revert (inverted)
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.reason.contains("status")
    }));
}

fn asm_pyth_call_no_status_check(asm: &mut Asm, selector: [u8; 4]) {
    asm.push4(selector);
    asm.push_u8(0xe0);
    asm.op(0x1b);
    asm.op(0x5f);
    asm.op(0x52);
    asm.push_u8(0x80);
    asm.push_u8(0x80);
    asm.push_u8(0x04);
    asm.op(0x5f);
    asm.push20([0x11; 20]);
    asm.op(0x5a);
    asm.op(0xfa);
}

#[test]
fn pyth_non_dominating_call_status_guard_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        asm_pyth_call_no_status_check(a, SEL_PYTH_GET_PRICE_NO_OLDER_THAN);
        // Branch on CALLER; only one branch checks call status, then merge.
        a.op(0x33);
        a.op(0x15);
        a.push2_label("else_branch");
        a.op(0x57);
        a.op(0x15); // ISZERO(status) in then-branch only
        a.push2_label("rev");
        a.op(0x57);
        a.push2_label("merge");
        a.op(0x56);
        a.jumpdest("else_branch");
        a.op(0x50); // POP status on unchecked branch
        a.jumpdest("merge");
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.reason.contains("status")
    }));
}

// ---------------------------------------------------------------------------
// Tests: RedStone detector & negative controls
// ---------------------------------------------------------------------------

#[test]
fn redstone_clean_ecrecover_signer_and_timestamp_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_ecrecover_signer_guard(a, 0xc0, "rev");
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn redstone_missing_signer_check_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck"
            && f.severity == Severity::Critical
            && f.reason.contains("signer")
    }));
}

#[test]
fn redstone_ecrecover_without_signer_comparison_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_mload(a, 0xc0);
        a.op(0x50); // recovered signer discarded
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck" && f.reason.contains("signer")
    }));
}

#[test]
fn redstone_missing_timestamp_check_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_ecrecover_signer_guard(a, 0xc0, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck" && f.reason.contains("timestamp")
    }));
}

#[test]
fn redstone_inverted_timestamp_check_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_ecrecover_signer_guard(a, 0xc0, "rev");
        // Inverted: revert when timestamp age < maxAge.
        a.push_u8(0x3c);
        a.push_u8(41);
        a.op(0x36);
        a.op(0x03);
        a.op(0x35);
        a.op(0x42);
        a.op(0x03);
        a.op(0x10); // LT(age, maxAge)
        a.push2_label("rev");
        a.op(0x57);
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck" && f.reason.contains("timestamp")
    }));
}

#[test]
fn data_section_marker_and_selectors_are_not_flagged() {
    let mut raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_pyth_sink(a);
    });
    // Unreachable trailing data after RETURN with fake RedStone marker and Pyth selector.
    raw.push(0x68);
    raw.extend_from_slice(&REDSTONE_MAGIC);
    raw.extend_from_slice(&[0x63]);
    raw.extend_from_slice(&SEL_PYTH_GET_PRICE_UNSAFE);
    raw.extend_from_slice(&[
        0x5f, 0x52, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xfa, 0x50, 0x5f, 0x51, 0x60, 0x01, 0x55, 0x00,
    ]);
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn unreachable_after_stop_oracle_code_is_not_flagged() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        a.op(0x00); // STOP before any oracle use
        asm_pyth_call_no_status_check(a, SEL_PYTH_GET_PRICE_UNSAFE);
        a.op(0x5f);
        a.op(0x52);
        emit_pyth_sink(a);
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Tests: determinism, adversarial latency bounds
// ---------------------------------------------------------------------------

#[test]
fn deterministic_json_report_and_hex_entrypoint() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            false,
            "rev",
        );
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report_a = analyze_pull_oracle_risks(&raw);
    let report_b = analyze_pull_oracle_risks(&raw);
    assert_eq!(report_a, report_b);
    assert!(report_a.findings.len() >= 3);
    assert_eq!(report_a.overall_severity, Some(Severity::Critical));

    // Findings sorted by severity (Critical before High).
    let mut last_rank = 3u8;
    for finding in &report_a.findings {
        let rank = match finding.severity {
            Severity::Critical => 2,
            Severity::High => 1,
        };
        assert!(rank <= last_rank);
        last_rank = rank;
    }

    let json_a = serde_json::to_string(&report_a).expect("serialize report");
    let json_b = serde_json::to_string(&report_b).expect("serialize report");
    assert_eq!(json_a, json_b);
    let round_trip: PullOracleReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(round_trip, report_a);

    let hex = format!("0x{}", hex::encode(&raw));
    let from_hex = analyze_pull_oracle_hex(&hex).expect("hex analysis");
    assert_eq!(from_hex, report_a);
    assert!(analyze_pull_oracle_hex("zz").is_err());
}

#[test]
fn adversarial_24kib_unreachable_payload_is_bounded() {
    const TARGET: usize = 24 * 1024;
    let mut raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        a.op(0x00);
    });
    while raw.len() < TARGET {
        raw.push(0x68);
        raw.extend_from_slice(&REDSTONE_MAGIC);
        raw.push(0x63);
        raw.extend_from_slice(&SEL_PYTH_GET_PRICE_UNSAFE);
        raw.push(0x63);
        raw.extend_from_slice(&ALIAS_PYTH_GET_PRICE_UNSAFE);
        raw.push(0x63);
        raw.extend_from_slice(&ALIAS_CHRONICLE_TRY_READ_WITH_AGE);
        raw.extend_from_slice(&[0x5f, 0x52, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xfa, 0x50]);
        raw.push(0x00);
    }
    raw.truncate(TARGET);
    assert_eq!(raw.len(), TARGET);
    let started = Instant::now();
    let report = analyze_pull_oracle_risks(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24kib_dense_cfg_is_bounded() {
    const TARGET: usize = 24 * 1024;
    let mut asm = Asm::new();
    asm.emit_dispatch(&[([0x12, 0x34, 0x56, 0x78], "body")]);
    asm.jumpdest("body");
    // Many JUMPDEST-delimited blocks with dead/simple arithmetic to stress the CFG walk.
    let mut idx = 0u8;
    while asm.code.len() < TARGET - 64 {
        asm.op(0x5b);
        asm.push_u8(idx);
        asm.op(0x50);
        idx = idx.wrapping_add(1);
    }
    asm.op(0x00);
    let raw = asm.finish();
    let started = Instant::now();
    let report = analyze_pull_oracle_risks(&raw);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB dense CFG analysis took {elapsed:?}"
    );
    assert_eq!(report.raw_len, raw.len());
    assert!(report.findings.is_empty());
}

#[test]
fn pyth_lt_price_confidence_ratio_form_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        // LT(price, MUL(conf, ratio)) -> REVERT (equivalent ratio check).
        a.push_u8(5);
        emit_mload(a, 0xa0);
        a.op(0x02);
        emit_mload(a, 0x80);
        // Stack: [conf*ratio, price]; LT pops price < conf*ratio.
        a.op(0x10);
        a.push2_label("rev");
        a.op(0x57);
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redstone_allowlist_mapping_signer_check_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        // mapping[recovered] lookup via keccak256(recovered || slot).
        emit_mload(a, 0xc0);
        a.op(0x5f);
        a.op(0x52); // mstore(0x00, recovered)
        a.push_u8(0x42);
        a.push_u8(0x20);
        a.op(0x52); // mstore(0x20, slot)
        a.push_u8(0x40);
        a.op(0x5f);
        a.op(0x20); // KECCAK256(0x00, 0x40)
        a.op(0x54); // SLOAD(mapping[recovered])
        a.op(0x15); // ISZERO(member)
        a.push2_label("rev");
        a.op(0x57);
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_metadata_tail_marker_is_not_flagged() {
    let mut raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_pyth_sink(a);
    });
    // Valid CBOR metadata map {"ipfs": h'<payload>'} whose 32-byte payload embeds
    // fake RedStone marker and Pyth selector bytes; stripped/unreachable data section.
    let mut payload = [0u8; 32];
    payload[..9].copy_from_slice(&REDSTONE_MAGIC);
    payload[9..13].copy_from_slice(&SEL_PYTH_GET_PRICE_UNSAFE);
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x64);
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58);
    cbor.push(0x20);
    cbor.extend_from_slice(&payload);
    let len = u16::try_from(cbor.len()).expect("fits u16");
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&len.to_be_bytes());
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.exec_len < report.raw_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn issue_alias_selectors_are_recognized() {
    let clean_alias = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&clean_alias);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let unsafe_alias = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            ALIAS_PYTH_GET_PRICE_UNSAFE,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&unsafe_alias);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness" && f.severity == Severity::Critical
    }));
}

#[test]
fn pyth_clean_iszero_slt_one_positive_guard_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        // Validity predicate ISZERO(SLT(price, 1)) == signed price > 0.
        a.push_u8(1);
        emit_mload(a, 0x80);
        a.op(0x12); // SLT(price, 1)
        a.op(0x15); // ISZERO
        a.push2_label("ok");
        a.op(0x57); // valid -> ok; invalid falls through to REVERT
        a.op(0x5f);
        a.op(0x5f);
        a.op(0xfd);
        a.jumpdest("ok");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn pyth_returndatacopy_decoding_is_clean() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        // retSize=0 so the caller must use RETURNDATACOPY to inspect the struct.
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_UNSAFE,
            0x00,
            0x00,
            [0x11; 20],
            true,
            "rev",
        );
        emit_returndatacopy(a, 0x80, 0, 0x80);
        emit_positive_price_guard(a, 0x80, "rev");
        emit_staleness_guard(a, 0xe0, 0x3c, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn pyth_clean_get_price_default_window_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(a, SEL_PYTH_GET_PRICE, 0x80, 0x80, [0x11; 20], true, "rev");
        emit_positive_price_guard(a, 0x80, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn pyth_get_price_missing_positive_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(a, SEL_PYTH_GET_PRICE, 0x80, 0x80, [0x11; 20], true, "rev");
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythUnsafeOrUncheckedStaleness"
            && f.severity == Severity::Critical
            && f.reason.contains("positive")
    }));
}

#[test]
fn pyth_no_older_than_normal_max_age_is_safe() {
    for max_age in [60u64, 300] {
        let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
            emit_pyth_no_older_with_max_age(
                a,
                ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN,
                max_age,
                0x80,
                0x80,
                "rev",
            );
            emit_positive_price_guard(a, 0x80, "rev");
            emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
            emit_pyth_sink(a);
            emit_resolved_revert(a, "rev");
        });
        let report = analyze_pull_oracle_risks(&raw);
        assert!(
            report.findings.is_empty(),
            "maxAge={max_age}: {:?}",
            report.findings
        );
    }
}

#[test]
fn pyth_no_older_than_extreme_max_age_is_critical() {
    for max_age in [0u64, 86_401, 90_000] {
        let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
            emit_pyth_no_older_with_max_age(
                a,
                ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN,
                max_age,
                0x80,
                0x80,
                "rev",
            );
            emit_positive_price_guard(a, 0x80, "rev");
            emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
            emit_pyth_sink(a);
            emit_resolved_revert(a, "rev");
        });
        let report = analyze_pull_oracle_risks(&raw);
        assert!(
            report.findings.iter().any(|f| {
                f.detector == "PythUnsafeOrUncheckedStaleness"
                    && f.severity == Severity::Critical
                    && f.reason.contains("maxAge")
            }),
            "maxAge={max_age}: {:?}",
            report.findings
        );
    }
}

#[test]
fn pyth_confidence_guard_after_sstore_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        // State sink executes before the confidence guard in the same block.
        a.push_u8(1);
        a.op(0x5f);
        a.op(0x55);
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythMissingConfidenceRatioCheck" && f.severity == Severity::High
    }));
}

#[test]
fn pyth_confidence_guard_after_call_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        // Unrelated external CALL sink precedes the confidence guard.
        a.op(0x5f); // retSize
        a.op(0x5f); // retOffset
        a.op(0x5f); // argsSize
        a.op(0x5f); // argsOffset
        a.op(0x5f); // value
        a.push20([0x22; 20]);
        a.op(0x5a); // GAS
        a.op(0xf1); // CALL
        a.op(0x50); // POP status
        emit_confidence_guard(a, 0x80, 0xa0, 5, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythMissingConfidenceRatioCheck" && f.severity == Severity::High
    }));
}

#[test]
fn pyth_inverted_confidence_gt_to_ok_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_PYTH_GET_PRICE_NO_OLDER_THAN,
            0x80,
            0x80,
            [0x11; 20],
            true,
            "rev",
        );
        emit_positive_price_guard(a, 0x80, "rev");
        // Inverted: GT(conf * ratio, price) jumps to the OK path.
        emit_mload(a, 0x80);
        a.push_u8(5);
        emit_mload(a, 0xa0);
        a.op(0x02);
        a.op(0x11); // GT(conf * ratio, price)
        a.push2_label("ok");
        a.op(0x57);
        a.op(0x5f);
        a.op(0x5f);
        a.op(0xfd);
        a.jumpdest("ok");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "PythMissingConfidenceRatioCheck" && f.severity == Severity::High
    }));
}

#[test]
fn redstone_ecrecover_compared_to_caller_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_mload(a, 0xc0);
        a.op(0x33); // CALLER is not an authorized signer source
        a.op(0x14);
        a.op(0x15);
        a.push2_label("rev");
        a.op(0x57);
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck"
            && f.severity == Severity::Critical
            && f.reason.contains("signer")
    }));
}

#[test]
fn redstone_signer_leading_zero_push20_is_safe() {
    let mut signer = [0u8; 20];
    signer[18] = 0xaa;
    signer[19] = 0xbb;
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_mload(a, 0xc0);
        a.push20(signer);
        a.op(0x14);
        a.op(0x15);
        a.push2_label("rev");
        a.op(0x57);
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redstone_timestamp_guard_after_sstore_is_critical() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        emit_ecrecover_call(a, 0xc0, true, "rev");
        emit_ecrecover_signer_guard(a, 0xc0, "rev");
        // State sink precedes the timestamp guard in the same block.
        a.push_u8(1);
        a.op(0x5f);
        a.op(0x55);
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "RedstoneMissingTimestampOrSignerCheck"
            && f.severity == Severity::Critical
            && f.reason.contains("timestamp")
    }));
}

#[test]
fn erc2771_trailing_calldata_without_redstone_marker_is_not_flagged() {
    // ERC2771Context reads CALLDATALOAD(CALLDATASIZE - 20) without the
    // RedStone trailing magic marker; it must never trigger the RedStone rule.
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        a.push_u8(20);
        a.op(0x36); // CALLDATASIZE
        a.op(0x03); // SUB -> calldatasize - 20
        a.op(0x35); // CALLDATALOAD
        a.push_u8(0);
        a.op(0x55); // SSTORE(0, trailing_sender)
        a.op(0x00);
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn redstone_ecrecover_via_call_with_signer_and_timestamp_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_redstone_payload_probe(a);
        // CALL(gas, addr=1, value=0, args=0..0x80, ret=0xc0..0xc0+0x20)
        a.push_u8(0x20);
        a.push_u8(0xc0);
        a.push_u8(0x80);
        a.op(0x5f);
        a.op(0x5f);
        a.push_u8(1);
        a.op(0x5a);
        a.op(0xf1);
        a.op(0x15);
        a.push2_label("rev");
        a.op(0x57);
        emit_ecrecover_signer_guard(a, 0xc0, "rev");
        emit_redstone_timestamp_guard(a, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn chronicle_read_with_age_2word_clean_is_safe() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_CHRONICLE_READ_WITH_AGE,
            0x80,
            0x40,
            [0xbb; 20],
            true,
            "rev",
        );
        // readWithAge() returns (value at 0x80, age at 0xa0); no isValid bool.
        emit_staleness_guard(a, 0xa0, 0x3c, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn chronicle_read_with_age_missing_age_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            ALIAS_CHRONICLE_READ_WITH_AGE,
            0x80,
            0x40,
            [0xbb; 20],
            true,
            "rev",
        );
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.severity == Severity::High
            && f.reason.contains("readWithAge")
            && f.reason.contains("age")
    }));
}

#[test]
fn chronicle_read_with_age_inverted_age_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            SEL_CHRONICLE_READ_WITH_AGE,
            0x80,
            0x40,
            [0xbb; 20],
            true,
            "rev",
        );
        a.push_u8(0x3c);
        emit_mload(a, 0xa0);
        a.op(0x42);
        a.op(0x03);
        a.op(0x10); // LT(age, maxAge) reverts on fresh instead of stale
        a.push2_label("rev");
        a.op(0x57);
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.reason.contains("readWithAge")
            && f.reason.contains("age")
    }));
}

#[test]
fn chronicle_read_with_age_unchecked_status_is_high() {
    let raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_selector_call(
            a,
            ALIAS_CHRONICLE_READ_WITH_AGE,
            0x80,
            0x40,
            [0xbb; 20],
            false,
            "rev",
        );
        emit_staleness_guard(a, 0xa0, 0x3c, "rev");
        emit_pyth_sink(a);
        emit_resolved_revert(a, "rev");
    });
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.findings.iter().any(|f| {
        f.detector == "ChronicleOrPullOracleUncheckedValidityOrStatus"
            && f.severity == Severity::High
            && f.reason.contains("status")
    }));
}

#[test]
fn cbor_metadata_alias_selectors_are_not_flagged() {
    let mut raw = single_body_contract([0x12, 0x34, 0x56, 0x78], |a| {
        emit_pyth_sink(a);
    });
    let mut payload = [0u8; 48];
    payload[..9].copy_from_slice(&REDSTONE_MAGIC);
    payload[9..13].copy_from_slice(&ALIAS_PYTH_GET_PRICE_UNSAFE);
    payload[13..17].copy_from_slice(&ALIAS_CHRONICLE_TRY_READ_WITH_AGE);
    payload[17..21].copy_from_slice(&ALIAS_CHRONICLE_READ_WITH_AGE);
    payload[21..25].copy_from_slice(&ALIAS_PYTH_GET_PRICE_NO_OLDER_THAN);
    let mut cbor = Vec::new();
    cbor.push(0xa1);
    cbor.push(0x64);
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58);
    cbor.push(0x30);
    cbor.extend_from_slice(&payload);
    let len = u16::try_from(cbor.len()).expect("fits u16");
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&len.to_be_bytes());
    let report = analyze_pull_oracle_risks(&raw);
    assert!(report.exec_len < report.raw_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
