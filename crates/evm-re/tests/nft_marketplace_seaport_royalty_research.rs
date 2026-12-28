//! Stage-3 research prototype: NFT marketplace and order-book security analyzer.
//!
//! This standalone research module lives entirely in `crates/evm-re/tests/` so it can be
//! reviewed and iterated without changing the `evm-re` library surface. It reuses the public
//! disassembler, CFG, dispatcher analysis, metadata stripping and hashing APIs from `evm-re`,
//! analyzes only statically reachable code, and emits a deterministic JSON report.
//!
//! Detectors:
//! 1. `RoyaltyExceedsSalePriceUnderflowOrGrief` (High)
//! 2. `OrderReplayOrMissingNonceInvalidation` (Critical)
//! 3. `UnprotectedCancelOrNonceIncrementHijack` (High)
//! 4. `ArbitraryCollectionTransferFromApprovalHijack` (Critical)

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// Keccak-256 verified 4-byte selectors.
const ROYALTY_INFO_SELECTOR: [u8; 4] = [0x2a, 0x55, 0x20, 0x5a];
const TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SAFE_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x42, 0x84, 0x2e, 0x0e];
const SAFE_TRANSFER_FROM_DATA_SELECTOR: [u8; 4] = [0xf2, 0x42, 0x43, 0x2a];
const CANCEL_ORDER_SELECTOR: [u8; 4] = [0x74, 0x89, 0xec, 0x23];
const INCREMENT_NONCE_SELECTOR: [u8; 4] = [0x62, 0x7c, 0xdc, 0xb9];
const CANCEL_ALL_ORDERS_SELECTOR: [u8; 4] = [0x02, 0x8a, 0xfa, 0xbf];

const NFT_TRANSFER_SELECTORS: [[u8; 4]; 3] = [
    TRANSFER_FROM_SELECTOR,
    SAFE_TRANSFER_FROM_SELECTOR,
    SAFE_TRANSFER_FROM_DATA_SELECTOR,
];

const CANCEL_OR_NONCE_SELECTORS: [[u8; 4]; 3] = [
    CANCEL_ORDER_SELECTOR,
    INCREMENT_NONCE_SELECTOR,
    CANCEL_ALL_ORDERS_SELECTOR,
];

const MAX_ANALYZED_FUNCTIONS: usize = 128;
const MAX_STATES_PER_FUNCTION: usize = 1024;
const MAX_TOTAL_BLOCK_SIMS: usize = 12_000;
const MAX_TOTAL_INSTRUCTIONS: usize = 300_000;
const MAX_FACTS: usize = 96;
const MAX_MEMORY_WORDS: usize = 192;
const MAX_STACK: usize = 256;
const MAX_EXPR_DEPTH: usize = 10;
const MAX_EQ_BFS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Detector {
    RoyaltyExceedsSalePriceUnderflowOrGrief,
    OrderReplayOrMissingNonceInvalidation,
    UnprotectedCancelOrNonceIncrementHijack,
    ArbitraryCollectionTransferFromApprovalHijack,
}

impl Detector {
    fn as_str(self) -> &'static str {
        match self {
            Detector::RoyaltyExceedsSalePriceUnderflowOrGrief => {
                "RoyaltyExceedsSalePriceUnderflowOrGrief"
            }
            Detector::OrderReplayOrMissingNonceInvalidation => {
                "OrderReplayOrMissingNonceInvalidation"
            }
            Detector::UnprotectedCancelOrNonceIncrementHijack => {
                "UnprotectedCancelOrNonceIncrementHijack"
            }
            Detector::ArbitraryCollectionTransferFromApprovalHijack => {
                "ArbitraryCollectionTransferFromApprovalHijack"
            }
        }
    }

    fn severity(self) -> Severity {
        match self {
            Detector::OrderReplayOrMissingNonceInvalidation
            | Detector::ArbitraryCollectionTransferFromApprovalHijack => Severity::Critical,
            Detector::RoyaltyExceedsSalePriceUnderflowOrGrief
            | Detector::UnprotectedCancelOrNonceIncrementHijack => Severity::High,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct SecurityFinding {
    detector: Detector,
    severity: Severity,
    pc: usize,
    related_pc: Option<usize>,
    selector: Option<String>,
    function_entry_pc: Option<usize>,
    detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SeverityCounts {
    critical: usize,
    high: usize,
    total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NftMarketplaceReport {
    schema_version: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    block_count: usize,
    function_count: usize,
    truncated: bool,
    findings: Vec<SecurityFinding>,
    counts: SeverityCounts,
}

impl NftMarketplaceReport {
    fn detector_findings(&self, detector: Detector) -> Vec<&SecurityFinding> {
        self.findings
            .iter()
            .filter(|f| f.detector == detector)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Abstract values, predicates and path facts.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const([u8; 32]),
    CalldataLoad(Option<u64>),
    CalldataSize,
    Caller,
    Origin,
    ChainId,
    Address,
    CallValue,
    Gas,
    SLoad(Box<Val>),
    TLoad(Box<Val>),
    Mapping { base_slot: u64, key: Box<Val> },
    Pred(Box<Pred>),
    Bin { op: u8, a: Box<Val>, b: Box<Val> },
    CallSuccess { call_pc: usize },
    EcrecoverResult { call_pc: usize },
    RoyaltyReceiver { call_pc: usize },
    RoyaltyAmount { call_pc: usize },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pred {
    Eq(Val, Val),
    Lt(Val, Val),
    Gt(Val, Val),
    IsZero(Val),
    Not(Box<Pred>),
    Truthy(Val),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Fact {
    Eq(Val, Val),
    Ne(Val, Val),
    Lt(Val, Val),
    Le(Val, Val),
    Gt(Val, Val),
    Ge(Val, Val),
    Zero(Val),
    NonZero(Val),
}

fn const_zero() -> Val {
    Val::Const([0u8; 32])
}

fn const_from_u64(value: u64) -> Val {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    Val::Const(word)
}

fn const_is_zero(value: &Val) -> bool {
    matches!(value, Val::Const(word) if word.iter().all(|&b| b == 0))
}

fn const_u64(value: &Val) -> Option<u64> {
    let Val::Const(word) = value else {
        return None;
    };
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(buf))
}

fn word_shl(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    for bit in 0usize..256 {
        let byte = word[31 - bit / 8];
        if (byte >> (bit % 8)) & 1 == 0 {
            continue;
        }
        let dst = bit + shift as usize;
        if dst < 256 {
            out[31 - dst / 8] |= 1u8 << (dst % 8);
        }
    }
    out
}

fn word_shr(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    for bit in 0usize..256 {
        let byte = word[31 - bit / 8];
        if (byte >> (bit % 8)) & 1 == 0 {
            continue;
        }
        let src = bit as i64 - shift as i64;
        if src >= 0 {
            let src = src as usize;
            out[31 - src / 8] |= 1u8 << (src % 8);
        }
    }
    out
}

fn word_not(word: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !word[i];
    }
    out
}

fn val_depth(value: &Val) -> usize {
    match value {
        Val::Bin { a, b, .. } => 1 + val_depth(a).max(val_depth(b)),
        Val::SLoad(slot) | Val::TLoad(slot) => 1 + val_depth(slot),
        Val::Mapping { key, .. } => 1 + val_depth(key),
        Val::Pred(pred) => 1 + pred_depth(pred),
        _ => 0,
    }
}

fn pred_depth(pred: &Pred) -> usize {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => 1 + val_depth(a).max(val_depth(b)),
        Pred::IsZero(v) | Pred::Truthy(v) => 1 + val_depth(v),
        Pred::Not(inner) => 1 + pred_depth(inner),
    }
}

fn mk_bin(op: u8, a: Val, b: Val) -> Val {
    let value = Val::Bin {
        op,
        a: Box::new(a),
        b: Box::new(b),
    };
    if val_depth(&value) <= MAX_EXPR_DEPTH {
        value
    } else {
        Val::Unknown
    }
}

fn mk_pred(pred: Pred) -> Val {
    let value = Val::Pred(Box::new(pred));
    if val_depth(&value) <= MAX_EXPR_DEPTH {
        value
    } else {
        Val::Unknown
    }
}

fn mk_sload(slot: Val) -> Val {
    let value = Val::SLoad(Box::new(slot));
    if val_depth(&value) <= MAX_EXPR_DEPTH {
        value
    } else {
        Val::Unknown
    }
}

fn mk_tload(slot: Val) -> Val {
    let value = Val::TLoad(Box::new(slot));
    if val_depth(&value) <= MAX_EXPR_DEPTH {
        value
    } else {
        Val::Unknown
    }
}

fn mk_mapping(base_slot: u64, key: Val) -> Val {
    let value = Val::Mapping {
        base_slot,
        key: Box::new(key),
    };
    if val_depth(&value) <= MAX_EXPR_DEPTH {
        value
    } else {
        Val::Unknown
    }
}

fn val_contains_chainid(value: &Val) -> bool {
    match value {
        Val::ChainId => true,
        Val::Bin { a, b, .. } => val_contains_chainid(a) || val_contains_chainid(b),
        Val::SLoad(v) | Val::TLoad(v) => val_contains_chainid(v),
        Val::Mapping { key, .. } => val_contains_chainid(key),
        Val::Pred(pred) => pred_contains_chainid(pred),
        _ => false,
    }
}

fn pred_contains_chainid(pred: &Pred) -> bool {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
            val_contains_chainid(a) || val_contains_chainid(b)
        }
        Pred::IsZero(v) | Pred::Truthy(v) => val_contains_chainid(v),
        Pred::Not(inner) => pred_contains_chainid(inner),
    }
}

fn val_contains_calldata(value: &Val) -> bool {
    match value {
        Val::CalldataLoad(_) => true,
        Val::Bin { a, b, .. } => val_contains_calldata(a) || val_contains_calldata(b),
        Val::SLoad(v) | Val::TLoad(v) => val_contains_calldata(v),
        Val::Mapping { key, .. } => val_contains_calldata(key),
        Val::Pred(pred) => pred_contains_calldata(pred),
        _ => false,
    }
}

fn pred_contains_calldata(pred: &Pred) -> bool {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
            val_contains_calldata(a) || val_contains_calldata(b)
        }
        Pred::IsZero(v) | Pred::Truthy(v) => val_contains_calldata(v),
        Pred::Not(inner) => pred_contains_calldata(inner),
    }
}

fn val_contains_caller(value: &Val) -> bool {
    match value {
        Val::Caller => true,
        Val::Bin { a, b, .. } => val_contains_caller(a) || val_contains_caller(b),
        Val::SLoad(v) | Val::TLoad(v) => val_contains_caller(v),
        Val::Mapping { key, .. } => val_contains_caller(key),
        Val::Pred(pred) => pred_contains_caller(pred),
        _ => false,
    }
}

fn pred_contains_caller(pred: &Pred) -> bool {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
            val_contains_caller(a) || val_contains_caller(b)
        }
        Pred::IsZero(v) | Pred::Truthy(v) => val_contains_caller(v),
        Pred::Not(inner) => pred_contains_caller(inner),
    }
}

fn val_contains_ecrecover(value: &Val) -> bool {
    match value {
        Val::EcrecoverResult { .. } => true,
        Val::Bin { a, b, .. } => val_contains_ecrecover(a) || val_contains_ecrecover(b),
        Val::SLoad(v) | Val::TLoad(v) => val_contains_ecrecover(v),
        Val::Mapping { key, .. } => val_contains_ecrecover(key),
        Val::Pred(pred) => pred_contains_ecrecover(pred),
        _ => false,
    }
}

fn pred_contains_ecrecover(pred: &Pred) -> bool {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
            val_contains_ecrecover(a) || val_contains_ecrecover(b)
        }
        Pred::IsZero(v) | Pred::Truthy(v) => val_contains_ecrecover(v),
        Pred::Not(inner) => pred_contains_ecrecover(inner),
    }
}

fn is_calldata_sourced(value: &Val) -> bool {
    val_contains_calldata(value) && !val_contains_caller(value) && !val_contains_ecrecover(value)
}

fn calldata_leaves(value: &Val) -> Vec<Val> {
    let mut out = Vec::new();
    let mut work = vec![value.clone()];
    let mut guard = 0usize;
    while let Some(v) = work.pop() {
        guard += 1;
        if guard > 32 {
            break;
        }
        match v {
            Val::CalldataLoad(_) => out.push(v),
            Val::Bin { a, b, .. } => {
                work.push(*a);
                work.push(*b);
            }
            Val::SLoad(inner) | Val::TLoad(inner) => work.push(*inner),
            Val::Mapping { key, .. } => work.push(*key),
            _ => {}
        }
    }
    out
}

fn apply_binop(op: u8, a: Val, b: Val) -> Val {
    // EVM arithmetic convention: `a` is top-of-stack, `b` is second-from-top.
    match op {
        0x01 => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.wrapping_add(y));
            }
            mk_bin(op, a, b)
        }
        0x02 => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.wrapping_mul(y));
            }
            mk_bin(op, a, b)
        }
        0x03 => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.wrapping_sub(y));
            }
            mk_bin(op, a, b)
        }
        0x04 => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.checked_div(y).unwrap_or(0));
            }
            mk_bin(op, a, b)
        }
        0x06 => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.checked_rem(y).unwrap_or(0));
            }
            mk_bin(op, a, b)
        }
        0x0a => {
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x.wrapping_pow(y as u32));
            }
            mk_bin(op, a, b)
        }
        0x0b => mk_bin(op, a, b),
        0x16 => {
            if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] & y[i];
                }
                return Val::Const(out);
            }
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x & y);
            }
            mk_bin(op, a, b)
        }
        0x17 => {
            if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] | y[i];
                }
                return Val::Const(out);
            }
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x | y);
            }
            mk_bin(op, a, b)
        }
        0x18 => {
            if let (Val::Const(x), Val::Const(y)) = (&a, &b) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = x[i] ^ y[i];
                }
                return Val::Const(out);
            }
            if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
                return const_from_u64(x ^ y);
            }
            mk_bin(op, a, b)
        }
        0x1a => mk_bin(op, a, b),
        0x1b => {
            if let Some(shift) = const_u64(&a)
                && let Val::Const(word) = &b
            {
                return Val::Const(word_shl(word, shift));
            }
            mk_bin(op, a, b)
        }
        0x1c => {
            if let Some(shift) = const_u64(&a)
                && let Val::Const(word) = &b
            {
                return Val::Const(word_shr(word, shift));
            }
            mk_bin(op, a, b)
        }
        0x1d => {
            if let Some(shift) = const_u64(&a)
                && let Val::Const(word) = &b
            {
                let sign = word[0] & 0x80 != 0;
                let shifted = word_shr(word, shift);
                if sign && shift < 256 {
                    let fill = word_shl(&[0xff; 32], 256 - shift.min(256));
                    let mut out = shifted;
                    for i in 0..32 {
                        out[i] |= fill[i];
                    }
                    return Val::Const(out);
                }
                return Val::Const(shifted);
            }
            mk_bin(op, a, b)
        }
        _ => mk_bin(op, a, b),
    }
}

fn emit_facts(pred: &Pred, truth: bool, out: &mut Vec<Fact>) {
    match pred {
        Pred::Not(inner) => emit_facts(inner, !truth, out),
        Pred::Eq(a, b) if truth => out.push(Fact::Eq(a.clone(), b.clone())),
        Pred::Eq(a, b) => out.push(Fact::Ne(a.clone(), b.clone())),
        Pred::Lt(a, b) if truth => out.push(Fact::Lt(a.clone(), b.clone())),
        Pred::Lt(a, b) => out.push(Fact::Ge(a.clone(), b.clone())),
        Pred::Gt(a, b) if truth => out.push(Fact::Gt(a.clone(), b.clone())),
        Pred::Gt(a, b) => out.push(Fact::Le(a.clone(), b.clone())),
        Pred::IsZero(v) if truth => out.push(Fact::Zero(v.clone())),
        Pred::IsZero(v) => out.push(Fact::NonZero(v.clone())),
        Pred::Truthy(v) if truth => out.push(Fact::NonZero(v.clone())),
        Pred::Truthy(v) => out.push(Fact::Zero(v.clone())),
    }
}

fn eq_connected(facts: &[Fact], a: &Val, b: &Val) -> bool {
    if a == b {
        return true;
    }
    let mut seen = vec![a.clone()];
    let mut cursor = 0usize;
    while cursor < seen.len() && seen.len() < MAX_EQ_BFS {
        let current = seen[cursor].clone();
        cursor += 1;
        for fact in facts {
            let Fact::Eq(x, y) = fact else {
                continue;
            };
            let other = if x == &current {
                y
            } else if y == &current {
                x
            } else {
                continue;
            };
            if other == b {
                return true;
            }
            if !seen.contains(other) {
                seen.push(other.clone());
            }
        }
    }
    false
}

fn value_matches_target(facts: &[Fact], target: &Val, candidate: &Val) -> bool {
    if eq_connected(facts, target, candidate) {
        return true;
    }
    for leaf in calldata_leaves(candidate) {
        if eq_connected(facts, target, &leaf) {
            return true;
        }
    }
    false
}

fn is_owner_value(value: &Val) -> bool {
    match value {
        Val::SLoad(_) => true,
        Val::Const(word) => word.iter().any(|&b| b != 0),
        _ => false,
    }
}

fn caller_only_owner_guard(facts: &[Fact]) -> bool {
    let caller = Val::Caller;
    for fact in facts {
        if let Fact::Eq(a, b) = fact {
            if is_owner_value(a) && eq_connected(facts, b, &caller) {
                return true;
            }
            if is_owner_value(b) && eq_connected(facts, a, &caller) {
                return true;
            }
        }
    }
    false
}

fn val_contains_value(value: &Val, target: &Val) -> bool {
    if value == target {
        return true;
    }
    match value {
        Val::Bin { a, b, .. } => val_contains_value(a, target) || val_contains_value(b, target),
        Val::SLoad(v) | Val::TLoad(v) => val_contains_value(v, target),
        Val::Mapping { key, .. } => val_contains_value(key, target),
        Val::Pred(pred) => match pred.as_ref() {
            Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
                val_contains_value(a, target) || val_contains_value(b, target)
            }
            Pred::IsZero(v) | Pred::Truthy(v) => val_contains_value(v, target),
            Pred::Not(inner) => match inner.as_ref() {
                Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
                    val_contains_value(a, target) || val_contains_value(b, target)
                }
                Pred::IsZero(v) | Pred::Truthy(v) => val_contains_value(v, target),
                Pred::Not(_) => true,
            },
        },
        _ => false,
    }
}

fn is_bound_expr(value: &Val, royalty: &Val) -> bool {
    !matches!(value, Val::Unknown) && !val_contains_value(value, royalty)
}

fn has_royalty_bound(facts: &[Fact], royalty: &Val) -> bool {
    for fact in facts {
        match fact {
            Fact::Le(a, b) | Fact::Lt(a, b) if a == royalty && is_bound_expr(b, royalty) => {
                return true;
            }
            Fact::Ge(a, b) | Fact::Gt(a, b) if b == royalty && is_bound_expr(a, royalty) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn contains_sload_of(value: &Val, wanted_slot: &Val) -> bool {
    match value {
        Val::SLoad(slot) => slot.as_ref() == wanted_slot,
        Val::Bin { a, b, .. } => {
            contains_sload_of(a, wanted_slot) || contains_sload_of(b, wanted_slot)
        }
        Val::Pred(pred) => match pred.as_ref() {
            Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
                contains_sload_of(a, wanted_slot) || contains_sload_of(b, wanted_slot)
            }
            Pred::IsZero(v) | Pred::Truthy(v) => contains_sload_of(v, wanted_slot),
            Pred::Not(inner) => contains_sload_of_pred(inner, wanted_slot),
        },
        _ => false,
    }
}

fn contains_sload_of_pred(pred: &Pred, wanted_slot: &Val) -> bool {
    match pred {
        Pred::Eq(a, b) | Pred::Lt(a, b) | Pred::Gt(a, b) => {
            contains_sload_of(a, wanted_slot) || contains_sload_of(b, wanted_slot)
        }
        Pred::IsZero(v) | Pred::Truthy(v) => contains_sload_of(v, wanted_slot),
        Pred::Not(inner) => contains_sload_of_pred(inner, wanted_slot),
    }
}

fn is_add_containing_sload(value: &Val, wanted_slot: &Val) -> bool {
    let Val::Bin { op, a, b } = value else {
        return false;
    };
    *op == 0x01 && (contains_sload_of(a, wanted_slot) || contains_sload_of(b, wanted_slot))
}

fn is_definitely_zero(value: &Val) -> bool {
    const_is_zero(value)
}

fn valid_persistent_invalidation(facts: &[Fact], slot: &Val, written: &Val) -> bool {
    if matches!(slot, Val::Unknown) || is_definitely_zero(written) {
        return false;
    }
    for fact in facts {
        match fact {
            Fact::Zero(v) => {
                if let Val::SLoad(inner) = v
                    && inner.as_ref() == slot
                {
                    return true;
                }
            }
            Fact::Eq(a, b) => {
                let sload = if const_is_zero(a) {
                    Some(b)
                } else if const_is_zero(b) {
                    Some(a)
                } else {
                    None
                };
                if let Some(Val::SLoad(inner)) = sload
                    && inner.as_ref() == slot
                {
                    return true;
                }
            }
            Fact::Le(a, _) | Fact::Lt(a, _) if is_add_containing_sload(a, slot) && a == written => {
                // `a <= b` (or strict): the smaller side is bounded by the larger,
                // and the bounded accumulator must be the exact value persisted.
                return true;
            }
            Fact::Ge(_, b) | Fact::Gt(_, b) if is_add_containing_sload(b, slot) && b == written => {
                // `a >= b` (or strict): the smaller right side is bounded by the left,
                // and the bounded accumulator must be the exact value persisted.
                return true;
            }
            _ => {}
        }
    }
    false
}

fn selector_from_word(word: &[u8; 32]) -> Option<[u8; 4]> {
    if word[4..].iter().all(|&b| b == 0) && word[..4].iter().any(|&b| b != 0) {
        return Some([word[0], word[1], word[2], word[3]]);
    }
    if word[..28].iter().all(|&b| b == 0) && word[28..].iter().any(|&b| b != 0) {
        return Some([word[28], word[29], word[30], word[31]]);
    }
    None
}

fn extract_call_selector(memory: &BTreeMap<u64, Val>, args_offset: &Val) -> Option<[u8; 4]> {
    let offset = const_u64(args_offset)?;
    let Val::Const(word) = memory.get(&offset)? else {
        return None;
    };
    selector_from_word(word)
}

fn selector_hex_bytes(selector: &str) -> Option<[u8; 4]> {
    let stripped = selector.strip_prefix("0x")?;
    if stripped.len() != 8 {
        return None;
    }
    let mut out = [0u8; 4];
    for i in 0..4 {
        out[i] = u8::from_str_radix(&stripped[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn is_nft_transfer_selector(selector: [u8; 4]) -> bool {
    NFT_TRANSFER_SELECTORS.contains(&selector)
}

fn is_cancel_or_nonce_selector(selector: Option<[u8; 4]>) -> bool {
    selector.is_some_and(|s| CANCEL_OR_NONCE_SELECTORS.contains(&s))
}

// ---------------------------------------------------------------------------
// Bounded path-sensitive symbolic simulation.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastCallKind {
    Ecrecover,
    Royalty,
    Other,
}

#[derive(Debug, Clone)]
struct LastCall {
    pc: usize,
    kind: LastCallKind,
}

#[derive(Debug, Clone)]
struct RoyaltyCall {
    pc: usize,
    sale_price: Val,
}

#[derive(Debug, Clone)]
struct TransferSnapshot {
    pc: usize,
    valid_invalidation_before: bool,
    chainid_bound_before: bool,
}

#[derive(Debug, Clone)]
struct PendingFinding {
    detector: Detector,
    pc: usize,
    related_pc: Option<usize>,
    detail: String,
}

#[derive(Debug, Clone)]
struct PathState {
    stack: Vec<Val>,
    memory: BTreeMap<u64, Val>,
    facts: Vec<Fact>,
    pending: Vec<PendingFinding>,
    royalty_calls: Vec<RoyaltyCall>,
    ecrecover_pcs: Vec<usize>,
    transfers: Vec<TransferSnapshot>,
    valid_invalidation_seen: bool,
    chainid_seen: bool,
    chainid_used: bool,
    last_call: Option<LastCall>,
    visited: BTreeSet<usize>,
}

impl PathState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            memory: BTreeMap::new(),
            facts: Vec::new(),
            pending: Vec::new(),
            royalty_calls: Vec::new(),
            ecrecover_pcs: Vec::new(),
            transfers: Vec::new(),
            valid_invalidation_seen: false,
            chainid_seen: false,
            chainid_used: false,
            last_call: None,
            visited: BTreeSet::new(),
        }
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or(Val::Unknown)
    }

    fn push(&mut self, value: Val) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(value);
        }
    }

    fn mem_get(&self, offset: u64) -> Val {
        self.memory.get(&offset).cloned().unwrap_or_else(const_zero)
    }

    fn mem_set(&mut self, offset: u64, value: Val) {
        if self.memory.len() < MAX_MEMORY_WORDS || self.memory.contains_key(&offset) {
            self.memory.insert(offset, value);
        }
    }

    fn add_fact(&mut self, fact: Fact) {
        if self.facts.contains(&fact) {
            return;
        }
        if self.facts.len() < MAX_FACTS {
            self.facts.push(fact);
        }
    }

    fn add_pred_fact(&mut self, pred: &Pred, truth: bool) {
        let mut facts = Vec::new();
        emit_facts(pred, truth, &mut facts);
        for fact in facts {
            self.add_fact(fact);
        }
    }

    fn mark_chainid_used(&mut self, value: &Val) {
        if val_contains_chainid(value) {
            self.chainid_used = true;
        }
    }

    fn add_pending(
        &mut self,
        detector: Detector,
        pc: usize,
        related_pc: Option<usize>,
        detail: String,
    ) {
        if self.pending.len() < 64 {
            self.pending.push(PendingFinding {
                detector,
                pc,
                related_pc,
                detail,
            });
        }
    }
}

#[derive(Default)]
struct Budget {
    block_sims: usize,
    instructions: usize,
    truncated: bool,
}

impl Budget {
    fn exhausted(&self) -> bool {
        self.truncated
            || self.block_sims >= MAX_TOTAL_BLOCK_SIMS
            || self.instructions >= MAX_TOTAL_INSTRUCTIONS
    }
}

#[derive(Debug)]
struct FnContext<'a> {
    selector: Option<&'a str>,
    selector4: Option<[u8; 4]>,
    entry_pc: usize,
}

enum BlockOutcome {
    Success(PathState),
    Revert,
    Dead,
    Truncated,
    Branch(Vec<(usize, PathState)>),
}

fn analyze_nft_marketplace(raw_bytecode: &[u8]) -> NftMarketplaceReport {
    let (base, insns, cfg) = analyze_bytecode(raw_bytecode);
    let mut budget = Budget::default();
    let mut findings: BTreeSet<SecurityFinding> = BTreeSet::new();

    if raw_bytecode.is_empty() {
        return finish_report(&base, &findings, false);
    }

    if base.dispatch.functions.is_empty() {
        let ctx = FnContext {
            selector: None,
            selector4: None,
            entry_pc: 0,
        };
        analyze_function(&ctx, &insns, &cfg, &mut budget, &mut findings);
    } else {
        for function in base.dispatch.functions.iter().take(MAX_ANALYZED_FUNCTIONS) {
            let ctx = FnContext {
                selector: Some(function.selector.as_str()),
                selector4: selector_hex_bytes(&function.selector),
                entry_pc: function.entry_pc,
            };
            analyze_function(&ctx, &insns, &cfg, &mut budget, &mut findings);
            if budget.exhausted() {
                budget.truncated = true;
                break;
            }
        }
    }

    finish_report(&base, &findings, budget.truncated)
}

fn finish_report(
    base: &evm_re::ContractAnalysis,
    findings: &BTreeSet<SecurityFinding>,
    truncated: bool,
) -> NftMarketplaceReport {
    let mut sorted: Vec<SecurityFinding> = findings.iter().cloned().collect();
    sorted.sort_by(|a, b| {
        let rank = |s: Severity| match s {
            Severity::Critical => 0,
            Severity::High => 1,
        };
        rank(a.severity)
            .cmp(&rank(b.severity))
            .then_with(|| a.detector.as_str().cmp(b.detector.as_str()))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.related_pc.cmp(&b.related_pc))
            .then_with(|| a.selector.cmp(&b.selector))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    let mut counts = SeverityCounts::default();
    for finding in &sorted {
        match finding.severity {
            Severity::Critical => counts.critical += 1,
            Severity::High => counts.high += 1,
        }
        counts.total += 1;
    }
    NftMarketplaceReport {
        schema_version: "nft-marketplace-security-research-v1".to_string(),
        codehash: base.codehash.clone(),
        raw_len: base.raw_len,
        exec_len: base.exec_len,
        instruction_count: base.instruction_count,
        block_count: base.block_count,
        function_count: base.dispatch.functions.len(),
        truncated,
        findings: sorted,
        counts,
    }
}

fn analyze_function(
    ctx: &FnContext<'_>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    budget: &mut Budget,
    findings: &mut BTreeSet<SecurityFinding>,
) {
    let mut work: Vec<(usize, PathState)> = vec![(ctx.entry_pc, PathState::new())];
    let mut states_explored = 0usize;

    while let Some((block_pc, mut state)) = work.pop() {
        if budget.exhausted() {
            budget.truncated = true;
            break;
        }
        if states_explored >= MAX_STATES_PER_FUNCTION || work.len() > MAX_STATES_PER_FUNCTION {
            budget.truncated = true;
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        if !state.visited.insert(block_pc) {
            continue;
        }
        states_explored += 1;
        budget.block_sims += 1;

        match simulate_block(insns, block, state, ctx, budget) {
            BlockOutcome::Success(state) => {
                emit_success(ctx, &state, findings);
            }
            BlockOutcome::Revert | BlockOutcome::Dead => {}
            BlockOutcome::Truncated => {
                budget.truncated = true;
                break;
            }
            BlockOutcome::Branch(successors) => {
                for (target_pc, successor_state) in successors {
                    if budget.exhausted() {
                        budget.truncated = true;
                        break;
                    }
                    if work.len() >= MAX_STATES_PER_FUNCTION {
                        budget.truncated = true;
                        break;
                    }
                    work.push((target_pc, successor_state));
                }
            }
        }
    }
}

fn emit_success(ctx: &FnContext<'_>, state: &PathState, findings: &mut BTreeSet<SecurityFinding>) {
    for pending in &state.pending {
        findings.insert(SecurityFinding {
            detector: pending.detector,
            severity: pending.detector.severity(),
            pc: pending.pc,
            related_pc: pending.related_pc,
            selector: ctx.selector.map(str::to_string),
            function_entry_pc: Some(ctx.entry_pc),
            detail: pending.detail.clone(),
        });
    }

    if !state.ecrecover_pcs.is_empty() {
        for transfer in &state.transfers {
            let missing_nonce = !transfer.valid_invalidation_before;
            let missing_chainid = !transfer.chainid_bound_before;
            if !missing_nonce && !missing_chainid {
                continue;
            }
            let mut reasons = Vec::new();
            if missing_nonce {
                reasons.push("missing dominating same-slot persistent nonce/fill invalidation");
            }
            if missing_chainid {
                reasons.push("missing dominating CHAINID binding");
            }
            findings.insert(SecurityFinding {
                detector: Detector::OrderReplayOrMissingNonceInvalidation,
                severity: Severity::Critical,
                pc: transfer.pc,
                related_pc: state.ecrecover_pcs.first().copied(),
                selector: ctx.selector.map(str::to_string),
                function_entry_pc: Some(ctx.entry_pc),
                detail: format!(
                    "Order fulfillment executes NFT transfer without: {}",
                    reasons.join(" and ")
                ),
            });
        }
    }
}

fn pop_two(state: &mut PathState) -> (Val, Val) {
    let a = state.pop();
    let b = state.pop();
    (a, b)
}

#[allow(clippy::too_many_lines)]
fn simulate_block(
    insns: &[Instruction],
    block: &BasicBlock,
    mut state: PathState,
    ctx: &FnContext<'_>,
    budget: &mut Budget,
) -> BlockOutcome {
    for insn in &insns[block.insn_start..block.insn_end] {
        if budget.instructions >= MAX_TOTAL_INSTRUCTIONS {
            return BlockOutcome::Truncated;
        }
        budget.instructions += 1;
        let byte = insn.opcode.byte;
        match byte {
            0x00 => return BlockOutcome::Success(state),
            0x5f => state.push(const_zero()),
            0x60..=0x7f => {
                if let Some(word) = insn.imm_as_word32() {
                    state.push(Val::Const(word));
                } else {
                    state.push(Val::Unknown);
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                let value = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                state.push(value);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = state.pop();
            }
            0x15 => {
                let arg = state.pop();
                state.mark_chainid_used(&arg);
                let result = match arg {
                    Val::Const(word) => const_from_u64(u64::from(word.iter().all(|&b| b == 0))),
                    Val::Pred(pred) => mk_pred(Pred::Not(pred)),
                    other => mk_pred(Pred::IsZero(other)),
                };
                state.push(result);
            }
            0x19 => {
                let arg = state.pop();
                state.mark_chainid_used(&arg);
                let result = match arg {
                    Val::Const(word) => Val::Const(word_not(&word)),
                    Val::Pred(pred) => mk_pred(Pred::Not(pred)),
                    _ => Val::Unknown,
                };
                state.push(result);
            }
            0x10..=0x14 => {
                let (a, b) = pop_two(&mut state);
                state.mark_chainid_used(&a);
                state.mark_chainid_used(&b);
                let result = match byte {
                    0x10 | 0x12 => compare_lt(a, b),
                    0x11 | 0x13 => compare_gt(a, b),
                    _ => compare_eq(a, b),
                };
                state.push(result);
            }
            0x01..=0x0b | 0x16..=0x18 | 0x1a..=0x1d => {
                let (a, b) = pop_two(&mut state);
                state.mark_chainid_used(&a);
                state.mark_chainid_used(&b);
                let result = apply_binop(byte, a.clone(), b.clone());
                if byte == 0x03 {
                    check_royalty_sub(&mut state, insn.pc, &a, &b);
                }
                state.push(result);
            }
            0x20 => {
                let offset = state.pop();
                let size = state.pop();
                state.mark_chainid_used(&offset);
                state.mark_chainid_used(&size);
                let value = if let (Some(off), Some(sz)) = (const_u64(&offset), const_u64(&size))
                    && sz == 64
                {
                    let word0 = state.mem_get(off);
                    let word1 = state.mem_get(off.saturating_add(32));
                    // Solidity maps use keccak256(key, slot); Vyper maps use keccak256(slot, key).
                    if let Some(base_slot) = const_u64(&word0)
                        && !matches!(word1, Val::Const(_))
                        && !matches!(word1, Val::Unknown)
                    {
                        mk_mapping(base_slot, word1)
                    } else if let Some(base_slot) = const_u64(&word1)
                        && !matches!(word0, Val::Unknown)
                    {
                        mk_mapping(base_slot, word0)
                    } else {
                        Val::Unknown
                    }
                } else {
                    Val::Unknown
                };
                state.push(value);
            }
            0x30 => state.push(Val::Address),
            0x32 => state.push(Val::Origin),
            0x33 => state.push(Val::Caller),
            0x34 => state.push(Val::CallValue),
            0x35 => {
                let offset = state.pop();
                let known = const_u64(&offset);
                state.push(Val::CalldataLoad(known));
            }
            0x36 => state.push(Val::CalldataSize),
            0x37 => {
                let dest = state.pop();
                let src = state.pop();
                let size = state.pop();
                state.mark_chainid_used(&src);
                if let (Some(dest), Some(src), Some(size)) =
                    (const_u64(&dest), const_u64(&src), const_u64(&size))
                {
                    let words = ((size.saturating_add(31)) / 32).min(8);
                    for i in 0..words {
                        state.mem_set(
                            dest.saturating_add(i * 32),
                            Val::CalldataLoad(Some(src.saturating_add(i * 32))),
                        );
                    }
                }
            }
            0x3d => state.push(Val::Unknown),
            0x3e => {
                let dest = state.pop();
                let data_offset = state.pop();
                let size = state.pop();
                if let (Some(dest), Some(data_offset), Some(size)) =
                    (const_u64(&dest), const_u64(&data_offset), const_u64(&size))
                    && size > 0
                    && let Some(last) = state.last_call.clone()
                {
                    let start_word = data_offset / 32;
                    let end_word = (data_offset.saturating_add(size).saturating_add(31)) / 32;
                    let limit = start_word.saturating_add(4);
                    for word in start_word..end_word.min(limit) {
                        let value = return_word(&last, word);
                        let dst = dest
                            .saturating_add(word.saturating_sub(start_word) * 32)
                            .saturating_sub(if data_offset % 32 == 0 {
                                0
                            } else {
                                data_offset % 32
                            });
                        state.mem_set(dst, value);
                    }
                }
            }
            0x46 => {
                state.chainid_seen = true;
                state.push(Val::ChainId);
            }
            0x40..=0x45 | 0x47..=0x4a => state.push(Val::Unknown),
            0x51 => {
                let offset = state.pop();
                state.mark_chainid_used(&offset);
                let value = const_u64(&offset)
                    .map(|off| state.mem_get(off))
                    .unwrap_or(Val::Unknown);
                state.push(value);
            }
            0x52 => {
                let offset = state.pop();
                let value = state.pop();
                state.mark_chainid_used(&offset);
                state.mark_chainid_used(&value);
                if let Some(off) = const_u64(&offset) {
                    state.mem_set(off, value);
                }
            }
            0x53 => {
                let offset = state.pop();
                let value = state.pop();
                state.mark_chainid_used(&offset);
                state.mark_chainid_used(&value);
                if let Some(off) = const_u64(&offset) {
                    let low = const_u64(&value).unwrap_or(0) & 0xff;
                    state.mem_set(off, const_from_u64(low));
                }
            }
            0x54 => {
                let slot = state.pop();
                state.mark_chainid_used(&slot);
                state.push(mk_sload(slot));
            }
            0x55 => {
                let key = state.pop();
                let value = state.pop();
                state.mark_chainid_used(&key);
                state.mark_chainid_used(&value);
                handle_sstore(ctx, &mut state, insn.pc, &key, &value);
            }
            0x56 => {
                let dest = state.pop();
                let target = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::Jump))
                    .map(|e| e.target_pc)
                    .or_else(|| {
                        const_u64(&dest)
                            .and_then(|v| usize::try_from(v).ok())
                            .filter(|pc| block.edges.iter().any(|e| e.target_pc == *pc))
                    });
                return match target {
                    Some(target_pc) => BlockOutcome::Branch(vec![(target_pc, state)]),
                    None => BlockOutcome::Dead,
                };
            }
            0x57 => {
                let dest = state.pop();
                let cond = state.pop();
                let true_pc = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpTrue))
                    .map(|e| e.target_pc);
                let false_pc = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, EdgeKind::ConditionalJumpFalse))
                    .map(|e| e.target_pc);
                let _ = dest;
                let mut successors = Vec::new();
                let pred = match &cond {
                    Val::Pred(pred) => (**pred).clone(),
                    other => Pred::Truthy(other.clone()),
                };
                let forced = match &cond {
                    Val::Const(word) => Some(word.iter().any(|&b| b != 0)),
                    _ => None,
                };
                let take_true = forced.unwrap_or(true);
                let take_false = match forced {
                    Some(value) => !value,
                    None => true,
                };
                if take_true && let Some(true_pc) = true_pc {
                    let mut branch = state.clone();
                    branch.add_pred_fact(&pred, true);
                    successors.push((true_pc, branch));
                }
                if take_false && let Some(false_pc) = false_pc {
                    let mut branch = state;
                    branch.add_pred_fact(&pred, false);
                    successors.push((false_pc, branch));
                }
                return BlockOutcome::Branch(successors);
            }
            0x5a => state.push(Val::Gas),
            0x5c => {
                let slot = state.pop();
                state.mark_chainid_used(&slot);
                state.push(mk_tload(slot));
            }
            0x5d => {
                let key = state.pop();
                let value = state.pop();
                state.mark_chainid_used(&key);
                state.mark_chainid_used(&value);
            }
            0x5e => {
                let dest = state.pop();
                let src = state.pop();
                let size = state.pop();
                state.mark_chainid_used(&src);
                if let (Some(dest), Some(src), Some(size)) =
                    (const_u64(&dest), const_u64(&src), const_u64(&size))
                {
                    let words = ((size.saturating_add(31)) / 32).min(8);
                    for i in 0..words {
                        let value = state.mem_get(src.saturating_add(i * 32));
                        state.mem_set(dest.saturating_add(i * 32), value);
                    }
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                handle_call(&mut state, insn.pc, byte);
            }
            0xf3 => {
                let _ = state.pop();
                let _ = state.pop();
                return BlockOutcome::Success(state);
            }
            0xff => {
                let _ = state.pop();
                return BlockOutcome::Success(state);
            }
            0xfd => {
                let _ = state.pop();
                let _ = state.pop();
                return BlockOutcome::Revert;
            }
            0xfe => return BlockOutcome::Revert,
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let value = state.pop();
                    state.mark_chainid_used(&value);
                }
                for _ in 0..insn.opcode.outputs {
                    state.push(Val::Unknown);
                }
            }
        }
    }

    // Block ended at a non-terminator (usually a JUMPDEST leader boundary).
    let successors: Vec<usize> = block
        .edges
        .iter()
        .filter(|e| {
            !matches!(
                e.kind,
                EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
            )
        })
        .map(|e| e.target_pc)
        .collect();
    if successors.is_empty() {
        BlockOutcome::Success(state)
    } else {
        BlockOutcome::Branch(
            successors
                .into_iter()
                .map(|target| (target, state.clone()))
                .collect(),
        )
    }
}

fn compare_lt(a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
        return const_from_u64(u64::from(x < y));
    }
    mk_pred(Pred::Lt(a, b))
}

fn compare_gt(a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
        return const_from_u64(u64::from(x > y));
    }
    mk_pred(Pred::Gt(a, b))
}

fn compare_eq(a: Val, b: Val) -> Val {
    if let (Some(x), Some(y)) = (const_u64(&a), const_u64(&b)) {
        return const_from_u64(u64::from(x == y));
    }
    if const_is_zero(&a) && !matches!(b, Val::Const(_)) {
        return mk_pred(Pred::IsZero(b));
    }
    if const_is_zero(&b) && !matches!(a, Val::Const(_)) {
        return mk_pred(Pred::IsZero(a));
    }
    mk_pred(Pred::Eq(a, b))
}

fn check_royalty_sub(state: &mut PathState, pc: usize, minuend: &Val, subtrahend: &Val) {
    let Val::RoyaltyAmount { call_pc } = subtrahend else {
        return;
    };
    let Some(call) = state.royalty_calls.iter().find(|c| c.pc == *call_pc) else {
        return;
    };
    let sale_matches = minuend == &call.sale_price
        || is_calldata_sourced(minuend)
        || call.sale_price == Val::Unknown;
    if !sale_matches || matches!(minuend, Val::RoyaltyAmount { .. }) {
        return;
    }
    let royalty = Val::RoyaltyAmount { call_pc: *call_pc };
    if !has_royalty_bound(&state.facts, &royalty) {
        state.add_pending(
            Detector::RoyaltyExceedsSalePriceUnderflowOrGrief,
            pc,
            Some(*call_pc),
            "Outbound ERC-2981 royaltyInfo STATICCALL return word1 is subtracted from salePrice without a dominating upper-bound guard".to_string(),
        );
    }
}

fn handle_sstore(ctx: &FnContext<'_>, state: &mut PathState, pc: usize, key: &Val, value: &Val) {
    if is_cancel_or_nonce_selector(ctx.selector4)
        && let Val::Mapping { key: maker, .. } = key
        && val_contains_calldata(maker)
        && !val_contains_caller(maker)
        && !value_matches_target(&state.facts, &Val::Caller, maker)
    {
        state.add_pending(
            Detector::UnprotectedCancelOrNonceIncrementHijack,
            pc,
            None,
            "cancelOrder/incrementNonce writes a calldata-keyed maker mapping without dominating CALLER == maker authorization".to_string(),
        );
    }

    if valid_persistent_invalidation(&state.facts, key, value) {
        state.valid_invalidation_seen = true;
    }
}

fn return_word(last: &LastCall, word: u64) -> Val {
    match (last.kind, word) {
        (LastCallKind::Ecrecover, 0) => Val::EcrecoverResult { call_pc: last.pc },
        (LastCallKind::Royalty, 0) => Val::RoyaltyReceiver { call_pc: last.pc },
        (LastCallKind::Royalty, 1) => Val::RoyaltyAmount { call_pc: last.pc },
        _ => Val::Unknown,
    }
}

fn handle_call(state: &mut PathState, pc: usize, byte: u8) {
    let (gas, addr, value, args_offset, args_size, ret_offset, ret_size) = match byte {
        0xf1 | 0xf2 => {
            let gas = state.pop();
            let addr = state.pop();
            let value = state.pop();
            let args_offset = state.pop();
            let args_size = state.pop();
            let ret_offset = state.pop();
            let ret_size = state.pop();
            (
                gas,
                addr,
                value,
                args_offset,
                args_size,
                ret_offset,
                ret_size,
            )
        }
        _ => {
            let gas = state.pop();
            let addr = state.pop();
            let args_offset = state.pop();
            let args_size = state.pop();
            let ret_offset = state.pop();
            let ret_size = state.pop();
            (
                gas,
                addr,
                Val::Unknown,
                args_offset,
                args_size,
                ret_offset,
                ret_size,
            )
        }
    };
    for operand in [
        &gas,
        &addr,
        &value,
        &args_offset,
        &args_size,
        &ret_offset,
        &ret_size,
    ] {
        state.mark_chainid_used(operand);
    }

    let selector = extract_call_selector(&state.memory, &args_offset);
    let ret_off = const_u64(&ret_offset);
    let ret_sz = const_u64(&ret_size);
    let target_one = const_u64(&addr) == Some(1);

    let mut kind = LastCallKind::Other;

    if (byte == 0xf1 || byte == 0xfa) && target_one {
        kind = LastCallKind::Ecrecover;
        state.ecrecover_pcs.push(pc);
        if let Some(off) = ret_off
            && ret_sz.is_none_or(|sz| sz >= 32)
        {
            state.mem_set(off, Val::EcrecoverResult { call_pc: pc });
        }
    } else if byte == 0xfa && selector == Some(ROYALTY_INFO_SELECTOR) {
        kind = LastCallKind::Royalty;
        let sale_price = const_u64(&args_offset)
            .map(|base| state.mem_get(base.saturating_add(36)))
            .unwrap_or(Val::Unknown);
        state.royalty_calls.push(RoyaltyCall { pc, sale_price });
        if let Some(off) = ret_off {
            if ret_sz.is_none_or(|sz| sz >= 32) {
                state.mem_set(off, Val::RoyaltyReceiver { call_pc: pc });
            }
            if ret_sz.is_none_or(|sz| sz >= 64) {
                state.mem_set(off.saturating_add(32), Val::RoyaltyAmount { call_pc: pc });
            }
        }
    } else if byte == 0xf1 && selector.is_some_and(is_nft_transfer_selector) {
        let base_off = const_u64(&args_offset);
        let from = base_off
            .map(|base| state.mem_get(base.saturating_add(4)))
            .unwrap_or(Val::Unknown);
        state.transfers.push(TransferSnapshot {
            pc,
            valid_invalidation_before: state.valid_invalidation_seen,
            chainid_bound_before: state.chainid_seen && state.chainid_used,
        });
        if is_calldata_sourced(&from)
            && !from_is_verified(&state.facts, &from, &state.ecrecover_pcs)
        {
            state.add_pending(
                Detector::ArbitraryCollectionTransferFromApprovalHijack,
                pc,
                None,
                "NFT transferFrom/safeTransferFrom uses a calldata-controlled `from` without dominating from == CALLER, from == ecrecover(...), or onlyOwner authorization".to_string(),
            );
        }
    }

    if ret_off.is_none() && ret_sz.is_none() {
        // Keep the call record even when return-buffer sizing is dynamic.
    }

    state.last_call = Some(LastCall { pc, kind });
    state.push(Val::CallSuccess { call_pc: pc });
}

fn from_is_verified(facts: &[Fact], from: &Val, ecrecover_pcs: &[usize]) -> bool {
    if value_matches_target(facts, &Val::Caller, from) {
        return true;
    }
    for call_pc in ecrecover_pcs {
        if value_matches_target(facts, &Val::EcrecoverResult { call_pc: *call_pc }, from) {
            return true;
        }
    }
    caller_only_owner_guard(facts)
}

// ---------------------------------------------------------------------------
// Compact label-resolving assembler for synthetic test bytecode.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Item {
    Byte(u8),
    Push(Vec<u8>),
    Label(String),
    Jump(String),
    JumpI(String),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
struct Asm {
    items: Vec<Item>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(mut self, byte: u8) -> Self {
        self.items.push(Item::Byte(byte));
        self
    }

    fn push(mut self, bytes: &[u8]) -> Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.items.push(Item::Push(bytes.to_vec()));
        self
    }

    fn push_u8(self, value: u8) -> Self {
        self.push(&[value])
    }

    fn push_u16(self, value: u16) -> Self {
        self.push(&value.to_be_bytes())
    }

    fn selector(self, selector: [u8; 4]) -> Self {
        self.push(&selector)
    }

    fn label(mut self, name: &str) -> Self {
        self.items.push(Item::Label(name.to_string()));
        self
    }

    fn jump(mut self, target: &str) -> Self {
        self.items.push(Item::Jump(target.to_string()));
        self
    }

    fn jumpi(mut self, target: &str) -> Self {
        self.items.push(Item::JumpI(target.to_string()));
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.items.push(Item::Raw(bytes.to_vec()));
        self
    }

    fn extend(&mut self, other: Asm) {
        self.items.extend(other.items);
    }

    fn build(&self) -> Vec<u8> {
        let mut labels: BTreeMap<&str, usize> = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                Item::Byte(_) => pc += 1,
                Item::Push(bytes) => pc += 1 + bytes.len(),
                Item::Label(name) => {
                    labels.insert(name.as_str(), pc);
                }
                Item::Jump(_) | Item::JumpI(_) => pc += 4,
                Item::Raw(bytes) => pc += bytes.len(),
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                Item::Byte(b) => out.push(*b),
                Item::Push(bytes) => {
                    out.push(0x60 + (bytes.len() as u8 - 1));
                    out.extend_from_slice(bytes);
                }
                Item::Label(_) => {}
                Item::Jump(name) | Item::JumpI(name) => {
                    let target = *labels.get(name.as_str()).expect("label defined");
                    assert!(target <= u16::MAX as usize);
                    out.push(0x61);
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                    out.push(if matches!(item, Item::Jump(_)) {
                        0x56
                    } else {
                        0x57
                    });
                }
                Item::Raw(bytes) => out.extend_from_slice(bytes),
            }
        }
        out
    }
}

fn selector_bytes(signature: &str) -> [u8; 4] {
    let hash = keccak256_hex(signature.as_bytes());
    let value = u32::from_str_radix(&hash[2..10], 16).expect("valid selector hex");
    value.to_be_bytes()
}

fn wrap_function(selector: [u8; 4], body: Asm) -> Vec<u8> {
    let mut asm = Asm::new()
        .push_u8(0x04)
        .op(0x36)
        .op(0x10)
        .jumpi("dispatch_revert")
        .op(0x5f)
        .op(0x35)
        .push_u8(0xe0)
        .op(0x1c)
        .op(0x80)
        .selector(selector)
        .op(0x14)
        .jumpi("function_body")
        .jump("dispatch_revert")
        .label("dispatch_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .label("function_body")
        .op(0x5b);
    asm.extend(body);
    asm.build()
}

fn store_selector_at(asms: Asm, offset: u16, selector: [u8; 4]) -> Asm {
    let value = asms.selector(selector).push_u8(0xe0).op(0x1b);
    value.push_u16(offset).op(0x52)
}

fn store_selector_at_zero(asms: Asm, selector: [u8; 4]) -> Asm {
    asms.selector(selector)
        .push_u8(0xe0)
        .op(0x1b)
        .op(0x5f)
        .op(0x52)
}

fn store_calldata_word(asms: Asm, calldata_offset: u8, mem_offset: u16) -> Asm {
    asms.push_u8(calldata_offset)
        .op(0x35)
        .push_u16(mem_offset)
        .op(0x52)
}

fn emit_ecrecover(asms: Asm, ret_offset: u8) -> Asm {
    asms.push_u8(0x20)
        .push_u8(ret_offset)
        .push_u8(0x80)
        .push_u8(0x00)
        .push_u8(0x01)
        .op(0x5a)
        .op(0xfa)
        .op(0x50)
}

fn emit_chainid_binding(asms: Asm) -> Asm {
    asms.op(0x46).push_u8(0x20).op(0x52)
}

fn emit_royalty_staticcall(asms: Asm, sale_calldata_offset: u8, ret_offset: u8) -> Asm {
    let mut out = store_selector_at_zero(asms, ROYALTY_INFO_SELECTOR);
    // tokenId arg at memory[4], salePrice arg at memory[36].
    out = out.push_u8(0x04).op(0x35).push_u8(0x04).op(0x52);
    out = out
        .push_u8(sale_calldata_offset)
        .op(0x35)
        .push_u8(0x24)
        .op(0x52);
    // argsOffset=0, argsSize=0x44, collection target from calldata[0x44].
    out.push_u8(0x40)
        .push_u8(ret_offset)
        .push_u8(0x44)
        .push_u8(0x00)
        .push_u8(0x44)
        .op(0x35)
        .op(0x5a)
        .op(0xfa)
        .op(0x50)
}

fn analyze(code: &[u8]) -> NftMarketplaceReport {
    analyze_nft_marketplace(code)
}

fn findings_of(report: &NftMarketplaceReport, detector: Detector) -> Vec<&SecurityFinding> {
    report.detector_findings(detector)
}

fn lname(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}_{name}")
    }
}

// ---------------------------------------------------------------------------
// Royalty test bodies.
// ---------------------------------------------------------------------------

fn royalty_body_unbounded(sale_cd: u8, ret_offset: u8, returndatacopy: bool) -> Asm {
    let mut asm = emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset);
    if returndatacopy {
        // Copy 64 bytes of return data to memory[0x100..0x140].
        asm = asm.push_u8(0x40).push_u8(0x00).push_u16(0x0100).op(0x3e);
        asm = asm
            .push_u16(0x0120)
            .op(0x51)
            .push_u8(sale_cd)
            .op(0x35)
            .op(0x03)
            .op(0x00);
    } else {
        let royalty_mem = u16::from(ret_offset) + 32;
        asm = asm
            .push_u16(royalty_mem)
            .op(0x51)
            .push_u8(sale_cd)
            .op(0x35)
            .op(0x03)
            .op(0x00);
    }
    asm
}

fn royalty_body_capped(sale_cd: u8, ret_offset: u8, cap_ten_percent: bool) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    let revert_label = "royalty_cap_revert";
    let mut asm = emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset);
    if cap_ten_percent {
        // stack: cap = salePrice * 10 / 100
        asm = asm
            .push_u8(100)
            .push_u8(10)
            .push_u8(sale_cd)
            .op(0x35)
            .op(0x02)
            .op(0x04);
    } else {
        asm = asm.push_u8(sale_cd).op(0x35);
    }
    // stack: [cap]; push royalty -> GT(royalty, cap)
    asm = asm
        .push_u16(royalty_mem)
        .op(0x51)
        .op(0x11)
        .jumpi(revert_label)
        // Safe continuation.
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
        .label(revert_label)
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd);
    asm
}

fn royalty_body_inverted_polarity(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u8(sale_cd)
        .op(0x35)
        .push_u16(royalty_mem)
        .op(0x51)
        .op(0x11) // GT(royalty, salePrice)
        .jumpi("inv_body")
        // False branch reverts (inverted: only royalty > salePrice continues).
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .label("inv_body")
        .op(0x5b)
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
}

fn royalty_body_non_dominating(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u8(0x04)
        .op(0x35)
        .jumpi("guarded")
        .jump("body")
        .label("guarded")
        .op(0x5b)
        .push_u8(sale_cd)
        .op(0x35)
        .push_u16(royalty_mem)
        .op(0x51)
        .op(0x11)
        .jumpi("cap_rev")
        .jump("body")
        .label("cap_rev")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
        .label("body")
        .op(0x5b)
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
}

fn royalty_body_clamped_memory(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    let mut asm = emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset);
    asm = asm
        .push_u8(sale_cd)
        .op(0x35) // [cap]
        .push_u16(royalty_mem)
        .op(0x51) // [cap, royalty]
        .op(0x81) // [cap, royalty, cap]
        .op(0x90) // [cap, cap, royalty]
        .op(0x11) // GT(royalty, cap)
        .jumpi("clamp")
        .op(0x50) // POP cap on non-clamped path
        .jump("after")
        .label("clamp")
        .op(0x5b)
        .push_u16(royalty_mem)
        .op(0x52) // MSTORE(royalty_mem, cap)
        .label("after")
        .op(0x5b)
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00);
    asm
}

fn royalty_body_clamped_stack(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u16(royalty_mem)
        .op(0x51) // [royalty]
        .op(0x80) // [royalty, royalty]
        .push_u8(sale_cd)
        .op(0x35) // [royalty, royalty, cap]
        .op(0x90) // [royalty, cap, royalty]
        .op(0x11) // GT(royalty, cap)
        .jumpi("clamp")
        .jump("after")
        .label("clamp")
        .op(0x5b)
        .op(0x50) // POP original royalty -> []
        .push_u8(sale_cd)
        .op(0x35) // [cap]
        .label("after")
        .op(0x5b)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
}

fn royalty_body_receiver_only_checked(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u8(ret_offset)
        .op(0x51) // [receiver]
        .op(0x15) // ISZERO(receiver)
        .jumpi("zero_receiver")
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
        .label("zero_receiver")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
}

fn royalty_body_returndatacopy_word1(sale_cd: u8) -> Asm {
    emit_royalty_staticcall(Asm::new(), sale_cd, 0x80)
        .push_u8(0x20) // size
        .push_u8(0x20) // return-data offset (word 1)
        .push_u16(0x0100) // destination
        .op(0x3e)
        .push_u16(0x0100)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
}

fn royalty_body_inverted_lt_revert(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u8(sale_cd)
        .op(0x35) // [cap]
        .push_u16(royalty_mem)
        .op(0x51) // [cap, royalty]
        .op(0x10) // LT(royalty, cap)
        .jumpi("lt_revert")
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03)
        .op(0x00)
        .label("lt_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
}

fn royalty_body_guard_after_sub(sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    emit_royalty_staticcall(Asm::new(), sale_cd, ret_offset)
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03) // SUB executes before any bound is checked
        .op(0x50) // POP result
        .push_u8(sale_cd)
        .op(0x35) // [cap]
        .push_u16(royalty_mem)
        .op(0x51) // [cap, royalty]
        .op(0x11) // GT(royalty, cap)
        .jumpi("late_revert")
        .op(0x00)
        .label("late_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd)
}

fn readonly_royalty_info_body() -> Asm {
    // Implements ERC-2981 royaltyInfo itself: no outbound STATICCALL to 0x2a55205a.
    Asm::new()
        .push_u8(0x04)
        .op(0x35)
        .push_u8(0x24)
        .op(0x35)
        .op(0x03) // some local arithmetic, but not an outbound royalty call
        .op(0x5f)
        .op(0x52)
        .push_u8(0x20)
        .op(0x5f)
        .op(0xf3)
}

// ---------------------------------------------------------------------------
// Order fulfillment test bodies.
// ---------------------------------------------------------------------------

fn emit_mapping_slot(asms: Asm, key_cd: u8, base_slot: u8) -> Asm {
    let mut asm = store_calldata_word(asms, key_cd, 0);
    if base_slot == 0 {
        asm = asm.op(0x5f).push_u8(0x20).op(0x52);
    } else {
        asm = asm.push_u8(base_slot).push_u8(0x20).op(0x52);
    }
    asm.push_u8(0x40).op(0x5f).op(0x20)
}

fn emit_mapping_slot_caller(asms: Asm, base_slot: u8) -> Asm {
    let mut asm = asms.op(0x33).op(0x5f).op(0x52);
    if base_slot == 0 {
        asm = asm.op(0x5f).push_u8(0x20).op(0x52);
    } else {
        asm = asm.push_u8(base_slot).push_u8(0x20).op(0x52);
    }
    asm.push_u8(0x40).op(0x5f).op(0x20)
}

fn emit_full_invalidation(
    asms: Asm,
    prefix: &str,
    key_cd: u8,
    base_slot: u8,
    transient: bool,
) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, base_slot);
    asm = asm.op(0x80).op(0x54).op(0x15);
    asm = asm.jumpi(&lname(prefix, "nonce_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "nonce_ok")).op(0x5b);
    asm = asm.push_u8(0x01).op(0x90);
    if transient {
        asm.op(0x5d)
    } else {
        asm.op(0x55)
    }
}

fn emit_check_only_invalidation(asms: Asm, prefix: &str, key_cd: u8, base_slot: u8) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, base_slot);
    asm = asm.op(0x80).op(0x54).op(0x15);
    asm = asm.jumpi(&lname(prefix, "chk_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "chk_ok")).op(0x5b).op(0x50);
    asm
}

fn emit_write_only_invalidation(asms: Asm, key_cd: u8, base_slot: u8) -> Asm {
    emit_mapping_slot(asms, key_cd, base_slot)
        .push_u8(0x01)
        .op(0x90)
        .op(0x55)
}

fn emit_mismatched_slots(asms: Asm, prefix: &str) -> Asm {
    let mut asm = emit_mapping_slot(asms, 4, 0);
    asm = asm.op(0x80).op(0x54).op(0x15);
    asm = asm.jumpi(&lname(prefix, "mis_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "mis_ok")).op(0x5b).op(0x50);
    emit_mapping_slot(asm, 36, 0)
        .push_u8(0x01)
        .op(0x90)
        .op(0x55)
}

fn emit_inverted_invalidation(asms: Asm, prefix: &str, key_cd: u8, base_slot: u8) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, base_slot);
    // NonZero(SLOAD) predicate: only nonzero state continues (inverted guard).
    asm = asm.op(0x80).op(0x54).op(0x15).op(0x15);
    asm = asm.jumpi(&lname(prefix, "inv_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "inv_ok")).op(0x5b);
    asm.push_u8(0x01).op(0x90).op(0x55)
}

fn emit_partial_fill_safe(asms: Asm, prefix: &str, key_cd: u8, fill_cd: u8, total_cd: u8) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, 0);
    asm = asm.op(0x80).op(0x54); // [slot, filled]
    asm = asm.push_u8(fill_cd).op(0x35).op(0x01); // [slot, sum]
    asm = asm.push_u8(total_cd).op(0x35); // [slot, sum, total]
    asm = asm.op(0x81).op(0x11); // DUP2 -> sum; GT(sum, total)
    asm = asm.jumpi(&lname(prefix, "fill_rev"));
    asm = asm.op(0x90).op(0x55); // SWAP1 -> [sum, slot]; SSTORE(slot, sum)
    asm = asm.jump(&lname(prefix, "fill_after"));
    asm = asm.label(&lname(prefix, "fill_rev")).op(0x5b);
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "fill_after")).op(0x5b);
    asm
}

fn emit_partial_fill_inverted(
    asms: Asm,
    prefix: &str,
    key_cd: u8,
    fill_cd: u8,
    total_cd: u8,
) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, 0);
    asm = asm.op(0x80).op(0x54); // [slot, filled]
    asm = asm.push_u8(fill_cd).op(0x35).op(0x01); // [slot, sum]
    asm = asm.push_u8(total_cd).op(0x35); // [slot, sum, total]
    asm = asm.op(0x81).op(0x11); // GT(sum, total)
    asm = asm.jumpi(&lname(prefix, "fill_inv_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm = asm.label(&lname(prefix, "fill_inv_ok")).op(0x5b);
    asm.op(0x90).op(0x55)
}

fn emit_partial_fill_uncapped(asms: Asm, key_cd: u8, fill_cd: u8) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, 0);
    asm = asm.op(0x80).op(0x54); // [slot, filled]
    asm = asm.push_u8(fill_cd).op(0x35).op(0x01); // [slot, sum]
    asm.op(0x90).op(0x55) // SSTORE(slot, sum) with no totalAmt cap
}

fn emit_partial_fill_wrong_write(
    asms: Asm,
    prefix: &str,
    key_cd: u8,
    fill_cd: u8,
    total_cd: u8,
) -> Asm {
    let mut asm = emit_mapping_slot(asms, key_cd, 0);
    asm = asm.op(0x80).op(0x54); // [slot, filled]
    asm = asm.push_u8(fill_cd).op(0x35).op(0x01); // [slot, sum]
    asm = asm.push_u8(total_cd).op(0x35); // [slot, sum, total]
    asm = asm.op(0x81).op(0x11); // GT(sum, total)
    asm = asm.jumpi(&lname(prefix, "fill_rev"));
    asm = asm.op(0x50); // POP sum -> [slot]
    asm = asm.push_u8(0x01).op(0x90).op(0x55); // SSTORE(slot, 1), loses accumulated fill
    asm = asm.jump(&lname(prefix, "fill_after"));
    asm = asm.label(&lname(prefix, "fill_rev")).op(0x5b);
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm.label(&lname(prefix, "fill_after")).op(0x5b)
}

fn emit_nft_transfer_call(
    asms: Asm,
    selector: [u8; 4],
    from_cd: u8,
    to_cd: Option<u8>,
    token_cd: u8,
    token_id_cd: u8,
) -> Asm {
    let mut asm = store_selector_at(asms, 0x0100, selector);
    asm = store_calldata_word(asm, from_cd, 0x0104);
    asm = match to_cd {
        Some(cd) => store_calldata_word(asm, cd, 0x0124),
        None => asm.op(0x33).push_u16(0x0124).op(0x52),
    };
    asm = store_calldata_word(asm, token_id_cd, 0x0144);
    asm.push_u8(0x00)
        .push_u8(0x00)
        .push_u8(0x64)
        .push_u16(0x0100)
        .op(0x5f)
        .push_u8(token_cd)
        .op(0x35)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
}

fn emit_signature_guard(asms: Asm, prefix: &str, offerer_cd: u8, ret_offset: u8) -> Asm {
    let mut asm = asms
        .push_u8(offerer_cd)
        .op(0x35)
        .push_u8(ret_offset)
        .op(0x51)
        .op(0x14)
        .jumpi(&lname(prefix, "sig_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm.label(&lname(prefix, "sig_ok")).op(0x5b)
}

fn emit_capped_royalty_guard(asms: Asm, prefix: &str, sale_cd: u8, ret_offset: u8) -> Asm {
    let royalty_mem = u16::from(ret_offset) + 32;
    let mut asm = emit_royalty_staticcall(asms, sale_cd, ret_offset);
    asm = asm
        .push_u8(100)
        .push_u8(10)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x02)
        .op(0x04)
        .push_u16(royalty_mem)
        .op(0x51)
        .op(0x11)
        .jumpi(&lname(prefix, "roy_rev"));
    asm = asm
        .push_u16(royalty_mem)
        .op(0x51)
        .push_u8(sale_cd)
        .op(0x35)
        .op(0x03);
    asm = asm.jump(&lname(prefix, "roy_after"));
    asm = asm.label(&lname(prefix, "roy_rev")).op(0x5b);
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm.label(&lname(prefix, "roy_after")).op(0x5b)
}

fn fulfill_body(prefix: &str, variant: &str, transfer_selector: [u8; 4]) -> Asm {
    let mut asm = Asm::new();
    if variant != "missing_chainid" {
        asm = emit_chainid_binding(asm);
    }
    if variant == "clean_capped_royalty" {
        asm = emit_capped_royalty_guard(asm, prefix, 0x84, 0xc0);
    }
    asm = emit_ecrecover(asm, 0x80);
    asm = emit_signature_guard(asm, prefix, 36, 0x80);
    match variant {
        "clean" | "clean_capped_royalty" => {
            asm = emit_full_invalidation(asm, prefix, 4, 0, false);
        }
        "missing_nonce" | "missing_chainid" => {}
        "tstore" => {
            asm = emit_full_invalidation(asm, prefix, 4, 0, true);
        }
        "check_only" => {
            asm = emit_check_only_invalidation(asm, prefix, 4, 0);
        }
        "write_only" => {
            asm = emit_write_only_invalidation(asm, 4, 0);
        }
        "mismatched_slots" => {
            asm = emit_mismatched_slots(asm, prefix);
        }
        "inverted" => {
            asm = emit_inverted_invalidation(asm, prefix, 4, 0);
        }
        "partial_safe" => {
            asm = emit_partial_fill_safe(asm, prefix, 4, 132, 164);
        }
        "partial_inverted" => {
            asm = emit_partial_fill_inverted(asm, prefix, 4, 132, 164);
        }
        "partial_uncapped" => {
            asm = emit_partial_fill_uncapped(asm, 4, 132);
        }
        "partial_wrong_write" => {
            asm = emit_partial_fill_wrong_write(asm, prefix, 4, 132, 164);
        }
        _ => {}
    }
    asm = emit_nft_transfer_call(asm, transfer_selector, 36, Some(68), 68, 100);
    asm.op(0x00)
}

// ---------------------------------------------------------------------------
// Cancel / nonce test bodies.
// ---------------------------------------------------------------------------

fn emit_maker_guard(asms: Asm, prefix: &str, kind: &str, maker_cd: u8) -> Asm {
    let mut asm = asms.push_u8(maker_cd).op(0x35);
    if kind == "caller_inverted" {
        asm = asm.op(0x33).op(0x14).op(0x15);
        asm = asm.jumpi(&lname(prefix, "maker_ok"));
        asm = asm.op(0x5f).op(0x5f).op(0xfd);
        return asm.label(&lname(prefix, "maker_ok")).op(0x5b);
    }
    asm = if kind == "origin" {
        asm.op(0x32)
    } else {
        asm.op(0x33)
    };
    asm = asm.op(0x14);
    asm = asm.jumpi(&lname(prefix, "maker_ok"));
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm.label(&lname(prefix, "maker_ok")).op(0x5b)
}

fn emit_vyper_mapping_slot(asms: Asm, key_cd: u8, base_slot: u8) -> Asm {
    // Vyper storage layout: keccak256(slot, key).
    let mut asm = if base_slot == 0 {
        asms.op(0x5f).op(0x5f).op(0x52)
    } else {
        asms.push_u8(base_slot).op(0x5f).op(0x52)
    };
    asm = store_calldata_word(asm, key_cd, 0x20);
    asm.push_u8(0x40).op(0x5f).op(0x20)
}

fn emit_vyper_mapping_slot_caller(asms: Asm, base_slot: u8) -> Asm {
    let mut asm = if base_slot == 0 {
        asms.op(0x5f).op(0x5f).op(0x52)
    } else {
        asms.push_u8(base_slot).op(0x5f).op(0x52)
    };
    asm = asm.op(0x33).push_u8(0x20).op(0x52);
    asm.push_u8(0x40).op(0x5f).op(0x20)
}

fn cancel_body(prefix: &str, variant: &str, maker_cd: u8, base_slot: u8) -> Asm {
    let mut asm = Asm::new();
    match variant {
        "unprotected" => {}
        "caller_keyed" => {}
        "caller_guard" => asm = emit_maker_guard(asm, prefix, "caller", maker_cd),
        "origin_guard" => asm = emit_maker_guard(asm, prefix, "origin", maker_cd),
        "inverted_guard" => asm = emit_maker_guard(asm, prefix, "caller_inverted", maker_cd),
        "non_dominating" => {
            asm = asm
                .push_u8(0x44)
                .op(0x35)
                .jumpi(&lname(prefix, "branch_guard"))
                .jump(&lname(prefix, "body"));
            asm = asm.label(&lname(prefix, "branch_guard")).op(0x5b);
            asm = emit_maker_guard(asm, prefix, "caller", maker_cd);
            asm = asm.jump(&lname(prefix, "body"));
            asm = asm.label(&lname(prefix, "body")).op(0x5b);
        }
        _ => {}
    }
    let vyper = variant == "vyper_caller_keyed" || variant == "vyper_unprotected";
    if vyper && variant == "vyper_caller_keyed" {
        asm = emit_vyper_mapping_slot_caller(asm, base_slot);
    } else if vyper {
        asm = emit_vyper_mapping_slot(asm, maker_cd, base_slot);
    } else if variant == "caller_keyed" {
        asm = emit_mapping_slot_caller(asm, base_slot);
    } else {
        asm = emit_mapping_slot(asm, maker_cd, base_slot);
    }
    asm = asm.push_u8(0x01).op(0x90).op(0x55);
    if variant == "guard_after_sstore" {
        asm = emit_maker_guard(asm, prefix, "caller", maker_cd);
    }
    asm.op(0x00)
}

// ---------------------------------------------------------------------------
// Approval-hijack test bodies.
// ---------------------------------------------------------------------------

fn emit_recovered_nonzero_guard(asms: Asm, prefix: &str, ret_offset: u8) -> Asm {
    let mut asm = asms
        .push_u8(ret_offset)
        .op(0x51)
        .op(0x15)
        .jumpi(&lname(prefix, "rec_zero"));
    asm = asm.jump(&lname(prefix, "rec_ok"));
    asm = asm.label(&lname(prefix, "rec_zero")).op(0x5b);
    asm = asm.op(0x5f).op(0x5f).op(0xfd);
    asm.label(&lname(prefix, "rec_ok")).op(0x5b)
}

fn approval_body(prefix: &str, variant: &str, selector: [u8; 4]) -> Asm {
    let mut asm = Asm::new();
    match variant {
        "unverified" | "ecrecover_uncompared" => {}
        "caller_guard" => {
            asm = asm
                .push_u8(0x04)
                .op(0x35)
                .op(0x33)
                .op(0x14)
                .jumpi(&lname(prefix, "caller_ok"));
            asm = asm.op(0x5f).op(0x5f).op(0xfd);
            asm = asm.label(&lname(prefix, "caller_ok")).op(0x5b);
        }
        "caller_inverted" => {
            asm = asm
                .push_u8(0x04)
                .op(0x35)
                .op(0x33)
                .op(0x14)
                .op(0x15)
                .jumpi(&lname(prefix, "caller_bad"));
            asm = asm.op(0x5f).op(0x5f).op(0xfd);
            asm = asm.label(&lname(prefix, "caller_bad")).op(0x5b);
        }
        "origin_guard" => {
            asm = asm
                .push_u8(0x04)
                .op(0x35)
                .op(0x32)
                .op(0x14)
                .jumpi(&lname(prefix, "origin_ok"));
            asm = asm.op(0x5f).op(0x5f).op(0xfd);
            asm = asm.label(&lname(prefix, "origin_ok")).op(0x5b);
        }
        "only_owner" => {
            asm = asm
                .op(0x5f)
                .op(0x54)
                .op(0x33)
                .op(0x14)
                .jumpi(&lname(prefix, "owner_ok"));
            asm = asm.op(0x5f).op(0x5f).op(0xfd);
            asm = asm.label(&lname(prefix, "owner_ok")).op(0x5b);
        }
        "recovered" => {
            asm = emit_chainid_binding(asm);
            asm = emit_ecrecover(asm, 0x80);
            asm = emit_signature_guard(asm, prefix, 0x04, 0x80);
            asm = emit_full_invalidation(asm, prefix, 0x04, 0, false);
        }
        "recovered_nonzero" => {
            asm = emit_chainid_binding(asm);
            asm = emit_ecrecover(asm, 0x80);
            asm = emit_recovered_nonzero_guard(asm, prefix, 0x80);
            asm = emit_signature_guard(asm, prefix, 0x04, 0x80);
            asm = emit_full_invalidation(asm, prefix, 0x04, 0, false);
        }
        _ => {}
    }
    if variant == "ecrecover_uncompared" {
        asm = emit_chainid_binding(asm);
        asm = emit_ecrecover(asm, 0x80);
        asm = emit_full_invalidation(asm, prefix, 0x04, 0, false);
    }
    asm = emit_nft_transfer_call(asm, selector, 0x04, Some(0x84), 0x64, 0x44);
    asm.op(0x00)
}

fn wrap_functions(functions: &[([u8; 4], Asm)]) -> Vec<u8> {
    let mut asm = Asm::new()
        .push_u8(0x04)
        .op(0x36)
        .op(0x10)
        .jumpi("dispatch_revert")
        .op(0x5f)
        .op(0x35)
        .push_u8(0xe0)
        .op(0x1c);
    for (index, (selector, _)) in functions.iter().enumerate() {
        let target = format!("fn_entry_{index}");
        asm = asm.op(0x80).selector(*selector).op(0x14).jumpi(&target);
    }
    asm = asm
        .jump("dispatch_revert")
        .label("dispatch_revert")
        .op(0x5b)
        .op(0x5f)
        .op(0x5f)
        .op(0xfd);
    for (index, (_, body)) in functions.iter().enumerate() {
        let target = format!("fn_entry_{index}");
        asm = asm.label(&target).op(0x5b);
        asm.extend(body.clone());
    }
    asm.build()
}

fn cbor_byte_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.len() < 24 {
        out.push(0x40 + bytes.len() as u8);
    } else if bytes.len() <= 0xff {
        out.push(0x58);
        out.push(bytes.len() as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
    out
}

fn solc_cbor_with_payload(payload: &[u8]) -> Vec<u8> {
    let mut cbor = vec![0xa2];
    // "solc": [0, 8, 0]
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x83, 0x00, 0x08, 0x00]);
    // "x": <payload bytes>
    cbor.extend_from_slice(&[0x61, b'x']);
    cbor.extend(cbor_byte_string(payload));
    let mut out = cbor;
    out.extend_from_slice(&(out.len() as u16).to_be_bytes());
    out
}

fn append_cbor(code: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = code.to_vec();
    out.extend(solc_cbor_with_payload(payload));
    out
}

// ---------------------------------------------------------------------------
// Offline research tests (>= 24).
// ---------------------------------------------------------------------------

#[test]
fn selectors_are_keccak_verified() {
    assert_eq!(
        selector_bytes("royaltyInfo(uint256,uint256)"),
        ROYALTY_INFO_SELECTOR
    );
    assert_eq!(
        selector_bytes("transferFrom(address,address,uint256)"),
        TRANSFER_FROM_SELECTOR
    );
    assert_eq!(
        selector_bytes("safeTransferFrom(address,address,uint256)"),
        SAFE_TRANSFER_FROM_SELECTOR
    );
    assert_eq!(
        selector_bytes("safeTransferFrom(address,address,uint256,uint256,bytes)"),
        SAFE_TRANSFER_FROM_DATA_SELECTOR
    );
    assert_eq!(
        selector_bytes("fulfillOrder(bytes32,address,address,uint256,uint256,bytes)"),
        [0xab, 0x48, 0xee, 0x8a]
    );
    assert_eq!(
        selector_bytes("execute(bytes32,address,address,uint256,uint256,bytes)"),
        [0x55, 0x8c, 0x26, 0x58]
    );
    assert_eq!(
        selector_bytes("matchOrders(bytes32,bytes32)"),
        [0x7f, 0xe3, 0x82, 0x6e]
    );
    assert_eq!(
        selector_bytes("cancelOrder(bytes32)"),
        CANCEL_ORDER_SELECTOR
    );
    assert_eq!(selector_bytes("incrementNonce()"), INCREMENT_NONCE_SELECTOR);
    assert_eq!(
        selector_bytes("cancelAllOrders()"),
        CANCEL_ALL_ORDERS_SELECTOR
    );
    // Explicit hex decoding + dispatcher recognition smoke check.
    let bytes = decode_hex_bytecode("0x60046000355f52").expect("valid hex");
    let (exec, meta) = strip_metadata(&bytes);
    assert_eq!(exec.len(), 7);
    assert!(meta.is_none());
    let insns = disassemble(&bytes);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    assert!(dispatch.functions.is_empty());
    let base = analyze_bytecode(&bytes).0;
    assert_eq!(base.instruction_count, insns.len());
}

fn fulfill_order_selector() -> [u8; 4] {
    selector_bytes("fulfillOrder(bytes32,address,address,uint256,uint256,bytes)")
}

#[test]
fn royalty_unbounded_sub_is_high() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_unbounded(0x24, 0x80, false),
    );
    let report = analyze(&code);
    let hits = findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief);
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::High);
    assert!(hits[0].related_pc.is_some());
    assert!(hits[0].selector.is_some());
    assert_eq!(report.counts.high, 1);
}

#[test]
fn royalty_underflow_via_returndatacopy_is_high() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_unbounded(0x24, 0x80, true),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn royalty_capped_at_ten_percent_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_capped(0x24, 0x80, true),
    );
    let report = analyze(&code);
    assert!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).is_empty(),
        "{:?}",
        report.findings
    );
    assert!(report.findings.is_empty());
}

#[test]
fn royalty_capped_by_sale_price_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_capped(0x24, 0x80, false),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn royalty_inverted_polarity_guard_is_high() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_inverted_polarity(0x24, 0x80),
    );
    let report = analyze(&code);
    let hits = findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief);
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::High);
}

#[test]
fn royalty_non_dominating_guard_is_high() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_non_dominating(0x24, 0x80),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn royalty_info_readonly_self_implementation_is_not_flagged() {
    let code = wrap_function(ROYALTY_INFO_SELECTOR, readonly_royalty_info_body());
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.function_count, 1);
}

#[test]
fn unreachable_bytecode_after_stop_is_not_analyzed() {
    let fake = wrap_function(
        selector_bytes("fake()"),
        royalty_body_unbounded(0x24, 0x80, false),
    );
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        Asm::new().op(0x00).raw(&fake),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn order_replay_missing_nonce_guard_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "missing_nonce", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    let hits = findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation);
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert!(
        findings_of(
            &report,
            Detector::ArbitraryCollectionTransferFromApprovalHijack
        )
        .is_empty()
    );
    assert_eq!(report.counts.critical, 1);
}

#[test]
fn order_replay_missing_chainid_binding_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "missing_chainid", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    let hits = findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation);
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert!(hits[0].detail.contains("CHAINID"));
}

#[test]
fn clean_marketplace_fulfillment_is_safe() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "clean", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(!report.truncated);
}

#[test]
fn order_replay_transient_tstore_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "tstore", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_check_only_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "check_only", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_write_only_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "write_only", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_mismatched_slots_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "mismatched_slots", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_inverted_polarity_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "inverted", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_partial_fill_same_slot_is_safe() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "partial_safe", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn order_replay_partial_fill_inverted_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "partial_inverted", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn clean_marketplace_with_capped_royalty_is_safe() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "clean_capped_royalty", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cancel_order_calldata_maker_unprotected_is_high() {
    let code = wrap_function(CANCEL_ORDER_SELECTOR, cancel_body("c", "unprotected", 4, 0));
    let report = analyze(&code);
    let hits = findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack);
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(report.counts.high, 1);
}

#[test]
fn cancel_order_caller_keyed_mapping_is_safe() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "caller_keyed", 4, 0),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cancel_order_caller_guard_is_safe() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "caller_guard", 4, 0),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cancel_order_origin_guard_is_high() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "origin_guard", 4, 0),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn cancel_order_inverted_guard_is_high() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "inverted_guard", 4, 0),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn cancel_order_non_dominating_guard_is_high() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "non_dominating", 4, 0),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn increment_nonce_calldata_maker_unprotected_is_high() {
    let code = wrap_function(
        INCREMENT_NONCE_SELECTOR,
        cancel_body("n", "unprotected", 4, 2),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn increment_nonce_caller_keyed_mapping_is_safe() {
    let code = wrap_function(
        INCREMENT_NONCE_SELECTOR,
        cancel_body("n", "caller_keyed", 4, 2),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn approval_hijack_transfer_from_calldata_is_critical() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "unverified", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    let hits = findings_of(
        &report,
        Detector::ArbitraryCollectionTransferFromApprovalHijack,
    );
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert_eq!(report.counts.critical, 1);
}

#[test]
fn approval_hijack_all_safe_transfer_variants_are_detected() {
    for selector in [
        SAFE_TRANSFER_FROM_SELECTOR,
        SAFE_TRANSFER_FROM_DATA_SELECTOR,
    ] {
        let code = wrap_function(
            selector_bytes("execute(bytes)"),
            approval_body("a", "unverified", selector),
        );
        let report = analyze(&code);
        assert_eq!(
            findings_of(
                &report,
                Detector::ArbitraryCollectionTransferFromApprovalHijack
            )
            .len(),
            1,
            "selector {:?}: {:?}",
            selector,
            report.findings
        );
    }
}

#[test]
fn approval_hijack_from_caller_guard_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "caller_guard", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn approval_hijack_inverted_caller_guard_is_critical() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "caller_inverted", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(
            &report,
            Detector::ArbitraryCollectionTransferFromApprovalHijack
        )
        .len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn approval_hijack_only_owner_guard_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "only_owner", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn approval_hijack_from_recovered_maker_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "recovered", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn combined_clean_marketplace_with_cancel_and_royalty_is_safe() {
    let code = wrap_functions(&[
        (
            fulfill_order_selector(),
            fulfill_body("f", "clean_capped_royalty", TRANSFER_FROM_SELECTOR),
        ),
        (
            CANCEL_ORDER_SELECTOR,
            cancel_body("c", "caller_keyed", 4, 0),
        ),
        (ROYALTY_INFO_SELECTOR, readonly_royalty_info_body()),
    ]);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.function_count, 3);
    assert!(!report.truncated);
}

#[test]
fn cbor_metadata_payload_anti_spoof() {
    let clean = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "clean", TRANSFER_FROM_SELECTOR),
    );
    let vulnerable_payload = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_unbounded(0x24, 0x80, false),
    );
    let with_meta = append_cbor(&clean, &vulnerable_payload);
    let (exec, meta) = strip_metadata(&with_meta);
    assert_eq!(exec.len(), clean.len());
    assert!(meta.is_some());
    let report = analyze(&with_meta);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.exec_len, clean.len());
}

#[test]
fn deterministic_json_report_and_roundtrip() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "missing_chainid", TRANSFER_FROM_SELECTOR),
    );
    let first = analyze(&code);
    let second = analyze(&code);
    assert_eq!(first, second);
    let json_first = serde_json::to_string(&first).expect("serialize");
    let json_second = serde_json::to_string(&second).expect("serialize");
    assert_eq!(json_first, json_second);
    let decoded: NftMarketplaceReport = serde_json::from_str(&json_first).expect("deserialize");
    assert_eq!(decoded, first);
    assert!(json_first.contains("OrderReplayOrMissingNonceInvalidation"));
}

#[test]
fn adversarial_24k_linear_bytecode_latency_bound() {
    let mut body = Asm::new();
    for _ in 0..(12 * 1024) {
        body = body.op(0x5f).op(0x50);
    }
    body.extend(royalty_body_unbounded(0x24, 0x80, false));
    let code = wrap_function(selector_bytes("execute(bytes)"), body);
    assert!(code.len() >= 24 * 1024);
    let start = std::time::Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1
    );
}

#[test]
fn adversarial_branch_explosion_is_bounded_and_deterministic() {
    let mut body = Asm::new();
    for i in 0..24 {
        let label = format!("diamond_{i}");
        body = body
            .push_u8(0x04)
            .op(0x35)
            .jumpi(&label)
            .jump(&label)
            .label(&label)
            .op(0x5b);
    }
    for _ in 0..(12 * 1024) {
        body = body.op(0x5f).op(0x50);
    }
    body.extend(royalty_body_unbounded(0x24, 0x80, false));
    let code = wrap_function(selector_bytes("execute(bytes)"), body);
    assert!(code.len() >= 24 * 1024);
    let start = std::time::Instant::now();
    let first = analyze(&code);
    let second = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert_eq!(first, second);
}

#[test]
fn royalty_clamping_memory_and_stack_are_safe() {
    for body in [
        royalty_body_clamped_memory(0x24, 0x80),
        royalty_body_clamped_stack(0x24, 0x80),
    ] {
        let code = wrap_function(selector_bytes("execute(bytes)"), body);
        let report = analyze(&code);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn royalty_receiver_only_word0_check_still_flags() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_receiver_only_checked(0x24, 0x80),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn royalty_returndatacopy_word1_only_is_high() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_returndatacopy_word1(0x24),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn royalty_inverted_lt_polarity_still_flags() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_inverted_lt_revert(0x24, 0x80),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn royalty_bound_guard_after_sub_still_flags() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_guard_after_sub(0x24, 0x80),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::RoyaltyExceedsSalePriceUnderflowOrGrief).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_partial_fill_uncapped_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "partial_uncapped", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn order_replay_partial_fill_wrong_write_is_critical() {
    let code = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "partial_wrong_write", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn validate_order_view_only_ecrecover_is_safe() {
    let body = emit_ecrecover(Asm::new(), 0x80)
        .push_u8(0x04)
        .op(0x35)
        .push_u8(0x80)
        .op(0x51)
        .op(0x14)
        .op(0x5f)
        .op(0x52)
        .push_u8(0x20)
        .op(0x5f)
        .op(0xf3);
    let code = wrap_function(selector_bytes("validateOrder(bytes)"), body);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cancel_order_vyper_caller_keyed_is_safe() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("v", "vyper_caller_keyed", 4, 0),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cancel_order_vyper_calldata_maker_unprotected_is_high() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("v", "vyper_unprotected", 4, 0),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn cancel_order_decoy_guard_in_other_function_still_flags() {
    let code = wrap_functions(&[
        (
            INCREMENT_NONCE_SELECTOR,
            cancel_body("n", "caller_guard", 4, 2),
        ),
        (CANCEL_ORDER_SELECTOR, cancel_body("c", "unprotected", 4, 0)),
    ]);
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn cancel_order_guard_after_sstore_still_flags() {
    let code = wrap_function(
        CANCEL_ORDER_SELECTOR,
        cancel_body("c", "guard_after_sstore", 4, 0),
    );
    let report = analyze(&code);
    assert_eq!(
        findings_of(&report, Detector::UnprotectedCancelOrNonceIncrementHijack).len(),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn approval_hijack_unchecked_ecrecover_still_flags() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "ecrecover_uncompared", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    let hits = findings_of(
        &report,
        Detector::ArbitraryCollectionTransferFromApprovalHijack,
    );
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert!(
        findings_of(&report, Detector::OrderReplayOrMissingNonceInvalidation).is_empty(),
        "{:?}",
        report.findings
    );
}

#[test]
fn approval_hijack_origin_guard_is_critical() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "origin_guard", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    let hits = findings_of(
        &report,
        Detector::ArbitraryCollectionTransferFromApprovalHijack,
    );
    assert_eq!(hits.len(), 1, "{:?}", report.findings);
    assert_eq!(hits[0].severity, Severity::Critical);
}

#[test]
fn approval_hijack_recovered_with_nonzero_check_is_safe() {
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        approval_body("a", "recovered_nonzero", TRANSFER_FROM_SELECTOR),
    );
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn cbor_and_unreachable_data_with_selectors_do_not_false_positive() {
    let clean = wrap_function(
        fulfill_order_selector(),
        fulfill_body("f", "clean", TRANSFER_FROM_SELECTOR),
    );
    let mut payload = Vec::new();
    payload.extend_from_slice(&ROYALTY_INFO_SELECTOR);
    payload.extend_from_slice(&TRANSFER_FROM_SELECTOR);
    payload.extend_from_slice(&SAFE_TRANSFER_FROM_SELECTOR);
    payload.extend_from_slice(&SAFE_TRANSFER_FROM_DATA_SELECTOR);
    payload.extend_from_slice(&CANCEL_ORDER_SELECTOR);
    payload.extend_from_slice(&INCREMENT_NONCE_SELECTOR);
    payload.extend_from_slice(&CANCEL_ALL_ORDERS_SELECTOR);
    let fake = wrap_function(
        selector_bytes("execute(bytes)"),
        royalty_body_unbounded(0x24, 0x80, false),
    );
    payload.extend_from_slice(&fake);
    let with_meta = append_cbor(&clean, &payload);
    let (exec, meta) = strip_metadata(&with_meta);
    assert_eq!(exec.len(), clean.len());
    assert!(meta.is_some());
    let report = analyze(&with_meta);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.exec_len, clean.len());

    let mut data = Vec::new();
    while data.len() < 24 * 1024 {
        data.extend_from_slice(&ROYALTY_INFO_SELECTOR);
        data.extend_from_slice(&TRANSFER_FROM_SELECTOR);
        data.extend_from_slice(&SAFE_TRANSFER_FROM_SELECTOR);
    }
    data.truncate(24 * 1024);
    let code = wrap_function(
        selector_bytes("execute(bytes)"),
        Asm::new().op(0x00).raw(&data),
    );
    assert!(code.len() >= 24 * 1024);
    let start = std::time::Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn malformed_and_truncated_bytecode_do_not_panic() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x63, 0x2a, 0x55],
        vec![0x7f, 0x01, 0x02],
        vec![0xfd, 0xff, 0xfe],
        vec![0x60, 0x00, 0x56, 0x5b, 0xfa, 0xf1, 0x55],
        vec![0xff; 64],
    ];
    for case in cases {
        let report = analyze(&case);
        assert_eq!(
            report.schema_version,
            "nft-marketplace-security-research-v1"
        );
        let json = serde_json::to_string(&report).expect("serialize");
        let decoded: NftMarketplaceReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, report);
    }
}
