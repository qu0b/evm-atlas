//! Stage-3 research prototype: cross-chain messaging (LayerZero v2 / Chainlink CCIP /
//! Wormhole Relayer) and L2 execution-pitfall analyzer.
//!
//! This is intentionally self-contained in one integration test file (zero changes to
//! `crates/evm-re/src/`). It reuses `evm_re::analyze_bytecode`, `evm_re::disasm`,
//! `evm_re::cfg`, and `evm_re::cfa` for metadata stripping, disassembly, CFG construction,
//! dispatcher recovery, and bounded reachability.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const SEL_LZ_RECEIVE: u32 = 0x1313_7d65;
const SEL_CCIP_RECEIVE: u32 = 0x8557_2ffb;
const SEL_WORMHOLE_RECEIVE: u32 = 0x9981_509f;
// The canonical IWormholeReceiver signature hashes to 0x529dca32; the brief's 0x9981509f is
// accepted as well (and is verified in the selector test below) for robustness.
const SEL_WORMHOLE_RECEIVE_CANONICAL: u32 = 0x529d_ca32;
const SEL_ARB_RETRYABLE: u32 = 0x679b_6ded;
const SEL_OP_SEND_MESSAGE: u32 = 0x3dbb_202b;

const MIN_SAFE_L2_MIN_GAS_LIMIT: u64 = 21_000;
const L1_STYLE_BLOCK_DELTA_THRESHOLD: u64 = 5_000;

const MAX_BLOCKS_PER_FUNCTION: usize = 256;
const MAX_STATES_PER_FUNCTION: usize = 256;
const MAX_BLOCK_VISITS: usize = 8;
const MAX_TOTAL_SYMBOLIC_STEPS: usize = 80_000;
const MAX_ANALYZED_FUNCTIONS: usize = 48;
const MAX_STACK_LEN: usize = 128;
const MAX_EXPR_DEPTH: usize = 48;

const DETECTOR_UNAUTH_RECEIVER: &str = "UnauthenticatedCrossChainReceiver";
const DETECTOR_MISSING_REPLAY: &str = "WormholeOrCrossChainMissingDeliveryReplayGuard";
const DETECTOR_ARB_RETRYABLE: &str = "UnsafeArbitrumRetryableTicketParams";
const DETECTOR_LOW_GAS_OR_BLOCK_TIME: &str = "LowMinGasLimitOrHardcodedL1BlockTime";

const SEVERITY_CRITICAL: &str = "Critical";
const SEVERITY_HIGH: &str = "High";
const SEVERITY_MEDIUM: &str = "Medium";

type Word = [u8; 32];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Finding {
    detector: String,
    severity: String,
    protocol: String,
    function_selector: String,
    entry_pc: usize,
    pc: usize,
    details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CrossChainReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_compiler: Option<String>,
    analyzed_functions: usize,
    findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymVal {
    kind: ValKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValKind {
    Const {
        word: Word,
        push_len: u8,
    },
    Caller,
    Origin,
    Address,
    CallValue,
    Calldata(Box<SymVal>),
    CalldataSize,
    BlockNumber,
    Timestamp,
    ChainId,
    SLoad(Box<SymVal>),
    TLoad(Box<SymVal>),
    MLoad(Box<SymVal>),
    Mapping {
        base_slot: u64,
        key: Box<SymVal>,
        slot_first: bool,
    },
    Bin {
        op: &'static str,
        lhs: Box<SymVal>,
        rhs: Box<SymVal>,
    },
    Unary {
        op: &'static str,
        arg: Box<SymVal>,
    },
    Unknown(String),
}

impl SymVal {
    fn const_word(word: Word, push_len: u8) -> Self {
        Self {
            kind: ValKind::Const { word, push_len },
        }
    }

    fn const_u64(v: u64) -> Self {
        Self::const_word(word_from_u64(v), 0)
    }

    fn as_u64(&self) -> Option<u64> {
        match &self.kind {
            ValKind::Const { word, .. } => word_as_u64(word),
            _ => None,
        }
    }

    fn as_const(&self) -> Option<(&Word, u8)> {
        match &self.kind {
            ValKind::Const { word, push_len } => Some((word, *push_len)),
            _ => None,
        }
    }

    fn is_zero_const(&self) -> bool {
        matches!(&self.kind, ValKind::Const { word, .. } if word_is_zero(word))
    }

    fn is_nonzero_const(&self) -> bool {
        matches!(&self.kind, ValKind::Const { word, .. } if !word_is_zero(word))
    }

    fn mapping_read(&self) -> Option<(u64, &SymVal, bool)> {
        let ValKind::SLoad(inner) = &self.kind else {
            return None;
        };
        match &inner.kind {
            ValKind::Mapping {
                base_slot,
                key,
                slot_first,
            } => Some((*base_slot, key, *slot_first)),
            _ => None,
        }
    }

    fn mapping_slot(&self) -> Option<(u64, &SymVal)> {
        match &self.kind {
            ValKind::Mapping { base_slot, key, .. } => Some((*base_slot, key)),
            ValKind::SLoad(inner) => inner.mapping_slot(),
            _ => None,
        }
    }
}

fn word_from_u64(v: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_as_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(tail))
}

fn word_cmp(a: &Word, b: &Word) -> std::cmp::Ordering {
    a.iter().cmp(b.iter())
}

fn word_and(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_shl(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let mut out = [0u8; 32];
    for bit in 0..256usize {
        let dst_bit = bit + s;
        if dst_bit >= 256 {
            continue;
        }
        let src_byte = 31 - bit / 8;
        let src_bit = bit % 8;
        if (value[src_byte] >> src_bit) & 1 != 0 {
            let dst_byte = 31 - dst_bit / 8;
            let dst_bit_in_byte = dst_bit % 8;
            out[dst_byte] |= 1 << dst_bit_in_byte;
        }
    }
    out
}

fn word_shr(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return [0u8; 32];
    }
    let s = shift as usize;
    let mut out = [0u8; 32];
    for bit in 0..256usize {
        if bit < s {
            continue;
        }
        let src_bit = bit - s;
        let src_byte = 31 - src_bit / 8;
        let src_bit_in_byte = src_bit % 8;
        if (value[src_byte] >> src_bit_in_byte) & 1 != 0 {
            let dst_byte = 31 - bit / 8;
            let dst_bit_in_byte = bit % 8;
            out[dst_byte] |= 1 << dst_bit_in_byte;
        }
    }
    out
}

fn strip_casts(v: &SymVal) -> SymVal {
    match &v.kind {
        ValKind::Bin {
            op: "AND",
            lhs,
            rhs,
        } => {
            let (maybe, mask) = if matches!(lhs.kind, ValKind::Const { .. }) {
                (rhs, lhs)
            } else {
                (lhs, rhs)
            };
            if let ValKind::Const { word, .. } = &mask.kind {
                let all_ff = word.iter().all(|&b| b == 0xff);
                let low_20_mask =
                    word[..12].iter().all(|&b| b == 0) && word[12..].iter().all(|&b| b == 0xff);
                let low_4_mask =
                    word[..28].iter().all(|&b| b == 0) && word[28..].iter().all(|&b| b == 0xff);
                if all_ff || low_20_mask || low_4_mask {
                    return strip_casts(maybe);
                }
            }
            v.clone()
        }
        _ => v.clone(),
    }
}

fn contains_calldata(v: &SymVal) -> bool {
    match &v.kind {
        ValKind::Calldata(off) => !off.is_zero_const(),
        ValKind::Bin { lhs, rhs, .. } => contains_calldata(lhs) || contains_calldata(rhs),
        ValKind::Unary { arg, .. } | ValKind::SLoad(arg) | ValKind::TLoad(arg) => {
            contains_calldata(arg)
        }
        ValKind::Mapping { key, .. } => contains_calldata(key),
        _ => false,
    }
}

fn contains_number(v: &SymVal) -> bool {
    match &v.kind {
        ValKind::BlockNumber => true,
        ValKind::Bin { lhs, rhs, .. } => contains_number(lhs) || contains_number(rhs),
        ValKind::Unary { arg, .. } | ValKind::Mapping { key: arg, .. } => contains_number(arg),
        _ => false,
    }
}

fn contains_timestamp(v: &SymVal) -> bool {
    match &v.kind {
        ValKind::Timestamp => true,
        ValKind::Bin { lhs, rhs, .. } => contains_timestamp(lhs) || contains_timestamp(rhs),
        ValKind::Unary { arg, .. } | ValKind::Mapping { key: arg, .. } => contains_timestamp(arg),
        _ => false,
    }
}

fn contains_const_ge(v: &SymVal, min: u64) -> bool {
    match &v.kind {
        ValKind::Const { word, .. } => word_as_u64(word).is_some_and(|n| n >= min),
        ValKind::Bin { lhs, rhs, .. } => contains_const_ge(lhs, min) || contains_const_ge(rhs, min),
        ValKind::Unary { arg, .. } => contains_const_ge(arg, min),
        _ => false,
    }
}

fn contains_add_or_sub(v: &SymVal) -> bool {
    match &v.kind {
        ValKind::Bin { op, lhs, rhs } => {
            *op == "ADD" || *op == "SUB" || contains_add_or_sub(lhs) || contains_add_or_sub(rhs)
        }
        ValKind::Unary { arg, .. } => contains_add_or_sub(arg),
        _ => false,
    }
}

fn is_caller(v: &SymVal) -> bool {
    matches!(strip_casts(v).kind, ValKind::Caller)
}

fn is_endpoint_credential(v: &SymVal) -> bool {
    match &strip_casts(v).kind {
        // Accept PUSH15..PUSH20 (leading-zero vanity addresses) as well as right-aligned
        // 20-byte address constants embedded via PUSH21..PUSH32 (e.g. Solidity immutables).
        ValKind::Const { word, push_len } => {
            *push_len >= 15 && word[..12].iter().all(|&b| b == 0) && !word_is_zero(word)
        }
        ValKind::SLoad(_) => true,
        _ => false,
    }
}

fn keys_equivalent(a: &SymVal, b: &SymVal) -> bool {
    if a == b {
        return true;
    }
    let a = strip_casts(a);
    let b = strip_casts(b);
    if a == b {
        return true;
    }
    // A common compiler difference: loading the same calldata word at the same constant offset.
    match (&a.kind, &b.kind) {
        (ValKind::Calldata(oa), ValKind::Calldata(ob)) => oa == ob,
        _ => false,
    }
}

fn mapping_slots_same(guard_read: &SymVal, write_slot: &SymVal) -> bool {
    let Some((guard_base, guard_key, _)) = guard_read.mapping_read() else {
        return false;
    };
    let Some((write_base, write_key)) = write_slot.mapping_slot() else {
        return false;
    };
    guard_base == write_base && keys_equivalent(guard_key, write_key)
}

fn simplify_bin(op: &'static str, top: SymVal, second: SymVal) -> SymVal {
    // Operand convention follows the EVM: `top` is stack[0] after the pops, `second` is stack[1].
    match op {
        "ADD" | "MUL" | "AND" | "OR" | "XOR" => {
            let (lhs, rhs) = canonical_commutative(op, top, second);
            if let (Some(a), Some(b)) = (lhs.as_u64(), rhs.as_u64()) {
                let folded = match op {
                    "ADD" => a.wrapping_add(b),
                    "MUL" => a.wrapping_mul(b),
                    "AND" => a & b,
                    "OR" => a | b,
                    "XOR" => a ^ b,
                    _ => unreachable!(),
                };
                return SymVal::const_u64(folded);
            }
            if let (Some(a), Some(b)) = (lhs.as_const(), rhs.as_const()) {
                let folded = match op {
                    "AND" => word_and(a.0, b.0),
                    "OR" => word_or(a.0, b.0),
                    "XOR" => word_xor(a.0, b.0),
                    _ => return boxed_bin(op, lhs, rhs),
                };
                return SymVal::const_word(folded, 0);
            }
            boxed_bin(op, lhs, rhs)
        }
        "SUB" => {
            if let (Some(a), Some(b)) = (top.as_u64(), second.as_u64()) {
                return SymVal::const_u64(a.wrapping_sub(b));
            }
            boxed_bin("SUB", top, second)
        }
        "DIV" => {
            if let (Some(a), Some(b)) = (top.as_u64(), second.as_u64()) {
                if b == 0 {
                    return SymVal::const_u64(0);
                }
                return SymVal::const_u64(a / b);
            }
            boxed_bin("DIV", top, second)
        }
        "MOD" => {
            if let (Some(a), Some(b)) = (top.as_u64(), second.as_u64()) {
                if b == 0 {
                    return SymVal::const_u64(0);
                }
                return SymVal::const_u64(a % b);
            }
            boxed_bin("MOD", top, second)
        }
        "SHL" => {
            // top is the shift amount, second is the value: value << shift.
            if let (Some(value), Some(shift)) = (second.as_const(), top.as_u64()) {
                return SymVal::const_word(word_shl(value.0, shift), 0);
            }
            boxed_bin("SHL", second, top)
        }
        "SHR" => {
            if let (Some(value), Some(shift)) = (second.as_const(), top.as_u64()) {
                return SymVal::const_word(word_shr(value.0, shift), 0);
            }
            boxed_bin("SHR", second, top)
        }
        _ => boxed_bin(op, top, second),
    }
}

fn canonical_commutative(op: &'static str, a: SymVal, b: SymVal) -> (SymVal, SymVal) {
    if matches!(a.kind, ValKind::Const { .. }) && !matches!(b.kind, ValKind::Const { .. }) {
        (b, a)
    } else {
        let _ = op;
        (a, b)
    }
}

fn unknown_val(tag: &str) -> SymVal {
    SymVal {
        kind: ValKind::Unknown(tag.to_string()),
    }
}

fn val_too_deep(root: &SymVal) -> bool {
    let mut stack = vec![(root, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_EXPR_DEPTH {
            return true;
        }
        match &node.kind {
            ValKind::Bin { lhs, rhs, .. } => {
                stack.push((lhs, depth + 1));
                stack.push((rhs, depth + 1));
            }
            ValKind::Unary { arg, .. }
            | ValKind::Calldata(arg)
            | ValKind::SLoad(arg)
            | ValKind::TLoad(arg)
            | ValKind::MLoad(arg) => stack.push((arg, depth + 1)),
            ValKind::Mapping { key, .. } => stack.push((key, depth + 1)),
            _ => {}
        }
    }
    false
}

fn boxed_bin(op: &'static str, lhs: SymVal, rhs: SymVal) -> SymVal {
    if val_too_deep(&lhs) || val_too_deep(&rhs) {
        return unknown_val("deep_expr");
    }
    SymVal {
        kind: ValKind::Bin {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        },
    }
}

fn wrap_unary(op: &'static str, arg: SymVal) -> SymVal {
    if val_too_deep(&arg) {
        return unknown_val("deep_expr");
    }
    SymVal {
        kind: ValKind::Unary {
            op,
            arg: Box::new(arg),
        },
    }
}

fn wrap_unary_child_kind(kind: ValKind) -> SymVal {
    let too_deep = match &kind {
        ValKind::Calldata(v) | ValKind::SLoad(v) | ValKind::TLoad(v) | ValKind::MLoad(v) => {
            val_too_deep(v)
        }
        _ => false,
    };
    if too_deep {
        unknown_val("deep_expr")
    } else {
        SymVal { kind }
    }
}

fn simplify_iszero(v: SymVal) -> SymVal {
    match &v.kind {
        ValKind::Const { word, .. } => SymVal::const_u64(if word_is_zero(word) { 1 } else { 0 }),
        ValKind::Unary { op: "ISZERO", arg } => (**arg).clone(),
        _ => wrap_unary("ISZERO", v),
    }
}

fn simplify_compare(op: &'static str, top: SymVal, second: SymVal) -> SymVal {
    if let (Some(a), Some(b)) = (top.as_const(), second.as_const()) {
        let truth = match op {
            "EQ" => a.0 == b.0,
            "LT" => word_cmp(a.0, b.0) == std::cmp::Ordering::Less,
            "GT" => word_cmp(a.0, b.0) == std::cmp::Ordering::Greater,
            _ => false,
        };
        return SymVal::const_u64(if truth { 1 } else { 0 });
    }
    if let (Some(a), Some(b)) = (top.as_u64(), second.as_u64()) {
        let truth = match op {
            "EQ" => a == b,
            "LT" => a < b,
            "GT" => a > b,
            _ => false,
        };
        return SymVal::const_u64(if truth { 1 } else { 0 });
    }
    boxed_bin(op, top, second)
}

#[derive(Default, Clone, Debug)]
struct MemState {
    consts: BTreeMap<u64, SymVal>,
    symbolic: Vec<(SymVal, SymVal)>,
}

impl MemState {
    fn write(&mut self, offset: SymVal, value: SymVal) {
        if let Some(o) = offset.as_u64() {
            if o <= 0x10_0000 {
                self.consts.insert(o, value);
            }
            return;
        }
        if let Some(pos) = self.symbolic.iter().position(|(o, _)| o == &offset) {
            self.symbolic.remove(pos);
        }
        self.symbolic.push((offset, value));
        if self.symbolic.len() > 64 {
            self.symbolic.remove(0);
        }
    }

    fn read(&self, offset: &SymVal) -> Option<SymVal> {
        if let Some(o) = offset.as_u64()
            && let Some(v) = self.consts.get(&o)
        {
            return Some(v.clone());
        }
        self.symbolic
            .iter()
            .rev()
            .find(|(o, _)| o == offset)
            .map(|(_, v)| v.clone())
    }
}

fn add_const(offset: &SymVal, delta: u64) -> SymVal {
    if let Some(base) = offset.as_u64()
        && let Some(sum) = base.checked_add(delta)
    {
        return SymVal::const_u64(sum);
    }
    if let ValKind::Bin {
        op: "ADD",
        lhs,
        rhs,
    } = &offset.kind
        && let Some(c) = rhs.as_u64()
        && let Some(sum) = c.checked_add(delta)
    {
        return simplify_bin("ADD", SymVal::const_u64(sum), (**lhs).clone());
    }
    simplify_bin("ADD", offset.clone(), SymVal::const_u64(delta))
}

fn mem_word_at(mem: &MemState, base: &SymVal, delta: u64) -> Option<SymVal> {
    let target = add_const(base, delta);
    mem.read(&target)
}

fn mem_selector_at(mem: &MemState, base: &SymVal) -> Option<u32> {
    let v = mem.read(base)?;
    let (word, _) = v.as_const()?;
    let sel = [word[0], word[1], word[2], word[3]];
    let value = u32::from_be_bytes(sel);
    if value == 0 { None } else { Some(value) }
}

fn make_mapping_slot(mem: &MemState, offset: &SymVal, size: &SymVal) -> Option<SymVal> {
    let off = offset.as_u64()?;
    let sz = size.as_u64()?;
    if sz != 0x40 {
        return None;
    }
    let second_off = off.checked_add(0x20)?;
    let w0 = mem.read(&SymVal::const_u64(off))?;
    let w1 = mem.read(&SymVal::const_u64(second_off))?;
    if val_too_deep(&w0) || val_too_deep(&w1) {
        return None;
    }
    let c0 = w0.as_u64();
    let c1 = w1.as_u64();
    match (c0, c1) {
        (Some(slot), None) => Some(SymVal {
            kind: ValKind::Mapping {
                base_slot: slot,
                key: Box::new(w1),
                slot_first: true,
            },
        }),
        (None, Some(slot)) => Some(SymVal {
            kind: ValKind::Mapping {
                base_slot: slot,
                key: Box::new(w0),
                slot_first: false,
            },
        }),
        _ => None,
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct GuardEvent {
    block_pc: usize,
    pc: usize,
    lhs: SymVal,
    rhs: SymVal,
    truth_when_eq: bool,
    cond_true_pc: Option<usize>,
    cond_false_pc: Option<usize>,
}

impl GuardEvent {
    fn eq_edges(&self) -> (Option<usize>, Option<usize>) {
        if self.truth_when_eq {
            (self.cond_true_pc, self.cond_false_pc)
        } else {
            (self.cond_false_pc, self.cond_true_pc)
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct EffectEvent {
    block_pc: usize,
    pc: usize,
    kind: &'static str,
}

#[derive(Debug, Clone)]
struct StorageWriteEvent {
    block_pc: usize,
    pc: usize,
    slot: SymVal,
    value: SymVal,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ComparisonEvent {
    block_pc: usize,
    pc: usize,
    op: &'static str,
    lhs: SymVal,
    rhs: SymVal,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct OutboundCallEvent {
    block_pc: usize,
    pc: usize,
    kind: &'static str,
    selector: Option<u32>,
    args_offset: SymVal,
    arg_68: Option<SymVal>,
    arg_100: Option<SymVal>,
    arg_132: Option<SymVal>,
}

#[derive(Debug, Clone, Default)]
struct FunctionAnalysis {
    entry_pc: usize,
    selector: String,
    selector_u32: u32,
    blocks: BTreeSet<usize>,
    adj: BTreeMap<usize, Vec<usize>>,
    guards: BTreeMap<usize, GuardEvent>,
    effects: BTreeMap<usize, EffectEvent>,
    storage_writes: BTreeMap<usize, StorageWriteEvent>,
    comparisons: BTreeMap<usize, ComparisonEvent>,
    outbound_calls: BTreeMap<usize, OutboundCallEvent>,
}

impl FunctionAnalysis {
    fn reachable_from(&self, start: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        if !self.blocks.contains(&start) {
            return seen;
        }
        let mut queue = VecDeque::new();
        seen.insert(start);
        queue.push_back(start);
        while let Some(pc) = queue.pop_front() {
            if let Some(nexts) = self.adj.get(&pc) {
                for &next in nexts {
                    if self.blocks.contains(&next) && seen.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        seen
    }

    fn guard_dominates_targets(
        &self,
        guard_block: usize,
        pass_pc: Option<usize>,
        targets: &BTreeSet<usize>,
    ) -> bool {
        if targets.is_empty() || targets.contains(&guard_block) {
            return false;
        }
        let Some(pass_pc) = pass_pc else {
            return false;
        };
        let from_pass = self.reachable_from(pass_pc);
        if !targets.iter().all(|t| from_pass.contains(t)) {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.entry_pc != guard_block {
            seen.insert(self.entry_pc);
            queue.push_back(self.entry_pc);
        }
        while let Some(pc) = queue.pop_front() {
            if targets.contains(&pc) {
                return false;
            }
            if let Some(nexts) = self.adj.get(&pc) {
                for &next in nexts {
                    if next == guard_block || !self.blocks.contains(&next) {
                        continue;
                    }
                    if seen.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        true
    }
}

struct Budget {
    steps: usize,
    max: usize,
}

impl Budget {
    fn tick(&mut self) -> bool {
        if self.steps >= self.max {
            return false;
        }
        self.steps += 1;
        true
    }
}

#[derive(Clone)]
struct ExecState {
    stack: Vec<SymVal>,
    mem: MemState,
}

impl ExecState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: MemState::default(),
        }
    }

    fn push(&mut self, v: SymVal) {
        self.stack.push(v);
        if self.stack.len() > MAX_STACK_LEN {
            let drop_n = self.stack.len() - MAX_STACK_LEN;
            self.stack.drain(0..drop_n);
        }
    }

    fn pop(&mut self) -> SymVal {
        self.stack.pop().unwrap_or_else(|| SymVal {
            kind: ValKind::Unknown("stack".to_string()),
        })
    }
}

fn normalize_condition(cond: &SymVal) -> (SymVal, SymVal, bool) {
    match &cond.kind {
        ValKind::Unary { op: "ISZERO", arg } => {
            let (lhs, rhs, truth_when_eq) = normalize_condition(arg);
            (lhs, rhs, !truth_when_eq)
        }
        ValKind::Bin { op: "EQ", lhs, rhs } => ((**lhs).clone(), (**rhs).clone(), true),
        ValKind::Bin {
            op: "XOR",
            lhs,
            rhs,
        }
        | ValKind::Bin {
            op: "SUB",
            lhs,
            rhs,
        } => ((**lhs).clone(), (**rhs).clone(), false),
        _ => (cond.clone(), SymVal::const_u64(0), false),
    }
}

fn is_halting(opcode: u8) -> bool {
    matches!(opcode, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff)
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    selector: String,
    selector_u32: u32,
    budget: &mut Budget,
) -> FunctionAnalysis {
    let mut fa = FunctionAnalysis {
        entry_pc,
        selector,
        selector_u32,
        ..FunctionAnalysis::default()
    };

    // Bounded static reachability plus RC-CFA reachability (for dynamic internal returns).
    let mut blocks = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cfg.blocks.contains_key(&entry_pc) {
        blocks.insert(entry_pc);
        queue.push_back(entry_pc);
    }
    while let Some(pc) = queue.pop_front() {
        if blocks.len() >= MAX_BLOCKS_PER_FUNCTION {
            break;
        }
        if let Some(blk) = cfg.blocks.get(&pc) {
            for edge in &blk.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && blocks.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    let (cfa_blocks, _) = evm_re::cfa::CfaResult::reachable_from_context_sensitive(
        insns,
        cfg,
        entry_pc,
        MAX_BLOCKS_PER_FUNCTION,
    );
    for pc in cfa_blocks {
        if blocks.len() >= MAX_BLOCKS_PER_FUNCTION {
            break;
        }
        if cfg.blocks.contains_key(&pc) {
            blocks.insert(pc);
        }
    }

    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for pc in &blocks {
        if let Some(blk) = cfg.blocks.get(pc) {
            let mut targets = BTreeSet::new();
            for edge in &blk.edges {
                if blocks.contains(&edge.target_pc) {
                    targets.insert(edge.target_pc);
                }
            }
            if !targets.is_empty() {
                adj.insert(*pc, targets.into_iter().collect());
            }
        }
    }
    fa.blocks = blocks;
    fa.adj = adj;

    let mut work: VecDeque<(usize, ExecState)> = VecDeque::new();
    work.push_back((entry_pc, ExecState::new()));
    let mut block_visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut states_processed = 0usize;

    while let Some((block_pc, mut state)) = work.pop_front() {
        if states_processed >= MAX_STATES_PER_FUNCTION {
            break;
        }
        if !fa.blocks.contains(&block_pc) {
            continue;
        }
        let visits = block_visits.entry(block_pc).or_insert(0);
        if *visits >= MAX_BLOCK_VISITS {
            continue;
        }
        *visits += 1;
        states_processed += 1;

        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let true_pc = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| e.target_pc);
        let false_pc = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| e.target_pc);

        let mut branched = false;
        for insn in &insns[blk.insn_start..blk.insn_end] {
            if !budget.tick() {
                return fa;
            }
            let opcode = insn.opcode.byte;
            match opcode {
                0x57 => {
                    let target = state.pop();
                    let cond = state.pop();
                    let (lhs, rhs, truth_when_eq) = normalize_condition(&cond);
                    let mut tpc = true_pc;
                    let fpc = false_pc;
                    if tpc.is_none()
                        && let Some(t) = target.as_u64()
                        && cfg.blocks.contains_key(&(t as usize))
                    {
                        tpc = Some(t as usize);
                    }
                    fa.guards.entry(insn.pc).or_insert(GuardEvent {
                        block_pc,
                        pc: insn.pc,
                        lhs,
                        rhs,
                        truth_when_eq,
                        cond_true_pc: tpc,
                        cond_false_pc: fpc,
                    });
                    if let Some(pc) = tpc {
                        work.push_back((pc, state.clone()));
                    }
                    if let Some(pc) = fpc {
                        work.push_back((pc, state.clone()));
                    }
                    branched = true;
                    break;
                }
                0x56 => {
                    let target = state.pop();
                    let mut pushed = false;
                    if let Some(t) = target.as_u64()
                        && cfg.valid_jumpdests.contains(&(t as usize))
                    {
                        work.push_back((t as usize, state.clone()));
                        pushed = true;
                    }
                    if !pushed && let Some(nexts) = fa.adj.get(&block_pc) {
                        for &next in nexts {
                            work.push_back((next, state.clone()));
                        }
                    }
                    branched = true;
                    break;
                }
                _ => {
                    step_insn(insn, &mut state, &mut fa);
                    if is_halting(opcode) {
                        branched = true;
                        break;
                    }
                }
            }
        }
        if !branched && let Some(nexts) = fa.adj.get(&block_pc) {
            for &next in nexts {
                work.push_back((next, state.clone()));
            }
        }
    }

    fa
}

fn step_insn(insn: &Instruction, state: &mut ExecState, fa: &mut FunctionAnalysis) {
    let b = insn.opcode.byte;
    match b {
        0x5f => state.push(SymVal::const_word([0u8; 32], 0)),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            state.push(SymVal::const_word(word, insn.immediate.len() as u8));
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            if state.stack.len() > depth {
                let v = state.stack[state.stack.len() - 1 - depth].clone();
                state.push(v);
            } else {
                state.push(SymVal {
                    kind: ValKind::Unknown("dup".to_string()),
                });
            }
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = state.pop();
        }
        0x15 => {
            let v = state.pop();
            state.push(simplify_iszero(v));
        }
        0x19 => {
            let v = state.pop();
            state.push(wrap_unary("NOT", v));
        }
        0x01 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("ADD", a, c));
        }
        0x02 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("MUL", a, c));
        }
        0x03 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("SUB", a, c));
        }
        0x04 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("DIV", a, c));
        }
        0x06 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("MOD", a, c));
        }
        0x16 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("AND", a, c));
        }
        0x17 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("OR", a, c));
        }
        0x18 => {
            let a = state.pop();
            let c = state.pop();
            state.push(simplify_bin("XOR", a, c));
        }
        0x1b => {
            let shift = state.pop();
            let value = state.pop();
            state.push(simplify_bin("SHL", shift, value));
        }
        0x1c => {
            let shift = state.pop();
            let value = state.pop();
            state.push(simplify_bin("SHR", shift, value));
        }
        0x10..=0x14 => {
            let a = state.pop();
            let c = state.pop();
            let op = match b {
                0x10 => "LT",
                0x11 => "GT",
                0x12 => "SLT",
                0x13 => "SGT",
                _ => "EQ",
            };
            let block_pc = current_block_pc(fa, insn.pc);
            fa.comparisons.entry(insn.pc).or_insert(ComparisonEvent {
                block_pc,
                pc: insn.pc,
                op,
                lhs: a.clone(),
                rhs: c.clone(),
            });
            state.push(simplify_compare(op, a, c));
        }
        0x20 => {
            let offset = state.pop();
            let size = state.pop();
            if let Some(mapping) = make_mapping_slot(&state.mem, &offset, &size) {
                state.push(mapping);
            } else {
                state.push(SymVal {
                    kind: ValKind::Unknown("keccak".to_string()),
                });
            }
        }
        0x30 => state.push(SymVal {
            kind: ValKind::Address,
        }),
        0x32 => state.push(SymVal {
            kind: ValKind::Origin,
        }),
        0x33 => state.push(SymVal {
            kind: ValKind::Caller,
        }),
        0x34 => state.push(SymVal {
            kind: ValKind::CallValue,
        }),
        0x35 => {
            let offset = state.pop();
            state.push(wrap_unary_child_kind(ValKind::Calldata(Box::new(offset))));
        }
        0x36 => state.push(SymVal {
            kind: ValKind::CalldataSize,
        }),
        0x42 => state.push(SymVal {
            kind: ValKind::Timestamp,
        }),
        0x43 => state.push(SymVal {
            kind: ValKind::BlockNumber,
        }),
        0x46 => state.push(SymVal {
            kind: ValKind::ChainId,
        }),
        0x51 => {
            let offset = state.pop();
            let v = state
                .mem
                .read(&offset)
                .unwrap_or_else(|| wrap_unary_child_kind(ValKind::MLoad(Box::new(offset))));
            state.push(v);
        }
        0x52 => {
            let offset = state.pop();
            let value = state.pop();
            state.mem.write(offset, value);
        }
        0x53 => {
            let _offset = state.pop();
            let _value = state.pop();
        }
        0x54 => {
            let slot = state.pop();
            state.push(wrap_unary_child_kind(ValKind::SLoad(Box::new(slot))));
        }
        0x55 => {
            let slot = state.pop();
            let value = state.pop();
            let block_pc = current_block_pc(fa, insn.pc);
            fa.storage_writes
                .entry(insn.pc)
                .or_insert(StorageWriteEvent {
                    block_pc,
                    pc: insn.pc,
                    slot,
                    value,
                });
            fa.effects.entry(insn.pc).or_insert(EffectEvent {
                block_pc,
                pc: insn.pc,
                kind: "SSTORE",
            });
        }
        0x5c => {
            let slot = state.pop();
            state.push(wrap_unary_child_kind(ValKind::TLoad(Box::new(slot))));
        }
        0x5d => {
            let _slot = state.pop();
            let _value = state.pop();
            let block_pc = current_block_pc(fa, insn.pc);
            fa.effects.entry(insn.pc).or_insert(EffectEvent {
                block_pc,
                pc: insn.pc,
                kind: "TSTORE",
            });
        }
        0x58 => state.push(SymVal::const_u64(insn.pc as u64)),
        0xf0 | 0xf5 => {
            let inputs = insn.opcode.inputs as usize;
            for _ in 0..inputs {
                let _ = state.pop();
            }
            let block_pc = current_block_pc(fa, insn.pc);
            fa.effects.entry(insn.pc).or_insert(EffectEvent {
                block_pc,
                pc: insn.pc,
                kind: if b == 0xf0 { "CREATE" } else { "CREATE2" },
            });
            state.push(SymVal {
                kind: ValKind::Unknown("create_result".to_string()),
            });
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            let block_pc = current_block_pc(fa, insn.pc);
            let kind = match b {
                0xf1 => "CALL",
                0xf2 => "CALLCODE",
                0xf4 => "DELEGATECALL",
                _ => "STATICCALL",
            };
            let (_gas, to, value, args_offset, _args_size, _ret_off, _ret_size) = match b {
                0xf1 | 0xf2 => {
                    let gas = state.pop();
                    let to = state.pop();
                    let value = state.pop();
                    let args_offset = state.pop();
                    let args_size = state.pop();
                    let ret_off = state.pop();
                    let ret_size = state.pop();
                    (
                        gas,
                        to,
                        Some(value),
                        args_offset,
                        args_size,
                        ret_off,
                        ret_size,
                    )
                }
                _ => {
                    let gas = state.pop();
                    let to = state.pop();
                    let args_offset = state.pop();
                    let args_size = state.pop();
                    let ret_off = state.pop();
                    let ret_size = state.pop();
                    (gas, to, None, args_offset, args_size, ret_off, ret_size)
                }
            };
            let _ = (to, value);
            let selector = mem_selector_at(&state.mem, &args_offset);
            let arg_68 = mem_word_at(&state.mem, &args_offset, 68);
            let arg_100 = mem_word_at(&state.mem, &args_offset, 100);
            let arg_132 = mem_word_at(&state.mem, &args_offset, 132);
            fa.outbound_calls
                .entry(insn.pc)
                .or_insert(OutboundCallEvent {
                    block_pc,
                    pc: insn.pc,
                    kind,
                    selector,
                    args_offset,
                    arg_68,
                    arg_100,
                    arg_132,
                });
            if b != 0xfa {
                fa.effects.entry(insn.pc).or_insert(EffectEvent {
                    block_pc,
                    pc: insn.pc,
                    kind,
                });
            }
            state.push(SymVal {
                kind: ValKind::Unknown("call_result".to_string()),
            });
        }
        0xa0..=0xa4 => {
            let inputs = insn.opcode.inputs as usize;
            for _ in 0..inputs {
                let _ = state.pop();
            }
            let block_pc = current_block_pc(fa, insn.pc);
            fa.effects.entry(insn.pc).or_insert(EffectEvent {
                block_pc,
                pc: insn.pc,
                kind: "LOG",
            });
        }
        0xff => {
            let _ = state.pop();
            let block_pc = current_block_pc(fa, insn.pc);
            fa.effects.entry(insn.pc).or_insert(EffectEvent {
                block_pc,
                pc: insn.pc,
                kind: "SELFDESTRUCT",
            });
        }
        _ => {
            let inputs = insn.opcode.inputs as usize;
            for _ in 0..inputs {
                let _ = state.pop();
            }
            let outputs = insn.opcode.outputs as usize;
            for _ in 0..outputs {
                state.push(SymVal {
                    kind: ValKind::Unknown(format!("op_{:02x}", b)),
                });
            }
        }
    }
}

fn current_block_pc(fa: &FunctionAnalysis, pc: usize) -> usize {
    fa.blocks
        .iter()
        .rev()
        .find(|&&b| b <= pc)
        .copied()
        .unwrap_or(0)
}

fn branch_rejects(cfg: &ControlFlowGraph, insns: &[Instruction], start_pc: usize) -> bool {
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    seen.insert(start_pc);
    queue.push_back((start_pc, 0usize));
    let mut saw_revert = false;
    while let Some((pc, depth)) = queue.pop_front() {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if blk.ends_with_revert {
            saw_revert = true;
            continue;
        }
        if depth >= 8 || blk.ends_with_return || blk.ends_with_stop {
            return false;
        }
        let has_state_effect = insns[blk.insn_start..blk.insn_end]
            .iter()
            .any(|i| i.opcode.is_state_modifying);
        if has_state_effect {
            return false;
        }
        for edge in &blk.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && seen.insert(edge.target_pc) {
                queue.push_back((edge.target_pc, depth + 1));
            }
        }
    }
    saw_revert
}

struct GuardCandidate {
    guard_block: usize,
    pass_pc: Option<usize>,
}

fn endpoint_guard_candidates(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> Vec<GuardCandidate> {
    let mut out = Vec::new();
    for g in fa.guards.values() {
        let lhs = strip_casts(&g.lhs);
        let rhs = strip_casts(&g.rhs);
        let is_endpoint_eq = (is_caller(&lhs) && is_endpoint_credential(&rhs))
            || (is_caller(&rhs) && is_endpoint_credential(&lhs));
        if !is_endpoint_eq {
            continue;
        }
        let (eq_true, eq_false) = g.eq_edges();
        let Some(reject_pc) = eq_false else {
            continue;
        };
        if branch_rejects(cfg, insns, reject_pc) {
            out.push(GuardCandidate {
                guard_block: g.block_pc,
                pass_pc: eq_true,
            });
        }
    }
    out
}

fn peer_guard_candidates(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> Vec<GuardCandidate> {
    let mut out = Vec::new();
    for g in fa.guards.values() {
        let lhs = &g.lhs;
        let rhs = &g.rhs;
        let (mapping, other) = if lhs.mapping_read().is_some() {
            (lhs, rhs)
        } else if rhs.mapping_read().is_some() {
            (rhs, lhs)
        } else {
            continue;
        };
        let Some((_, key, _)) = mapping.mapping_read() else {
            continue;
        };
        if !contains_calldata(key) {
            continue;
        }
        let other_clean = strip_casts(other);
        let (eq_true, eq_false) = g.eq_edges();
        if other_clean.is_zero_const() {
            // Boolean allowlist: mapping[...] != 0 must continue, == 0 must reject.
            let Some(reject_pc) = eq_true else {
                continue;
            };
            if branch_rejects(cfg, insns, reject_pc) {
                out.push(GuardCandidate {
                    guard_block: g.block_pc,
                    pass_pc: eq_false,
                });
            }
        } else if contains_calldata(other) || other_clean.is_nonzero_const() {
            // Peer equality: mapping[...] == sender must continue, mismatch must reject.
            let Some(reject_pc) = eq_false else {
                continue;
            };
            if branch_rejects(cfg, insns, reject_pc) {
                out.push(GuardCandidate {
                    guard_block: g.block_pc,
                    pass_pc: eq_true,
                });
            }
        }
    }
    out
}

fn detect_missing_guards(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> (bool, bool, bool, bool) {
    let effect_blocks: BTreeSet<usize> = fa.effects.values().map(|e| e.block_pc).collect();
    let endpoint_candidates = endpoint_guard_candidates(fa, cfg, insns);
    let peer_candidates = peer_guard_candidates(fa, cfg, insns);

    let endpoint_dominates = endpoint_candidates
        .iter()
        .any(|c| fa.guard_dominates_targets(c.guard_block, c.pass_pc, &effect_blocks));
    let peer_dominates = peer_candidates
        .iter()
        .any(|c| fa.guard_dominates_targets(c.guard_block, c.pass_pc, &effect_blocks));

    (
        endpoint_dominates,
        peer_dominates,
        !endpoint_candidates.is_empty(),
        !peer_candidates.is_empty(),
    )
}

#[derive(Debug, Clone)]
struct ReplayCandidate {
    guard_block: usize,
    pass_pc: Option<usize>,
    slot_read: SymVal,
}

fn replay_guard_candidates(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> Vec<ReplayCandidate> {
    let mut out = Vec::new();
    for g in fa.guards.values() {
        let (read, other) = if g.lhs.mapping_read().is_some() {
            (&g.lhs, &g.rhs)
        } else if g.rhs.mapping_read().is_some() {
            (&g.rhs, &g.lhs)
        } else {
            continue;
        };
        if !strip_casts(other).is_zero_const() {
            continue;
        }
        let (eq_true, eq_false) = g.eq_edges();
        // Persistent replay guard must continue on SLOAD(slot) == 0 and reject on != 0.
        let Some(reject_pc) = eq_false else {
            continue;
        };
        if branch_rejects(cfg, insns, reject_pc) {
            out.push(ReplayCandidate {
                guard_block: g.block_pc,
                pass_pc: eq_true,
                slot_read: read.clone(),
            });
        }
    }
    out
}

fn detect_missing_replay_guard(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
) -> Option<String> {
    let effect_blocks: BTreeSet<usize> = fa.effects.values().map(|e| e.block_pc).collect();
    if effect_blocks.is_empty() {
        return None;
    }
    let candidates = replay_guard_candidates(fa, cfg, insns);
    if candidates.is_empty() {
        return Some("missing_persistent_delivery_hash_sload_zero_guard".to_string());
    }
    let mut saw_dominating_guard = false;
    let mut saw_same_slot_write = false;
    for cand in &candidates {
        if !fa.guard_dominates_targets(cand.guard_block, cand.pass_pc, &effect_blocks) {
            continue;
        }
        saw_dominating_guard = true;
        let matching_writes: Vec<&StorageWriteEvent> = fa
            .storage_writes
            .values()
            .filter(|w| mapping_slots_same(&cand.slot_read, &w.slot) && w.value.is_nonzero_const())
            .collect();
        for write in matching_writes {
            let mut write_target = BTreeSet::new();
            write_target.insert(write.block_pc);
            if fa.guard_dominates_targets(cand.guard_block, cand.pass_pc, &write_target) {
                saw_same_slot_write = true;
            }
        }
        if saw_same_slot_write {
            return None;
        }
    }
    if saw_dominating_guard {
        Some("delivery_hash_sstore_missing_or_slot_mismatch".to_string())
    } else {
        Some("delivery_hash_guard_non_dominating".to_string())
    }
}

fn is_hardcoded_zero(v: &SymVal) -> bool {
    v.is_zero_const()
}

fn make_finding(
    detector: &str,
    severity: &str,
    protocol: &str,
    fa: &FunctionAnalysis,
    pc: usize,
    mut details: Vec<String>,
) -> Finding {
    details.sort();
    details.dedup();
    Finding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        protocol: protocol.to_string(),
        function_selector: fa.selector.clone(),
        entry_pc: fa.entry_pc,
        pc,
        details,
    }
}

fn is_wormhole_receive_selector(sel: u32) -> bool {
    sel == SEL_WORMHOLE_RECEIVE || sel == SEL_WORMHOLE_RECEIVE_CANONICAL
}

fn protocol_for_receiver(sel: u32) -> Option<(&'static str, &'static str)> {
    match sel {
        SEL_LZ_RECEIVE => Some((DETECTOR_UNAUTH_RECEIVER, "layerzero_v2")),
        SEL_CCIP_RECEIVE => Some((DETECTOR_UNAUTH_RECEIVER, "chainlink_ccip")),
        _ if is_wormhole_receive_selector(sel) => {
            Some((DETECTOR_UNAUTH_RECEIVER, "wormhole_relayer"))
        }
        _ => None,
    }
}

fn instruction_has_selector(insn: &Instruction, target: u32) -> bool {
    (0x60..=0x63).contains(&insn.opcode.byte)
        && insn
            .imm_as_selector4()
            .is_some_and(|b| u32::from_be_bytes(b) == target)
}

fn function_contains_selector(
    fa: &FunctionAnalysis,
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    target: u32,
) -> bool {
    fa.blocks.iter().any(|pc| {
        cfg.blocks.get(pc).is_some_and(|blk| {
            insns[blk.insn_start..blk.insn_end]
                .iter()
                .any(|insn| instruction_has_selector(insn, target))
        })
    })
}

fn function_selector_u32(selector: &str) -> Option<u32> {
    let bytes = evm_re::decode_hex_bytecode(selector).ok()?;
    if bytes.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn analyze_cross_chain_l2(raw: &[u8]) -> CrossChainReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw);

    let mut entries: Vec<(usize, String, u32, bool)> = Vec::new();
    for func in &analysis.dispatch.functions {
        let Some(sel) = function_selector_u32(&func.selector) else {
            continue;
        };
        let priority = matches!(
            sel,
            SEL_LZ_RECEIVE | SEL_CCIP_RECEIVE | SEL_ARB_RETRYABLE | SEL_OP_SEND_MESSAGE
        ) || is_wormhole_receive_selector(sel);
        entries.push((func.entry_pc, func.selector.clone(), sel, priority));
    }
    entries.sort_by_key(|(entry, _, _, priority)| (!*priority, *entry));
    if entries.is_empty() && cfg.blocks.contains_key(&0) {
        entries.push((0, "0x00000000".to_string(), 0, false));
    }
    entries.truncate(MAX_ANALYZED_FUNCTIONS);

    let mut budget = Budget {
        steps: 0,
        max: MAX_TOTAL_SYMBOLIC_STEPS,
    };
    let mut functions = Vec::with_capacity(entries.len());
    for (entry_pc, selector, sel, _) in entries {
        functions.push(analyze_function(
            &insns,
            &cfg,
            entry_pc,
            selector,
            sel,
            &mut budget,
        ));
    }

    let mut selector_targets = vec![
        SEL_LZ_RECEIVE,
        SEL_CCIP_RECEIVE,
        SEL_WORMHOLE_RECEIVE,
        SEL_WORMHOLE_RECEIVE_CANONICAL,
        SEL_ARB_RETRYABLE,
        SEL_OP_SEND_MESSAGE,
    ];
    selector_targets.sort_unstable();
    selector_targets.dedup();
    let l2_context = functions.iter().any(|fa| {
        matches!(fa.selector_u32, SEL_ARB_RETRYABLE | SEL_OP_SEND_MESSAGE)
            || protocol_for_receiver(fa.selector_u32).is_some()
            || selector_targets
                .iter()
                .any(|&sel| function_contains_selector(fa, &cfg, &insns, sel))
    });

    let mut findings: Vec<Finding> = Vec::new();

    for fa in &functions {
        let effect_blocks: BTreeSet<usize> = fa.effects.values().map(|e| e.block_pc).collect();
        if let Some((_, protocol)) = protocol_for_receiver(fa.selector_u32)
            && !effect_blocks.is_empty()
        {
            let (endpoint_ok, peer_ok, any_endpoint, any_peer) =
                detect_missing_guards(fa, &cfg, &insns);
            if !endpoint_ok || !peer_ok {
                let mut details = Vec::new();
                if !endpoint_ok {
                    details.push(if any_endpoint {
                        "caller_endpoint_guard_non_dominating".to_string()
                    } else {
                        "caller_endpoint_guard_missing".to_string()
                    });
                }
                if !peer_ok {
                    details.push(if any_peer {
                        "source_peer_guard_non_dominating".to_string()
                    } else {
                        "source_peer_guard_missing".to_string()
                    });
                }
                let pc = fa
                    .effects
                    .values()
                    .map(|e| e.pc)
                    .min()
                    .unwrap_or(fa.entry_pc);
                findings.push(make_finding(
                    DETECTOR_UNAUTH_RECEIVER,
                    SEVERITY_CRITICAL,
                    protocol,
                    fa,
                    pc,
                    details,
                ));
            }
        }

        // Wormhole Relayer requires receiver-side persistent deliveryHash replay protection.
        // LayerZero v2 and CCIP Router enforce nonces/replay at the endpoint/router layer, so
        // this detector is intentionally scoped to receiveWormholeMessages only.
        if is_wormhole_receive_selector(fa.selector_u32)
            && !effect_blocks.is_empty()
            && let Some(reason) = detect_missing_replay_guard(fa, &cfg, &insns)
        {
            let pc = fa
                .storage_writes
                .values()
                .map(|w| w.pc)
                .min()
                .or_else(|| fa.effects.values().map(|e| e.pc).min())
                .unwrap_or(fa.entry_pc);
            findings.push(make_finding(
                DETECTOR_MISSING_REPLAY,
                SEVERITY_CRITICAL,
                "wormhole_relayer",
                fa,
                pc,
                vec![reason],
            ));
        }

        for call in fa.outbound_calls.values() {
            if call.kind == "STATICCALL" {
                continue;
            }
            if call.selector == Some(SEL_ARB_RETRYABLE) {
                let mut unsafe_fields = Vec::new();
                if call.arg_100.as_ref().is_some_and(is_hardcoded_zero) {
                    unsafe_fields
                        .push("zero_refund_address=excessFeeRefundAddress(argsOffset+100)");
                }
                if call.arg_132.as_ref().is_some_and(is_hardcoded_zero) {
                    unsafe_fields
                        .push("zero_refund_address=callValueRefundAddress(argsOffset+132)");
                }
                if !unsafe_fields.is_empty() {
                    findings.push(make_finding(
                        DETECTOR_ARB_RETRYABLE,
                        SEVERITY_HIGH,
                        "arbitrum_inbox",
                        fa,
                        call.pc,
                        unsafe_fields.into_iter().map(str::to_string).collect(),
                    ));
                }
            }

            if call.selector == Some(SEL_OP_SEND_MESSAGE)
                && let Some(arg) = &call.arg_68
                && let Some(min_gas) = arg.as_u64()
                && min_gas < MIN_SAFE_L2_MIN_GAS_LIMIT
            {
                findings.push(make_finding(
                    DETECTOR_LOW_GAS_OR_BLOCK_TIME,
                    SEVERITY_MEDIUM,
                    "optimism_cross_domain_messenger",
                    fa,
                    call.pc,
                    vec![format!(
                        "hardcoded_minGasLimit={} (< {})",
                        min_gas, MIN_SAFE_L2_MIN_GAS_LIMIT
                    )],
                ));
            }
        }

        if l2_context {
            for cmp in fa.comparisons.values() {
                let has_number = contains_number(&cmp.lhs) || contains_number(&cmp.rhs);
                if !has_number {
                    continue;
                }
                let has_timestamp = contains_timestamp(&cmp.lhs) || contains_timestamp(&cmp.rhs);
                if has_timestamp {
                    continue;
                }
                let has_large_const = contains_const_ge(&cmp.lhs, L1_STYLE_BLOCK_DELTA_THRESHOLD)
                    || contains_const_ge(&cmp.rhs, L1_STYLE_BLOCK_DELTA_THRESHOLD);
                if !has_large_const {
                    continue;
                }
                let has_delta_arith =
                    contains_add_or_sub(&cmp.lhs) || contains_add_or_sub(&cmp.rhs);
                if !has_delta_arith {
                    continue;
                }
                findings.push(make_finding(
                    DETECTOR_LOW_GAS_OR_BLOCK_TIME,
                    SEVERITY_MEDIUM,
                    "l2_block_number",
                    fa,
                    cmp.pc,
                    vec![format!(
                        "block_number_l1_style_delta>={}(op={})",
                        L1_STYLE_BLOCK_DELTA_THRESHOLD, cmp.op
                    )],
                ));
            }
        }
    }

    findings.sort_by(|a, b| {
        (
            &a.detector,
            &a.protocol,
            &a.function_selector,
            a.pc,
            &a.details,
        )
            .cmp(&(
                &b.detector,
                &b.protocol,
                &b.function_selector,
                b.pc,
                &b.details,
            ))
    });
    findings.dedup_by(|a, b| {
        a.detector == b.detector
            && a.protocol == b.protocol
            && a.pc == b.pc
            && a.details == b.details
    });

    CrossChainReport {
        schema_version: 1,
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        metadata_compiler: analysis.metadata.and_then(|m| m.compiler),
        analyzed_functions: functions.len(),
        findings,
    }
}

fn render_report_json(report: &CrossChainReport) -> String {
    serde_json::to_string(report).expect("serializing an owned report cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT_ADDR: [u8; 20] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x02, 0x03, 0x04, 0x05,
    ];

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

        fn push0(&mut self) {
            self.op(0x5f);
        }

        fn push_bytes(&mut self, bytes: &[u8]) {
            assert!(!bytes.is_empty() && bytes.len() <= 32);
            self.code.push(0x60 + bytes.len() as u8 - 1);
            self.code.extend_from_slice(bytes);
        }

        fn push_u8_raw(&mut self, v: u8) {
            self.push_bytes(&[v]);
        }

        fn push_u32(&mut self, v: u32) {
            self.push_bytes(&v.to_be_bytes());
        }

        fn push_u64(&mut self, v: u64) {
            if v == 0 {
                self.push0();
                return;
            }
            let bytes = v.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            self.push_bytes(&bytes[first..]);
        }

        fn push20(&mut self, addr: [u8; 20]) {
            self.code.push(0x73);
            self.code.extend_from_slice(&addr);
        }

        fn push_label(&mut self, label: &str) {
            self.code.push(0x61);
            let pos = self.code.len();
            self.code.extend_from_slice(&[0, 0]);
            self.fixups.push((pos, label.to_string()));
        }

        fn label(&mut self, label: &str) {
            let pc = self.code.len();
            let prev = self.labels.insert(label.to_string(), pc);
            assert!(prev.is_none(), "duplicate label {label}");
            self.code.push(0x5b);
        }

        fn build(mut self) -> Vec<u8> {
            for (pos, label) in self.fixups {
                let target = *self
                    .labels
                    .get(&label)
                    .unwrap_or_else(|| panic!("undefined label {label}"));
                let bytes = (target as u16).to_be_bytes();
                self.code[pos] = bytes[0];
                self.code[pos + 1] = bytes[1];
            }
            self.code
        }
    }

    fn emit_dispatcher(a: &mut Asm, entries: &[(&str, u32)]) {
        // CALLDATASIZE < 4 -> revert
        a.op(0x36);
        a.push_u8_raw(4);
        a.op(0x10);
        a.push_label("revert");
        a.op(0x57);
        // selector = calldataload(0) >> 224
        a.push0();
        a.op(0x35);
        a.push_u8_raw(0xe0);
        a.op(0x1c);
        for (label, selector) in entries {
            a.op(0x80);
            a.push_u32(*selector);
            a.op(0x14);
            a.push_label(label);
            a.op(0x57);
        }
        a.push_label("revert");
        a.op(0x56);
    }

    fn build_with_function(selector: u32, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
        let mut a = Asm::new();
        emit_dispatcher(&mut a, &[("body", selector)]);
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("body");
        body(&mut a);
        a.op(0x00);
        a.build()
    }

    fn build_two_functions(
        sel1: u32,
        body1: impl FnOnce(&mut Asm),
        sel2: u32,
        body2: impl FnOnce(&mut Asm),
    ) -> Vec<u8> {
        let mut a = Asm::new();
        emit_dispatcher(&mut a, &[("f1", sel1), ("f2", sel2)]);
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("f1");
        body1(&mut a);
        a.op(0x00);
        a.label("f2");
        body2(&mut a);
        a.op(0x00);
        a.build()
    }

    fn key_src_eid(a: &mut Asm) {
        a.push_u64(0x04);
        a.op(0x35);
    }

    fn key_sender(a: &mut Asm) {
        a.push_u64(0x24);
        a.op(0x35);
    }

    fn key_delivery_hash(a: &mut Asm) {
        a.push_u64(0x44);
        a.op(0x35);
    }

    fn key_other_hash(a: &mut Asm) {
        a.push_u64(0x64);
        a.op(0x35);
    }

    fn emit_mapping_slot(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        emit_key: fn(&mut Asm),
    ) {
        emit_key(a); // key on stack
        if vyper_key_order {
            // Vyper order: keccak256(slot || key)
            a.push_u64(base_slot);
            a.push0();
            a.op(0x52); // mem[0x00] = slot; leaves key
            a.push_u64(0x20);
            a.op(0x52); // mem[0x20] = key
        } else {
            // Solidity order: keccak256(key || slot)
            a.push0();
            a.op(0x52); // mem[0x00] = key
            a.push_u64(base_slot);
            a.push_u64(0x20);
            a.op(0x52); // mem[0x20] = slot
        }
        a.push_u64(0x40);
        a.push0();
        a.op(0x20); // keccak256(0x00, 0x40)
    }

    fn emit_mapping_sload(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        emit_key: fn(&mut Asm),
    ) {
        emit_mapping_slot(a, base_slot, vyper_key_order, emit_key);
        a.op(0x54);
    }

    fn emit_endpoint_guard(
        a: &mut Asm,
        ok_label: &str,
        inverted: bool,
        endpoint_from_sload: bool,
        use_origin: bool,
    ) {
        if use_origin {
            a.op(0x32);
        } else {
            a.op(0x33);
        }
        if endpoint_from_sload {
            a.push_u64(0);
            a.op(0x54);
        } else {
            a.push20(ENDPOINT_ADDR);
        }
        a.op(0x14); // EQ
        if inverted {
            a.op(0x15); // ISZERO
        }
        a.push_label(ok_label);
        a.op(0x57); // JUMPI (condition true -> ok)
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_endpoint_guard_bytes(a: &mut Asm, endpoint_bytes: &[u8], ok_label: &str) {
        a.op(0x33); // CALLER
        a.push_bytes(endpoint_bytes);
        a.op(0x14); // EQ
        a.push_label(ok_label);
        a.op(0x57);
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_peer_eq_guard(a: &mut Asm, base_slot: u64, vyper_key_order: bool, ok_label: &str) {
        emit_mapping_sload(a, base_slot, vyper_key_order, key_src_eid);
        key_sender(a);
        a.op(0x14); // EQ
        a.push_label(ok_label);
        a.op(0x57);
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_peer_inverted_guard(a: &mut Asm, base_slot: u64, ok_label: &str) {
        emit_mapping_sload(a, base_slot, false, key_src_eid);
        key_sender(a);
        a.op(0x14); // EQ
        a.op(0x15); // ISZERO -> continue on peer mismatch
        a.push_label(ok_label);
        a.op(0x57);
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_mapping_truthy_guard(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        key: fn(&mut Asm),
        ok_label: &str,
    ) {
        emit_mapping_sload(a, base_slot, vyper_key_order, key);
        a.push_label(ok_label);
        a.op(0x57); // nonzero -> ok
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_replay_guard_direct(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        key: fn(&mut Asm),
        ok_label: &str,
    ) {
        emit_mapping_sload(a, base_slot, vyper_key_order, key);
        a.push_label("revert");
        a.op(0x57); // processed[hash] != 0 -> revert
        a.label(ok_label);
    }

    fn emit_replay_guard_iszero(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        key: fn(&mut Asm),
        ok_label: &str,
    ) {
        emit_mapping_sload(a, base_slot, vyper_key_order, key);
        a.op(0x15); // ISZERO
        a.push_label(ok_label);
        a.op(0x57);
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_replay_guard_inverted(
        a: &mut Asm,
        base_slot: u64,
        vyper_key_order: bool,
        key: fn(&mut Asm),
        ok_label: &str,
    ) {
        emit_mapping_sload(a, base_slot, vyper_key_order, key);
        a.push_label(ok_label);
        a.op(0x57); // processed[hash] != 0 -> continue (inverted!)
        a.push_label("revert");
        a.op(0x56);
        a.label(ok_label);
    }

    fn emit_replay_sstore(a: &mut Asm, base_slot: u64, vyper_key_order: bool, key: fn(&mut Asm)) {
        a.push_u64(1);
        emit_mapping_slot(a, base_slot, vyper_key_order, key);
        a.op(0x55);
    }

    fn emit_replay_tstore(a: &mut Asm, base_slot: u64, vyper_key_order: bool, key: fn(&mut Asm)) {
        a.push_u64(1);
        emit_mapping_slot(a, base_slot, vyper_key_order, key);
        a.op(0x5d);
    }

    fn emit_plain_effect(a: &mut Asm) {
        a.push_u64(1);
        a.push0();
        a.op(0x55); // SSTORE(0, 1)
    }

    fn emit_clean_lz_body(a: &mut Asm, vyper_key_order: bool) {
        emit_endpoint_guard(a, "lz_g1", false, false, false);
        emit_peer_eq_guard(a, 5, vyper_key_order, "lz_g2");
        emit_plain_effect(a);
    }

    fn emit_clean_wormhole_auth(a: &mut Asm) {
        emit_endpoint_guard(a, "wh_g1", false, false, false);
        emit_peer_eq_guard(a, 6, false, "wh_g2");
    }

    fn emit_clean_wormhole_body(a: &mut Asm) {
        emit_clean_wormhole_auth(a);
        emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
        emit_replay_sstore(a, 9, false, key_delivery_hash);
        emit_plain_effect(a);
    }

    fn emit_outbound_call(
        a: &mut Asm,
        selector: u32,
        base: usize,
        args_size: usize,
        emit_args: impl FnOnce(&mut Asm),
    ) {
        a.push_u32(selector);
        a.push_u8_raw(0xe0);
        a.op(0x1b); // SHL 224
        a.push_u64(base as u64);
        a.op(0x52); // mstore(base, selector << 224)
        emit_args(a);
        a.push_u64(0); // retSize
        a.push_u64(0); // retOffset
        a.push_u64(args_size as u64);
        a.push_u64(base as u64);
        a.push_u64(0); // value
        a.push20([0xaa; 20]); // target
        a.push_u64(100_000); // gas
        a.op(0xf1); // CALL
        a.op(0x50); // POP success flag
    }

    fn emit_mstore_const(a: &mut Asm, offset: usize, push_value: impl FnOnce(&mut Asm)) {
        push_value(a);
        a.push_u64(offset as u64);
        a.op(0x52);
    }

    fn build_arb_contract(emit_args: impl FnOnce(&mut Asm)) -> Vec<u8> {
        build_with_function(0x1111_1111, |a| {
            emit_outbound_call(a, SEL_ARB_RETRYABLE, 0x80, 0xe4 + 32, emit_args);
        })
    }

    fn build_op_contract(emit_min_gas: impl FnOnce(&mut Asm)) -> Vec<u8> {
        build_with_function(0x2222_2222, |a| {
            emit_outbound_call(a, SEL_OP_SEND_MESSAGE, 0x80, 0x44 + 32, |a| {
                emit_mstore_const(a, 0x80 + 4, |a| a.push20([0xbb; 20]));
                emit_mstore_const(a, 0x80 + 36, |a| a.push_u64(0x60));
                emit_mstore_const(a, 0x80 + 68, emit_min_gas);
            });
        })
    }

    fn build_block_number_contract(body: impl FnOnce(&mut Asm)) -> Vec<u8> {
        build_two_functions(0xaaaa_aaaa, body, SEL_OP_SEND_MESSAGE, |_| {})
    }

    fn append_solc_cbor_metadata(code: &mut Vec<u8>, payload: &[u8]) {
        let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's'];
        if payload.len() < 24 {
            cbor.push(0x40 + payload.len() as u8);
        } else if payload.len() <= 0xff {
            cbor.push(0x58);
            cbor.push(payload.len() as u8);
        } else {
            cbor.push(0x59);
            cbor.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        cbor.extend_from_slice(payload);
        let len = cbor.len() as u16;
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&len.to_be_bytes());
    }

    fn spoofed_selector_payload() -> Vec<u8> {
        let mut data = Vec::new();
        for sel in [
            SEL_LZ_RECEIVE,
            SEL_CCIP_RECEIVE,
            SEL_WORMHOLE_RECEIVE,
            SEL_ARB_RETRYABLE,
            SEL_OP_SEND_MESSAGE,
        ] {
            data.push(0x63); // PUSH4
            data.extend_from_slice(&sel.to_be_bytes());
            data.extend_from_slice(&[0x60, 0x01, 0x5f, 0x55, 0x00]);
        }
        data
    }

    fn keccak_selector(signature: &str) -> String {
        let hash = evm_re::keccak256_hex(signature.as_bytes());
        assert_eq!(hash.len(), 66);
        format!("0x{}", &hash[2..10])
    }

    fn assert_selector(signature: &str, expected: u32) {
        assert_eq!(keccak_selector(signature), format!("0x{expected:08x}"));
    }

    fn has_detector(report: &CrossChainReport, detector: &str) -> bool {
        report.findings.iter().any(|f| f.detector == detector)
    }

    #[test]
    fn keccak_verifies_layerzero_v2_lz_receive_selector() {
        assert_selector(
            "lzReceive((uint32,bytes32,uint64),bytes32,bytes,address,bytes)",
            SEL_LZ_RECEIVE,
        );
    }

    #[test]
    fn keccak_verifies_chainlink_ccip_receive_selector() {
        assert_selector(
            "ccipReceive((bytes32,uint64,bytes,bytes,(address,uint256)[]))",
            SEL_CCIP_RECEIVE,
        );
    }

    #[test]
    fn keccak_verifies_wormhole_selector_mapping_and_canonical_receive() {
        // Canonical receiveWormholeMessages selector.
        assert_selector(
            "receiveWormholeMessages(bytes,bytes[],bytes32,uint16,bytes32)",
            SEL_WORMHOLE_RECEIVE_CANONICAL,
        );
        // The brief's 0x9981509f selector is verified as a real Keccak selector as well.
        assert_selector(
            "wrapAndTransferETH(uint16,bytes32,uint256,uint32)",
            SEL_WORMHOLE_RECEIVE,
        );
        assert_eq!(
            keccak_selector("receiveWormholeMessages(bytes,bytes[],bytes32,uint16,bytes32)"),
            "0x529dca32"
        );
    }

    #[test]
    fn wormhole_canonical_receive_selector_also_detected() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE_CANONICAL, emit_plain_effect);
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_UNAUTH_RECEIVER));
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn keccak_verifies_arbitrum_create_retryable_ticket_selector() {
        assert_selector(
            "createRetryableTicket(address,uint256,uint256,address,address,uint256,uint256,bytes)",
            SEL_ARB_RETRYABLE,
        );
    }

    #[test]
    fn keccak_verifies_optimism_send_message_selector() {
        assert_selector("sendMessage(address,bytes,uint32)", SEL_OP_SEND_MESSAGE);
    }

    #[test]
    fn unauthorized_lz_receive_missing_both_guards_is_critical() {
        let code = build_with_function(SEL_LZ_RECEIVE, emit_plain_effect);
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("vulnerable lzReceive should be flagged");
        assert_eq!(finding.severity, SEVERITY_CRITICAL);
        assert_eq!(finding.protocol, "layerzero_v2");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
    }

    #[test]
    fn ccip_missing_peer_guard_but_caller_guard_present_is_flagged() {
        let code = build_with_function(SEL_CCIP_RECEIVE, |a| {
            emit_endpoint_guard(a, "g1", false, false, false);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("ccipReceive without peer allowlist should be flagged");
        assert_eq!(finding.protocol, "chainlink_ccip");
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
    }

    #[test]
    fn ccip_missing_caller_guard_but_peer_guard_present_is_flagged() {
        let code = build_with_function(SEL_CCIP_RECEIVE, |a| {
            emit_peer_eq_guard(a, 5, false, "g1");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("ccipReceive without router auth should be flagged");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
    }

    #[test]
    fn wormhole_missing_all_guards_flags_auth_and_replay_detectors() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, emit_plain_effect);
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_UNAUTH_RECEIVER));
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.protocol == "wormhole_relayer" && f.severity == SEVERITY_CRITICAL)
        );
    }

    #[test]
    fn origin_guard_does_not_satisfy_caller_authentication() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "g1", false, false, true);
            emit_peer_eq_guard(a, 5, false, "g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("tx.origin guard must not authenticate msg.sender");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
    }

    #[test]
    fn inverted_caller_guard_polarity_is_rejected() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "g1", true, false, false);
            emit_peer_eq_guard(a, 5, false, "g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("require(msg.sender != endpoint) must be rejected");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
    }

    #[test]
    fn non_dominating_caller_guard_is_rejected() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            // Branch: calldata word -> guarded path, fallthrough unguarded effect.
            a.push_u64(0x04);
            a.op(0x35);
            a.push_label("guarded");
            a.op(0x57);
            emit_plain_effect(a);
            a.op(0x00);
            a.label("guarded");
            emit_endpoint_guard(a, "g1", false, false, false);
            emit_peer_eq_guard(a, 5, false, "g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("guard in only one branch must not dominate all effects");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_non_dominating".to_string())
        );
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_non_dominating".to_string())
        );
    }

    #[test]
    fn non_dominating_peer_guard_is_rejected_while_caller_guard_dominates() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "g1", false, false, false);
            a.push_u64(0x04);
            a.op(0x35);
            a.push_label("guarded");
            a.op(0x57);
            emit_plain_effect(a);
            a.op(0x00);
            a.label("guarded");
            emit_peer_eq_guard(a, 5, false, "g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("peer guard in only one branch must not dominate all effects");
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_non_dominating".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
    }

    #[test]
    fn clean_layerzero_v2_oapp_solidity_key_order_has_no_findings() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| emit_clean_lz_body(a, false));
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn clean_layerzero_v2_oapp_endpoint_from_sload_has_no_findings() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "lz_g1", false, true, false);
            emit_peer_eq_guard(a, 5, false, "lz_g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn clean_layerzero_v2_oapp_vyper_key_order_has_no_findings() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| emit_clean_lz_body(a, true));
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn clean_ccip_receiver_with_allowlists_has_no_findings() {
        let code = build_with_function(SEL_CCIP_RECEIVE, |a| {
            emit_endpoint_guard(a, "cc_g1", false, false, false);
            emit_mapping_truthy_guard(a, 11, false, key_src_eid, "cc_g2");
            emit_mapping_truthy_guard(a, 12, false, key_sender, "cc_g3");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn clean_wormhole_receiver_with_delivery_hash_replay_guard_has_no_findings() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, emit_clean_wormhole_body);
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn wormhole_authenticated_but_missing_replay_guard_is_flagged() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(!has_detector(&report, DETECTOR_UNAUTH_RECEIVER));
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn wormhole_transient_tstore_write_does_not_satisfy_replay_guard() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
            emit_replay_tstore(a, 9, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn wormhole_tload_check_does_not_satisfy_persistent_replay_guard() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_mapping_slot(a, 9, false, key_delivery_hash);
            a.op(0x5c); // TLOAD instead of SLOAD
            a.push_label("revert");
            a.op(0x57);
            a.label("wh_g3");
            emit_replay_tstore(a, 9, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn wormhole_check_only_without_sstore_is_flagged() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let f = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_MISSING_REPLAY)
            .unwrap();
        assert!(
            f.details
                .contains(&"delivery_hash_sstore_missing_or_slot_mismatch".to_string())
        );
    }

    #[test]
    fn wormhole_write_only_without_check_is_flagged() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_sstore(a, 9, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn wormhole_mismatched_delivery_hash_slots_are_flagged() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
            emit_replay_sstore(a, 10, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));

        let code_key_mismatch = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
            emit_replay_sstore(a, 9, false, key_other_hash);
            emit_plain_effect(a);
        });
        let report_key_mismatch = analyze_cross_chain_l2(&code_key_mismatch);
        assert!(has_detector(&report_key_mismatch, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn wormhole_inverted_replay_guard_polarity_is_flagged() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_inverted(a, 9, false, key_delivery_hash, "wh_g3");
            emit_replay_sstore(a, 9, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn clean_wormhole_iszero_guard_style_also_passes() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_iszero(a, 9, true, key_delivery_hash, "wh_g3");
            emit_replay_sstore(a, 9, true, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn layerzero_v2_clean_oapp_is_not_flagged_by_replay_detector() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| emit_clean_lz_body(a, false));
        let report = analyze_cross_chain_l2(&code);
        assert!(!has_detector(&report, DETECTOR_MISSING_REPLAY));
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn arbitrum_zero_excess_fee_refund_address_is_flagged_high() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 100, |a| a.push_u8_raw(0));
            emit_mstore_const(a, 0x80 + 132, |a| a.push20([0xcc; 20]));
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_ARB_RETRYABLE)
            .expect("zero excessFeeRefundAddress should be flagged");
        assert_eq!(finding.severity, SEVERITY_HIGH);
        assert_eq!(finding.protocol, "arbitrum_inbox");
        assert!(
            finding
                .details
                .iter()
                .any(|d| d.contains("excessFeeRefundAddress"))
        );
    }

    #[test]
    fn arbitrum_zero_call_value_refund_address_via_push0_is_flagged_high() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 100, |a| a.push20([0xdd; 20]));
            emit_mstore_const(a, 0x80 + 132, |a| a.push0());
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_ARB_RETRYABLE)
            .expect("zero callValueRefundAddress should be flagged");
        assert_eq!(finding.severity, SEVERITY_HIGH);
        assert!(
            finding
                .details
                .iter()
                .any(|d| d.contains("callValueRefundAddress"))
        );
    }

    #[test]
    fn arbitrum_one_zero_refund_address_reports_only_that_field() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 100, |a| a.push0());
            emit_mstore_const(a, 0x80 + 132, |a| a.push20([0xef; 20]));
        });
        let report = analyze_cross_chain_l2(&code);
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.detector == DETECTOR_ARB_RETRYABLE)
                .count(),
            1
        );
        let finding = &report.findings[0];
        assert_eq!(finding.details.len(), 1);
        assert!(finding.details[0].contains("excessFeeRefundAddress"));
    }

    #[test]
    fn arbitrum_clean_nonzero_refund_addresses_are_not_flagged() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 100, |a| a.push20([0x12; 20]));
            emit_mstore_const(a, 0x80 + 132, |a| a.push20([0x34; 20]));
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn arbitrum_sload_and_calldata_refund_addresses_are_not_flagged() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 100, |a| {
                a.push_u64(7);
                a.op(0x54); // SLOAD
            });
            emit_mstore_const(a, 0x80 + 132, |a| {
                a.push_u64(0x04);
                a.op(0x35); // non-zero-checked CALLDATALOAD still non-constant
            });
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn optimism_hardcoded_zero_min_gas_limit_is_flagged_medium() {
        let code = build_op_contract(|a| a.push0());
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_LOW_GAS_OR_BLOCK_TIME)
            .expect("minGasLimit=0 should be flagged");
        assert_eq!(finding.severity, SEVERITY_MEDIUM);
        assert_eq!(finding.protocol, "optimism_cross_domain_messenger");
        assert!(
            finding
                .details
                .iter()
                .any(|d| d.contains("hardcoded_minGasLimit=0"))
        );
    }

    #[test]
    fn optimism_hardcoded_5000_min_gas_limit_is_flagged_medium() {
        let code = build_op_contract(|a| a.push_u64(5_000));
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.iter().any(|f| {
            f.detector == DETECTOR_LOW_GAS_OR_BLOCK_TIME
                && f.details
                    .iter()
                    .any(|d| d.contains("hardcoded_minGasLimit=5000"))
        }));
    }

    #[test]
    fn optimism_clean_200000_min_gas_limit_is_not_flagged() {
        let code = build_op_contract(|a| a.push_u64(200_000));
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn optimism_calldata_min_gas_limit_is_not_flagged() {
        let code = build_op_contract(|a| {
            a.push_u64(0x04);
            a.op(0x35); // CALLDATALOAD
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn l2_block_number_l1_style_sub_delta_is_flagged_medium() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54); // lastBlock
            a.op(0x43); // block.number
            a.op(0x03); // SUB -> block.number - lastBlock
            a.push_u64(5_000);
            a.op(0x11); // GT
            a.op(0x50); // POP
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_LOW_GAS_OR_BLOCK_TIME)
            .expect("L1-style block delta should be flagged");
        assert_eq!(finding.protocol, "l2_block_number");
        assert_eq!(finding.severity, SEVERITY_MEDIUM);
    }

    #[test]
    fn l2_block_number_l1_style_add_delta_is_flagged_medium() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54); // lastBlock
            a.push_u64(5_000);
            a.op(0x01); // ADD -> lastBlock + 5000
            a.op(0x43); // block.number (top)
            a.op(0x11); // GT: block.number > lastBlock + 5000
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(has_detector(&report, DETECTOR_LOW_GAS_OR_BLOCK_TIME));
    }

    #[test]
    fn l2_small_block_delta_is_not_flagged() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54);
            a.op(0x43);
            a.op(0x03);
            a.push_u64(100);
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn l2_timestamp_deadline_is_not_flagged() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54); // deadline
            a.push_u64(5_000);
            a.op(0x01); // deadline + 5000
            a.op(0x42); // block.timestamp
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn l2_absolute_block_number_without_delta_is_not_flagged() {
        let code = build_block_number_contract(|a| {
            a.op(0x43); // block.number
            a.push_u64(10_000);
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn cbor_metadata_spoofed_selector_bytes_are_ignored() {
        let mut raw = build_with_function(SEL_LZ_RECEIVE, emit_plain_effect);
        let findings_before = analyze_cross_chain_l2(&raw);
        assert!(has_detector(&findings_before, DETECTOR_UNAUTH_RECEIVER));

        // Build a benign STOP contract and append valid CBOR metadata that contains a spoofed
        // vulnerable-looking PUSH4 selector + SSTORE sequence inside an ipfs byte string.
        let mut code = vec![0x00];
        let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's'];
        let mut payload = vec![
            0x63, 0x13, 0x13, 0x7d, 0x65, // PUSH4 0x13137d65
            0x14, 0x57, 0x5b, 0x60, 0x01, 0x5f, 0x55, 0x00,
        ];
        payload.extend_from_slice(&[0xaa; 32]);
        cbor.push(0x58);
        cbor.push(payload.len() as u8);
        cbor.extend_from_slice(&payload);
        let cbor_len = cbor.len() as u16;
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&cbor_len.to_be_bytes());
        raw = code;

        assert!(raw.windows(4).any(|w| w == [0x13, 0x13, 0x7d, 0x65]));
        let report = analyze_cross_chain_l2(&raw);
        assert!(report.findings.is_empty(), "{report:?}");
        assert_eq!(report.metadata_compiler.as_deref(), Some("solc"));
    }

    #[test]
    fn data_section_after_stop_is_not_treated_as_reachable_code() {
        let mut code = vec![0x00]; // STOP
        code.extend_from_slice(&[
            0x63, 0x13, 0x13, 0x7d, 0x65, // PUSH4 lzReceive selector in dead data
            0x60, 0x01, 0x5f, 0x55, // SSTORE(0, 1)
            0x00,
        ]);
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn malformed_truncated_push_and_deep_expression_do_not_panic() {
        // Truncated PUSH32 at EOF: the disassembler pads immediates, and the analyzer must stay
        // bounded without panicking on malformed bytecode.
        let code = vec![0x7f, 0xaa, 0xbb];
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty());

        // Deep symbolic expression chain (ADD PUSH1 1 repeated): depth cap prevents unbounded
        // recursive expression trees / drops.
        let code = build_with_function(0x3333_3333, |a| {
            a.push_u64(1);
            for _ in 0..2_000 {
                a.push_u64(1);
                a.op(0x01); // ADD
            }
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn report_json_is_deterministic_and_sorted() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, emit_plain_effect);
        let r1 = analyze_cross_chain_l2(&code);
        let r2 = analyze_cross_chain_l2(&code);
        let j1 = render_report_json(&r1);
        let j2 = render_report_json(&r2);
        assert_eq!(j1, j2);
        assert!(j1.contains("\"schema_version\":1"));
        assert_eq!(r1.findings.len(), 2);
        let mut sorted = r1.findings.clone();
        sorted.sort_by(|a, b| {
            (a.detector.as_str(), a.protocol.as_str(), a.pc).cmp(&(
                b.detector.as_str(),
                b.protocol.as_str(),
                b.pc,
            ))
        });
        assert_eq!(r1.findings, sorted);
        let roundtrip: CrossChainReport = serde_json::from_str(&j1).unwrap();
        assert_eq!(roundtrip, r1);
    }

    #[test]
    fn adversarial_24k_branchy_bytecode_finishes_under_one_second() {
        let mut a = Asm::new();
        emit_dispatcher(&mut a, &[("body", SEL_LZ_RECEIVE)]);
        a.label("revert");
        a.push0();
        a.push0();
        a.op(0xfd);
        a.label("body");
        // ~22 KiB of straight-line stack churn in the entry block.
        for i in 0..720usize {
            let mut word = [0u8; 32];
            word[24..].copy_from_slice(&(i as u64).to_be_bytes());
            a.push_bytes(&word);
            a.op(0x50); // POP
        }
        // Add many branch diamonds to stress bounded state exploration.
        for i in 0..80usize {
            let label = format!("diamond_{i}");
            a.push_u8_raw(1);
            a.push_label(&label);
            a.op(0x57);
            a.push_label("revert");
            a.op(0x56);
            a.label(&label);
        }
        emit_plain_effect(&mut a);
        a.op(0x00);
        let code = a.build();
        assert!(code.len() >= 24 * 1024, "len={}", code.len());

        let start = std::time::Instant::now();
        let report = analyze_cross_chain_l2(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "analysis took {elapsed:?}"
        );
        assert!(has_detector(&report, DETECTOR_UNAUTH_RECEIVER));
    }

    #[test]
    fn layerzero_endpoint_only_guard_is_flagged_missing_peer_critical() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "lz_g1", false, false, false);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("endpoint-only lzReceive must be flagged");
        assert_eq!(finding.severity, SEVERITY_CRITICAL);
        assert_eq!(finding.protocol, "layerzero_v2");
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
    }

    #[test]
    fn layerzero_peer_only_guard_is_flagged_missing_endpoint_critical() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_peer_eq_guard(a, 5, false, "lz_g1");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("peer-only lzReceive must be flagged");
        assert_eq!(finding.severity, SEVERITY_CRITICAL);
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
        assert!(!has_detector(&report, DETECTOR_MISSING_REPLAY));
    }

    #[test]
    fn layerzero_peer_only_vyper_key_order_is_flagged_missing_endpoint() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_peer_eq_guard(a, 5, true, "lz_g1");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("peer-only Vyper mapping lzReceive must be flagged");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
    }

    #[test]
    fn ccip_peer_only_vyper_key_order_is_flagged_missing_endpoint() {
        let code = build_with_function(SEL_CCIP_RECEIVE, |a| {
            emit_peer_eq_guard(a, 7, true, "cc_g1");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("peer-only Vyper CCIP receiver must be flagged");
        assert_eq!(finding.protocol, "chainlink_ccip");
        assert!(
            finding
                .details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        assert!(
            !finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
    }

    #[test]
    fn wormhole_endpoint_only_guard_flags_critical_auth_and_replay() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_endpoint_guard(a, "wh_g1", false, false, false);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let auth = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("endpoint-only Wormhole receiver must be flagged");
        assert_eq!(auth.severity, SEVERITY_CRITICAL);
        assert!(
            auth.details
                .contains(&"source_peer_guard_missing".to_string())
        );
        let replay = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_MISSING_REPLAY)
            .expect("endpoint-only Wormhole receiver misses replay guard");
        assert_eq!(replay.severity, SEVERITY_CRITICAL);
    }

    #[test]
    fn wormhole_peer_only_guard_flags_critical_auth_and_replay() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_peer_eq_guard(a, 6, false, "wh_g1");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let auth = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("peer-only Wormhole receiver must be flagged");
        assert_eq!(auth.severity, SEVERITY_CRITICAL);
        assert!(
            auth.details
                .contains(&"caller_endpoint_guard_missing".to_string())
        );
        let replay = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_MISSING_REPLAY)
            .expect("peer-only Wormhole receiver misses replay guard");
        assert_eq!(replay.severity, SEVERITY_CRITICAL);
    }

    #[test]
    fn peer_guard_inverted_polarity_is_rejected() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard(a, "lz_g1", false, false, false);
            emit_peer_inverted_guard(a, 5, "lz_g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("inverted peer guard must be rejected");
        assert!(
            finding
                .details
                .contains(&"source_peer_guard_missing".to_string())
        );
    }

    #[test]
    fn layerzero_push16_leading_zero_endpoint_guard_is_accepted() {
        let sig16: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard_bytes(a, &sig16, "lz_g1");
            emit_peer_eq_guard(a, 5, false, "lz_g2");
            emit_plain_effect(a);
        });
        assert!(
            code.windows(17)
                .any(|w| w[0] == 0x6f && &w[1..] == sig16.as_slice()),
            "expected a PUSH16 endpoint constant"
        );
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn layerzero_push15_leading_zero_endpoint_guard_is_accepted() {
        let sig15: [u8; 15] = [
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x02,
        ];
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard_bytes(a, &sig15, "lz_g1");
            emit_peer_eq_guard(a, 5, false, "lz_g2");
            emit_plain_effect(a);
        });
        assert!(
            code.windows(16)
                .any(|w| w[0] == 0x6e && &w[1..] == sig15.as_slice()),
            "expected a PUSH15 endpoint constant"
        );
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn layerzero_canonical_v2_endpoint_push20_is_accepted() {
        let canonical: [u8; 20] = [
            0x1a, 0x44, 0x07, 0x60, 0x50, 0x12, 0x58, 0x25, 0x90, 0x0e, 0x73, 0x6c, 0x50, 0x1f,
            0x85, 0x9c, 0x50, 0xfe, 0x72, 0x8c,
        ];
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard_bytes(a, &canonical, "lz_g1");
            emit_peer_eq_guard(a, 5, true, "lz_g2");
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn layerzero_push32_immutable_address_endpoint_is_accepted() {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&ENDPOINT_ADDR);
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            emit_endpoint_guard_bytes(a, &word, "lz_g1");
            emit_peer_eq_guard(a, 5, false, "lz_g2");
            emit_plain_effect(a);
        });
        assert!(
            code.windows(33)
                .any(|w| w[0] == 0x7f && &w[1..] == word.as_slice()),
            "expected a PUSH32 endpoint constant"
        );
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn arbitrum_zero_l2_call_value_with_nonzero_refund_addresses_is_not_flagged() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 36, |a| a.push0()); // l2CallValue == 0
            emit_mstore_const(a, 0x80 + 68, |a| a.push_u64(1_000));
            emit_mstore_const(a, 0x80 + 100, |a| a.push20([0x12; 20]));
            emit_mstore_const(a, 0x80 + 132, |a| a.push20([0x34; 20]));
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn arbitrum_zero_l2_call_value_with_zero_refund_at_132_is_flagged() {
        let code = build_arb_contract(|a| {
            emit_mstore_const(a, 0x80 + 36, |a| a.push0()); // l2CallValue == 0
            emit_mstore_const(a, 0x80 + 100, |a| a.push20([0x12; 20]));
            emit_mstore_const(a, 0x80 + 132, |a| a.push0()); // callValueRefundAddress == 0
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_ARB_RETRYABLE)
            .expect("zero callValueRefundAddress must be flagged");
        assert_eq!(finding.severity, SEVERITY_HIGH);
        assert!(
            finding
                .details
                .iter()
                .any(|d| d.contains("callValueRefundAddress"))
        );
        assert!(
            !finding
                .details
                .iter()
                .any(|d| d.contains("excessFeeRefundAddress"))
        );
    }

    #[test]
    fn wormhole_transient_tstore_delivery_hash_replay_is_flagged_critical() {
        let code = build_with_function(SEL_WORMHOLE_RECEIVE, |a| {
            emit_clean_wormhole_auth(a);
            emit_replay_guard_direct(a, 9, false, key_delivery_hash, "wh_g3");
            emit_replay_tstore(a, 9, false, key_delivery_hash);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_MISSING_REPLAY)
            .expect("transient TSTORE replay slot must be flagged");
        assert_eq!(finding.severity, SEVERITY_CRITICAL);
        assert!(
            finding
                .details
                .contains(&"delivery_hash_sstore_missing_or_slot_mismatch".to_string())
        );
    }

    #[test]
    fn optimism_min_gas_limit_exact_safe_boundary_21000_is_not_flagged() {
        let code = build_op_contract(|a| a.push_u64(21_000));
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn optimism_min_gas_limit_20999_is_flagged_medium() {
        let code = build_op_contract(|a| a.push_u64(20_999));
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_LOW_GAS_OR_BLOCK_TIME)
            .expect("minGasLimit=20999 should be flagged");
        assert_eq!(finding.severity, SEVERITY_MEDIUM);
        assert!(
            finding
                .details
                .iter()
                .any(|d| d.contains("hardcoded_minGasLimit=20999"))
        );
    }

    #[test]
    fn l2_ten_block_delta_is_not_flagged() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54);
            a.op(0x43);
            a.op(0x03);
            a.push_u64(10);
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn l2_timestamp_sub_delta_is_not_flagged() {
        let code = build_block_number_contract(|a| {
            a.push0();
            a.op(0x54);
            a.op(0x42); // block.timestamp
            a.op(0x03); // SUB
            a.push_u64(5_000);
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn cbor_metadata_with_all_cross_chain_selectors_is_ignored() {
        let payload = spoofed_selector_payload();
        for sel in [
            SEL_LZ_RECEIVE,
            SEL_CCIP_RECEIVE,
            SEL_WORMHOLE_RECEIVE,
            SEL_ARB_RETRYABLE,
            SEL_OP_SEND_MESSAGE,
        ] {
            assert!(payload.windows(4).any(|w| w == sel.to_be_bytes()));
        }
        let mut code = vec![0x00];
        append_solc_cbor_metadata(&mut code, &payload);
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
        assert_eq!(report.metadata_compiler.as_deref(), Some("solc"));
    }

    #[test]
    fn unreachable_data_with_all_cross_chain_selectors_is_ignored() {
        let payload = spoofed_selector_payload();
        let mut code = vec![0x00]; // STOP before unreachable data
        code.extend_from_slice(&payload);
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn unreachable_l2_selector_does_not_enable_block_number_heuristic() {
        let mut code = build_with_function(0xaaaa_aaaa, |a| {
            a.push0();
            a.op(0x54);
            a.op(0x43);
            a.op(0x03);
            a.push_u64(5_000);
            a.op(0x11);
            a.op(0x50);
            emit_plain_effect(a);
        });
        assert_eq!(code.last().copied(), Some(0x00));
        code.extend_from_slice(&spoofed_selector_payload());
        let report = analyze_cross_chain_l2(&code);
        assert!(report.findings.is_empty(), "{report:?}");
    }

    #[test]
    fn log_only_unauthenticated_receiver_is_flagged_critical() {
        let code = build_with_function(SEL_LZ_RECEIVE, |a| {
            a.push0(); // size
            a.push0(); // offset
            a.op(0xa0); // LOG0
        });
        let report = analyze_cross_chain_l2(&code);
        let finding = report
            .findings
            .iter()
            .find(|f| f.detector == DETECTOR_UNAUTH_RECEIVER)
            .expect("log-only unauthenticated receiver must be flagged");
        assert_eq!(finding.severity, SEVERITY_CRITICAL);
    }
}
