//! Stage-3 research prototype: signature replay, EIP-712 domain binding,
//! nonce / used-digest protection, EIP-2 low-`s`, deadline, and zero-address audit.
//!
//! This module lives entirely in an integration test so it stays conflict-free with
//! `crates/evm-re/src/**` changes while prototyping bytecode-only signature security analysis.

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const SCHEMA_VERSION: u32 = 2;
const PERMIT_SELECTOR: &str = "0xd505accf";
const DELEGATE_BY_SIG_SELECTOR: &str = "0xc3cda520";
const DOMAIN_SEPARATOR_SELECTOR: &str = "0x3644e515";

/// EIP-712 `\x19\x01` prefix (`PUSH2 0x1901` or `PUSH32 0x1901..`).
const EIP712_PREFIX: [u8; 2] = [0x19, 0x01];

/// `secp256k1n / 2` (EIP-2 low-`s` upper bound).
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Constructor-cached immutable domain separator fixture constant.
const CACHED_DOMAIN_SEPARATOR: [u8; 32] = [
    0x9e, 0x37, 0x7d, 0x0c, 0x4b, 0x2f, 0x9a, 0x11, 0x64, 0xc5, 0x08, 0xd3, 0x72, 0x41, 0xe8, 0x1d,
    0xa0, 0x5b, 0x93, 0x26, 0xcd, 0x77, 0xf4, 0x38, 0x6e, 0xb1, 0x02, 0x9c, 0x55, 0x0a, 0xdf, 0x83,
];

const MAX_TOTAL_BLOCK_STEPS: usize = 80_000;
const MAX_BLOCK_VISITS: usize = 6;
const MAX_TRACKED_STACK: usize = 256;
const MAX_TRACKED_MEM: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingCode {
    MissingNonceReplayProtection,
    MissingChainIdReplayProtection,
    MissingVerifyingContractBinding,
    UncheckedSignatureMalleability,
    MissingSignatureDeadline,
    UncheckedEcrecoverZeroAddress,
    UncheckedSignatureVersion,
    UncheckedEcrecoverCallStatus,
}

impl FindingCode {
    fn severity(self) -> Severity {
        match self {
            FindingCode::MissingNonceReplayProtection
            | FindingCode::UncheckedEcrecoverZeroAddress => Severity::Critical,
            FindingCode::MissingChainIdReplayProtection
            | FindingCode::MissingVerifyingContractBinding
            | FindingCode::UncheckedEcrecoverCallStatus => Severity::High,
            FindingCode::UncheckedSignatureMalleability
            | FindingCode::MissingSignatureDeadline
            | FindingCode::UncheckedSignatureVersion => Severity::Medium,
        }
    }

    fn message(self) -> &'static str {
        match self {
            FindingCode::MissingNonceReplayProtection => {
                "ecrecover authorization has no checked-and-mutated nonce or used-digest storage map"
            }
            FindingCode::MissingChainIdReplayProtection => {
                "signed digest is not bound to block.chainid"
            }
            FindingCode::MissingVerifyingContractBinding => {
                "signed digest is not bound to address(this) verifying contract"
            }
            FindingCode::UncheckedSignatureMalleability => {
                "ecrecover path lacks the EIP-2 half-order low-s bound"
            }
            FindingCode::MissingSignatureDeadline => {
                "ecrecover path has no block.timestamp expiration deadline check"
            }
            FindingCode::UncheckedEcrecoverZeroAddress => {
                "recovered signer is not checked against address(0)"
            }
            FindingCode::UncheckedSignatureVersion => {
                "ecrecover path does not constrain v to 27 or 28"
            }
            FindingCode::UncheckedEcrecoverCallStatus => "ecrecover call success flag is ignored",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureProtections {
    pub nonce_checked: bool,
    pub chainid_bound: bool,
    pub address_bound: bool,
    pub eip2_low_s: bool,
    pub deadline_checked: bool,
    pub zero_addr_checked: bool,
    pub v_bounds_checked: bool,
    pub call_status_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcrecoverSiteReport {
    pub selector: String,
    pub selector_kind: String,
    pub pc: usize,
    pub call_opcode: String,
    pub protections: SignatureProtections,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureFinding {
    pub code: FindingCode,
    pub severity: Severity,
    pub selector: String,
    pub selector_kind: String,
    pub pc: usize,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureSecurityReport {
    pub schema_version: u32,
    pub bytecode_len: usize,
    pub ecrecover_site_count: usize,
    pub sites: Vec<EcrecoverSiteReport>,
    pub findings: Vec<SignatureFinding>,
    pub severity_counts: SeverityCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    Unknown,
    Caller,
    CallData(Box<Expr>),
    ChainId,
    Timestamp,
    Address,
    MappingSlot { key: Box<Expr>, base: [u8; 32] },
    SLoad(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(CmpOp, Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    EcrecoverResult,
    CallStatus,
}

impl Expr {
    fn const_u64(&self) -> Option<u64> {
        let Expr::Const(word) = self else {
            return None;
        };
        if word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(tail))
    }

    fn is_one(&self) -> bool {
        self.const_u64() == Some(1)
    }

    fn is_mapping_slot(&self) -> bool {
        match self {
            Expr::MappingSlot { .. } => true,
            Expr::Add(lhs, rhs) => lhs.is_mapping_slot() || rhs.is_mapping_slot(),
            _ => false,
        }
    }
}

fn add_words(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(lhs[i]) + u16::from(rhs[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

#[derive(Default, Clone)]
struct SymState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    last_return_is_ecrecover: bool,
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn push_expr(stack: &mut Vec<Expr>, value: Expr) {
    if stack.len() >= MAX_TRACKED_STACK {
        stack.remove(0);
    }
    stack.push(value);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingLoad {
    #[allow(dead_code)]
    pc: usize,
    slot: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingStore {
    #[allow(dead_code)]
    pc: usize,
    slot: Expr,
    value: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BranchFact {
    pc: usize,
    cond: Expr,
    true_target: Option<usize>,
    false_target: Option<usize>,
}

#[derive(Default)]
struct Facts {
    mapping_loads: Vec<MappingLoad>,
    mapping_stores: Vec<MappingStore>,
    branches: BTreeMap<usize, Vec<BranchFact>>,
    ecrecover_sites: BTreeMap<usize, &'static str>,
    state_mutating: bool,
}

fn stack_expr_from_top(state: &SymState, depth: usize) -> Expr {
    if state.stack.len() > depth {
        state.stack[state.stack.len() - 1 - depth].clone()
    } else {
        Expr::Unknown
    }
}

fn step_instruction(
    state: &mut SymState,
    insn: &Instruction,
    facts: &mut Facts,
    fallthrough_pc: Option<usize>,
    static_true_pc: Option<usize>,
) {
    let byte = insn.opcode.byte;
    if matches!(byte, 0x5d | 0xa0..=0xa4 | 0xf0 | 0xf5 | 0xff) {
        facts.state_mutating = true;
    }
    match byte {
        0x5f => push_expr(&mut state.stack, Expr::Const([0u8; 32])),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            push_expr(&mut state.stack, Expr::Const(word));
        }
        0x30 => push_expr(&mut state.stack, Expr::Address),
        0x33 => push_expr(&mut state.stack, Expr::Caller),
        0x35 => {
            let offset = pop_expr(&mut state.stack);
            push_expr(&mut state.stack, Expr::CallData(Box::new(offset)));
        }
        0x42 => push_expr(&mut state.stack, Expr::Timestamp),
        0x46 => push_expr(&mut state.stack, Expr::ChainId),
        0x50 => {
            let _ = state.stack.pop();
        }
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x80);
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Unknown
            };
            push_expr(&mut state.stack, value);
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x90 + 1);
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x01 => {
            let a = pop_expr(&mut state.stack);
            let b = pop_expr(&mut state.stack);
            let value = match (&a, &b) {
                (Expr::Const(x), Expr::Const(y)) => Expr::Const(add_words(x, y)),
                _ => Expr::Add(Box::new(a), Box::new(b)),
            };
            push_expr(&mut state.stack, value);
        }
        0x17 => {
            let a = pop_expr(&mut state.stack);
            let b = pop_expr(&mut state.stack);
            push_expr(&mut state.stack, Expr::Or(Box::new(a), Box::new(b)));
        }
        0x3e => {
            // RETURNDATACOPY(destOffset, offset, size)
            let dest = pop_expr(&mut state.stack);
            let _offset = pop_expr(&mut state.stack);
            let size = pop_expr(&mut state.stack);
            if state.last_return_is_ecrecover
                && let Some(dest_off) = dest.const_u64()
            {
                let size_ok = match size.const_u64() {
                    Some(size) => size >= 32,
                    None => true,
                };
                if dest_off <= 0x4000 && size_ok {
                    if state.mem.len() >= MAX_TRACKED_MEM {
                        state.mem.clear();
                    }
                    state.mem.insert(dest_off, Expr::EcrecoverResult);
                }
            }
        }
        0x10..=0x14 => {
            let op = match byte {
                0x10 => CmpOp::Lt,
                0x11 => CmpOp::Gt,
                0x12 => CmpOp::Slt,
                0x13 => CmpOp::Sgt,
                _ => CmpOp::Eq,
            };
            let a = pop_expr(&mut state.stack);
            let b = pop_expr(&mut state.stack);
            push_expr(&mut state.stack, Expr::Cmp(op, Box::new(a), Box::new(b)));
        }
        0x15 => {
            let a = pop_expr(&mut state.stack);
            push_expr(&mut state.stack, Expr::IsZero(Box::new(a)));
        }
        0x52 => {
            // MSTORE(offset, value)
            let offset = pop_expr(&mut state.stack);
            let value = pop_expr(&mut state.stack);
            if let Some(off) = offset.const_u64() {
                if off <= 0x4000 {
                    if state.mem.len() >= MAX_TRACKED_MEM {
                        state.mem.clear();
                    }
                    state.mem.insert(off, value);
                }
            } else {
                state.mem.clear();
            }
        }
        0x51 => {
            // MLOAD(offset)
            let offset = pop_expr(&mut state.stack);
            let value = offset
                .const_u64()
                .and_then(|off| state.mem.get(&off).cloned())
                .unwrap_or(Expr::Unknown);
            push_expr(&mut state.stack, value);
        }
        0x20 => {
            // KECCAK256(offset, size): Solidity mapping slots hash `key || base_slot`.
            let offset = pop_expr(&mut state.stack);
            let size = pop_expr(&mut state.stack);
            let mapping = if offset.const_u64() == Some(0) && size.const_u64() == Some(0x40) {
                match state.mem.get(&0x20) {
                    Some(Expr::Const(base)) => Some(Expr::MappingSlot {
                        key: Box::new(state.mem.get(&0).cloned().unwrap_or(Expr::Unknown)),
                        base: *base,
                    }),
                    _ => None,
                }
            } else {
                None
            };
            push_expr(&mut state.stack, mapping.unwrap_or(Expr::Unknown));
        }
        0x54 => {
            // SLOAD(slot)
            let slot = pop_expr(&mut state.stack);
            if slot.is_mapping_slot() {
                facts.mapping_loads.push(MappingLoad {
                    pc: insn.pc,
                    slot: slot.clone(),
                });
            }
            push_expr(&mut state.stack, Expr::SLoad(Box::new(slot)));
        }
        0x55 => {
            // SSTORE(slot, value)
            let slot = pop_expr(&mut state.stack);
            let value = pop_expr(&mut state.stack);
            facts.state_mutating = true;
            if slot.is_mapping_slot() {
                facts.mapping_stores.push(MappingStore {
                    pc: insn.pc,
                    slot,
                    value,
                });
            }
        }
        0x57 => {
            // JUMPI(dest, cond): top is dest, second is cond.
            let dest = pop_expr(&mut state.stack);
            let cond = pop_expr(&mut state.stack);
            let true_target = dest
                .const_u64()
                .and_then(|value| usize::try_from(value).ok())
                .or(static_true_pc);
            let fact = BranchFact {
                pc: insn.pc,
                cond,
                true_target,
                false_target: fallthrough_pc,
            };
            let bucket = facts.branches.entry(insn.pc).or_default();
            if !bucket.contains(&fact) {
                bucket.push(fact);
            }
        }
        0x56 => {
            let _ = state.stack.pop();
        }
        0xf1 | 0xfa => {
            let address = stack_expr_from_top(state, 1);
            let (value, ret_offset, ret_size) = if byte == 0xfa {
                (
                    None,
                    stack_expr_from_top(state, 4),
                    stack_expr_from_top(state, 5),
                )
            } else {
                (
                    Some(stack_expr_from_top(state, 2)),
                    stack_expr_from_top(state, 5),
                    stack_expr_from_top(state, 6),
                )
            };
            let is_ecrecover = address.const_u64() == Some(1);
            state.last_return_is_ecrecover = is_ecrecover;
            if is_ecrecover {
                let kind = if byte == 0xfa { "STATICCALL" } else { "CALL" };
                facts.ecrecover_sites.insert(insn.pc, kind);
                if let Some(off) = ret_offset.const_u64() {
                    let size_ok = match ret_size.const_u64() {
                        Some(size) => size >= 32,
                        None => true,
                    };
                    if off <= 0x4000 && size_ok {
                        if state.mem.len() >= MAX_TRACKED_MEM {
                            state.mem.clear();
                        }
                        state.mem.insert(off, Expr::EcrecoverResult);
                    }
                }
            }
            if byte == 0xf1 {
                let value_is_zero = value
                    .as_ref()
                    .is_some_and(|value| value.const_u64() == Some(0));
                if !is_ecrecover || !value_is_zero {
                    facts.state_mutating = true;
                }
            }
            for _ in 0..insn.opcode.inputs {
                let _ = state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                push_expr(&mut state.stack, Expr::CallStatus);
            }
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                push_expr(&mut state.stack, Expr::Unknown);
            }
        }
    }
}

#[derive(Default)]
struct FeatureFlags {
    chainid: bool,
    address: bool,
    eip712_prefix: bool,
    push32_words: Vec<[u8; 32]>,
}

fn scan_features(flags: &mut FeatureFlags, insn: &Instruction) {
    let byte = insn.opcode.byte;
    match byte {
        0x46 => flags.chainid = true,
        0x30 => flags.address = true,
        _ => {}
    }
    if byte == 0x61 && insn.immediate.as_slice() == EIP712_PREFIX {
        flags.eip712_prefix = true;
    }
    if byte == 0x7f && insn.immediate.len() == 32 {
        if insn.immediate.starts_with(&EIP712_PREFIX) {
            flags.eip712_prefix = true;
        }
        if let Some(word) = insn.imm_as_word32()
            && !flags.push32_words.contains(&word)
        {
            flags.push32_words.push(word);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardTruth {
    Violation,
    Safe,
}

impl GuardTruth {
    fn flip(self) -> Self {
        match self {
            GuardTruth::Violation => GuardTruth::Safe,
            GuardTruth::Safe => GuardTruth::Violation,
        }
    }
}

fn is_zero_const(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(word) if word.iter().all(|&b| b == 0))
}

fn is_half_n(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(word) if *word == HALF_N)
}

fn is_timestamp(expr: &Expr) -> bool {
    matches!(expr, Expr::Timestamp)
}

fn is_ecrecover_result(expr: &Expr) -> bool {
    matches!(expr, Expr::EcrecoverResult)
}

fn is_call_status(expr: &Expr) -> bool {
    matches!(expr, Expr::CallStatus)
}

fn classify_eip2(expr: &Expr) -> Option<GuardTruth> {
    match expr {
        Expr::Cmp(CmpOp::Gt, a, b) => {
            if is_half_n(a) && !is_half_n(b) {
                Some(GuardTruth::Safe)
            } else if is_half_n(b) && !is_half_n(a) {
                Some(GuardTruth::Violation)
            } else {
                None
            }
        }
        Expr::Cmp(CmpOp::Lt, a, b) => {
            if is_half_n(a) && !is_half_n(b) {
                Some(GuardTruth::Violation)
            } else if is_half_n(b) && !is_half_n(a) {
                Some(GuardTruth::Safe)
            } else {
                None
            }
        }
        Expr::IsZero(inner) => classify_eip2(inner).map(GuardTruth::flip),
        _ => None,
    }
}

fn classify_deadline(expr: &Expr) -> Option<GuardTruth> {
    match expr {
        Expr::Cmp(CmpOp::Gt, a, b) => {
            if is_timestamp(a) && !is_timestamp(b) {
                Some(GuardTruth::Violation)
            } else if is_timestamp(b) && !is_timestamp(a) {
                Some(GuardTruth::Safe)
            } else {
                None
            }
        }
        Expr::Cmp(CmpOp::Lt, a, b) => {
            if is_timestamp(a) && !is_timestamp(b) {
                Some(GuardTruth::Safe)
            } else if is_timestamp(b) && !is_timestamp(a) {
                Some(GuardTruth::Violation)
            } else {
                None
            }
        }
        Expr::IsZero(inner) => classify_deadline(inner).map(GuardTruth::flip),
        _ => None,
    }
}

fn classify_zero_address(expr: &Expr) -> Option<GuardTruth> {
    match expr {
        Expr::IsZero(inner) => {
            if is_ecrecover_result(inner) {
                Some(GuardTruth::Violation)
            } else {
                classify_zero_address(inner).map(GuardTruth::flip)
            }
        }
        Expr::Cmp(CmpOp::Eq, a, b) => {
            if (is_ecrecover_result(a) && is_zero_const(b))
                || (is_ecrecover_result(b) && is_zero_const(a))
            {
                Some(GuardTruth::Violation)
            } else {
                None
            }
        }
        Expr::Cmp(CmpOp::Gt, a, b) => {
            if is_ecrecover_result(a) && is_zero_const(b) {
                Some(GuardTruth::Safe)
            } else {
                None
            }
        }
        Expr::Cmp(CmpOp::Lt, a, b) => {
            if is_zero_const(a) && is_ecrecover_result(b) {
                Some(GuardTruth::Safe)
            } else {
                None
            }
        }
        Expr::EcrecoverResult => Some(GuardTruth::Safe),
        _ => None,
    }
}

fn classify_call_status(expr: &Expr) -> Option<GuardTruth> {
    match expr {
        Expr::IsZero(inner) => {
            if is_call_status(inner) {
                Some(GuardTruth::Violation)
            } else {
                classify_call_status(inner).map(GuardTruth::flip)
            }
        }
        Expr::Cmp(CmpOp::Eq, a, b) => {
            if (is_call_status(a) && is_zero_const(b)) || (is_call_status(b) && is_zero_const(a)) {
                Some(GuardTruth::Violation)
            } else {
                None
            }
        }
        Expr::CallStatus => Some(GuardTruth::Safe),
        _ => None,
    }
}

fn is_reject_block(cfg: &ControlFlowGraph, pc: usize) -> bool {
    let mut visited = BTreeSet::new();
    is_reject_block_inner(cfg, pc, 0, &mut visited)
}

fn is_reject_block_inner(
    cfg: &ControlFlowGraph,
    pc: usize,
    depth: usize,
    visited: &mut BTreeSet<usize>,
) -> bool {
    if depth > 24 || !visited.insert(pc) {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.ends_with_return || block.ends_with_stop {
        return false;
    }
    let successors: BTreeSet<usize> = block.edges.iter().map(|edge| edge.target_pc).collect();
    if successors.is_empty() {
        return false;
    }
    successors
        .iter()
        .all(|&target| is_reject_block_inner(cfg, target, depth + 1, visited))
}

fn branch_enforces(cfg: &ControlFlowGraph, fact: &BranchFact, truth: GuardTruth) -> bool {
    let true_reject = fact
        .true_target
        .is_some_and(|target| is_reject_block(cfg, target));
    let false_reject = fact
        .false_target
        .is_some_and(|target| is_reject_block(cfg, target));
    match truth {
        GuardTruth::Violation => true_reject && !false_reject,
        GuardTruth::Safe => false_reject && !true_reject,
    }
}

fn all_branch_facts(facts: &Facts) -> impl Iterator<Item = &BranchFact> {
    facts.branches.values().flatten()
}

fn has_half_n_low_s_check(facts: &Facts, cfg: &ControlFlowGraph) -> bool {
    all_branch_facts(facts).any(|fact| {
        classify_eip2(&fact.cond).is_some_and(|truth| branch_enforces(cfg, fact, truth))
    })
}

fn has_timestamp_deadline_check(facts: &Facts, cfg: &ControlFlowGraph) -> bool {
    all_branch_facts(facts).any(|fact| {
        classify_deadline(&fact.cond).is_some_and(|truth| branch_enforces(cfg, fact, truth))
    })
}

fn expr_contains_sload_slot(expr: &Expr, slot: &Expr) -> bool {
    match expr {
        Expr::SLoad(inner) => inner.as_ref() == slot,
        Expr::Add(lhs, rhs) | Expr::Or(lhs, rhs) | Expr::Cmp(_, lhs, rhs) => {
            expr_contains_sload_slot(lhs, slot) || expr_contains_sload_slot(rhs, slot)
        }
        Expr::IsZero(inner) | Expr::CallData(inner) => expr_contains_sload_slot(inner, slot),
        _ => false,
    }
}

fn expr_contains_one(expr: &Expr) -> bool {
    match expr {
        Expr::Const(_) => expr.is_one(),
        Expr::Add(lhs, rhs) | Expr::Or(lhs, rhs) | Expr::Cmp(_, lhs, rhs) => {
            expr_contains_one(lhs) || expr_contains_one(rhs)
        }
        Expr::IsZero(inner) | Expr::CallData(inner) => expr_contains_one(inner),
        _ => false,
    }
}

fn expr_is_increment_of_sload(value: &Expr, slot: &Expr) -> bool {
    match value {
        Expr::Add(lhs, rhs) => {
            (expr_contains_sload_slot(lhs, slot) && expr_contains_one(rhs))
                || (expr_contains_sload_slot(rhs, slot) && expr_contains_one(lhs))
        }
        _ => false,
    }
}

fn has_nonce_replay_protection(facts: &Facts) -> bool {
    let checked_slots: Vec<&Expr> = facts
        .mapping_loads
        .iter()
        .filter(|load| {
            all_branch_facts(facts).any(|fact| expr_contains_sload_slot(&fact.cond, &load.slot))
        })
        .map(|load| &load.slot)
        .collect();
    if checked_slots.is_empty() {
        return false;
    }
    facts.mapping_stores.iter().any(|store| {
        let same_checked_slot = checked_slots.iter().any(|slot| **slot == store.slot);
        if !same_checked_slot {
            return false;
        }
        store.value.is_one() || expr_is_increment_of_sload(&store.value, &store.slot)
    })
}

fn has_zero_address_check(
    facts: &Facts,
    cfg: &ControlFlowGraph,
    call_pc: usize,
    next_call_pc: Option<usize>,
) -> bool {
    all_branch_facts(facts)
        .filter(|fact| fact.pc > call_pc && next_call_pc.is_none_or(|next| fact.pc < next))
        .any(|fact| {
            classify_zero_address(&fact.cond).is_some_and(|truth| branch_enforces(cfg, fact, truth))
        })
}

fn has_call_status_check(
    facts: &Facts,
    cfg: &ControlFlowGraph,
    call_pc: usize,
    next_call_pc: Option<usize>,
) -> bool {
    all_branch_facts(facts)
        .filter(|fact| fact.pc > call_pc && next_call_pc.is_none_or(|next| fact.pc < next))
        .any(|fact| {
            classify_call_status(&fact.cond).is_some_and(|truth| branch_enforces(cfg, fact, truth))
        })
}

fn expr_has_chainid_eq_const(expr: &Expr) -> bool {
    match expr {
        Expr::Cmp(CmpOp::Eq, a, b) => {
            (matches!(a.as_ref(), Expr::ChainId) && b.const_u64().is_some())
                || (matches!(b.as_ref(), Expr::ChainId) && a.const_u64().is_some())
        }
        Expr::IsZero(inner) => expr_has_chainid_eq_const(inner),
        _ => false,
    }
}

fn expr_is_eq_const(expr: &Expr, value: u64) -> bool {
    match expr {
        Expr::Cmp(CmpOp::Eq, a, b) => {
            let a_const = a.const_u64();
            let b_const = b.const_u64();
            (a_const == Some(value) && b_const.is_none())
                || (b_const == Some(value) && a_const.is_none())
        }
        _ => false,
    }
}

fn classify_v_bounds(expr: &Expr) -> Option<GuardTruth> {
    match expr {
        Expr::Or(a, b) => {
            let a27 = expr_is_eq_const(a, 27);
            let a28 = expr_is_eq_const(a, 28);
            let b27 = expr_is_eq_const(b, 27);
            let b28 = expr_is_eq_const(b, 28);
            if (a27 && b28) || (a28 && b27) {
                Some(GuardTruth::Safe)
            } else {
                None
            }
        }
        Expr::IsZero(inner) => classify_v_bounds(inner).map(GuardTruth::flip),
        _ => None,
    }
}

fn has_v_bounds_check(
    facts: &Facts,
    cfg: &ControlFlowGraph,
    productive_pcs: &BTreeSet<usize>,
) -> bool {
    if all_branch_facts(facts).any(|fact| {
        productive_pcs.contains(&fact.pc)
            && classify_v_bounds(&fact.cond).is_some_and(|truth| branch_enforces(cfg, fact, truth))
    }) {
        return true;
    }
    // Separate `if (v == 27) ok; if (v == 28) ok; revert;` accept branches.
    let mut saw_27 = false;
    let mut saw_28 = false;
    for fact in all_branch_facts(facts) {
        if !productive_pcs.contains(&fact.pc) {
            continue;
        }
        let Some(target) = fact.true_target else {
            continue;
        };
        if is_reject_block(cfg, target) {
            continue;
        }
        if expr_is_eq_const(&fact.cond, 27) {
            saw_27 = true;
        }
        if expr_is_eq_const(&fact.cond, 28) {
            saw_28 = true;
        }
    }
    saw_27 && saw_28
}

fn selector_kind(selector: &str) -> &'static str {
    match selector {
        PERMIT_SELECTOR => "permit",
        DELEGATE_BY_SIG_SELECTOR => "delegateBySig",
        DOMAIN_SEPARATOR_SELECTOR => "domainSeparator",
        "fallback" => "fallback",
        _ => "custom",
    }
}

struct SiteAnalysis {
    pc: usize,
    call_opcode: &'static str,
    read_only: bool,
    protections: SignatureProtections,
}

fn block_pc_containing(cfg: &ControlFlowGraph, insn_pc: usize) -> Option<usize> {
    cfg.blocks
        .iter()
        .find(|(_, block)| block.start_pc <= insn_pc && insn_pc < block.end_pc)
        .map(|(&start_pc, _)| start_pc)
}

fn blocks_reaching_targets(
    cfg: &ControlFlowGraph,
    resolved_dynamic: &BTreeMap<usize, BTreeSet<usize>>,
    visited_blocks: &BTreeSet<usize>,
    targets: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let mut reverse: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &block_pc in visited_blocks {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let mut successors: BTreeSet<usize> =
            block.edges.iter().map(|edge| edge.target_pc).collect();
        if let Some(resolved) = resolved_dynamic.get(&block_pc) {
            successors.extend(resolved.iter().copied());
        }
        for target in successors {
            if visited_blocks.contains(&target) {
                reverse.entry(target).or_default().push(block_pc);
            }
        }
    }
    let mut productive = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &target in targets {
        if visited_blocks.contains(&target) && productive.insert(target) {
            queue.push_back(target);
        }
    }
    while let Some(block_pc) = queue.pop_front() {
        if let Some(preds) = reverse.get(&block_pc) {
            for &pred in preds {
                if productive.insert(pred) {
                    queue.push_back(pred);
                }
            }
        }
    }
    productive
}

fn analyze_function_entry(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    resolved_dynamic: &BTreeMap<usize, BTreeSet<usize>>,
    entry_pc: usize,
    budget: &mut usize,
) -> Vec<SiteAnalysis> {
    if !cfg.blocks.contains_key(&entry_pc) {
        return Vec::new();
    }
    let (reachable_set, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048);
    let mut queue: VecDeque<(usize, SymState)> = VecDeque::new();
    queue.push_back((entry_pc, SymState::default()));
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut visited_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut facts = Facts::default();

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let count = visits.entry(block_pc).or_insert(0);
        if *count >= MAX_BLOCK_VISITS {
            continue;
        }
        *count += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        visited_blocks.insert(block_pc);
        let fallthrough_pc = block
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::ConditionalJumpFalse)
            .map(|edge| edge.target_pc);
        let static_true_pc = block
            .edges
            .iter()
            .find(|edge| edge.kind == EdgeKind::ConditionalJumpTrue)
            .map(|edge| edge.target_pc);
        for insn in &insns[block.insn_start..block.insn_end] {
            step_instruction(&mut state, insn, &mut facts, fallthrough_pc, static_true_pc);
        }

        let mut successors: BTreeSet<usize> =
            block.edges.iter().map(|edge| edge.target_pc).collect();
        if let Some(resolved) = resolved_dynamic.get(&block_pc) {
            successors.extend(resolved.iter().copied());
        }
        for target in successors {
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            if !reachable_set.is_empty() && !reachable_set.contains(&target) {
                continue;
            }
            queue.push_back((target, state.clone()));
        }
    }

    let site_pcs: Vec<usize> = facts.ecrecover_sites.keys().copied().collect();
    if site_pcs.is_empty() {
        return Vec::new();
    }

    let mut site_blocks = BTreeSet::new();
    for &pc in &site_pcs {
        if let Some(block_pc) = block_pc_containing(cfg, pc) {
            site_blocks.insert(block_pc);
        }
    }
    let productive_blocks =
        blocks_reaching_targets(cfg, resolved_dynamic, &visited_blocks, &site_blocks);
    let mut productive_insns: Vec<&Instruction> = Vec::new();
    let mut productive_pcs: BTreeSet<usize> = BTreeSet::new();
    for &block_pc in &productive_blocks {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            productive_pcs.insert(insn.pc);
            productive_insns.push(insn);
        }
    }
    productive_insns.sort_by_key(|insn| insn.pc);

    let mut flags = FeatureFlags::default();
    for insn in &productive_insns {
        scan_features(&mut flags, insn);
    }

    let chainid_eq_const = all_branch_facts(&facts)
        .any(|fact| productive_pcs.contains(&fact.pc) && expr_has_chainid_eq_const(&fact.cond));
    let has_domain_sep_word = flags
        .push32_words
        .iter()
        .any(|word| *word != HALF_N && word.iter().any(|&b| b != 0));
    let cached_domain_separator = flags.eip712_prefix && chainid_eq_const && has_domain_sep_word;
    let chainid_bound = flags.chainid || cached_domain_separator;
    let address_bound = flags.address || cached_domain_separator;

    let nonce_checked = has_nonce_replay_protection(&facts);
    let eip2_low_s = has_half_n_low_s_check(&facts, cfg);
    let deadline_checked = has_timestamp_deadline_check(&facts, cfg);
    let v_bounds_checked = has_v_bounds_check(&facts, cfg, &productive_pcs);
    let read_only = !facts.state_mutating;

    let mut analyses = Vec::new();
    for (idx, &pc) in site_pcs.iter().enumerate() {
        let next_call_pc = site_pcs.get(idx + 1).copied();
        let zero_addr_checked = has_zero_address_check(&facts, cfg, pc, next_call_pc);
        let call_status_checked = has_call_status_check(&facts, cfg, pc, next_call_pc);
        let call_opcode = facts
            .ecrecover_sites
            .get(&pc)
            .copied()
            .unwrap_or("STATICCALL");
        analyses.push(SiteAnalysis {
            pc,
            call_opcode,
            read_only,
            protections: SignatureProtections {
                nonce_checked,
                chainid_bound,
                address_bound,
                eip2_low_s,
                deadline_checked,
                zero_addr_checked,
                v_bounds_checked,
                call_status_checked,
            },
        });
    }
    analyses
}

fn finding_codes(protections: &SignatureProtections, read_only: bool) -> Vec<FindingCode> {
    let mut missing = Vec::new();
    if !read_only && !protections.nonce_checked {
        missing.push(FindingCode::MissingNonceReplayProtection);
    }
    if !protections.chainid_bound {
        missing.push(FindingCode::MissingChainIdReplayProtection);
    }
    if !protections.address_bound {
        missing.push(FindingCode::MissingVerifyingContractBinding);
    }
    if !protections.eip2_low_s {
        missing.push(FindingCode::UncheckedSignatureMalleability);
    }
    if !read_only && !protections.deadline_checked {
        missing.push(FindingCode::MissingSignatureDeadline);
    }
    if !protections.zero_addr_checked {
        missing.push(FindingCode::UncheckedEcrecoverZeroAddress);
    }
    if !protections.v_bounds_checked {
        missing.push(FindingCode::UncheckedSignatureVersion);
    }
    if !protections.call_status_checked {
        missing.push(FindingCode::UncheckedEcrecoverCallStatus);
    }
    missing
}

/// Analyze EVM runtime bytecode and produce a deterministic signature-security report.
pub fn analyze_signature_security(raw_bytecode: &[u8]) -> SignatureSecurityReport {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let entry_pcs: Vec<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
    let cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);

    let mut functions: Vec<(String, usize)> = dispatch
        .functions
        .iter()
        .map(|func| (func.selector.clone(), func.entry_pc))
        .collect();
    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        functions.push(("fallback".to_string(), 0));
    }

    let mut budget = MAX_TOTAL_BLOCK_STEPS;
    let mut sites: Vec<EcrecoverSiteReport> = Vec::new();
    let mut findings: Vec<SignatureFinding> = Vec::new();

    for (selector, entry_pc) in functions {
        if budget == 0 {
            break;
        }
        let kind = selector_kind(&selector);
        let analyses = analyze_function_entry(
            &insns,
            &cfg,
            &cfa.resolved_dynamic_edges,
            entry_pc,
            &mut budget,
        );
        for analysis in analyses {
            for code in finding_codes(&analysis.protections, analysis.read_only) {
                findings.push(SignatureFinding {
                    code,
                    severity: code.severity(),
                    selector: selector.clone(),
                    selector_kind: kind.to_string(),
                    pc: analysis.pc,
                    message: code.message().to_string(),
                });
            }
            sites.push(EcrecoverSiteReport {
                selector: selector.clone(),
                selector_kind: kind.to_string(),
                pc: analysis.pc,
                call_opcode: analysis.call_opcode.to_string(),
                protections: analysis.protections,
            });
        }
    }

    sites.sort_by(|a, b| {
        (&a.selector, a.pc, &a.call_opcode).cmp(&(&b.selector, b.pc, &b.call_opcode))
    });
    findings.sort_by(|a, b| {
        (
            a.severity.rank(),
            &a.selector,
            a.pc,
            a.code,
            &a.selector_kind,
        )
            .cmp(&(
                b.severity.rank(),
                &b.selector,
                b.pc,
                b.code,
                &b.selector_kind,
            ))
    });

    let mut severity_counts = SeverityCounts::default();
    for finding in &findings {
        match finding.severity {
            Severity::Critical => severity_counts.critical += 1,
            Severity::High => severity_counts.high += 1,
            Severity::Medium => severity_counts.medium += 1,
        }
    }

    SignatureSecurityReport {
        schema_version: SCHEMA_VERSION,
        bytecode_len: raw_bytecode.len(),
        ecrecover_site_count: sites.len(),
        sites,
        findings,
        severity_counts,
    }
}

// ---------------------------------------------------------------------------
// Minimal deterministic EVM assembler for offline fixtures.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_u8(&mut self, value: u8) {
        if value == 0 {
            self.op(0x5f);
        } else {
            self.op(0x60);
            self.op(value);
        }
    }

    fn push_u16(&mut self, value: u16) {
        self.op(0x61);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u32(&mut self, value: u32) {
        self.op(0x63);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u256(&mut self, word: &[u8; 32]) {
        self.op(0x7f);
        self.code.extend_from_slice(word);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, label: &str) {
        self.labels.insert(label.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let bytes = u16::try_from(target)
                .expect("fixture label fits u16")
                .to_be_bytes();
            self.code[pos..pos + 2].copy_from_slice(&bytes);
        }
        self.code
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NonceMode {
    None,
    Increment,
    UsedDigest,
    AllowanceOnly,
    MismatchedSlot,
    View,
}

#[derive(Clone, Copy)]
struct BodyConfig {
    nonce: NonceMode,
    chainid: bool,
    address_binding: bool,
    eip2_low_s: bool,
    deadline: bool,
    zero_addr_check: bool,
    v_bounds: bool,
    call_status_check: bool,
    use_call: bool,
    cached_domain: bool,
    invert_eip2: bool,
    invert_deadline: bool,
    invert_zero: bool,
}

impl BodyConfig {
    fn hardened() -> Self {
        Self {
            nonce: NonceMode::Increment,
            chainid: true,
            address_binding: true,
            eip2_low_s: true,
            deadline: true,
            zero_addr_check: true,
            v_bounds: true,
            call_status_check: true,
            use_call: false,
            cached_domain: false,
            invert_eip2: false,
            invert_deadline: false,
            invert_zero: false,
        }
    }
}

fn emit_mapping_slot(asm: &mut Asm, digest_key: bool, base_slot: u8) {
    if digest_key {
        asm.push_u8(0x04);
        asm.op(0x35);
    } else {
        asm.op(0x33);
    }
    asm.push_u8(0x00);
    asm.op(0x52); // MSTORE(0, key)
    asm.push_u8(base_slot);
    asm.push_u8(0x20);
    asm.op(0x52); // MSTORE(0x20, base_slot)
    asm.push_u8(0x40);
    asm.push_u8(0x00);
    asm.op(0x20); // KECCAK256(key || base_slot)
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(0xfd);
}

fn emit_audited_body(asm: &mut Asm, prefix: &str, cfg: BodyConfig) {
    let fail_eip2 = format!("{prefix}_fail_eip2");
    let fail_deadline = format!("{prefix}_fail_deadline");
    let fail_nonce = format!("{prefix}_fail_nonce");
    let fail_zero = format!("{prefix}_fail_zero");
    let fail_v = format!("{prefix}_fail_v");
    let fail_call = format!("{prefix}_fail_call");
    let ok_v = format!("{prefix}_ok_v");
    let allow_zero = format!("{prefix}_allow_zero");
    let domain_ok = format!("{prefix}_domain_ok");
    asm.label(&format!("{prefix}_body"));

    if cfg.cached_domain {
        // Constructor-cached immutable domain separator (OZ EIP712 pattern):
        // if (block.chainid == cachedChainId) use cached domain separator else rebuild/revert.
        asm.op(0x46); // CHAINID
        asm.push_u8(0x01); // cached chain id
        asm.op(0x14); // EQ(CHAINID, cachedChainId)
        asm.push_label(&domain_ok);
        asm.op(0x57);
        asm.push_u8(0x00);
        asm.push_u8(0x00);
        asm.op(0xfd);
        asm.label(&domain_ok);
        asm.push_u256(&CACHED_DOMAIN_SEPARATOR);
        asm.push_u16(u16::from_be_bytes(EIP712_PREFIX));
        asm.op(0x50); // POP prefix
        asm.op(0x50); // POP domain separator
    } else {
        if cfg.chainid {
            asm.op(0x46);
            asm.push_u8(0x00);
            asm.op(0x52); // dom[0] = CHAINID
        }
        if cfg.address_binding {
            asm.op(0x30);
            asm.push_u8(0x20);
            asm.op(0x52); // dom[1] = ADDRESS
        }
        asm.push_u8(0x40);
        asm.push_u8(0x00);
        asm.op(0x20); // domain separator keccak256
        asm.op(0x50); // POP
    }

    if cfg.v_bounds {
        // require(v == 27 || v == 28)
        asm.push_u8(0x44);
        asm.op(0x35); // CALLDATALOAD(0x44) -> v
        asm.push_u8(27);
        asm.op(0x14); // EQ(v, 27)
        asm.push_u8(0x44);
        asm.op(0x35);
        asm.push_u8(28);
        asm.op(0x14); // EQ(v, 28)
        asm.op(0x17); // OR
        asm.push_label(&ok_v);
        asm.op(0x57); // JUMPI(ok_v) if valid v
        asm.push_label(&fail_v);
        asm.op(0x56); // JUMP fail_v
        asm.label(&ok_v);
    }

    if cfg.eip2_low_s {
        asm.push_u256(&HALF_N);
        asm.push_u8(0x04);
        asm.op(0x35); // s candidate from calldata
        if cfg.invert_eip2 {
            asm.op(0x10); // inverted: LT(s, HALF_N) -> revert rejects valid low-s
        } else {
            asm.op(0x11); // GT(s, HALF_N) -> revert rejects high-s
        }
        asm.push_label(&fail_eip2);
        asm.op(0x57);
    }
    if cfg.deadline {
        if cfg.invert_deadline {
            asm.push_u8(0x24);
            asm.op(0x35); // deadline (second operand)
            asm.op(0x42); // TIMESTAMP (top operand)
        } else {
            asm.op(0x42); // TIMESTAMP (second operand)
            asm.push_u8(0x24);
            asm.op(0x35); // deadline (top operand)
        }
        asm.op(0x10); // LT
        asm.push_label(&fail_deadline);
        asm.op(0x57);
    }
    match cfg.nonce {
        NonceMode::None => {
            // State-mutating ecrecover path with no replay storage at all.
            asm.push_u8(0x01);
            asm.push_u8(0x09);
            asm.op(0x55); // scalar SSTORE(9, 1)
        }
        NonceMode::View => {}
        NonceMode::Increment => {
            emit_mapping_slot(asm, false, 2);
            asm.op(0x80);
            asm.op(0x54); // SLOAD(nonce)
            asm.op(0x80);
            asm.op(0x15); // ISZERO guard
            asm.push_label(&fail_nonce);
            asm.op(0x57);
            asm.push_u8(0x01);
            asm.op(0x01); // ADD(old, 1)
            asm.op(0x90);
            asm.op(0x55); // SSTORE(nonce, old + 1)
        }
        NonceMode::UsedDigest => {
            emit_mapping_slot(asm, true, 2);
            asm.op(0x80);
            asm.op(0x54); // SLOAD(usedHashes[digest])
            asm.op(0x15);
            asm.op(0x15); // ISZERO(ISZERO(old)) => fail when already used
            asm.push_label(&fail_nonce);
            asm.op(0x57);
            asm.push_u8(0x01);
            asm.op(0x90);
            asm.op(0x55); // SSTORE(usedHashes[digest], 1)
        }
        NonceMode::AllowanceOnly => {
            // State-mutating ecrecover path that only writes allowance[msg.sender] = value,
            // with no nonce read/check/increment.
            emit_mapping_slot(asm, false, 7);
            asm.push_u8(0x24);
            asm.op(0x35); // allowance value from calldata
            asm.op(0x90);
            asm.op(0x55); // SSTORE(allowance[msg.sender], value)
        }
        NonceMode::MismatchedSlot => {
            // Reads and guards mapping slot 2, then writes mapping slot 3: must not count as nonce.
            emit_mapping_slot(asm, false, 2);
            asm.op(0x80);
            asm.op(0x54); // SLOAD(slot2)
            asm.op(0x80);
            asm.op(0x15);
            asm.push_label(&fail_nonce);
            asm.op(0x57);
            asm.op(0x50); // POP old
            asm.op(0x50); // POP slot2
            emit_mapping_slot(asm, false, 3);
            asm.push_u8(0x01);
            asm.op(0x90);
            asm.op(0x55); // SSTORE(slot3, 1)
        }
    }

    asm.push_u8(0x20); // retSize
    asm.push_u8(0x40); // retOffset
    asm.push_u8(0x80); // argsSize
    asm.push_u8(0x00); // argsOffset
    if cfg.use_call {
        asm.push_u8(0x00); // value
    }
    asm.push_u8(0x01); // ecrecover precompile address
    asm.op(0x5a); // GAS
    asm.op(if cfg.use_call { 0xf1 } else { 0xfa }); // CALL / STATICCALL
    if cfg.call_status_check {
        asm.op(0x15); // ISZERO(success) -> failure
        asm.push_label(&fail_call);
        asm.op(0x57);
    } else {
        asm.op(0x50); // POP call success flag (unchecked)
    }

    if cfg.zero_addr_check {
        asm.push_u8(0x40);
        asm.op(0x51); // MLOAD(retOffset) -> recovered signer
        if cfg.invert_zero {
            asm.push_u8(0x00);
            asm.op(0x14); // EQ(signer, 0)
            asm.push_label(&allow_zero);
            asm.op(0x57); // JUMPI(allow) when signer == 0
            asm.push_u8(0x00);
            asm.push_u8(0x00);
            asm.op(0xfd); // REVERT when signer != 0 (inverted!)
            asm.label(&allow_zero);
        } else {
            asm.op(0x80);
            asm.op(0x15); // ISZERO(signer)
            asm.push_label(&fail_zero);
            asm.op(0x57);
            asm.op(0x50); // POP signer
        }
    }
    asm.op(0x00); // STOP

    if cfg.eip2_low_s {
        emit_revert_block(asm, &fail_eip2);
    }
    if cfg.deadline {
        emit_revert_block(asm, &fail_deadline);
    }
    if matches!(
        cfg.nonce,
        NonceMode::Increment | NonceMode::UsedDigest | NonceMode::MismatchedSlot
    ) {
        emit_revert_block(asm, &fail_nonce);
    }
    if cfg.v_bounds {
        emit_revert_block(asm, &fail_v);
    }
    if cfg.call_status_check {
        emit_revert_block(asm, &fail_call);
    }
    if cfg.zero_addr_check && !cfg.invert_zero {
        emit_revert_block(asm, &fail_zero);
    }
}

fn emit_dispatcher(asm: &mut Asm, specs: &[(&str, [u8; 4], BodyConfig)]) {
    asm.op(0x36); // CALLDATASIZE
    asm.push_u8(0x04);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57);
    asm.push_u8(0x00);
    asm.op(0x35); // CALLDATALOAD(0)
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR 224
    for (idx, (_, selector, _)) in specs.iter().enumerate() {
        asm.op(0x80); // DUP1
        asm.push_u32(u32::from_be_bytes(*selector));
        asm.op(0x14); // EQ
        asm.push_label(&format!("fn{idx}_body"));
        asm.op(0x57);
    }
    asm.label("revert");
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.op(0xfd);
}

fn build_contract(specs: &[(&str, [u8; 4], BodyConfig)]) -> Vec<u8> {
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, specs);
    for (idx, (_, _, cfg)) in specs.iter().enumerate() {
        emit_audited_body(&mut asm, &format!("fn{idx}"), *cfg);
    }
    asm.finish()
}

fn build_single_contract(selector: [u8; 4], cfg: BodyConfig) -> Vec<u8> {
    build_contract(&[("voucher", selector, cfg)])
}

fn build_plain_erc20() -> Vec<u8> {
    let mut asm = Asm::default();
    asm.op(0x36);
    asm.push_u8(0x04);
    asm.op(0x10);
    asm.push_label("revert");
    asm.op(0x57);
    asm.push_u8(0x00);
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c);
    asm.op(0x80);
    asm.push_u32(0x1816_0ddd);
    asm.op(0x14);
    asm.push_label("total_supply");
    asm.op(0x57);
    asm.op(0x80);
    asm.push_u32(0xa905_9cbb);
    asm.op(0x14);
    asm.push_label("transfer");
    asm.op(0x57);
    asm.label("revert");
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.op(0xfd);
    asm.label("total_supply");
    asm.push_u8(0x00);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("transfer");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.finish()
}

fn adversarial_24k() -> Vec<u8> {
    let mut code = Vec::with_capacity(24 * 1024);
    // Tight self-loop at PC 0, then dense pseudo-random bytes to stress disassembly/CFG.
    code.extend_from_slice(&[0x5b, 0x5f, 0x50, 0x60, 0x00, 0x56]);
    let mut state: u32 = 0x1234_5678;
    while code.len() < 24 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        code.push((state >> 24) as u8);
    }
    code.truncate(24 * 1024);
    code
}

fn only_site(report: &SignatureSecurityReport) -> &EcrecoverSiteReport {
    assert_eq!(report.sites.len(), 1, "expected exactly one ecrecover site");
    &report.sites[0]
}

// ---------------------------------------------------------------------------
// Offline research test suite.
// ---------------------------------------------------------------------------

#[test]
fn hardened_eip2612_permit_has_zero_findings() {
    let selector = [0xd5, 0x05, 0xac, 0xcf];
    let code = build_single_contract(selector, BodyConfig::hardened());
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 1);
    assert!(report.findings.is_empty());
    assert_eq!(report.severity_counts, SeverityCounts::default());
    let site = only_site(&report);
    assert_eq!(site.selector, PERMIT_SELECTOR);
    assert_eq!(site.selector_kind, "permit");
    assert_eq!(site.call_opcode, "STATICCALL");
    assert_eq!(
        site.protections,
        SignatureProtections {
            nonce_checked: true,
            chainid_bound: true,
            address_bound: true,
            eip2_low_s: true,
            deadline_checked: true,
            zero_addr_checked: true,
            v_bounds_checked: true,
            call_status_checked: true,
        }
    );
}

#[test]
fn vulnerable_voucher_claim_missing_nonce_replay_protection() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::None;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x78], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].selector_kind, "custom");
    let site = only_site(&report);
    assert!(!site.protections.nonce_checked);
    assert!(site.protections.chainid_bound);
    assert!(site.protections.address_bound);
}

#[test]
fn missing_chain_id_replay_protection_is_high() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x79], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingChainIdReplayProtection
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(!only_site(&report).protections.chainid_bound);
}

#[test]
fn missing_verifying_contract_binding_is_high() {
    let mut cfg = BodyConfig::hardened();
    cfg.address_binding = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7a], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingVerifyingContractBinding
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(!only_site(&report).protections.address_bound);
}

#[test]
fn malleable_ecrecover_without_eip2_low_s_is_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.eip2_low_s = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7b], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedSignatureMalleability
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
    assert!(!only_site(&report).protections.eip2_low_s);
}

#[test]
fn missing_timestamp_deadline_is_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.deadline = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7c], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingSignatureDeadline
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
    assert!(!only_site(&report).protections.deadline_checked);
}

#[test]
fn missing_zero_address_check_is_critical() {
    let mut cfg = BodyConfig::hardened();
    cfg.zero_addr_check = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7d], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedEcrecoverZeroAddress
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert!(!only_site(&report).protections.zero_addr_checked);
}

#[test]
fn used_digest_mapping_mark_is_recognized_as_replay_defense() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::UsedDigest;
    let code = build_single_contract([0xaa, 0xbb, 0xcc, 0xdd], cfg);
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let site = only_site(&report);
    assert!(site.protections.nonce_checked);
    assert_eq!(site.selector_kind, "custom");
}

#[test]
fn delegate_by_sig_is_detected_and_hardened() {
    let selector = [0xc3, 0xcd, 0xa5, 0x20];
    let code = build_single_contract(selector, BodyConfig::hardened());
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty());
    let site = only_site(&report);
    assert_eq!(site.selector, DELEGATE_BY_SIG_SELECTOR);
    assert_eq!(site.selector_kind, "delegateBySig");
    assert!(site.protections.nonce_checked);
}

#[test]
fn plain_erc20_has_zero_ecrecover_sites_and_findings() {
    let code = build_plain_erc20();
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 0);
    assert!(report.sites.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn unreachable_data_section_opcodes_are_not_false_positives() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    cfg.address_binding = false;
    cfg.eip2_low_s = false;
    cfg.deadline = false;
    let mut code = build_single_contract([0xde, 0xad, 0xbe, 0xef], cfg);
    // Unreachable embedded data containing CHAINID (0x46), ADDRESS (0x30),
    // TIMESTAMP (0x42), HALF_N, SLOAD/SSTORE, comparison and branch opcodes.
    code.extend_from_slice(&[0x46, 0x30, 0x42, 0x20, 0x54, 0x55, 0x7f]);
    code.extend_from_slice(&HALF_N);
    code.extend_from_slice(&[0x11, 0x5f, 0x5f, 0x57, 0xfa, 0x00]);

    let report = analyze_signature_security(&code);
    let site = only_site(&report);
    assert!(!site.protections.chainid_bound);
    assert!(!site.protections.address_bound);
    assert!(!site.protections.eip2_low_s);
    assert!(!site.protections.deadline_checked);
    // Nonce increment and zero-address checks are reachable in executable code.
    assert!(site.protections.nonce_checked);
    assert!(site.protections.zero_addr_checked);

    let codes: Vec<FindingCode> = report.findings.iter().map(|f| f.code).collect();
    assert_eq!(codes.len(), 4);
    assert!(codes.contains(&FindingCode::MissingChainIdReplayProtection));
    assert!(codes.contains(&FindingCode::MissingVerifyingContractBinding));
    assert!(codes.contains(&FindingCode::UncheckedSignatureMalleability));
    assert!(codes.contains(&FindingCode::MissingSignatureDeadline));
}

#[test]
fn empty_bytecode_is_safe() {
    let report = analyze_signature_security(&[]);
    assert_eq!(report.schema_version, SCHEMA_VERSION);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.ecrecover_site_count, 0);
    assert!(report.sites.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
    let code = adversarial_24k();
    assert_eq!(code.len(), 24 * 1024);
    let started = Instant::now();
    let report = analyze_signature_security(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, 24 * 1024);
    assert!(report.findings.is_empty());
}

#[test]
fn signature_report_json_is_deterministic() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    let code = build_single_contract([0xca, 0xfe, 0xba, 0xbe], cfg);
    let first = analyze_signature_security(&code);
    let second = analyze_signature_security(&code);
    assert_eq!(first, second);
    let first_json = serde_json::to_string_pretty(&first).expect("serialize report");
    let second_json = serde_json::to_string_pretty(&second).expect("serialize report");
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"ecrecover_site_count\": 1"));
    assert!(first_json.contains("MissingChainIdReplayProtection"));
}

#[test]
fn call_opcode_ecrecover_site_is_detected() {
    let mut cfg = BodyConfig::hardened();
    cfg.use_call = true;
    let code = build_single_contract([0x0b, 0xad, 0xf0, 0x0d], cfg);
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty());
    let site = only_site(&report);
    assert_eq!(site.call_opcode, "CALL");
    assert!(site.protections.nonce_checked);
}

#[test]
fn findings_are_severity_ranked_critical_high_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::None;
    cfg.chainid = false;
    cfg.deadline = false;
    let code = build_single_contract([0xfa, 0xce, 0xb0, 0x0c], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 3);
    assert_eq!(report.severity_counts.critical, 1);
    assert_eq!(report.severity_counts.high, 1);
    assert_eq!(report.severity_counts.medium, 1);

    let ranks: Vec<u8> = report
        .findings
        .iter()
        .map(|finding| finding.severity.rank())
        .collect();
    assert_eq!(ranks, vec![0, 1, 2]);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert_eq!(
        report.findings[1].code,
        FindingCode::MissingChainIdReplayProtection
    );
    assert_eq!(
        report.findings[2].code,
        FindingCode::MissingSignatureDeadline
    );
}

// ---------------------------------------------------------------------------
// Red-team hardening regressions.
// ---------------------------------------------------------------------------

#[test]
fn exact_selectors_and_eip2_half_order_are_verified() {
    let selector = |signature: &[u8]| evm_re::keccak256_hex(signature)[..10].to_string();
    assert_eq!(
        selector(b"permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"),
        PERMIT_SELECTOR
    );
    assert_eq!(
        selector(b"delegateBySig(address,uint256,uint256,uint8,bytes32,bytes32)"),
        DELEGATE_BY_SIG_SELECTOR
    );
    assert_eq!(selector(b"DOMAIN_SEPARATOR()"), DOMAIN_SEPARATOR_SELECTOR);
    assert_eq!(selector_kind(PERMIT_SELECTOR), "permit");
    assert_eq!(selector_kind(DELEGATE_BY_SIG_SELECTOR), "delegateBySig");
    assert_eq!(selector_kind(DOMAIN_SEPARATOR_SELECTOR), "domainSeparator");
    assert_eq!(EIP712_PREFIX, [0x19, 0x01]);

    assert_eq!(
        hex::encode(HALF_N),
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"
    );
    const SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let mut expected = [0u8; 32];
    for i in 0..32 {
        let prev_lsb = if i == 0 { 0 } else { SECP256K1_N[i - 1] & 1 };
        expected[i] = (SECP256K1_N[i] >> 1) | (prev_lsb << 7);
    }
    assert_eq!(HALF_N, expected);
    assert_eq!(HALF_N[0] & 0x80, 0);
}

#[test]
fn read_only_view_recover_signer_has_no_replay_or_deadline_findings() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::View;
    cfg.deadline = false;
    let code = build_single_contract([0x16, 0x26, 0xba, 0x7e], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 1);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let site = only_site(&report);
    assert!(!site.protections.nonce_checked);
    assert!(!site.protections.deadline_checked);
    assert!(site.protections.chainid_bound);
    assert!(site.protections.address_bound);
    assert!(site.protections.eip2_low_s);
    assert!(site.protections.zero_addr_checked);
    assert!(site.protections.v_bounds_checked);
    assert!(site.protections.call_status_checked);
}

#[test]
fn allowance_only_sstore_does_not_satisfy_nonce_replay_protection() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::AllowanceOnly;
    let code = build_single_contract([0xd5, 0x05, 0xac, 0xcf], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert!(!only_site(&report).protections.nonce_checked);
}

#[test]
fn checked_sload_and_mutated_sstore_must_target_the_same_mapping_slot() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::MismatchedSlot;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7e], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert!(!only_site(&report).protections.nonce_checked);
}

#[test]
fn cached_immutable_domain_separator_pattern_is_recognized_as_safe() {
    let mut cfg = BodyConfig::hardened();
    cfg.cached_domain = true;
    cfg.address_binding = false;
    let code = build_single_contract([0xd5, 0x05, 0xac, 0xcf], cfg);
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let site = only_site(&report);
    assert!(site.protections.chainid_bound);
    assert!(site.protections.address_bound);
    assert!(site.protections.nonce_checked);
}

#[test]
fn inverted_eip2_guard_is_not_certified_safe() {
    let mut cfg = BodyConfig::hardened();
    cfg.invert_eip2 = true;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7f], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedSignatureMalleability
    );
    let site = only_site(&report);
    assert!(!site.protections.eip2_low_s);
    assert!(site.protections.v_bounds_checked);
}

#[test]
fn inverted_deadline_guard_is_not_certified_safe() {
    let mut cfg = BodyConfig::hardened();
    cfg.invert_deadline = true;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x80], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingSignatureDeadline
    );
    assert!(!only_site(&report).protections.deadline_checked);
}

#[test]
fn inverted_zero_address_guard_is_not_certified_safe() {
    let mut cfg = BodyConfig::hardened();
    cfg.invert_zero = true;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x81], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedEcrecoverZeroAddress
    );
    let site = only_site(&report);
    assert!(!site.protections.zero_addr_checked);
    assert!(site.protections.call_status_checked);
}

#[test]
fn chainid_in_unrelated_function_does_not_cover_permit() {
    let mut permit_cfg = BodyConfig::hardened();
    permit_cfg.chainid = false;
    permit_cfg.address_binding = false;
    let other_cfg = BodyConfig::hardened();
    let code = build_contract(&[
        ("permit", [0xd5, 0x05, 0xac, 0xcf], permit_cfg),
        ("other", [0x11, 0x22, 0x33, 0x44], other_cfg),
    ]);
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 2);
    let permit_site = report
        .sites
        .iter()
        .find(|site| site.selector == PERMIT_SELECTOR)
        .expect("permit site present");
    assert!(!permit_site.protections.chainid_bound);
    assert!(!permit_site.protections.address_bound);
    let permit_codes: Vec<FindingCode> = report
        .findings
        .iter()
        .filter(|finding| finding.selector == PERMIT_SELECTOR)
        .map(|finding| finding.code)
        .collect();
    assert!(permit_codes.contains(&FindingCode::MissingChainIdReplayProtection));
    assert!(permit_codes.contains(&FindingCode::MissingVerifyingContractBinding));
    assert!(!permit_codes.contains(&FindingCode::MissingNonceReplayProtection));

    let other_site = report
        .sites
        .iter()
        .find(|site| site.selector != PERMIT_SELECTOR)
        .expect("other site present");
    assert!(other_site.protections.chainid_bound);
    assert!(other_site.protections.address_bound);
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding.selector != PERMIT_SELECTOR)
            .count(),
        0
    );
}

#[test]
fn unchecked_v_version_bounds_are_flagged() {
    let mut cfg = BodyConfig::hardened();
    cfg.v_bounds = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x82], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedSignatureVersion
    );
    let site = only_site(&report);
    assert!(!site.protections.v_bounds_checked);
    assert!(site.protections.eip2_low_s);
}

#[test]
fn unchecked_ecrecover_call_status_is_flagged() {
    let mut cfg = BodyConfig::hardened();
    cfg.call_status_check = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x83], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedEcrecoverCallStatus
    );
    let site = only_site(&report);
    assert!(!site.protections.call_status_checked);
    assert!(site.protections.zero_addr_checked);
}
