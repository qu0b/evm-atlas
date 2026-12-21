//! Stage-3 research prototype: multi-token decimal-scaling and precision-mismatch
//! security analyzer.
//!
//! This integration test target is intentionally self-contained and makes zero
//! edits to `crates/evm-re/src/`. It reuses the public `evm_re` disassembler, CFG
//! builder and pipeline entry point, then runs a bounded, path-aware abstract
//! interpreter over basic blocks to detect four classic DeFi decimal bugs:
//!
//! 1. `Hardcoded1e18TokenScaling` (High)
//! 2. `UncheckedDecimalsSubUnderflow` (High)
//! 3. `OracleTokenDecimalMismatch` (High)
//! 4. `PrecisionLossBeforeScaling` (Medium)

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_CALL_SITES: usize = 256;
const MAX_EVENTS_PER_BLOCK: usize = 64;
const MAX_SCALE_EVENTS: usize = 512;
const MAX_UNDERFLOW_CANDIDATES: usize = 256;
const MAX_PRECISION_CANDIDATES: usize = 256;
const MAX_COUPLING_CACHE: usize = 128;
const MAX_FINDINGS_PER_DETECTOR: usize = 32;
const MAX_TOTAL_FINDINGS: usize = 128;
const MAX_STACK_DEPTH: usize = 1024;
const MAX_MEM_SLOTS: usize = 128;

const OP_STOP: u8 = 0x00;
const OP_MUL: u8 = 0x02;
const OP_SUB: u8 = 0x03;
const OP_DIV: u8 = 0x04;
const OP_EXP: u8 = 0x0a;
const OP_LT: u8 = 0x10;
const OP_GT: u8 = 0x11;
const OP_EQ: u8 = 0x14;
const OP_ISZERO: u8 = 0x15;
const OP_CALLVALUE: u8 = 0x34;
const OP_MLOAD: u8 = 0x51;
const OP_MSTORE: u8 = 0x52;
const OP_SLOAD: u8 = 0x54;
const OP_JUMPDEST: u8 = 0x5b;
const OP_CALL: u8 = 0xf1;
const OP_RETURN: u8 = 0xf3;
const OP_REVERT: u8 = 0xfd;
const OP_STATICCALL: u8 = 0xfa;

const SEL_DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];
const SEL_LATEST_ANSWER: [u8; 4] = [0x50, 0xd2, 0x5b, 0xcd];

const fn pow10(exp: u32) -> u128 {
    let mut out = 1u128;
    let mut i = 0u32;
    while i < exp {
        out *= 10;
        i += 1;
    }
    out
}

const ONE_E6: u128 = pow10(6);
const ONE_E8: u128 = pow10(8);
const ONE_E10: u128 = pow10(10);
const ONE_E18: u128 = pow10(18);
const ONE_E27: u128 = pow10(27);
const ONE_E36: u128 = pow10(36);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskSeverity {
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DetectorKind {
    Hardcoded1e18TokenScaling,
    UncheckedDecimalsSubUnderflow,
    OracleTokenDecimalMismatch,
    PrecisionLossBeforeScaling,
}

impl DetectorKind {
    fn severity(self) -> RiskSeverity {
        match self {
            Self::Hardcoded1e18TokenScaling
            | Self::UncheckedDecimalsSubUnderflow
            | Self::OracleTokenDecimalMismatch => RiskSeverity::High,
            Self::PrecisionLossBeforeScaling => RiskSeverity::Medium,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub detector: DetectorKind,
    pub severity: RiskSeverity,
    pub pc: usize,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCallSummary {
    pub pc: usize,
    pub selector: String,
    pub signature: String,
    pub is_static_call: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingObservations {
    pub external_call_count: usize,
    pub external_calls: Vec<ExternalCallSummary>,
    pub decimals_query: bool,
    pub token_interaction: bool,
    pub oracle_feed: bool,
    pub hardcoded_scale_constants: Vec<String>,
    pub oracle_normalization_arithmetic: bool,
    pub stored_scaling_slot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingReport {
    pub codehash: String,
    pub byte_length: usize,
    pub finding_count: usize,
    pub findings: Vec<Finding>,
    pub observations: ScalingObservations,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorKind {
    Decimals,
    BalanceOf,
    Transfer,
    TransferFrom,
    LatestRoundData,
    LatestAnswer,
}

impl SelectorKind {
    fn bytes(self) -> [u8; 4] {
        match self {
            Self::Decimals => SEL_DECIMALS,
            Self::BalanceOf => SEL_BALANCE_OF,
            Self::Transfer => SEL_TRANSFER,
            Self::TransferFrom => SEL_TRANSFER_FROM,
            Self::LatestRoundData => SEL_LATEST_ROUND_DATA,
            Self::LatestAnswer => SEL_LATEST_ANSWER,
        }
    }

    fn signature(self) -> &'static str {
        match self {
            Self::Decimals => "decimals()",
            Self::BalanceOf => "balanceOf(address)",
            Self::Transfer => "transfer(address,uint256)",
            Self::TransferFrom => "transferFrom(address,address,uint256)",
            Self::LatestRoundData => "latestRoundData()",
            Self::LatestAnswer => "latestAnswer()",
        }
    }

    fn from_bytes(sel: [u8; 4]) -> Option<Self> {
        match sel {
            SEL_DECIMALS => Some(Self::Decimals),
            SEL_BALANCE_OF => Some(Self::BalanceOf),
            SEL_TRANSFER => Some(Self::Transfer),
            SEL_TRANSFER_FROM => Some(Self::TransferFrom),
            SEL_LATEST_ROUND_DATA => Some(Self::LatestRoundData),
            SEL_LATEST_ANSWER => Some(Self::LatestAnswer),
            _ => None,
        }
    }

    fn is_token(self) -> bool {
        matches!(self, Self::BalanceOf | Self::Transfer | Self::TransferFrom)
    }

    fn is_oracle(self) -> bool {
        matches!(self, Self::LatestRoundData | Self::LatestAnswer)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScaleKind {
    OneE6,
    OneE8,
    OneE10,
    OneE18,
    OneE27,
    OneE36,
}

impl ScaleKind {
    fn label(self) -> &'static str {
        match self {
            Self::OneE6 => "1e6",
            Self::OneE8 => "1e8",
            Self::OneE10 => "1e10",
            Self::OneE18 => "1e18",
            Self::OneE27 => "1e27",
            Self::OneE36 => "1e36",
        }
    }

    fn is_hardcoded_token_scale(self) -> bool {
        matches!(self, Self::OneE18 | Self::OneE27 | Self::OneE36)
    }

    fn is_oracle_normalization(self) -> bool {
        matches!(self, Self::OneE8 | Self::OneE10)
    }
}

fn classify_scale(value: u128) -> Option<ScaleKind> {
    match value {
        ONE_E6 => Some(ScaleKind::OneE6),
        ONE_E8 => Some(ScaleKind::OneE8),
        ONE_E10 => Some(ScaleKind::OneE10),
        ONE_E18 => Some(ScaleKind::OneE18),
        ONE_E27 => Some(ScaleKind::OneE27),
        ONE_E36 => Some(ScaleKind::OneE36),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpRelation {
    Lt,
    Gt,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const(u128),
    SubConstMinusDyn {
        constant: u128,
        pc: usize,
    },
    SubDynMinusConst {
        constant: u128,
        pc: usize,
    },
    DivTrunc {
        scale: u128,
        pc: usize,
    },
    Cmp {
        relation: CmpRelation,
        constant: u128,
        negated: bool,
    },
    Storage,
    Unknown,
}

fn as_const(val: &Val) -> Option<u128> {
    match val {
        Val::Const(v) => Some(*v),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScaleArithEvent {
    pc: usize,
    scale: ScaleKind,
    op: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnderflowDirection {
    ConstMinusDyn,
    DynMinusConst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnderflowCandidate {
    exp_pc: usize,
    sub_pc: usize,
    sub_const: u128,
    direction: UnderflowDirection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrecisionCandidate {
    div_pc: usize,
    mul_pc: usize,
    scale: u128,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Bounds {
    upper: Option<u64>,
    lower: Option<u64>,
}

#[derive(Debug, Clone)]
struct EdgeGuard {
    edge: EdgeKind,
    bounds: Bounds,
}

#[derive(Debug, Clone, Default)]
struct BlockFeatures {
    selector_pushes: Vec<(usize, SelectorKind)>,
    call_ops: Vec<(usize, bool)>,
    scale_events: Vec<ScaleArithEvent>,
    underflow_candidates: Vec<UnderflowCandidate>,
    precision_candidates: Vec<PrecisionCandidate>,
    edge_guards: Vec<EdgeGuard>,
    has_sload_scale_arith: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DetectedCall {
    pc: usize,
    block_pc: usize,
    kind: SelectorKind,
    is_static: bool,
}

impl DetectedCall {
    fn summary(self) -> ExternalCallSummary {
        ExternalCallSummary {
            pc: self.pc,
            selector: format!("0x{}", hex::encode(self.kind.bytes())),
            signature: self.kind.signature().to_string(),
            is_static_call: self.is_static,
        }
    }
}

fn push_val(stack: &mut Vec<Val>, value: Val) {
    if stack.len() < MAX_STACK_DEPTH {
        stack.push(value);
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn imm_as_u128(insn: &Instruction) -> Option<u128> {
    if !insn.opcode.is_push() || insn.opcode.byte == 0x5f {
        return Some(0);
    }
    if insn.immediate.is_empty() {
        return None;
    }
    let first_nz = insn
        .immediate
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(insn.immediate.len());
    let sig = &insn.immediate[first_nz..];
    if sig.len() > 16 {
        return None;
    }
    let mut buf = [0u8; 16];
    buf[16 - sig.len()..].copy_from_slice(sig);
    Some(u128::from_be_bytes(buf))
}

/// Recognize a 4-byte selector pushed directly (PUSH1..PUSH4) or embedded at
/// either word boundary of a wider PUSH (for example `selector << 224`).
fn selector_from_push(insn: &Instruction) -> Option<SelectorKind> {
    if !insn.opcode.is_push() || insn.opcode.byte == 0x5f {
        return None;
    }
    let imm = &insn.immediate;
    if imm.is_empty() {
        return None;
    }
    if imm.len() <= 4 {
        let mut sel = [0u8; 4];
        sel[4 - imm.len()..].copy_from_slice(imm);
        return SelectorKind::from_bytes(sel);
    }
    let first = [imm[0], imm[1], imm[2], imm[3]];
    if let Some(kind) = SelectorKind::from_bytes(first) {
        return Some(kind);
    }
    let tail = &imm[imm.len() - 4..];
    SelectorKind::from_bytes([tail[0], tail[1], tail[2], tail[3]])
}

fn record_scale_event(features: &mut BlockFeatures, pc: usize, scale: ScaleKind, op: &'static str) {
    if features.scale_events.len() < MAX_EVENTS_PER_BLOCK {
        features
            .scale_events
            .push(ScaleArithEvent { pc, scale, op });
    }
}

fn record_underflow(
    features: &mut BlockFeatures,
    exp_pc: usize,
    sub_pc: usize,
    sub_const: u128,
    direction: UnderflowDirection,
) {
    if features.underflow_candidates.len() < MAX_EVENTS_PER_BLOCK {
        features.underflow_candidates.push(UnderflowCandidate {
            exp_pc,
            sub_pc,
            sub_const,
            direction,
        });
    }
}

fn record_precision(features: &mut BlockFeatures, div_pc: usize, mul_pc: usize, scale: u128) {
    if features.precision_candidates.len() < MAX_EVENTS_PER_BLOCK {
        features.precision_candidates.push(PrecisionCandidate {
            div_pc,
            mul_pc,
            scale,
        });
    }
}

fn comparison_value(op: u8, a: &Val, b: &Val) -> Val {
    let ca = as_const(a);
    let cb = as_const(b);
    match (op, ca, cb) {
        (OP_LT, Some(x), Some(y)) => Val::Const(u128::from(x < y)),
        (OP_GT, Some(x), Some(y)) => Val::Const(u128::from(x > y)),
        (OP_EQ, Some(x), Some(y)) => Val::Const(u128::from(x == y)),
        (OP_LT, None, Some(c)) => Val::Cmp {
            relation: CmpRelation::Lt,
            constant: c,
            negated: false,
        },
        (OP_LT, Some(c), None) => Val::Cmp {
            relation: CmpRelation::Gt,
            constant: c,
            negated: false,
        },
        (OP_GT, None, Some(c)) => Val::Cmp {
            relation: CmpRelation::Gt,
            constant: c,
            negated: false,
        },
        (OP_GT, Some(c), None) => Val::Cmp {
            relation: CmpRelation::Lt,
            constant: c,
            negated: false,
        },
        (OP_EQ, None, Some(c)) | (OP_EQ, Some(c), None) => Val::Cmp {
            relation: CmpRelation::Eq,
            constant: c,
            negated: false,
        },
        _ => Val::Unknown,
    }
}

fn bounds_from_cmp(relation: CmpRelation, constant: u128, flipped: bool) -> Bounds {
    let Some(c) = u64::try_from(constant).ok() else {
        return Bounds::default();
    };
    if flipped {
        match relation {
            // !(dyn < c) => dyn >= c
            CmpRelation::Lt => Bounds {
                upper: None,
                lower: Some(c),
            },
            // !(dyn > c) => dyn <= c
            CmpRelation::Gt => Bounds {
                upper: Some(c),
                lower: None,
            },
            // dyn != c has neither bound
            CmpRelation::Eq => Bounds::default(),
        }
    } else {
        match relation {
            // dyn < c => dyn <= c - 1
            CmpRelation::Lt => Bounds {
                upper: Some(c.saturating_sub(1)),
                lower: None,
            },
            // dyn > c => dyn >= c + 1
            CmpRelation::Gt => Bounds {
                upper: None,
                lower: Some(c.saturating_add(1)),
            },
            // dyn == c
            CmpRelation::Eq => Bounds {
                upper: Some(c),
                lower: Some(c),
            },
        }
    }
}

fn analyze_block(
    insns: &[Instruction],
    block: &evm_re::cfg::BasicBlock,
    features: &mut BlockFeatures,
) {
    let mut stack: Vec<Val> = Vec::new();
    let mut mem: BTreeMap<u64, Val> = BTreeMap::new();

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        if let Some(sel) = selector_from_push(insn) {
            features.selector_pushes.push((insn.pc, sel));
        }

        match b {
            0x5f => push_val(&mut stack, Val::Const(0)),
            0x60..=0x7f => {
                if let Some(v) = imm_as_u128(insn) {
                    push_val(&mut stack, Val::Const(v));
                } else {
                    push_val(&mut stack, Val::Unknown);
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                push_val(&mut stack, value);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut stack);
            }
            OP_MUL => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                if matches!(a, Val::Storage) || matches!(b_val, Val::Storage) {
                    features.has_sload_scale_arith = true;
                }
                if let Some(scale) = as_const(&a).and_then(classify_scale) {
                    record_scale_event(features, insn.pc, scale, "MUL");
                } else if let Some(scale) = as_const(&b_val).and_then(classify_scale) {
                    record_scale_event(features, insn.pc, scale, "MUL");
                }
                if let Val::DivTrunc { scale, pc } = &a {
                    record_precision(features, *pc, insn.pc, *scale);
                } else if let Val::DivTrunc { scale, pc } = &b_val {
                    record_precision(features, *pc, insn.pc, *scale);
                }
                let result = match (as_const(&a), as_const(&b_val)) {
                    (Some(x), Some(y)) => x.checked_mul(y).map(Val::Const).unwrap_or(Val::Unknown),
                    _ => Val::Unknown,
                };
                push_val(&mut stack, result);
            }
            OP_DIV => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                if matches!(a, Val::Storage) || matches!(b_val, Val::Storage) {
                    features.has_sload_scale_arith = true;
                }
                let ca = as_const(&a);
                let cb = as_const(&b_val);
                if let Some(scale) = cb.and_then(classify_scale) {
                    record_scale_event(features, insn.pc, scale, "DIV");
                }
                let result = match (ca, cb) {
                    (Some(x), Some(y)) if y != 0 => Val::Const(x / y),
                    (_, Some(scale)) if scale >= ONE_E6 => Val::DivTrunc { scale, pc: insn.pc },
                    _ => Val::Unknown,
                };
                push_val(&mut stack, result);
            }
            OP_SUB => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                let result = match (as_const(&a), as_const(&b_val)) {
                    (Some(x), Some(y)) => Val::Const(x.wrapping_sub(y)),
                    (Some(c), None) => Val::SubConstMinusDyn {
                        constant: c,
                        pc: insn.pc,
                    },
                    (None, Some(c)) => Val::SubDynMinusConst {
                        constant: c,
                        pc: insn.pc,
                    },
                    _ => Val::Unknown,
                };
                push_val(&mut stack, result);
            }
            OP_EXP => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                let base_is_ten = as_const(&a) == Some(10);
                let result = if base_is_ten {
                    match &b_val {
                        Val::SubConstMinusDyn { constant, pc } if *constant <= 1000 => {
                            record_underflow(
                                features,
                                insn.pc,
                                *pc,
                                *constant,
                                UnderflowDirection::ConstMinusDyn,
                            );
                            Val::Unknown
                        }
                        Val::SubDynMinusConst { constant, pc }
                            if *constant > 0 && *constant <= 1000 =>
                        {
                            record_underflow(
                                features,
                                insn.pc,
                                *pc,
                                *constant,
                                UnderflowDirection::DynMinusConst,
                            );
                            Val::Unknown
                        }
                        _ => match as_const(&b_val) {
                            Some(exp) if exp <= 38 => Val::Const(pow10(exp as u32)),
                            _ => Val::Unknown,
                        },
                    }
                } else {
                    Val::Unknown
                };
                push_val(&mut stack, result);
            }
            OP_LT | OP_GT | OP_EQ => {
                let a = pop_val(&mut stack);
                let b_val = pop_val(&mut stack);
                push_val(&mut stack, comparison_value(b, &a, &b_val));
            }
            OP_ISZERO => {
                let a = pop_val(&mut stack);
                let result = match a {
                    Val::Cmp {
                        relation,
                        constant,
                        negated,
                    } => Val::Cmp {
                        relation,
                        constant,
                        negated: !negated,
                    },
                    Val::Const(c) => Val::Const(u128::from(c == 0)),
                    _ => Val::Unknown,
                };
                push_val(&mut stack, result);
            }
            0x57 => {
                // JUMPI pops destination first, then the condition.
                let _dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                if let Val::Cmp {
                    relation,
                    constant,
                    negated,
                } = cond
                {
                    let true_bounds = bounds_from_cmp(relation, constant, negated);
                    let false_bounds = bounds_from_cmp(relation, constant, !negated);
                    if true_bounds != Bounds::default() || false_bounds != Bounds::default() {
                        features.edge_guards.push(EdgeGuard {
                            edge: EdgeKind::ConditionalJumpTrue,
                            bounds: true_bounds,
                        });
                        features.edge_guards.push(EdgeGuard {
                            edge: EdgeKind::ConditionalJumpFalse,
                            bounds: false_bounds,
                        });
                    }
                }
            }
            OP_MLOAD => {
                let off = pop_val(&mut stack);
                let value = as_const(&off)
                    .and_then(|v| u64::try_from(v).ok())
                    .and_then(|o| mem.get(&o).cloned())
                    .unwrap_or(Val::Unknown);
                push_val(&mut stack, value);
            }
            OP_MSTORE => {
                let off = pop_val(&mut stack);
                let value = pop_val(&mut stack);
                if let Some(o) = as_const(&off).and_then(|v| u64::try_from(v).ok())
                    && (mem.contains_key(&o) || mem.len() < MAX_MEM_SLOTS)
                {
                    mem.insert(o, value);
                }
            }
            OP_SLOAD => {
                let _slot = pop_val(&mut stack);
                push_val(&mut stack, Val::Storage);
            }
            OP_CALL | OP_STATICCALL => {
                features.call_ops.push((insn.pc, b == OP_STATICCALL));
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    push_val(&mut stack, Val::Unknown);
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    push_val(&mut stack, Val::Unknown);
                }
            }
        }
    }
}

fn join_bounds(a: Bounds, b: Bounds) -> Bounds {
    let upper = match (a.upper, b.upper) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    };
    let lower = match (a.lower, b.lower) {
        (Some(x), Some(y)) => Some(x.min(y)),
        _ => None,
    };
    Bounds { upper, lower }
}

fn tighten_bounds(current: Bounds, add: Bounds) -> Bounds {
    let upper = match add.upper {
        None => current.upper,
        Some(c) => Some(match current.upper {
            None => c,
            Some(cur) => cur.min(c),
        }),
    };
    let lower = match add.lower {
        None => current.lower,
        Some(c) => Some(match current.lower {
            None => c,
            Some(cur) => cur.max(c),
        }),
    };
    Bounds { upper, lower }
}

fn compute_bounds(
    cfg: &ControlFlowGraph,
    features: &BTreeMap<usize, BlockFeatures>,
) -> BTreeMap<usize, Bounds> {
    let mut states: BTreeMap<usize, Bounds> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    if cfg.blocks.contains_key(&0) {
        states.insert(0, Bounds::default());
        queue.push_back(0);
    }
    let max_steps = MAX_REACHABLE_BLOCKS * 8;
    let mut steps = 0usize;

    while let Some(pc) = queue.pop_front() {
        if steps >= max_steps {
            break;
        }
        steps += 1;
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let current = states.get(&pc).copied().unwrap_or_default();
        for edge in &block.edges {
            let mut next = current;
            if let Some(feats) = features.get(&pc) {
                for guard in &feats.edge_guards {
                    if guard.edge == edge.kind {
                        next = tighten_bounds(next, guard.bounds);
                    }
                }
            }
            match states.get(&edge.target_pc).copied() {
                None => {
                    states.insert(edge.target_pc, next);
                    queue.push_back(edge.target_pc);
                }
                Some(old) => {
                    let merged = join_bounds(old, next);
                    if merged != old {
                        states.insert(edge.target_pc, merged);
                        queue.push_back(edge.target_pc);
                    }
                }
            }
        }
    }
    states
}

struct Coupling<'a> {
    cfg: &'a ControlFlowGraph,
    cache: BTreeMap<usize, BTreeSet<usize>>,
}

impl<'a> Coupling<'a> {
    fn new(cfg: &'a ControlFlowGraph) -> Self {
        Self {
            cfg,
            cache: BTreeMap::new(),
        }
    }

    fn reaches(&mut self, from: usize, to: usize) -> bool {
        if from == to {
            return true;
        }
        if !self.cache.contains_key(&from) {
            if self.cache.len() >= MAX_COUPLING_CACHE {
                return false;
            }
            let reach = self.cfg.reachable_from(from, MAX_REACHABLE_BLOCKS);
            self.cache.insert(from, reach);
        }
        self.cache.get(&from).is_some_and(|set| set.contains(&to))
    }

    fn coupled(&mut self, a: usize, b: usize) -> bool {
        self.reaches(a, b) || self.reaches(b, a)
    }
}

fn coupled_to_any(coupling: &mut Coupling<'_>, block_pc: usize, targets: &BTreeSet<usize>) -> bool {
    targets
        .iter()
        .any(|&target| coupling.coupled(block_pc, target))
}

fn push_finding(findings: &mut Vec<Finding>, detector: DetectorKind, pc: usize, summary: String) {
    if findings.len() >= MAX_TOTAL_FINDINGS {
        return;
    }
    let same_kind = findings
        .iter()
        .filter(|finding| finding.detector == detector)
        .count();
    if same_kind >= MAX_FINDINGS_PER_DETECTOR {
        return;
    }
    findings.push(Finding {
        detector,
        severity: detector.severity(),
        pc,
        summary,
    });
}

fn format_pc(pc: usize) -> String {
    format!("0x{pc:04x}")
}

fn scale_text(scale: u128) -> String {
    classify_scale(scale)
        .map(|kind| kind.label().to_string())
        .unwrap_or_else(|| scale.to_string())
}

/// Run the bounded, path-aware decimal-scaling analyzer over raw runtime bytecode.
pub fn analyze_decimals_scaling(raw_bytecode: &[u8]) -> ScalingReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw_bytecode);

    let mut features: BTreeMap<usize, BlockFeatures> = BTreeMap::new();
    for (&block_pc, block) in &cfg.blocks {
        let mut feats = BlockFeatures::default();
        analyze_block(&insns, block, &mut feats);
        features.insert(block_pc, feats);
    }

    let reachable = if cfg.blocks.contains_key(&0) {
        cfg.reachable_from(0, MAX_REACHABLE_BLOCKS)
    } else {
        BTreeSet::new()
    };

    let mut calls: Vec<DetectedCall> = Vec::new();
    'outer_calls: for (&block_pc, feats) in &features {
        if !reachable.contains(&block_pc) {
            continue;
        }
        for &(call_pc, is_static) in &feats.call_ops {
            let selector = feats
                .selector_pushes
                .iter()
                .filter(|(push_pc, _)| *push_pc < call_pc)
                .max_by_key(|(push_pc, _)| *push_pc)
                .map(|(_, kind)| *kind);
            if let Some(kind) = selector {
                calls.push(DetectedCall {
                    pc: call_pc,
                    block_pc,
                    kind,
                    is_static,
                });
                if calls.len() >= MAX_CALL_SITES {
                    break 'outer_calls;
                }
            }
        }
    }
    calls.sort_by(|a, b| {
        a.pc.cmp(&b.pc)
            .then(a.block_pc.cmp(&b.block_pc))
            .then(a.kind.bytes().cmp(&b.kind.bytes()))
    });

    let token_blocks: BTreeSet<usize> = calls
        .iter()
        .filter(|call| call.kind.is_token())
        .map(|call| call.block_pc)
        .collect();
    let oracle_blocks: BTreeSet<usize> = calls
        .iter()
        .filter(|call| call.kind.is_oracle())
        .map(|call| call.block_pc)
        .collect();
    let has_token_interaction = !token_blocks.is_empty();
    let has_oracle_feed = !oracle_blocks.is_empty();
    let has_decimals_query = calls.iter().any(|call| call.kind == SelectorKind::Decimals);

    let mut scale_events: Vec<(usize, ScaleArithEvent)> = Vec::new();
    let mut underflow_candidates: Vec<(usize, UnderflowCandidate)> = Vec::new();
    let mut precision_candidates: Vec<(usize, PrecisionCandidate)> = Vec::new();
    let mut has_stored_scaling_slot = false;

    for (&block_pc, feats) in &features {
        if !reachable.contains(&block_pc) {
            continue;
        }
        if feats.has_sload_scale_arith {
            has_stored_scaling_slot = true;
        }
        for event in &feats.scale_events {
            if scale_events.len() < MAX_SCALE_EVENTS {
                scale_events.push((block_pc, event.clone()));
            }
        }
        for candidate in &feats.underflow_candidates {
            if underflow_candidates.len() < MAX_UNDERFLOW_CANDIDATES {
                underflow_candidates.push((block_pc, candidate.clone()));
            }
        }
        for candidate in &feats.precision_candidates {
            if precision_candidates.len() < MAX_PRECISION_CANDIDATES {
                precision_candidates.push((block_pc, candidate.clone()));
            }
        }
    }

    let bounds = compute_bounds(&cfg, &features);
    let mut coupling = Coupling::new(&cfg);
    let mut findings: Vec<Finding> = Vec::new();

    let hardcoded_constants: BTreeSet<&'static str> = scale_events
        .iter()
        .filter(|(_, event)| event.scale.is_hardcoded_token_scale())
        .map(|(_, event)| event.scale.label())
        .collect();
    let has_oracle_normalization = scale_events
        .iter()
        .any(|(_, event)| event.scale.is_oracle_normalization());

    // Detector 1: hardcoded 1e18 / 1e27 / 1e36 scaling on external ERC-20 flows.
    if has_token_interaction && !has_decimals_query && !has_stored_scaling_slot {
        for (block_pc, event) in &scale_events {
            if !event.scale.is_hardcoded_token_scale() || !reachable.contains(block_pc) {
                continue;
            }
            if coupled_to_any(&mut coupling, *block_pc, &token_blocks) {
                push_finding(
                    &mut findings,
                    DetectorKind::Hardcoded1e18TokenScaling,
                    event.pc,
                    format!(
                        "hardcoded {} via {} at {} scales external ERC-20 amounts without decimals() query",
                        event.scale.label(),
                        event.op,
                        format_pc(event.pc),
                    ),
                );
            }
        }
    }

    // Detector 2: 10 ** SUB underflow without a dominating guard.
    for (block_pc, candidate) in &underflow_candidates {
        if !reachable.contains(block_pc) {
            continue;
        }
        let bounds_at_block = bounds.get(block_pc).copied().unwrap_or_default();
        let guarded = match candidate.direction {
            UnderflowDirection::ConstMinusDyn => bounds_at_block
                .upper
                .is_some_and(|upper| u128::from(upper) <= candidate.sub_const),
            UnderflowDirection::DynMinusConst => bounds_at_block
                .lower
                .is_some_and(|lower| u128::from(lower) >= candidate.sub_const),
        };
        if !guarded {
            let (expr, guard) = match candidate.direction {
                UnderflowDirection::ConstMinusDyn => (
                    format!("{}-decimals", candidate.sub_const),
                    format!("decimals <= {}", candidate.sub_const),
                ),
                UnderflowDirection::DynMinusConst => (
                    format!("decimals-{}", candidate.sub_const),
                    format!("decimals >= {}", candidate.sub_const),
                ),
            };
            push_finding(
                &mut findings,
                DetectorKind::UncheckedDecimalsSubUnderflow,
                candidate.exp_pc,
                format!(
                    "10 ** ({expr}) at {} subtracts at {} without dominating {guard} guard",
                    format_pc(candidate.exp_pc),
                    format_pc(candidate.sub_pc),
                ),
            );
        }
    }

    // Detector 3: Chainlink feed mixed with hardcoded 1e18 without feed decimals/normalization.
    if has_oracle_feed && !has_decimals_query && !has_oracle_normalization {
        for (block_pc, event) in &scale_events {
            if !event.scale.is_hardcoded_token_scale() || !reachable.contains(block_pc) {
                continue;
            }
            if coupled_to_any(&mut coupling, *block_pc, &oracle_blocks) {
                push_finding(
                    &mut findings,
                    DetectorKind::OracleTokenDecimalMismatch,
                    event.pc,
                    format!(
                        "hardcoded {} via {} at {} combined with Chainlink feed without decimals() query or 1e8/1e10 normalization",
                        event.scale.label(),
                        event.op,
                        format_pc(event.pc),
                    ),
                );
            }
        }
    }

    // Detector 4: truncating DIV(amount, scale >= 1e6) before a later MUL.
    for (block_pc, candidate) in &precision_candidates {
        if !reachable.contains(block_pc) {
            continue;
        }
        push_finding(
            &mut findings,
            DetectorKind::PrecisionLossBeforeScaling,
            candidate.div_pc,
            format!(
                "division by {} at {} precedes multiplication at {} and truncates small token amounts",
                scale_text(candidate.scale),
                format_pc(candidate.div_pc),
                format_pc(candidate.mul_pc),
            ),
        );
    }

    findings.sort_by(|a, b| {
        a.pc.cmp(&b.pc)
            .then(a.detector.cmp(&b.detector))
            .then(a.summary.cmp(&b.summary))
    });
    findings.dedup();

    let external_calls: Vec<ExternalCallSummary> =
        calls.iter().map(|call| call.summary()).collect();

    ScalingReport {
        codehash: analysis.codehash,
        byte_length: raw_bytecode.len(),
        finding_count: findings.len(),
        findings,
        observations: ScalingObservations {
            external_call_count: calls.len(),
            external_calls,
            decimals_query: has_decimals_query,
            token_interaction: has_token_interaction,
            oracle_feed: has_oracle_feed,
            hardcoded_scale_constants: hardcoded_constants
                .into_iter()
                .map(str::to_string)
                .collect(),
            oracle_normalization_arithmetic: has_oracle_normalization,
            stored_scaling_slot: has_stored_scaling_slot,
        },
    }
}

/// Serialize a report as deterministic pretty JSON.
pub fn report_json(report: &ScalingReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVERT_LABEL: &str = "revert";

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

        fn pc(&self) -> usize {
            self.code.len()
        }

        fn op(&mut self, byte: u8) {
            self.code.push(byte);
        }

        fn push_bytes(&mut self, bytes: &[u8]) {
            if bytes.is_empty() {
                self.code.push(0x60);
                self.code.push(0x00);
                return;
            }
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
            if first == bytes.len() {
                self.code.push(0x60);
                self.code.push(0x00);
                return;
            }
            let sig = &bytes[first..];
            let len = sig.len().min(32);
            self.code.push(0x5f + len as u8);
            self.code.extend_from_slice(&sig[..len]);
        }

        fn push_u64(&mut self, value: u64) {
            if value == 0 {
                self.code.push(0x60);
                self.code.push(0x00);
            } else {
                let bytes = value.to_be_bytes();
                let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
                self.push_bytes(&bytes[first..]);
            }
        }

        fn push_u128(&mut self, value: u128) {
            if value == 0 {
                self.code.push(0x60);
                self.code.push(0x00);
            } else {
                let bytes = value.to_be_bytes();
                let first = bytes.iter().position(|&b| b != 0).unwrap_or(15);
                self.push_bytes(&bytes[first..]);
            }
        }

        fn push_selector(&mut self, selector: [u8; 4]) {
            self.code.push(0x63);
            self.code.extend_from_slice(&selector);
        }

        fn push_label(&mut self, name: &str) {
            self.code.push(0x61);
            let pos = self.code.len();
            self.code.extend_from_slice(&[0, 0]);
            self.fixups.push((pos, name.to_string()));
        }

        fn jumpi(&mut self, name: &str) {
            self.push_label(name);
            self.op(0x57);
        }

        fn label(&mut self, name: &str) {
            let pc = self.code.len();
            self.labels.insert(name.to_string(), pc);
            self.op(OP_JUMPDEST);
        }

        fn finish(mut self) -> Vec<u8> {
            for (pos, name) in self.fixups {
                let target = *self.labels.get(&name).unwrap_or(&0);
                let bytes = (target as u16).to_be_bytes();
                self.code[pos..pos + 2].copy_from_slice(&bytes);
            }
            self.code
        }
    }

    fn emit_external_call(asm: &mut Asm, selector: [u8; 4], is_static: bool) {
        asm.push_selector(selector);
        asm.push_u64(0xe0);
        asm.op(0x1b); // SHL
        asm.push_u64(0x00);
        asm.op(OP_MSTORE);

        asm.push_u64(0x20); // retSize
        asm.push_u64(0x00); // retOffset
        asm.push_u64(0x04); // argsSize
        asm.push_u64(0x00); // argsOffset
        asm.push_u64(0x1234); // target address placeholder
        if is_static {
            asm.push_u64(0xffff); // gas
            asm.op(OP_STATICCALL);
        } else {
            asm.push_u64(0x00); // value
            asm.push_u64(0xffff); // gas
            asm.op(OP_CALL);
        }
    }

    fn keccak_selector(signature: &str) -> [u8; 4] {
        let mut hasher = Keccak::v256();
        let mut out = [0u8; 32];
        hasher.update(signature.as_bytes());
        hasher.finalize(&mut out);
        [out[0], out[1], out[2], out[3]]
    }

    fn selectors(report: &ScalingReport, detector: DetectorKind) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|finding| finding.detector == detector)
            .collect()
    }

    fn hardcoded_fixture(selector: [u8; 4], scale: u128) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_external_call(
            &mut asm,
            selector,
            selector != SEL_TRANSFER && selector != SEL_TRANSFER_FROM,
        );
        asm.op(0x50); // POP call result
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(scale);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        asm.finish()
    }

    fn underflow_fixture(guard_bound: Option<u64>) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.push_u64(0x00);
        asm.op(OP_MSTORE); // mem[0] = decimals()

        if let Some(bound) = guard_bound {
            asm.push_u64(bound);
            asm.push_u64(0x00);
            asm.op(OP_MLOAD);
            asm.op(OP_GT); // decimals > bound
            asm.jumpi(REVERT_LABEL);
        }

        asm.push_u64(0x00);
        asm.op(OP_MLOAD); // decimals (second operand)
        asm.push_u64(18); // const on top -> SUB = 18 - decimals
        asm.op(OP_SUB);
        asm.push_u64(10); // base on top -> EXP = 10 ** (18 - decimals)
        asm.op(OP_EXP);
        asm.op(0x50);
        asm.op(OP_STOP);

        if guard_bound.is_some() {
            asm.label(REVERT_LABEL);
            asm.push_u64(0x00);
            asm.push_u64(0x00);
            asm.op(OP_REVERT);
        }
        asm.finish()
    }

    fn oracle_fixture(with_decimals_query: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_LATEST_ROUND_DATA, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        if with_decimals_query {
            emit_external_call(&mut asm, SEL_DECIMALS, true);
            asm.op(0x50);
        }
        asm.op(OP_STOP);
        asm.finish()
    }

    fn precision_fixture(scale: u128) -> Vec<u8> {
        let mut asm = Asm::new();
        asm.push_u128(scale); // denominator
        asm.push_u64(0x00);
        asm.op(OP_MLOAD); // amount numerator on top
        asm.op(OP_DIV);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD); // price / rate
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        asm.finish()
    }

    #[test]
    fn selector_keccak_matches_expected_constants() {
        let expected = [
            ("decimals()", SEL_DECIMALS),
            ("balanceOf(address)", SEL_BALANCE_OF),
            ("transfer(address,uint256)", SEL_TRANSFER),
            ("transferFrom(address,address,uint256)", SEL_TRANSFER_FROM),
            ("latestRoundData()", SEL_LATEST_ROUND_DATA),
            ("latestAnswer()", SEL_LATEST_ANSWER),
        ];
        for (signature, selector) in expected {
            assert_eq!(keccak_selector(signature), selector, "{signature}");
            assert_eq!(
                SelectorKind::from_bytes(selector).map(SelectorKind::signature),
                Some(signature)
            );
        }
    }

    #[test]
    fn detects_hardcoded_1e18_with_balance_of() {
        let report = analyze_decimals_scaling(&hardcoded_fixture(SEL_BALANCE_OF, ONE_E18));
        let findings = selectors(&report, DetectorKind::Hardcoded1e18TokenScaling);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskSeverity::High);
        assert!(report.observations.token_interaction);
        assert!(
            report
                .observations
                .hardcoded_scale_constants
                .contains(&"1e18".to_string())
        );
    }

    #[test]
    fn detects_hardcoded_1e18_with_transfer() {
        let report = analyze_decimals_scaling(&hardcoded_fixture(SEL_TRANSFER, ONE_E18));
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn detects_hardcoded_1e18_with_transfer_from() {
        let report = analyze_decimals_scaling(&hardcoded_fixture(SEL_TRANSFER_FROM, ONE_E18));
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn detects_hardcoded_1e27_and_1e36_scales() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E27);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E36);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        let findings = selectors(&report, DetectorKind::Hardcoded1e18TokenScaling);
        assert_eq!(findings.len(), 2);
        assert!(
            report
                .observations
                .hardcoded_scale_constants
                .contains(&"1e27".to_string())
        );
        assert!(
            report
                .observations
                .hardcoded_scale_constants
                .contains(&"1e36".to_string())
        );
    }

    #[test]
    fn detects_hardcoded_scale_via_exp_10_pow_18() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn selector_encoded_as_push32_is_recognized() {
        let mut asm = Asm::new();
        let mut word = [0u8; 32];
        word[..4].copy_from_slice(&SEL_BALANCE_OF);
        asm.op(0x7f); // PUSH32
        asm.code.extend_from_slice(&word);
        asm.push_u64(0x20);
        asm.push_u64(0x04);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.push_u64(0x1234);
        asm.push_u64(0xffff);
        asm.op(OP_STATICCALL);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn hardcoded_scaling_suppressed_by_dynamic_decimals_query() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.observations.decimals_query);
        assert!(selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).is_empty());
    }

    #[test]
    fn hardcoded_scaling_suppressed_by_stored_scaling_slot() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x03);
        asm.op(OP_SLOAD);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.observations.stored_scaling_slot);
        assert!(selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).is_empty());
    }

    #[test]
    fn plain_decimals_selector_push_without_call_does_not_suppress() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_selector(SEL_DECIMALS);
        asm.op(0x50); // pushed as inert data, never called
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.decimals_query);
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn no_hardcoded_finding_for_native_eth_callvalue_vault() {
        let mut asm = Asm::new();
        asm.op(OP_CALLVALUE);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.token_interaction);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn no_finding_for_plain_erc20_decimals_view() {
        let mut asm = Asm::new();
        asm.push_selector(SEL_DECIMALS);
        asm.push_u64(0xe0);
        asm.op(0x1c); // SHR
        asm.push_selector(SEL_BALANCE_OF);
        asm.op(0x50);
        asm.push_u64(18);
        asm.push_u64(0);
        asm.op(OP_MSTORE);
        asm.push_u64(0x20);
        asm.push_u64(0);
        asm.op(OP_RETURN);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.decimals_query);
        assert!(!report.observations.token_interaction);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn detects_unchecked_decimals_sub_underflow() {
        let report = analyze_decimals_scaling(&underflow_fixture(None));
        let findings = selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskSeverity::High);
    }

    #[test]
    fn unchecked_sub_underflow_suppressed_by_dominating_le_18_guard() {
        let report = analyze_decimals_scaling(&underflow_fixture(Some(18)));
        assert!(selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).is_empty());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn unchecked_sub_underflow_flags_loose_guard_bound() {
        let report = analyze_decimals_scaling(&underflow_fixture(Some(36)));
        assert_eq!(
            selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).len(),
            1
        );
    }

    #[test]
    fn unchecked_sub_underflow_flags_when_only_one_path_is_guarded() {
        // Guarded safe path plus an unguarded entry branch that also reaches the EXP.
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.push_u64(0x00);
        asm.op(OP_MSTORE);
        // Branch: CALLVALUE != 0 -> skip guard to raw path, else guard path.
        asm.op(OP_CALLVALUE);
        asm.jumpi("raw");

        asm.push_u64(18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_GT);
        asm.jumpi(REVERT_LABEL);

        asm.label("guarded");
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.op(0x50);
        asm.op(OP_STOP);

        asm.label("raw");
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.op(0x50);
        asm.op(OP_STOP);

        asm.label(REVERT_LABEL);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.op(OP_REVERT);

        let report = analyze_decimals_scaling(&asm.finish());
        // The raw path lacks a dominating guard, so the analyzer still reports it.
        assert!(!selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).is_empty());
    }

    #[test]
    fn detects_oracle_token_decimal_mismatch() {
        let report = analyze_decimals_scaling(&oracle_fixture(false));
        let findings = selectors(&report, DetectorKind::OracleTokenDecimalMismatch);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskSeverity::High);
        assert!(report.observations.oracle_feed);
    }

    #[test]
    fn oracle_mismatch_suppressed_by_feed_decimals_query() {
        let report = analyze_decimals_scaling(&oracle_fixture(true));
        assert!(report.observations.decimals_query);
        assert!(selectors(&report, DetectorKind::OracleTokenDecimalMismatch).is_empty());
    }

    #[test]
    fn oracle_mismatch_suppressed_by_1e10_normalization() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_LATEST_ANSWER, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E10);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.observations.oracle_normalization_arithmetic);
        assert!(selectors(&report, DetectorKind::OracleTokenDecimalMismatch).is_empty());
    }

    #[test]
    fn detects_precision_loss_division_before_multiplication() {
        let report = analyze_decimals_scaling(&precision_fixture(ONE_E18));
        let findings = selectors(&report, DetectorKind::PrecisionLossBeforeScaling);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskSeverity::Medium);
    }

    #[test]
    fn detects_precision_loss_with_1e8_scale() {
        let report = analyze_decimals_scaling(&precision_fixture(ONE_E8));
        assert_eq!(
            selectors(&report, DetectorKind::PrecisionLossBeforeScaling).len(),
            1
        );
    }

    #[test]
    fn no_precision_loss_when_multiply_precedes_division() {
        let mut asm = Asm::new();
        asm.push_u128(ONE_E18); // denominator
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(OP_DIV); // (amount * price) / 1e18
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(selectors(&report, DetectorKind::PrecisionLossBeforeScaling).is_empty());
    }

    #[test]
    fn no_precision_loss_for_small_divisor() {
        let mut asm = Asm::new();
        asm.push_u64(100);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_DIV);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn empty_and_clean_bytecode_are_safe() {
        for code in [Vec::new(), vec![OP_STOP]] {
            let report = analyze_decimals_scaling(&code);
            assert_eq!(report.finding_count, 0);
            assert!(report.findings.is_empty());
            let json = report_json(&report).expect("json");
            assert!(json.contains("\"findings\": []"));
        }
    }

    #[test]
    fn deterministic_json_report_is_stable_and_ordered() {
        let code = hardcoded_fixture(SEL_BALANCE_OF, ONE_E18);
        let first = analyze_decimals_scaling(&code);
        let second = analyze_decimals_scaling(&code);
        assert_eq!(first, second);
        let json_first = report_json(&first).expect("json");
        let json_second = report_json(&second).expect("json");
        assert_eq!(json_first, json_second);
        assert!(json_first.contains("\"Hardcoded1e18TokenScaling\""));
        assert!(json_first.contains("\"High\""));
        let mut sorted = first.findings.clone();
        sorted.sort_by(|a, b| {
            a.pc.cmp(&b.pc)
                .then(a.detector.cmp(&b.detector))
                .then(a.summary.cmp(&b.summary))
        });
        assert_eq!(first.findings, sorted);
    }

    #[test]
    fn combined_fixture_orders_findings_by_pc_then_detector() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        emit_external_call(&mut asm, SEL_LATEST_ROUND_DATA, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        let hardcoded = selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len();
        let oracle = selectors(&report, DetectorKind::OracleTokenDecimalMismatch).len();
        assert_eq!(hardcoded, 2);
        assert_eq!(oracle, 2);
        assert_eq!(report.finding_count, 4);
    }

    #[test]
    fn adversarial_24kib_bytecode_is_bounded_and_deterministic() {
        const MAX_CODE_SIZE: usize = 24 * 1024;
        let mut asm = Asm::new();
        while asm.pc() + 64 < MAX_CODE_SIZE {
            asm.label("loop");
            emit_external_call(&mut asm, SEL_BALANCE_OF, true);
            asm.op(0x50);
            asm.push_u64(0x00);
            asm.op(OP_MLOAD);
            asm.push_u128(ONE_E18);
            asm.op(OP_MUL);
            asm.op(0x50);
        }
        asm.op(OP_STOP);
        let code = asm.finish();
        assert!(code.len() <= MAX_CODE_SIZE);

        let started = Instant::now();
        let first = analyze_decimals_scaling(&code);
        let elapsed = started.elapsed();
        let second = analyze_decimals_scaling(&code);

        assert_eq!(first, second);
        assert_eq!(
            report_json(&first).expect("json"),
            report_json(&second).expect("json")
        );
        assert_eq!(
            selectors(&first, DetectorKind::Hardcoded1e18TokenScaling).len(),
            MAX_FINDINGS_PER_DETECTOR
        );
        assert!(first.finding_count <= MAX_TOTAL_FINDINGS);
        assert!(first.observations.external_call_count <= MAX_CALL_SITES);
        assert!(
            elapsed < Duration::from_secs(1),
            "24 KiB adversarial input exceeded latency budget: {elapsed:?}"
        );
    }

    #[test]
    fn adversarial_exponential_stack_growth_is_bounded() {
        let mut code = vec![0x60, 0x01];
        for _ in 0..8000 {
            code.push(0x80); // DUP1
            code.push(0x01); // ADD
        }
        code.push(0x50);
        code.push(OP_STOP);
        assert!(code.len() <= 24 * 1024);
        let started = Instant::now();
        let first = analyze_decimals_scaling(&code);
        let elapsed = started.elapsed();
        let second = analyze_decimals_scaling(&code);
        assert_eq!(first, second);
        assert!(first.findings.is_empty());
        assert!(
            elapsed < Duration::from_secs(5),
            "exponential stack input exceeded latency budget: {elapsed:?}"
        );
    }

    #[test]
    fn adversarial_memory_churn_is_bounded() {
        let mut asm = Asm::new();
        for offset in 0..200u64 {
            asm.push_u64(offset);
            asm.push_u64(offset + 1);
            asm.op(OP_MSTORE);
            asm.push_u64(offset);
            asm.op(OP_MLOAD);
            asm.op(0x50);
        }
        asm.op(OP_STOP);
        let code = asm.finish();
        let report = analyze_decimals_scaling(&code);
        assert!(report.findings.is_empty());
        assert_eq!(report, analyze_decimals_scaling(&code));
    }

    fn dyn_minus_18_fixture(guard: Option<&str>) -> Vec<u8> {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.push_u64(0x00);
        asm.op(OP_MSTORE);

        match guard {
            Some("ge18") => {
                // if decimals < 18 revert
                asm.push_u64(18);
                asm.push_u64(0x00);
                asm.op(OP_MLOAD);
                asm.op(OP_LT);
                asm.jumpi(REVERT_LABEL);
            }
            Some("inverted_ge18") => {
                // if decimals >= 18 revert (inverted guard)
                asm.push_u64(18);
                asm.push_u64(0x00);
                asm.op(OP_MLOAD);
                asm.op(OP_LT);
                asm.op(OP_ISZERO);
                asm.jumpi(REVERT_LABEL);
            }
            Some("loose_6") => {
                // if decimals < 6 revert (does not cover 6/8-decimal underflow)
                asm.push_u64(6);
                asm.push_u64(0x00);
                asm.op(OP_MLOAD);
                asm.op(OP_LT);
                asm.jumpi(REVERT_LABEL);
            }
            Some("late") => {}
            None => {}
            Some(_) => unreachable!(),
        }

        // 10 ** (decimals - 18): top = decimals, second = 18
        asm.push_u64(18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);

        if guard == Some("late") {
            // Non-dominating check placed after SUB/EXP in the same block.
            asm.op(0x50);
            asm.push_u64(18);
            asm.push_u64(0x00);
            asm.op(OP_MLOAD);
            asm.op(OP_LT);
            asm.jumpi(REVERT_LABEL);
        }
        asm.op(0x50);
        asm.op(OP_STOP);

        if guard.is_some() {
            asm.label(REVERT_LABEL);
            asm.push_u64(0x00);
            asm.push_u64(0x00);
            asm.op(OP_REVERT);
        }
        asm.finish()
    }

    fn dual_branch_normalization_fixture() -> Vec<u8> {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.push_u64(0x00);
        asm.op(OP_MSTORE);

        // if decimals > 18 jump to the down-scaling branch
        asm.push_u64(18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_GT);
        asm.jumpi("high");

        // decimals <= 18: amount * 10 ** (18 - decimals)
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);

        // decimals > 18: amount / 10 ** (decimals - 18)
        asm.label("high");
        asm.push_u64(18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.op(OP_DIV);
        asm.op(0x50);
        asm.op(OP_STOP);
        asm.finish()
    }

    fn cbor_ipfs_metadata(payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 24);
        let mut cbor = Vec::new();
        cbor.push(0xa1); // map with 1 entry
        cbor.push(0x64); // text string of length 4
        cbor.extend_from_slice(b"ipfs");
        cbor.push(0x40 + payload.len() as u8); // short byte string
        cbor.extend_from_slice(payload);
        let len = u16::try_from(cbor.len()).expect("metadata length");
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    #[test]
    fn detects_sub_decimals_minus_18_underflow() {
        let report = analyze_decimals_scaling(&dyn_minus_18_fixture(None));
        let findings = selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskSeverity::High);
        assert!(findings[0].summary.contains("decimals-18"));
    }

    #[test]
    fn sub_decimals_minus_18_suppressed_by_dominating_ge_18_guard() {
        let report = analyze_decimals_scaling(&dyn_minus_18_fixture(Some("ge18")));
        assert!(selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).is_empty());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn sub_decimals_minus_18_flags_inverted_or_loose_guards() {
        for guard in ["inverted_ge18", "loose_6", "late"] {
            let report = analyze_decimals_scaling(&dyn_minus_18_fixture(Some(guard)));
            assert_eq!(
                selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).len(),
                1,
                "guard={guard}"
            );
        }
    }

    #[test]
    fn dual_branch_le_18_gt_18_normalization_is_clean() {
        let report = analyze_decimals_scaling(&dual_branch_normalization_fixture());
        assert!(report.observations.decimals_query);
        assert!(selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).is_empty());
        assert!(selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).is_empty());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn non_dominating_guard_after_exp_does_not_suppress_const_minus_dyn() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.push_u64(0x00);
        asm.op(OP_MSTORE);
        // 10 ** (18 - decimals) before the guard
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u64(18);
        asm.op(OP_SUB);
        asm.push_u64(10);
        asm.op(OP_EXP);
        // late check: if decimals > 18 revert
        asm.push_u64(18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_GT);
        asm.jumpi(REVERT_LABEL);
        asm.op(0x50);
        asm.op(OP_STOP);
        asm.label(REVERT_LABEL);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.op(OP_REVERT);
        let report = analyze_decimals_scaling(&asm.finish());
        assert_eq!(
            selectors(&report, DetectorKind::UncheckedDecimalsSubUnderflow).len(),
            1
        );
    }

    #[test]
    fn oracle_mismatch_suppressed_by_1e8_division_normalization() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_LATEST_ROUND_DATA, true);
        asm.op(0x50);
        asm.push_u128(ONE_E8);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_DIV); // answer / 1e8
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.observations.oracle_normalization_arithmetic);
        assert!(selectors(&report, DetectorKind::OracleTokenDecimalMismatch).is_empty());
    }

    #[test]
    fn oracle_mismatch_flags_latest_round_data_with_transfer_from_and_only_1e18() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_LATEST_ROUND_DATA, true);
        asm.op(0x50);
        emit_external_call(&mut asm, SEL_TRANSFER_FROM, false);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.decimals_query);
        assert!(!report.observations.oracle_normalization_arithmetic);
        assert!(!selectors(&report, DetectorKind::OracleTokenDecimalMismatch).is_empty());
    }

    #[test]
    fn independent_div_and_mul_does_not_flag_precision_loss() {
        let mut asm = Asm::new();
        asm.push_u128(ONE_E18);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_DIV);
        asm.op(0x50); // discard DIV result so no dataflow edge to the MUL
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.push_u64(0x40);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(selectors(&report, DetectorKind::PrecisionLossBeforeScaling).is_empty());
    }

    #[test]
    fn precision_loss_flags_mul_of_div_by_1e6() {
        let mut asm = Asm::new();
        asm.push_u128(ONE_E6);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.op(OP_DIV);
        asm.push_u64(0x20);
        asm.op(OP_MLOAD);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert_eq!(
            selectors(&report, DetectorKind::PrecisionLossBeforeScaling).len(),
            1
        );
    }

    #[test]
    fn internal_erc20_without_outbound_token_call_does_not_flag_hardcoded() {
        let mut asm = Asm::new();
        // Unrelated native-value CALL path with no token selector.
        asm.op(OP_CALLVALUE);
        asm.jumpi("withdraw");
        // Internal ERC-20 dispatch selectors handled without outbound calls.
        asm.push_selector(SEL_DECIMALS);
        asm.op(0x50);
        asm.push_selector(SEL_BALANCE_OF);
        asm.op(0x50);
        asm.push_selector(SEL_TRANSFER);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);

        asm.label("withdraw");
        // Raw CALL without any selector push in this block.
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.push_u64(0x00);
        asm.push_u64(0x1234);
        asm.push_u64(0x00);
        asm.push_u64(0xffff);
        asm.op(OP_CALL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.token_interaction);
        assert!(selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).is_empty());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn unreachable_decimals_call_after_stop_does_not_suppress_hardcoded() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        // Dead tail after STOP that decodes as a decimals() STATICCALL.
        emit_external_call(&mut asm, SEL_DECIMALS, true);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(!report.observations.decimals_query);
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
    }

    #[test]
    fn unreachable_scale_after_stop_does_not_trigger_finding() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.op(OP_STOP);
        // Dead tail after STOP: push 1e18, multiply.
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let report = analyze_decimals_scaling(&asm.finish());
        assert!(report.observations.token_interaction);
        assert!(report.observations.hardcoded_scale_constants.is_empty());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn cbor_metadata_selectors_and_scale_constants_are_ignored() {
        let mut asm = Asm::new();
        emit_external_call(&mut asm, SEL_BALANCE_OF, true);
        asm.op(0x50);
        asm.push_u64(0x00);
        asm.op(OP_MLOAD);
        asm.push_u128(ONE_E18);
        asm.op(OP_MUL);
        asm.op(0x50);
        asm.op(OP_STOP);
        let base = asm.finish();

        let mut payload = Vec::new();
        payload.extend_from_slice(&SEL_DECIMALS);
        payload.extend_from_slice(&ONE_E18.to_be_bytes()[8..]);
        let mut code = base.clone();
        code.extend_from_slice(&cbor_ipfs_metadata(&payload));

        let report = analyze_decimals_scaling(&code);
        assert!(!report.observations.decimals_query);
        assert_eq!(report.observations.external_call_count, 1);
        assert_eq!(
            selectors(&report, DetectorKind::Hardcoded1e18TokenScaling).len(),
            1
        );
        let base_report = analyze_decimals_scaling(&base);
        assert_eq!(report.findings, base_report.findings);
        assert_eq!(report.observations, base_report.observations);
        assert_eq!(report.byte_length, code.len());
    }
}
