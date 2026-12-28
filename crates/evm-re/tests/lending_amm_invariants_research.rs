//! Stage-3 research prototype: Lending market solvency & AMM pool/router
//! slippage-invariant security analyzer.
//!
//! This module is intentionally standalone and only consumes public `evm-re`
//! APIs (`metadata`, `disasm`, `cfg`, `selector`, `cfa`, `ir`), so it stays
//! conflict-free with Wave-1 production PRs.

use std::collections::{BTreeMap, BTreeSet};

use evm_re::cfa::CfaResult;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};

/// Schema version for the deterministic JSON security report.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Report data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Info => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ContractClass {
    LendingMarket,
    AmmPool,
    AmmRouter,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionRole {
    Borrow,
    Repay,
    Liquidate,
    AccrueInterest,
    SetCollateralFactor,
    RouterSwap,
    PoolSwap,
}

impl FunctionRole {
    pub fn is_lending(self) -> bool {
        matches!(
            self,
            FunctionRole::Borrow
                | FunctionRole::Repay
                | FunctionRole::Liquidate
                | FunctionRole::AccrueInterest
                | FunctionRole::SetCollateralFactor
        )
    }

    pub fn is_router(self) -> bool {
        matches!(self, FunctionRole::RouterSwap)
    }

    pub fn is_pool(self) -> bool {
        matches!(self, FunctionRole::PoolSwap)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub function: String,
    pub selector: String,
    pub pc: usize,
    pub message: String,
    pub evidence_pcs: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAudit {
    pub selector: String,
    pub name: String,
    pub role: FunctionRole,
    pub entry_pc: usize,
    pub reachable_blocks: usize,
    pub has_outbound_call: bool,
    pub first_call_pc: Option<usize>,
    pub first_sstore_pc: Option<usize>,
    pub sstore_count: usize,
    pub has_solvency_check: bool,
    pub has_caller_guard: bool,
    pub has_deadline_guard: bool,
    pub has_slippage_guard: bool,
    pub has_k_invariant_check: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefiSecurityReport {
    pub schema_version: u32,
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub classification: ContractClass,
    pub functions: Vec<FunctionAudit>,
    pub findings: Vec<Finding>,
    pub max_severity: Option<Severity>,
    pub safe: bool,
}

/// Deterministic pretty-printed JSON serialization of a [`DefiSecurityReport`].
pub fn report_to_json(report: &DefiSecurityReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

// ---------------------------------------------------------------------------
// Selector tables (exact keccak256 4-byte selectors)
// ---------------------------------------------------------------------------

/// Compute the lowercase `0x` + 8 hex char 4-byte selector from a canonical signature.
pub fn selector_hex(signature: &str) -> String {
    evm_re::keccak256_hex(signature.as_bytes())
        .chars()
        .take(10)
        .collect()
}

const ROLE_SIGNATURES: &[(&str, FunctionRole, &[&str])] = &[
    (
        "borrow",
        FunctionRole::Borrow,
        &[
            "borrow(uint256)",
            "borrow(address,uint256)",
            "borrow(uint256,address)",
            "borrow(uint256,uint256,uint256,uint16,address)",
            "borrow(address,uint256,uint256,uint256,address)",
        ],
    ),
    (
        "repay",
        FunctionRole::Repay,
        &[
            "repay(uint256)",
            "repay(address,uint256)",
            "repay(uint256,address)",
            "repay(uint256,uint256,address)",
            "repayBorrow(uint256)",
            "repayBorrow(address,uint256)",
        ],
    ),
    (
        "liquidate",
        FunctionRole::Liquidate,
        &[
            "liquidate(address,address,uint256,bool)",
            "liquidate(address,address,uint256)",
            "liquidate(address,uint256,address)",
            "liquidateBorrow(address,uint256,address)",
            "liquidateBorrow(address,uint256,address,address)",
        ],
    ),
    (
        "accrueInterest",
        FunctionRole::AccrueInterest,
        &["accrueInterest()", "accrueInterest(address)"],
    ),
    (
        "setCollateralFactor",
        FunctionRole::SetCollateralFactor,
        &[
            "setCollateralFactor(address,uint256)",
            "setCollateralFactor(address,uint256,uint256)",
            "setCollateralFactor(address,uint256,uint256,uint256)",
            "_setCollateralFactor(address,uint256)",
        ],
    ),
    (
        "swapExactTokensForTokens",
        FunctionRole::RouterSwap,
        &[
            "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
            "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
        ],
    ),
    (
        "swapExactETHForTokens",
        FunctionRole::RouterSwap,
        &["swapExactETHForTokens(uint256,address[],address,uint256)"],
    ),
    (
        "swapTokensForExactTokens",
        FunctionRole::RouterSwap,
        &[
            "swapTokensForExactTokens(uint256,uint256,address[],address,uint256)",
            "swapTokensForExactETH(uint256,uint256,address[],address,uint256)",
            "swapETHForExactTokens(uint256,address[],address,uint256)",
        ],
    ),
    (
        "swapV2",
        FunctionRole::PoolSwap,
        &["swap(uint256,uint256,address,bytes)"],
    ),
    (
        "swapV3",
        FunctionRole::PoolSwap,
        &["swap(address,bool,int256,uint160,bytes)"],
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwapKind {
    ExactIn,
    ExactOut,
}

fn router_swap_kind(selector: &str) -> Option<SwapKind> {
    match selector {
        "0x38ed1739" | "0x7ff36ab5" | "0x18cbafe5" => Some(SwapKind::ExactIn),
        "0x8803dbee" | "0x4a25d94a" | "0xfb3bdb41" => Some(SwapKind::ExactOut),
        _ => None,
    }
}

fn router_bound_slots(selector: &str) -> &'static [u8] {
    match selector {
        // swapExact*ForTokens / swapTokensForExact*: amountOutMin/amountInMax at arg #2 (0x24).
        "0x38ed1739" | "0x18cbafe5" | "0x8803dbee" | "0x4a25d94a" => &[0x24],
        // swapExactETHForTokens(uint256 amountOutMin, ...): amountOutMin at arg #1 (0x04).
        "0x7ff36ab5" => &[0x04],
        _ => &[],
    }
}

fn build_role_table() -> BTreeMap<String, (&'static str, FunctionRole)> {
    let mut table = BTreeMap::new();
    for (name, role, sigs) in ROLE_SIGNATURES {
        for sig in *sigs {
            table.insert(selector_hex(sig), (*name, *role));
        }
    }
    table
}

// ---------------------------------------------------------------------------
// Per-function provenance-guard analysis
// ---------------------------------------------------------------------------

const TAG_CONST: u32 = 1 << 0;
const TAG_CALLDATA: u32 = 1 << 1;
const TAG_CALLER: u32 = 1 << 2;
const TAG_TIMESTAMP: u32 = 1 << 3;
const TAG_SLOAD: u32 = 1 << 4;
const TAG_CALL_RESULT: u32 = 1 << 5;
const TAG_ARITH: u32 = 1 << 6;
const TAG_MUL: u32 = 1 << 7;
const TAG_DIV: u32 = 1 << 8;
const TAG_CMP: u32 = 1 << 9;
const TAG_CMP_ORDER: u32 = 1 << 10;
const TAG_CMP_EQ: u32 = 1 << 11;

const MAX_REGION_STATES: usize = 4_096;
const MAX_EVIDENCE_PCS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Eq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CmpExpr {
    op: CmpOp,
    /// Tags of the EVM left operand (top of stack / first popped).
    left_tags: u32,
    /// Tags of the EVM right operand (second popped).
    right_tags: u32,
    left_slot: Option<u8>,
    right_slot: Option<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Val {
    tags: u32,
    cmp: Option<CmpExpr>,
    inv: bool,
    const_val: Option<u64>,
    calldata_slot: Option<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
struct RawGuard {
    jumpi_pc: usize,
    compare_pc: usize,
    cond: Val,
}

#[derive(Debug, Clone, Copy)]
struct GuardInfo {
    jumpi_pc: usize,
    compare_pc: usize,
    cond_tags: u32,
    cmp: Option<CmpExpr>,
    /// True when the effective reverting condition is the logical negation of the comparison.
    negated: bool,
    reverts: bool,
}

impl GuardInfo {
    fn order_relation(&self) -> Option<Relation> {
        if !self.reverts {
            return None;
        }
        let cmp = self.cmp?;
        match (cmp.op, self.negated) {
            (CmpOp::Lt, false) => Some(Relation::Lt),
            (CmpOp::Lt, true) => Some(Relation::Ge),
            (CmpOp::Gt, false) => Some(Relation::Gt),
            (CmpOp::Gt, true) => Some(Relation::Le),
            (CmpOp::Eq, _) => None,
        }
    }
}

#[derive(Debug, Default)]
struct BlockLift {
    sload_pcs: Vec<usize>,
    sstore_pcs: Vec<usize>,
    call_pcs: Vec<usize>,
    timestamp_pcs: Vec<usize>,
    caller_pcs: Vec<usize>,
    guard: Option<RawGuard>,
}

#[derive(Debug, Default)]
struct RegionFacts {
    reachable_blocks: usize,
    guards: Vec<GuardInfo>,
    call_pcs: Vec<usize>,
    sstore_pcs: Vec<usize>,
    sload_pcs: Vec<usize>,
    timestamp_pcs: Vec<usize>,
    caller_pcs: Vec<usize>,
}

fn is_deadline_guard(g: &GuardInfo) -> bool {
    let Some(cmp) = g.cmp else {
        return false;
    };
    let Some(rel) = g.order_relation() else {
        return false;
    };
    if (g.cond_tags & TAG_CMP_ORDER) == 0 || (g.cond_tags & TAG_TIMESTAMP) == 0 {
        return false;
    }
    let left_time = (cmp.left_tags & TAG_TIMESTAMP) != 0;
    let right_time = (cmp.right_tags & TAG_TIMESTAMP) != 0;
    if left_time == right_time {
        return false;
    }
    // Safe deadline guards revert only once timestamp has reached/exceeded the deadline.
    // Inverted guards (`TIMESTAMP < deadline -> revert`) must not be certified as safe.
    matches!(
        (left_time, rel),
        (true, Relation::Gt | Relation::Ge) | (false, Relation::Lt | Relation::Le)
    )
}

fn is_slippage_guard(g: &GuardInfo, kind: SwapKind, bound_slots: &[u8]) -> bool {
    let Some(cmp) = g.cmp else {
        return false;
    };
    let Some(rel) = g.order_relation() else {
        return false;
    };
    if (g.cond_tags & TAG_CMP_ORDER) == 0
        || (g.cond_tags & TAG_CALLDATA) == 0
        || (g.cond_tags & TAG_TIMESTAMP) != 0
    {
        return false;
    }
    let left_bound = cmp
        .left_slot
        .is_some_and(|slot| bound_slots.contains(&slot));
    let right_bound = cmp
        .right_slot
        .is_some_and(|slot| bound_slots.contains(&slot));
    match (kind, left_bound, right_bound) {
        // Exact-input swap: revert when amountOut < amountOutMin.
        (SwapKind::ExactIn, false, true) => matches!(rel, Relation::Lt | Relation::Le),
        (SwapKind::ExactIn, true, false) => matches!(rel, Relation::Gt | Relation::Ge),
        // Exact-output swap: revert when amountIn > amountInMax.
        (SwapKind::ExactOut, false, true) => matches!(rel, Relation::Gt | Relation::Ge),
        (SwapKind::ExactOut, true, false) => matches!(rel, Relation::Lt | Relation::Le),
        // Fallback when the bound slot cannot be identified: assume the non-bound actual
        // amount is on the left/top operand (the common Solidity codegen shape).
        (SwapKind::ExactIn, _, _) => matches!(rel, Relation::Lt | Relation::Le),
        (SwapKind::ExactOut, _, _) => matches!(rel, Relation::Gt | Relation::Ge),
    }
}

impl RegionFacts {
    fn has_sload(&self) -> bool {
        !self.sload_pcs.is_empty()
    }

    fn has_slippage_guard(&self, kind: SwapKind, bound_slots: &[u8]) -> bool {
        self.guards
            .iter()
            .any(|g| is_slippage_guard(g, kind, bound_slots))
    }

    fn has_deadline_guard(&self) -> bool {
        self.guards.iter().any(is_deadline_guard)
    }

    fn has_k_invariant_check(&self) -> bool {
        self.guards.iter().any(|g| {
            g.reverts
                && (g.cond_tags & TAG_CMP_ORDER) != 0
                && (g.cond_tags & TAG_MUL) != 0
                && (g.cond_tags & TAG_SLOAD) != 0
        })
    }

    fn has_v3_callback_balance_check(&self) -> bool {
        self.guards.iter().any(|g| {
            g.reverts && (g.cond_tags & TAG_CMP_ORDER) != 0 && (g.cond_tags & TAG_CALL_RESULT) != 0
        })
    }

    fn has_solvency_check(&self) -> bool {
        self.has_sload()
            && self.guards.iter().any(|g| {
                g.reverts
                    && (g.cond_tags & TAG_CMP_ORDER) != 0
                    && (g.cond_tags & (TAG_MUL | TAG_DIV)) != 0
                    && (g.cond_tags & TAG_SLOAD) != 0
            })
    }

    fn has_solvency_check_before(&self, call_pc: usize) -> bool {
        self.has_sload()
            && self.guards.iter().any(|g| {
                g.reverts
                    && g.jumpi_pc < call_pc
                    && (g.cond_tags & TAG_CMP_ORDER) != 0
                    && (g.cond_tags & (TAG_MUL | TAG_DIV)) != 0
                    && (g.cond_tags & TAG_SLOAD) != 0
            })
    }

    fn has_caller_guard(&self) -> bool {
        self.guards.iter().any(|g| {
            if !g.reverts || (g.cond_tags & TAG_CALLER) == 0 || (g.cond_tags & TAG_CMP) == 0 {
                return false;
            }
            let Some(cmp) = g.cmp else {
                return false;
            };
            if cmp.op != CmpOp::Eq {
                return false;
            }
            let left_caller = (cmp.left_tags & TAG_CALLER) != 0;
            let right_caller = (cmp.right_tags & TAG_CALLER) != 0;
            // Safe admin guard reverts when caller != owner, i.e. EQ negation is active.
            left_caller != right_caller && g.negated
        })
    }
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or_default()
}

fn combine_val(a: Val, b: Val, extra: u32) -> Val {
    Val {
        tags: a.tags | b.tags | extra,
        ..Val::default()
    }
}

fn lift_block(slice: &[Instruction]) -> BlockLift {
    let mut out = BlockLift::default();
    let mut stack: Vec<Val> = Vec::with_capacity(32);
    let mut last_compare_pc = 0usize;

    for insn in slice {
        let b = insn.opcode.byte;
        let pc = insn.pc;
        match b {
            0x5f..=0x7f => stack.push(Val {
                tags: TAG_CONST,
                const_val: insn.imm_as_u64(),
                ..Val::default()
            }),
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let v = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    Val::default()
                };
                stack.push(v);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut stack);
            }
            0x33 => {
                out.caller_pcs.push(pc);
                stack.push(Val {
                    tags: TAG_CALLER,
                    ..Val::default()
                });
            }
            0x35 => {
                let offset = pop_val(&mut stack);
                let slot = offset.const_val.and_then(|v| u8::try_from(v).ok());
                stack.push(Val {
                    tags: TAG_CALLDATA,
                    calldata_slot: slot,
                    ..Val::default()
                });
            }
            0x36 => stack.push(Val {
                tags: TAG_CALLDATA,
                ..Val::default()
            }),
            0x42 => {
                out.timestamp_pcs.push(pc);
                stack.push(Val {
                    tags: TAG_TIMESTAMP,
                    ..Val::default()
                });
            }
            0x54 => {
                let _ = pop_val(&mut stack);
                out.sload_pcs.push(pc);
                stack.push(Val {
                    tags: TAG_SLOAD,
                    ..Val::default()
                });
            }
            0x55 => {
                let _ = pop_val(&mut stack);
                let _ = pop_val(&mut stack);
                out.sstore_pcs.push(pc);
            }
            0x51 => {
                let _ = pop_val(&mut stack);
                stack.push(Val {
                    tags: TAG_CALL_RESULT,
                    ..Val::default()
                });
            }
            0x20 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                stack.push(combine_val(a, b, TAG_ARITH));
            }
            // MUL / MULMOD
            0x02 | 0x09 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                stack.push(combine_val(a, b, TAG_ARITH | TAG_MUL));
            }
            // DIV / SDIV
            0x04 | 0x05 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                stack.push(combine_val(a, b, TAG_ARITH | TAG_DIV));
            }
            // ADD, SUB, MOD, SMOD, EXP, SIGNEXTEND, AND..SAR
            0x01 | 0x03 | 0x06 | 0x07 | 0x0a | 0x0b | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c | 0x1d => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                stack.push(combine_val(a, b, TAG_ARITH));
            }
            // LT / SLT
            0x10 | 0x12 => {
                last_compare_pc = pc;
                let left = pop_val(&mut stack);
                let right = pop_val(&mut stack);
                stack.push(compare_val(left, right, CmpOp::Lt, TAG_CMP | TAG_CMP_ORDER));
            }
            // GT / SGT
            0x11 | 0x13 => {
                last_compare_pc = pc;
                let left = pop_val(&mut stack);
                let right = pop_val(&mut stack);
                stack.push(compare_val(left, right, CmpOp::Gt, TAG_CMP | TAG_CMP_ORDER));
            }
            // EQ
            0x14 => {
                last_compare_pc = pc;
                let left = pop_val(&mut stack);
                let right = pop_val(&mut stack);
                stack.push(compare_val(left, right, CmpOp::Eq, TAG_CMP | TAG_CMP_EQ));
            }
            // ISZERO / NOT preserve provenance and toggle comparison polarity.
            0x15 | 0x19 => {
                let mut v = pop_val(&mut stack);
                v.inv = !v.inv;
                v.const_val = None;
                v.calldata_slot = None;
                stack.push(v);
            }
            // External calls (CALL/CALLCODE/DELEGATECALL/STATICCALL).
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                out.call_pcs.push(pc);
                stack.push(Val {
                    tags: TAG_CALL_RESULT,
                    ..Val::default()
                });
            }
            // JUMPI: stack is [..., condition, destination] with destination on top.
            0x57 => {
                let _dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                out.guard = Some(RawGuard {
                    jumpi_pc: pc,
                    compare_pc: last_compare_pc,
                    cond,
                });
            }
            0x56 => {
                let _ = pop_val(&mut stack);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                stack.extend(std::iter::repeat_n(
                    Val::default(),
                    insn.opcode.outputs as usize,
                ));
            }
        }
    }

    out
}

fn compare_val(left: Val, right: Val, op: CmpOp, extra: u32) -> Val {
    Val {
        tags: left.tags | right.tags | extra,
        cmp: Some(CmpExpr {
            op,
            left_tags: left.tags,
            right_tags: right.tags,
            left_slot: left.calldata_slot,
            right_slot: right.calldata_slot,
        }),
        ..Val::default()
    }
}

/// Return true when `block_pc` is, or jumps/falls through in at most one hop to, a reverting block.
fn target_reverts(cfg: &ControlFlowGraph, block_pc: usize) -> bool {
    let mut cur = block_pc;
    for _ in 0..2 {
        let Some(blk) = cfg.blocks.get(&cur) else {
            return false;
        };
        if blk.ends_with_revert {
            return true;
        }
        if blk.edges.len() == 1
            && matches!(blk.edges[0].kind, EdgeKind::Jump | EdgeKind::Fallthrough)
        {
            cur = blk.edges[0].target_pc;
        } else {
            return false;
        }
    }
    false
}

fn analyze_region(insns: &[Instruction], cfg: &ControlFlowGraph, entry_pc: usize) -> RegionFacts {
    let (block_pcs, _unresolved) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, MAX_REGION_STATES);
    let mut facts = RegionFacts {
        reachable_blocks: block_pcs.len(),
        ..RegionFacts::default()
    };

    for &bpc in &block_pcs {
        let Some(blk): Option<&BasicBlock> = cfg.blocks.get(&bpc) else {
            continue;
        };
        let lift = lift_block(&insns[blk.insn_start..blk.insn_end]);
        facts.sload_pcs.extend(lift.sload_pcs);
        facts.sstore_pcs.extend(lift.sstore_pcs);
        facts.call_pcs.extend(lift.call_pcs);
        facts.timestamp_pcs.extend(lift.timestamp_pcs);
        facts.caller_pcs.extend(lift.caller_pcs);

        if let Some(raw) = lift.guard {
            let true_reverts = blk.edges.iter().any(|edge| {
                edge.kind == EdgeKind::ConditionalJumpTrue && target_reverts(cfg, edge.target_pc)
            });
            let false_reverts = blk.edges.iter().any(|edge| {
                edge.kind == EdgeKind::ConditionalJumpFalse && target_reverts(cfg, edge.target_pc)
            });
            let (reverts, revert_negated) = match (true_reverts, false_reverts) {
                (true, false) => (true, false),
                (false, true) => (true, true),
                _ => (false, false),
            };
            facts.guards.push(GuardInfo {
                jumpi_pc: raw.jumpi_pc,
                compare_pc: raw.compare_pc,
                cond_tags: raw.cond.tags,
                cmp: raw.cond.cmp,
                negated: raw.cond.inv ^ revert_negated,
                reverts,
            });
        }
    }

    for pcs in [
        &mut facts.sload_pcs,
        &mut facts.sstore_pcs,
        &mut facts.call_pcs,
        &mut facts.timestamp_pcs,
        &mut facts.caller_pcs,
    ] {
        pcs.sort_unstable();
        pcs.dedup();
    }
    facts
}

// ---------------------------------------------------------------------------
// Public analyzer entrypoint
// ---------------------------------------------------------------------------

fn normalize_evidence(mut pcs: Vec<usize>) -> Vec<usize> {
    pcs.sort_unstable();
    pcs.dedup();
    pcs.truncate(MAX_EVIDENCE_PCS);
    pcs
}

fn make_finding(
    id: &str,
    severity: Severity,
    name: &str,
    selector: &str,
    pc: usize,
    message: &str,
    evidence_pcs: Vec<usize>,
) -> Finding {
    Finding {
        id: id.to_string(),
        severity,
        function: name.to_string(),
        selector: selector.to_string(),
        pc,
        message: message.to_string(),
        evidence_pcs: normalize_evidence(evidence_pcs),
    }
}

/// Audit lending markets and AMM routers/pools directly from runtime bytecode.
pub fn analyze_defi_security(raw_bytecode: &[u8]) -> DefiSecurityReport {
    let codehash = evm_re::keccak256_hex(raw_bytecode);
    let (exec, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let role_table = build_role_table();

    let mut functions = Vec::new();
    let mut findings = Vec::new();

    for entry in &dispatch.functions {
        let Some((name, role)) = role_table.get(&entry.selector) else {
            continue;
        };
        let facts = analyze_region(&insns, &cfg, entry.entry_pc);
        let solvency_check = facts.call_pcs.first().map_or_else(
            || facts.has_solvency_check(),
            |call_pc| facts.has_solvency_check_before(*call_pc),
        );
        let swap_kind = router_swap_kind(&entry.selector).unwrap_or(SwapKind::ExactIn);
        let bound_slots = router_bound_slots(&entry.selector);
        let is_v3_swap = entry.selector == "0x128acb08";

        let audit = FunctionAudit {
            selector: entry.selector.clone(),
            name: (*name).to_string(),
            role: *role,
            entry_pc: entry.entry_pc,
            reachable_blocks: facts.reachable_blocks,
            has_outbound_call: !facts.call_pcs.is_empty(),
            first_call_pc: facts.call_pcs.first().copied(),
            first_sstore_pc: facts.sstore_pcs.first().copied(),
            sstore_count: facts.sstore_pcs.len(),
            has_solvency_check: solvency_check,
            has_caller_guard: facts.has_caller_guard(),
            has_deadline_guard: facts.has_deadline_guard(),
            has_slippage_guard: facts.has_slippage_guard(swap_kind, bound_slots),
            has_k_invariant_check: facts.has_k_invariant_check(),
        };

        match role {
            FunctionRole::Borrow => {
                if !facts.call_pcs.is_empty() && !audit.has_solvency_check {
                    let call_pc = facts.call_pcs[0];
                    let mut evidence = vec![entry.entry_pc, call_pc];
                    evidence.extend(facts.sstore_pcs.iter().copied());
                    findings.push(make_finding(
                        "MissingBorrowSolvencyCheck",
                        Severity::Critical,
                        name,
                        &entry.selector,
                        call_pc,
                        "borrow transfers funds without a collateral/debt solvency guard (SLOAD + MUL/DIV + LT/GT -> REVERT)",
                        evidence,
                    ));
                }
            }
            FunctionRole::SetCollateralFactor => {
                if !audit.has_caller_guard {
                    let pc = facts.sstore_pcs.first().copied().unwrap_or(entry.entry_pc);
                    let mut evidence = vec![entry.entry_pc, pc];
                    evidence.extend(facts.caller_pcs.iter().copied());
                    findings.push(make_finding(
                        "UnprotectedRiskParamSetter",
                        Severity::Critical,
                        name,
                        &entry.selector,
                        pc,
                        "risk-parameter setter writes storage without a CALLER admin guard",
                        evidence,
                    ));
                }
            }
            FunctionRole::RouterSwap => {
                let pc = facts.call_pcs.first().copied().unwrap_or(entry.entry_pc);
                let mut evidence = vec![entry.entry_pc, pc];
                if !audit.has_slippage_guard {
                    evidence.extend(facts.guards.iter().flat_map(|g| [g.compare_pc, g.jumpi_pc]));
                    findings.push(make_finding(
                        "MissingSlippageProtection",
                        Severity::High,
                        name,
                        &entry.selector,
                        pc,
                        "router swap lacks a calldata slippage-bound comparison guard (amountOutMin / amountInMax)",
                        evidence.clone(),
                    ));
                }
                if !audit.has_deadline_guard {
                    evidence.extend(facts.guards.iter().flat_map(|g| [g.compare_pc, g.jumpi_pc]));
                    findings.push(make_finding(
                        "MissingSwapDeadline",
                        Severity::Medium,
                        name,
                        &entry.selector,
                        pc,
                        "router swap lacks a TIMESTAMP deadline comparison guard",
                        evidence,
                    ));
                }
            }
            FunctionRole::PoolSwap => {
                if !facts.call_pcs.is_empty() {
                    let call_pc = facts.call_pcs[0];
                    let mut evidence = vec![entry.entry_pc, call_pc];
                    evidence.extend(facts.sstore_pcs.iter().copied());
                    if is_v3_swap {
                        // Uniswap V3 uses concentrated liquidity + callback balance accounting,
                        // not the V2 `k = reserve0 * reserve1` product invariant.
                        if !facts.has_v3_callback_balance_check() && !audit.has_k_invariant_check {
                            findings.push(make_finding(
                                "MissingV3CallbackBalanceCheck",
                                Severity::Critical,
                                name,
                                &entry.selector,
                                call_pc,
                                "V3 pool swap lacks a callback/balance check (balanceAfter >= balanceBefore + amountIn); V2 k = x * y is not applicable",
                                evidence,
                            ));
                        }
                    } else if !audit.has_k_invariant_check {
                        findings.push(make_finding(
                            "MissingAmmKInvariant",
                            Severity::Critical,
                            name,
                            &entry.selector,
                            call_pc,
                            "pool swap transfers tokens without a post-swap k = x * y MUL comparison guard",
                            evidence,
                        ));
                    }
                }
            }
            FunctionRole::Repay | FunctionRole::Liquidate | FunctionRole::AccrueInterest => {}
        }

        functions.push(audit);
    }

    functions.sort_by(|a, b| {
        a.selector
            .cmp(&b.selector)
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
    });
    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.selector.cmp(&b.selector))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.id.cmp(&b.id))
    });

    let has_lending = functions.iter().any(|f| f.role.is_lending());
    let has_router = functions.iter().any(|f| f.role.is_router());
    let has_pool = functions.iter().any(|f| f.role.is_pool());
    let classification = if has_lending {
        ContractClass::LendingMarket
    } else if has_router {
        ContractClass::AmmRouter
    } else if has_pool {
        ContractClass::AmmPool
    } else {
        ContractClass::Other
    };

    let max_severity = findings.iter().map(|f| f.severity).min_by_key(|s| s.rank());
    let safe = findings.iter().all(|f| f.severity == Severity::Info);

    DefiSecurityReport {
        schema_version: REPORT_SCHEMA_VERSION,
        codehash,
        raw_len: raw_bytecode.len(),
        exec_len: exec.len(),
        classification,
        functions,
        findings,
        max_severity,
        safe,
    }
}

// ---------------------------------------------------------------------------
// Test-only minimal EVM assembler & synthetic contract fixtures
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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

        fn raw(&mut self, bytes: &[u8]) {
            self.code.extend_from_slice(bytes);
        }

        fn push1(&mut self, v: u8) {
            self.op(0x60);
            self.op(v);
        }

        fn push4(&mut self, sel: [u8; 4]) {
            self.op(0x63);
            self.raw(&sel);
        }

        fn label(&mut self, name: &str) {
            self.op(0x5b);
            let pc = self.code.len() - 1;
            self.labels.insert(name.to_string(), pc);
        }

        fn push_label(&mut self, name: &str) {
            self.op(0x61);
            let pos = self.code.len();
            self.code.extend_from_slice(&[0, 0]);
            self.fixups.push((pos, name.to_string()));
        }

        fn jump(&mut self, name: &str) {
            self.push_label(name);
            self.op(0x56);
        }

        fn jumpi(&mut self, name: &str) {
            self.push_label(name);
            self.op(0x57);
        }

        fn finish(mut self) -> Vec<u8> {
            for (pos, name) in std::mem::take(&mut self.fixups) {
                let target = self.labels.get(&name).copied().unwrap_or(0);
                let bytes = u16::try_from(target).unwrap_or(0).to_be_bytes();
                if pos + 1 < self.code.len() {
                    self.code[pos] = bytes[0];
                    self.code[pos + 1] = bytes[1];
                }
            }
            self.code
        }
    }

    fn sel4(signature: &str) -> [u8; 4] {
        let hex = selector_hex(signature);
        let decoded = evm_re::decode_hex_bytecode(&hex).unwrap_or_default();
        let mut out = [0u8; 4];
        for (dst, src) in out.iter_mut().zip(decoded.iter()) {
            *dst = *src;
        }
        out
    }

    fn emit_dispatcher(asm: &mut Asm, entries: &[(&str, [u8; 4])]) {
        asm.op(0x36); // CALLDATASIZE
        asm.push1(4);
        asm.op(0x10); // LT
        asm.jumpi("revert");
        asm.op(0x5f); // PUSH0
        asm.op(0x35); // CALLDATALOAD
        asm.push1(0xe0);
        asm.op(0x1c); // SHR
        for (body, sel) in entries {
            asm.op(0x80); // DUP1
            asm.push4(*sel);
            asm.op(0x14); // EQ
            asm.jumpi(body);
        }
        asm.jump("revert");
    }

    fn emit_revert(asm: &mut Asm) {
        asm.label("revert");
        asm.op(0x5f);
        asm.op(0x5f);
        asm.op(0xfd);
    }

    fn emit_outbound_call(asm: &mut Asm) {
        for _ in 0..5 {
            asm.op(0x5f); // out_size, out_off, in_size, in_off, value
        }
        asm.push1(0xaa); // target address placeholder
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL
        asm.op(0x50); // POP success flag
    }

    fn emit_debt_sstore(asm: &mut Asm) {
        asm.op(0x33); // CALLER
        asm.op(0x5f);
        asm.op(0x52); // MSTORE(0, caller)
        asm.push1(0x01);
        asm.push1(0x20);
        asm.op(0x52); // MSTORE(0x20, 1)
        asm.push1(0x40);
        asm.op(0x5f);
        asm.op(0x20); // KECCAK256(0, 0x40)
        asm.push1(0x99);
        asm.op(0x55); // SSTORE
    }

    fn build_lending_market(sound: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        let borrow = sel4("borrow(uint256)");
        let repay = sel4("repay(uint256)");
        let liquidate = sel4("liquidate(address,address,uint256,bool)");
        let accrue = sel4("accrueInterest()");
        let set_cf = sel4("setCollateralFactor(address,uint256)");

        emit_dispatcher(
            &mut asm,
            &[
                ("borrow", borrow),
                ("repay", repay),
                ("liquidate", liquidate),
                ("accrue", accrue),
                ("set_cf", set_cf),
            ],
        );
        emit_revert(&mut asm);

        asm.label("borrow");
        if sound {
            // SLOAD collateral & debt -> MUL/DIV health factor -> LT/GT -> REVERT.
            asm.push1(0x02);
            asm.op(0x54); // debt
            asm.push1(0x03);
            asm.op(0x54); // collateral
            asm.op(0x02); // MUL
            asm.push1(0x64);
            asm.op(0x04); // DIV
            asm.push1(0x02);
            asm.op(0x54); // debt
            asm.op(0x11); // GT
            asm.jumpi("revert");
        }
        emit_debt_sstore(&mut asm);
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        asm.label("repay");
        asm.push1(0x02);
        asm.op(0x54);
        asm.push1(0x10);
        asm.op(0x03);
        asm.push1(0x02);
        asm.op(0x55);
        asm.op(0x00);

        asm.label("liquidate");
        asm.push1(0x02);
        asm.op(0x54);
        asm.push1(0x03);
        asm.op(0x54);
        asm.op(0x02);
        asm.push1(0x00);
        asm.op(0x11);
        asm.jumpi("revert");
        asm.op(0x00);

        asm.label("accrue");
        asm.op(0x42); // TIMESTAMP
        asm.push1(0x01);
        asm.op(0x01);
        asm.push1(0x04);
        asm.op(0x55);
        asm.op(0x00);

        asm.label("set_cf");
        if sound {
            asm.op(0x33); // CALLER
            asm.push1(0x00);
            asm.op(0x54); // SLOAD owner
            asm.op(0x14); // EQ
            asm.op(0x15); // ISZERO
            asm.jumpi("revert");
        }
        asm.push1(0x05);
        asm.push1(0x06);
        asm.op(0x55);
        asm.op(0x00);

        asm.finish()
    }

    fn emit_deadline_guard(asm: &mut Asm, deadline_slot: u8) {
        asm.push1(deadline_slot);
        asm.op(0x35); // deadline (right operand)
        asm.op(0x42); // TIMESTAMP (left/top operand)
        asm.op(0x11); // GT(TIMESTAMP, deadline)
        asm.jumpi("revert");
    }

    fn emit_inverted_deadline_guard(asm: &mut Asm, deadline_slot: u8) {
        asm.push1(deadline_slot);
        asm.op(0x35); // deadline (right operand)
        asm.op(0x42); // TIMESTAMP (left/top operand)
        asm.op(0x10); // LT(TIMESTAMP, deadline): reverts before deadline (inverted)
        asm.jumpi("revert");
    }

    fn emit_slippage_guard_exact_in(asm: &mut Asm, inverted: bool) {
        asm.push1(0x24);
        asm.op(0x35); // amountOutMin (right operand)
        asm.push1(0x40);
        asm.op(0x35); // amountOut (left/top operand, mock)
        if inverted {
            asm.op(0x11); // GT(amountOut, amountOutMin): allows insufficient output
        } else {
            asm.op(0x10); // LT(amountOut, amountOutMin)
        }
        asm.jumpi("revert");
    }

    fn emit_slippage_guard_exact_out(asm: &mut Asm, inverted: bool) {
        asm.push1(0x24);
        asm.op(0x35); // amountInMax (right operand)
        asm.push1(0x40);
        asm.op(0x35); // amountIn (left/top operand, mock)
        if inverted {
            asm.op(0x10); // LT(amountIn, amountInMax): allows excess input
        } else {
            asm.op(0x11); // GT(amountIn, amountInMax)
        }
        asm.jumpi("revert");
    }

    fn emit_call_raw(asm: &mut Asm) {
        for _ in 0..5 {
            asm.op(0x5f); // out_size, out_off, in_size, in_off, value
        }
        asm.push1(0xaa); // target address placeholder
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL, leaves result tag on stack
    }

    fn emit_router_swap_body(asm: &mut Asm, label: &str, has_deadline: bool, has_slippage: bool) {
        asm.label(label);
        if has_deadline {
            emit_deadline_guard(asm, 0x44);
        }
        if has_slippage {
            emit_slippage_guard_exact_in(asm, false);
        }
        emit_outbound_call(asm);
        asm.op(0x00);
    }

    fn build_amm_router(has_deadline: bool, has_slippage: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        let exact_tokens =
            sel4("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
        let exact_eth = sel4("swapExactETHForTokens(uint256,address[],address,uint256)");
        emit_dispatcher(
            &mut asm,
            &[("swap_tokens", exact_tokens), ("swap_eth", exact_eth)],
        );
        emit_revert(&mut asm);
        emit_router_swap_body(&mut asm, "swap_tokens", has_deadline, has_slippage);
        emit_router_swap_body(&mut asm, "swap_eth", has_deadline, has_slippage);
        asm.finish()
    }

    fn emit_pool_swap_body(asm: &mut Asm, label: &str, selector_name: &str, has_k_check: bool) {
        asm.label(label);
        if has_k_check {
            // k_after = reserve0 * reserve1; k_before = reserve0 * reserve1; LT -> REVERT.
            asm.push1(0x00);
            asm.op(0x54);
            asm.push1(0x01);
            asm.op(0x54);
            asm.op(0x02); // MUL
            asm.push1(0x00);
            asm.op(0x54);
            asm.push1(0x01);
            asm.op(0x54);
            asm.op(0x02); // MUL
            asm.op(0x10); // LT
            asm.jumpi("revert");
        }
        asm.push1(0x02);
        asm.push1(0x00);
        asm.op(0x55); // reserve0 SSTORE
        asm.push1(0x03);
        asm.push1(0x01);
        asm.op(0x55); // reserve1 SSTORE
        let _ = selector_name;
        emit_outbound_call(asm);
        asm.op(0x00);
    }

    fn build_amm_pool(selector: &str, has_k_check: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        let swap = sel4(selector);
        emit_dispatcher(&mut asm, &[("swap", swap)]);
        emit_revert(&mut asm);
        emit_pool_swap_body(&mut asm, "swap", selector, has_k_check);
        asm.finish()
    }

    fn build_v3_pool(with_balance_check: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        let swap = sel4("swap(address,bool,int256,uint160,bytes)");
        emit_dispatcher(&mut asm, &[("swap", swap)]);
        emit_revert(&mut asm);
        asm.label("swap");
        // Callback CALL (uniswapV3SwapCallback) placeholder.
        emit_outbound_call(&mut asm);
        if with_balance_check {
            // required = balanceBefore + amountIn (mock balanceOf/token balance via calls).
            emit_call_raw(&mut asm);
            asm.push1(0x24);
            asm.op(0x35); // amountIn
            asm.op(0x01); // ADD
            emit_call_raw(&mut asm);
            asm.op(0x10); // LT(balanceAfter, balanceBefore + amountIn)
            asm.jumpi("revert");
        }
        asm.push1(0x02);
        asm.push1(0x00);
        asm.op(0x55);
        asm.push1(0x03);
        asm.push1(0x01);
        asm.op(0x55);
        asm.op(0x00);
        asm.finish()
    }

    fn build_exact_out_router(with_slippage: bool, inverted_slippage: bool) -> Vec<u8> {
        let mut asm = Asm::new();
        let sel = sel4("swapTokensForExactTokens(uint256,uint256,address[],address,uint256)");
        emit_dispatcher(&mut asm, &[("swap_exact_out", sel)]);
        emit_revert(&mut asm);
        asm.label("swap_exact_out");
        emit_deadline_guard(&mut asm, 0x64);
        if with_slippage {
            emit_slippage_guard_exact_out(&mut asm, inverted_slippage);
        }
        emit_outbound_call(&mut asm);
        asm.op(0x00);
        asm.finish()
    }

    fn build_plain_erc20() -> Vec<u8> {
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[
                ("total_supply", sel4("totalSupply()")),
                ("balance_of", sel4("balanceOf(address)")),
                ("transfer", sel4("transfer(address,uint256)")),
                ("approve", sel4("approve(address,uint256)")),
            ],
        );
        emit_revert(&mut asm);

        asm.label("total_supply");
        asm.push1(0x00);
        asm.op(0x54);
        asm.op(0x00);

        asm.label("balance_of");
        asm.op(0x33);
        asm.op(0x5f);
        asm.op(0x52);
        asm.push1(0x02);
        asm.push1(0x20);
        asm.op(0x52);
        asm.push1(0x40);
        asm.op(0x5f);
        asm.op(0x20);
        asm.op(0x54);
        asm.op(0x00);

        asm.label("transfer");
        asm.push1(0x02);
        asm.op(0x54); // balance
        asm.push1(0x10);
        asm.op(0x10); // LT balance < amount
        asm.jumpi("revert");
        asm.push1(0x01);
        asm.push1(0x02);
        asm.op(0x55);
        asm.op(0x00);

        asm.label("approve");
        asm.push1(0x01);
        asm.push1(0x03);
        asm.op(0x55);
        asm.op(0x00);

        asm.finish()
    }

    fn build_plain_erc721() -> Vec<u8> {
        let mut asm = Asm::new();
        emit_dispatcher(
            &mut asm,
            &[
                ("owner_of", sel4("ownerOf(uint256)")),
                (
                    "transfer_from",
                    sel4("transferFrom(address,address,uint256)"),
                ),
                ("set_approval", sel4("setApprovalForAll(address,bool)")),
            ],
        );
        emit_revert(&mut asm);

        asm.label("owner_of");
        asm.push1(0x00);
        asm.op(0x54);
        asm.op(0x00);

        asm.label("transfer_from");
        asm.op(0x33);
        asm.push1(0x00);
        asm.op(0x55);
        asm.op(0x00);

        asm.label("set_approval");
        asm.push1(0x01);
        asm.push1(0x02);
        asm.op(0x55);
        asm.op(0x00);

        asm.finish()
    }

    fn append_vulnerable_data_section(mut base: Vec<u8>) -> Vec<u8> {
        // Unreachable data after STOP: selector-like pushes, a CALL, and an SSTORE.
        let mut data = Vec::new();
        data.push(0x5b); // JUMPDEST
        data.push(0x63); // PUSH4 <borrow selector>
        data.extend_from_slice(&sel4("borrow(uint256)"));
        data.extend_from_slice(&[0x14, 0x15, 0x61, 0x00, 0x00, 0x57]);
        data.extend_from_slice(&[0x5f; 5]);
        data.extend_from_slice(&[0x60, 0xaa, 0x5a, 0xf1, 0x50]);
        data.extend_from_slice(&[0x60, 0x05, 0x60, 0x06, 0x55, 0x00]);
        base.extend_from_slice(&data);
        base
    }

    fn adversarial_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        while out.len() < len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((state >> 33) as u8);
        }
        out.truncate(len);
        out
    }

    fn finding_ids(report: &DefiSecurityReport) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    #[test]
    fn exact_selectors_match_keccak256() {
        assert_eq!(selector_hex("borrow(uint256)"), "0xc5ebeaec");
        assert_eq!(selector_hex("repay(uint256)"), "0x371fd8e6");
        assert_eq!(selector_hex("repayBorrow(uint256)"), "0x0e752702");
        assert_eq!(selector_hex("accrueInterest()"), "0xa6afed95");
        assert_eq!(
            selector_hex("setCollateralFactor(address,uint256)"),
            "0xc04f31ff"
        );
        assert_eq!(
            selector_hex("_setCollateralFactor(address,uint256)"),
            "0xe4028eee"
        );
        assert_eq!(
            selector_hex("liquidateBorrow(address,uint256,address)"),
            "0xf5e3c462"
        );
        assert_eq!(
            selector_hex("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"),
            "0x38ed1739"
        );
        assert_eq!(
            selector_hex("swapExactETHForTokens(uint256,address[],address,uint256)"),
            "0x7ff36ab5"
        );
        assert_eq!(
            selector_hex("swapTokensForExactTokens(uint256,uint256,address[],address,uint256)"),
            "0x8803dbee"
        );
        assert_eq!(
            selector_hex("swap(uint256,uint256,address,bytes)"),
            "0x022c0d9f"
        );
        assert_eq!(
            selector_hex("swap(address,bool,int256,uint160,bytes)"),
            "0x128acb08"
        );

        let table = build_role_table();
        assert_eq!(
            table.get("0xc5ebeaec").map(|(_, role)| *role),
            Some(FunctionRole::Borrow)
        );
        assert_eq!(
            table.get("0x371fd8e6").map(|(_, role)| *role),
            Some(FunctionRole::Repay)
        );
        assert_eq!(
            table.get("0x0e752702").map(|(_, role)| *role),
            Some(FunctionRole::Repay)
        );
        assert_eq!(
            table.get("0xa6afed95").map(|(_, role)| *role),
            Some(FunctionRole::AccrueInterest)
        );
        assert_eq!(
            table.get("0xc04f31ff").map(|(_, role)| *role),
            Some(FunctionRole::SetCollateralFactor)
        );
        assert_eq!(
            table.get("0xe4028eee").map(|(_, role)| *role),
            Some(FunctionRole::SetCollateralFactor)
        );
        assert_eq!(
            table.get("0x8803dbee").map(|(_, role)| *role),
            Some(FunctionRole::RouterSwap)
        );
        assert_eq!(
            table.get("0x38ed1739").map(|(_, role)| *role),
            Some(FunctionRole::RouterSwap)
        );
        assert_eq!(
            table.get("0x022c0d9f").map(|(_, role)| *role),
            Some(FunctionRole::PoolSwap)
        );
        assert_eq!(
            table.get("0x128acb08").map(|(_, role)| *role),
            Some(FunctionRole::PoolSwap)
        );

        // Lending selectors are exact keccak256 4-byte values and distinct across roles.
        let lending = [
            "borrow(uint256)",
            "borrow(address,uint256)",
            "repay(uint256)",
            "repayBorrow(uint256)",
            "liquidate(address,address,uint256,bool)",
            "liquidateBorrow(address,uint256,address)",
            "accrueInterest()",
            "setCollateralFactor(address,uint256)",
            "_setCollateralFactor(address,uint256)",
        ];
        let mut seen = BTreeSet::new();
        for sig in lending {
            let sel = selector_hex(sig);
            assert_eq!(sel.len(), 10);
            assert!(sel.starts_with("0x"));
            assert_eq!(&sel[..2], "0x");
            assert!(sel[2..].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(sel), "selector collision for {sig}");
        }
    }

    #[test]
    fn sound_lending_market_is_safe() {
        let code = build_lending_market(true);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert_eq!(report.max_severity, None);
        assert_eq!(report.functions.len(), 5);

        let borrow = report
            .functions
            .iter()
            .find(|f| f.role == FunctionRole::Borrow)
            .expect("borrow detected");
        assert_eq!(borrow.selector, selector_hex("borrow(uint256)"));
        assert!(borrow.has_outbound_call);
        assert!(borrow.has_solvency_check);
        // CEI: debt SSTORE precedes outbound token CALL.
        assert!(borrow.first_sstore_pc.unwrap() < borrow.first_call_pc.unwrap());

        let set_cf = report
            .functions
            .iter()
            .find(|f| f.role == FunctionRole::SetCollateralFactor)
            .expect("setCollateralFactor detected");
        assert_eq!(
            set_cf.selector,
            selector_hex("setCollateralFactor(address,uint256)")
        );
        assert!(set_cf.has_caller_guard);
    }

    #[test]
    fn vulnerable_lending_market_flags_missing_solvency_and_unprotected_setter() {
        let code = build_lending_market(false);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert!(!report.safe);
        assert_eq!(report.max_severity, Some(Severity::Critical));
        let ids: BTreeSet<&str> = finding_ids(&report).into_iter().collect();
        assert_eq!(
            ids,
            BTreeSet::from(["MissingBorrowSolvencyCheck", "UnprotectedRiskParamSetter"])
        );

        let borrow_finding = report
            .findings
            .iter()
            .find(|f| f.id == "MissingBorrowSolvencyCheck")
            .expect("missing solvency finding");
        assert_eq!(borrow_finding.severity, Severity::Critical);
        assert_eq!(borrow_finding.selector, selector_hex("borrow(uint256)"));
        assert!(!borrow_finding.evidence_pcs.is_empty());
        assert!(borrow_finding.evidence_pcs.windows(2).all(|w| w[0] < w[1]));
        assert!(borrow_finding.pc < code.len());

        let setter_finding = report
            .findings
            .iter()
            .find(|f| f.id == "UnprotectedRiskParamSetter")
            .expect("unprotected setter finding");
        assert_eq!(setter_finding.severity, Severity::Critical);
        assert_eq!(
            setter_finding.selector,
            selector_hex("setCollateralFactor(address,uint256)")
        );
        assert!(setter_finding.pc < code.len());
        assert!(!setter_finding.evidence_pcs.is_empty());
    }

    #[test]
    fn borrow_solvency_check_after_transfer_is_flagged() {
        let mut asm = Asm::new();
        let borrow = sel4("borrow(uint256)");
        emit_dispatcher(&mut asm, &[("borrow", borrow)]);
        emit_revert(&mut asm);
        asm.label("borrow");
        emit_outbound_call(&mut asm);
        // Solvency check placed after the token transfer does not protect it.
        asm.push1(0x02);
        asm.op(0x54);
        asm.push1(0x03);
        asm.op(0x54);
        asm.op(0x02); // MUL
        asm.op(0x11); // GT
        asm.jumpi("revert");
        asm.op(0x00);

        let code = asm.finish();
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "MissingBorrowSolvencyCheck");
        assert_eq!(report.findings[0].severity, Severity::Critical);
        assert!(!report.functions[0].has_solvency_check);
    }

    #[test]
    fn borrow_with_solvency_check_but_no_transfer_is_not_flagged() {
        let mut asm = Asm::new();
        let borrow = sel4("borrow(uint256)");
        emit_dispatcher(&mut asm, &[("borrow", borrow)]);
        emit_revert(&mut asm);
        asm.label("borrow");
        asm.push1(0x02);
        asm.op(0x54);
        asm.push1(0x03);
        asm.op(0x54);
        asm.op(0x02); // MUL
        asm.op(0x11); // GT
        asm.jumpi("revert");
        asm.push1(0x01);
        asm.push1(0x02);
        asm.op(0x55);
        asm.op(0x00);

        let code = asm.finish();
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert!(report.findings.is_empty());
        assert!(report.safe);
        let audit = &report.functions[0];
        assert!(!audit.has_outbound_call);
        assert!(audit.has_solvency_check);
    }

    #[test]
    fn sound_amm_router_with_deadline_and_slippage_is_safe() {
        let code = build_amm_router(true, true);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert_eq!(report.functions.len(), 2);
        assert!(
            report
                .functions
                .iter()
                .all(|f| f.has_deadline_guard && f.has_slippage_guard)
        );
        let selectors: BTreeSet<&str> = report
            .functions
            .iter()
            .map(|f| f.selector.as_str())
            .collect();
        assert!(selectors.contains("0x38ed1739"));
        assert!(selectors.contains("0x7ff36ab5"));
    }

    #[test]
    fn vulnerable_router_missing_slippage_flags_high() {
        let code = build_amm_router(true, false);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert_eq!(report.max_severity, Some(Severity::High));
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.id == "MissingSlippageProtection" && f.severity == Severity::High)
        );
        assert!(
            report
                .functions
                .iter()
                .all(|f| f.has_deadline_guard && !f.has_slippage_guard)
        );
    }

    #[test]
    fn vulnerable_router_missing_deadline_flags_medium() {
        let code = build_amm_router(false, true);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert_eq!(report.max_severity, Some(Severity::Medium));
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.id == "MissingSwapDeadline" && f.severity == Severity::Medium)
        );
        assert!(
            report
                .functions
                .iter()
                .all(|f| !f.has_deadline_guard && f.has_slippage_guard)
        );
    }

    #[test]
    fn router_missing_both_guards_sorts_high_before_medium() {
        let code = build_amm_router(false, false);
        let report = analyze_defi_security(&code);
        assert_eq!(report.findings.len(), 4);
        assert_eq!(report.max_severity, Some(Severity::High));
        let ranks: Vec<u8> = report.findings.iter().map(|f| f.severity.rank()).collect();
        assert!(ranks.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(report.findings[0].severity, Severity::High);
        assert_eq!(report.findings[3].severity, Severity::Medium);
    }

    #[test]
    fn sound_amm_pool_with_k_invariant_is_safe() {
        let code = build_amm_pool("swap(uint256,uint256,address,bytes)", true);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::AmmPool);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        let swap = report
            .functions
            .iter()
            .find(|f| f.role == FunctionRole::PoolSwap)
            .expect("pool swap detected");
        assert_eq!(swap.selector, "0x022c0d9f");
        assert!(swap.has_outbound_call);
        assert!(swap.has_k_invariant_check);
        assert!(swap.sstore_count >= 2);
    }

    #[test]
    fn vulnerable_amm_pool_missing_k_invariant_flags_critical() {
        let code = build_amm_pool("swap(uint256,uint256,address,bytes)", false);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::AmmPool);
        assert!(!report.safe);
        assert_eq!(report.max_severity, Some(Severity::Critical));
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.id, "MissingAmmKInvariant");
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.selector, "0x022c0d9f");
        assert!(finding.evidence_pcs.len() >= 2);
    }

    #[test]
    fn v3_pool_callback_balance_check_is_not_flagged_for_v2_k() {
        let sound = build_v3_pool(true);
        let sound_report = analyze_defi_security(&sound);
        assert_eq!(sound_report.classification, ContractClass::AmmPool);
        assert!(sound_report.safe);
        assert!(sound_report.findings.is_empty());
        let swap = &sound_report.functions[0];
        assert_eq!(swap.selector, "0x128acb08");
        assert!(swap.has_outbound_call);
        // V3 uses callback balance accounting, not the V2 product invariant.
        assert!(!swap.has_k_invariant_check);
        assert!(
            !sound_report
                .findings
                .iter()
                .any(|f| f.id == "MissingAmmKInvariant")
        );

        // A legacy V3 fixture carrying an explicit MUL invariant also stays safe.
        let legacy_k = build_amm_pool("swap(address,bool,int256,uint160,bytes)", true);
        let legacy_report = analyze_defi_security(&legacy_k);
        assert_eq!(legacy_report.classification, ContractClass::AmmPool);
        assert!(legacy_report.safe);
        assert_eq!(legacy_report.functions[0].selector, "0x128acb08");

        // Missing callback balance check is reported with the V3-specific finding, never V2-k.
        let vulnerable = build_v3_pool(false);
        let vuln_report = analyze_defi_security(&vulnerable);
        assert_eq!(vuln_report.classification, ContractClass::AmmPool);
        assert_eq!(vuln_report.max_severity, Some(Severity::Critical));
        assert_eq!(vuln_report.findings.len(), 1);
        assert_eq!(vuln_report.findings[0].id, "MissingV3CallbackBalanceCheck");
        assert_eq!(vuln_report.findings[0].selector, "0x128acb08");
        assert!(
            !vuln_report
                .findings
                .iter()
                .any(|f| f.id == "MissingAmmKInvariant")
        );
    }

    #[test]
    fn inverted_deadline_guard_is_not_certified_safe() {
        let mut asm = Asm::new();
        let sel = sel4("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
        emit_dispatcher(&mut asm, &[("swap_tokens", sel)]);
        emit_revert(&mut asm);
        asm.label("swap_tokens");
        emit_inverted_deadline_guard(&mut asm, 0x44);
        emit_slippage_guard_exact_in(&mut asm, false);
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        let report = analyze_defi_security(&asm.finish());
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert!(!report.safe);
        assert_eq!(report.max_severity, Some(Severity::Medium));
        assert_eq!(report.functions.len(), 1);
        assert!(!report.functions[0].has_deadline_guard);
        assert!(report.functions[0].has_slippage_guard);
        assert_eq!(finding_ids(&report), vec!["MissingSwapDeadline"]);
    }

    #[test]
    fn inverted_slippage_guard_is_not_certified_safe() {
        let mut asm = Asm::new();
        let sel = sel4("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
        emit_dispatcher(&mut asm, &[("swap_tokens", sel)]);
        emit_revert(&mut asm);
        asm.label("swap_tokens");
        emit_deadline_guard(&mut asm, 0x84);
        emit_slippage_guard_exact_in(&mut asm, true);
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        let report = analyze_defi_security(&asm.finish());
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert!(!report.safe);
        assert_eq!(report.max_severity, Some(Severity::High));
        assert_eq!(report.functions.len(), 1);
        assert!(report.functions[0].has_deadline_guard);
        assert!(!report.functions[0].has_slippage_guard);
        assert_eq!(finding_ids(&report), vec!["MissingSlippageProtection"]);
    }

    #[test]
    fn event_only_timestamp_is_not_a_deadline_guard() {
        let mut asm = Asm::new();
        let sel = sel4("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
        emit_dispatcher(&mut asm, &[("swap_tokens", sel)]);
        emit_revert(&mut asm);
        asm.label("swap_tokens");
        // TIMESTAMP only emitted in a LOG1 event, with no JUMPI -> REVERT guard.
        asm.op(0x42); // TIMESTAMP
        asm.push1(0x00);
        asm.op(0x52); // MSTORE
        asm.push1(0x20);
        asm.push1(0x00);
        asm.push1(0x01);
        asm.op(0xa1); // LOG1 consumes timestamp tag
        emit_slippage_guard_exact_in(&mut asm, false);
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        let report = analyze_defi_security(&asm.finish());
        assert_eq!(report.classification, ContractClass::AmmRouter);
        assert!(!report.safe);
        assert!(!report.functions[0].has_deadline_guard);
        assert!(report.functions[0].has_slippage_guard);
        assert_eq!(finding_ids(&report), vec!["MissingSwapDeadline"]);
    }

    #[test]
    fn inverted_caller_guard_on_set_collateral_factor_is_flagged() {
        let mut asm = Asm::new();
        let sel = sel4("setCollateralFactor(address,uint256)");
        emit_dispatcher(&mut asm, &[("set_cf", sel)]);
        emit_revert(&mut asm);
        asm.label("set_cf");
        asm.op(0x33); // CALLER
        asm.push1(0x00);
        asm.op(0x54); // SLOAD owner
        asm.op(0x14); // EQ(CALLER, owner)
        // Inverted polarity: missing ISZERO means owner reverts and non-owner passes.
        asm.jumpi("revert");
        asm.push1(0x05);
        asm.push1(0x06);
        asm.op(0x55);
        asm.op(0x00);

        let report = analyze_defi_security(&asm.finish());
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert!(!report.safe);
        assert_eq!(report.max_severity, Some(Severity::Critical));
        assert!(!report.functions[0].has_caller_guard);
        assert_eq!(finding_ids(&report), vec!["UnprotectedRiskParamSetter"]);
    }

    #[test]
    fn repay_and_repay_borrow_do_not_require_solvency_check() {
        let mut asm = Asm::new();
        let repay = sel4("repay(uint256)");
        let repay_borrow = sel4("repayBorrow(uint256)");
        emit_dispatcher(
            &mut asm,
            &[("repay", repay), ("repay_borrow", repay_borrow)],
        );
        emit_revert(&mut asm);

        asm.label("repay");
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        asm.label("repay_borrow");
        asm.push1(0x01);
        asm.push1(0x02);
        asm.op(0x55);
        emit_outbound_call(&mut asm);
        asm.op(0x00);

        let report = analyze_defi_security(&asm.finish());
        assert_eq!(report.classification, ContractClass::LendingMarket);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert_eq!(report.functions.len(), 2);
        let selectors: BTreeSet<&str> = report
            .functions
            .iter()
            .map(|f| f.selector.as_str())
            .collect();
        assert_eq!(selectors, BTreeSet::from(["0x371fd8e6", "0x0e752702"]));
        assert!(
            report
                .functions
                .iter()
                .all(|f| f.role == FunctionRole::Repay)
        );
        assert!(report.functions.iter().all(|f| f.has_outbound_call));
        assert!(report.functions.iter().all(|f| !f.has_solvency_check));
    }

    #[test]
    fn swap_tokens_for_exact_tokens_audits_max_input_slippage() {
        let sound = build_exact_out_router(true, false);
        let sound_report = analyze_defi_security(&sound);
        assert_eq!(sound_report.classification, ContractClass::AmmRouter);
        assert!(sound_report.safe);
        assert!(sound_report.findings.is_empty());
        assert_eq!(sound_report.functions.len(), 1);
        assert_eq!(sound_report.functions[0].selector, "0x8803dbee");
        assert!(sound_report.functions[0].has_deadline_guard);
        assert!(sound_report.functions[0].has_slippage_guard);

        let missing = build_exact_out_router(false, false);
        let missing_report = analyze_defi_security(&missing);
        assert_eq!(missing_report.max_severity, Some(Severity::High));
        assert_eq!(
            finding_ids(&missing_report),
            vec!["MissingSlippageProtection"]
        );
        assert!(!missing_report.functions[0].has_slippage_guard);

        let inverted = build_exact_out_router(true, true);
        let inverted_report = analyze_defi_security(&inverted);
        assert_eq!(inverted_report.max_severity, Some(Severity::High));
        assert_eq!(
            finding_ids(&inverted_report),
            vec!["MissingSlippageProtection"]
        );
        assert!(!inverted_report.functions[0].has_slippage_guard);
    }

    #[test]
    fn plain_erc721_negative_control_is_other_with_zero_findings() {
        let code = build_plain_erc721();
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::Other);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert!(report.functions.is_empty());
    }

    #[test]
    fn plain_erc20_negative_control_is_other_with_zero_findings() {
        let code = build_plain_erc20();
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::Other);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert!(report.functions.is_empty());
        assert_eq!(report.max_severity, None);
    }

    #[test]
    fn data_section_bytes_do_not_false_positive() {
        let base = build_plain_erc20();
        let code = append_vulnerable_data_section(base);
        let report = analyze_defi_security(&code);
        assert_eq!(report.classification, ContractClass::Other);
        assert!(report.safe);
        assert!(report.findings.is_empty());
        assert!(report.functions.is_empty());
    }

    #[test]
    fn appended_data_section_does_not_change_sound_report() {
        let base = build_amm_pool("swap(uint256,uint256,address,bytes)", true);
        let with_data = append_vulnerable_data_section(base.clone());
        let report_a = analyze_defi_security(&base);
        let report_b = analyze_defi_security(&with_data);
        assert_eq!(report_a.classification, report_b.classification);
        assert_eq!(report_a.functions, report_b.functions);
        assert_eq!(report_a.findings, report_b.findings);
        assert!(report_b.safe);
        assert!(report_b.raw_len > report_a.raw_len);
    }

    #[test]
    fn empty_and_truncated_bytecode_are_other_and_safe() {
        for code in [
            Vec::new(),
            vec![0x60],
            vec![0x7f, 0x01, 0x02],
            vec![0x63, 0x38, 0xed, 0x17],
        ] {
            let report = analyze_defi_security(&code);
            assert_eq!(report.classification, ContractClass::Other);
            assert!(report.safe);
            assert!(report.findings.is_empty());
            assert_eq!(report.raw_len, code.len());
            assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        }
    }

    #[test]
    fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
        let code = adversarial_bytes(24 * 1024);
        assert_eq!(code.len(), 24 * 1024);
        let start = Instant::now();
        let report = analyze_defi_security(&code);
        let elapsed = start.elapsed();
        assert_eq!(report.raw_len, 24 * 1024);
        assert!(report.codehash.starts_with("0x"));
        assert_eq!(report.codehash.len(), 66);
        assert!(report.findings.len() <= 64);
        assert!(
            elapsed.as_secs() < 5,
            "24 KiB adversarial analysis took too long: {elapsed:?}"
        );
    }

    #[test]
    fn deterministic_json_report_is_byte_identical_across_runs() {
        for code in [
            build_lending_market(false),
            build_amm_router(false, false),
            build_amm_pool("swap(uint256,uint256,address,bytes)", false),
            append_vulnerable_data_section(build_plain_erc20()),
        ] {
            let report_a = analyze_defi_security(&code);
            let report_b = analyze_defi_security(&code);
            assert_eq!(report_a, report_b);
            let json_a = report_to_json(&report_a);
            let json_b = report_to_json(&report_b);
            assert_eq!(json_a, json_b);
            let round_trip: DefiSecurityReport =
                serde_json::from_str(&json_a).expect("valid report JSON");
            assert_eq!(round_trip, report_a);
        }
    }
}
