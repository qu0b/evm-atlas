//! Stage-3 research prototype: weird / non-standard ERC-20 risk detector.
//!
//! This module is intentionally standalone and only uses the public `evm-re` APIs
//! (`disasm`, `cfg`, `metadata`, `selector`) so it stays conflict-free with ongoing
//! engine work. It detects non-standard ERC-20 behaviors directly from runtime
//! bytecode and emits a deterministic JSON-serializable risk report.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// Canonical ERC-20 / extension selectors.
const SEL_TOTAL_SUPPLY: u32 = 0x1816_0ddd;
const SEL_BALANCE_OF: u32 = 0x70a0_8231;
const SEL_TRANSFER: u32 = 0xa905_9cbb;
const SEL_TRANSFER_FROM: u32 = 0x23b8_72dd;
const SEL_APPROVE: u32 = 0x095e_a7b3;
const SEL_ALLOWANCE: u32 = 0xdd62_ed3e;
const SEL_PAUSE: u32 = 0x8456_cb59;
const SEL_UNPAUSE: u32 = 0x3f4b_a83a;
const SEL_MINT: u32 = 0x40c1_0f19;
const SEL_PERMIT: u32 = 0xd505_accf;

// Canonical NFT markers (ERC-721 / ERC-1155) used to avoid misclassifying
// non-fungible tokens as weird ERC-20s.
const SEL_OWNER_OF: u32 = 0x6352_211e;
const SEL_TOKEN_URI: u32 = 0xc87b_56dd;
const SEL_GET_APPROVED: u32 = 0x0818_12fc;
const SEL_SET_APPROVAL_FOR_ALL: u32 = 0xa22c_b465;
const SEL_IS_APPROVED_FOR_ALL: u32 = 0xe985_e9c5;
const SEL_SAFE_TRANSFER_FROM: u32 = 0x4284_2e0e;
const SEL_SAFE_TRANSFER_FROM_DATA: u32 = 0xb88d_4fde;
const SEL_BALANCE_OF_BATCH: u32 = 0x4e12_73f4;
const SEL_SAFE_BATCH_TRANSFER_FROM: u32 = 0x2eb2_c2d6;

/// Non-standard / integration-relevant ERC-20 behavior traits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TokenTrait {
    /// `transfer`/`transferFrom`/`approve` exits with `STOP` or `RETURN(0, 0)` instead of 32-byte bool.
    VoidReturnTransfer,
    /// Arithmetic fee deduction (`MUL`/`DIV`) plus a secondary recipient credit inside transfer logic.
    FeeOnTransfer,
    /// Boolean mapping revert guard on a transfer argument (blacklist / freeze / honeypot style).
    BlacklistGuard,
    /// Scalar pause guard in transfer plus `pause()`/`unpause()` entrypoints.
    Pausable,
    /// `balanceOf` scales per-user shares via `MUL`/`DIV` with a global scalar `SLOAD`.
    RebasingBalanceOf,
    /// `mint(address,uint256)` or another supply/balance-increasing entrypoint (guarded or
    /// unprotected public mint).
    PrivilegedMint,
    /// Contract exposes ERC-2612 `permit` (`0xd505accf`).
    HasErc2612Permit,
}

/// Evidence attached to a single detected trait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraitEvidence {
    #[serde(rename = "trait")]
    pub kind: TokenTrait,
    /// Sorted lowercase `0x` + 8 hex selector strings involved in the finding.
    pub selectors: Vec<String>,
    /// Sorted bytecode PCs of the strongest evidence instructions.
    pub evidence_pcs: Vec<usize>,
}

/// Overall integration risk tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskTier {
    /// No non-standard traits detected.
    Standard,
    /// Non-standard surface such as void returns, pausability, rebasing, or permit.
    Caution,
    /// High-risk surface such as fee-on-transfer, blacklist/freeze guards, or privileged mint.
    HighRisk,
}

/// Deterministic JSON-serializable ERC-20 risk profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRiskReport {
    pub schema_version: u32,
    pub codehash: String,
    pub bytecode_len: usize,
    /// True if at least one canonical ERC-20 core selector was recovered and the contract
    /// does not look like an NFT (ERC-721 / ERC-1155).
    pub is_erc20: bool,
    /// Canonical ERC-20 core selectors recovered from the dispatcher (sorted).
    pub erc20_selectors: Vec<String>,
    /// Detected traits in deterministic enum order, each with sorted evidence.
    pub traits: Vec<TraitEvidence>,
    pub risk_tier: RiskTier,
}

fn parse_selector_hex(s: &str) -> Option<u32> {
    let raw = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if raw.len() != 8 {
        return None;
    }
    u32::from_str_radix(raw, 16).ok()
}

fn selector_string(sel: u32) -> String {
    format!("0x{sel:08x}")
}

fn is_core_erc20_selector(sel: u32) -> bool {
    matches!(
        sel,
        SEL_TOTAL_SUPPLY
            | SEL_BALANCE_OF
            | SEL_TRANSFER
            | SEL_TRANSFER_FROM
            | SEL_APPROVE
            | SEL_ALLOWANCE
    )
}

fn is_nft_selector(sel: u32) -> bool {
    matches!(
        sel,
        SEL_OWNER_OF
            | SEL_TOKEN_URI
            | SEL_GET_APPROVED
            | SEL_SET_APPROVAL_FOR_ALL
            | SEL_IS_APPROVED_FOR_ALL
            | SEL_SAFE_TRANSFER_FROM
            | SEL_SAFE_TRANSFER_FROM_DATA
            | SEL_BALANCE_OF_BATCH
            | SEL_SAFE_BATCH_TRANSFER_FROM
    )
}

fn is_high_risk_trait(kind: TokenTrait) -> bool {
    matches!(
        kind,
        TokenTrait::FeeOnTransfer | TokenTrait::BlacklistGuard | TokenTrait::PrivilegedMint
    )
}

/// Analyze raw runtime bytecode and produce a deterministic ERC-20 risk report.
pub fn analyze_token_risk(raw_bytecode: &[u8]) -> TokenRiskReport {
    let codehash = evm_re::keccak256_hex(raw_bytecode);
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    analyze_with_parts(raw_bytecode.len(), codehash, &insns, &cfg, &dispatch)
}

fn analyze_with_parts(
    bytecode_len: usize,
    codehash: String,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatch: &DispatchAnalysis,
) -> TokenRiskReport {
    let mut selector_entries: BTreeMap<u32, usize> = BTreeMap::new();
    for f in &dispatch.functions {
        if let Some(sel) = parse_selector_hex(&f.selector) {
            selector_entries.entry(sel).or_insert(f.entry_pc);
        }
    }

    let is_nft = selector_entries.keys().any(|s| is_nft_selector(*s));
    let erc20_selector_strings: Vec<String> = if is_nft {
        Vec::new()
    } else {
        selector_entries
            .keys()
            .copied()
            .filter(|s| is_core_erc20_selector(*s))
            .map(selector_string)
            .collect()
    };
    let is_erc20 = !erc20_selector_strings.is_empty();

    let mut evidence: BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)> = BTreeMap::new();

    if !is_nft {
        detect_void_return(insns, cfg, &selector_entries, &mut evidence);
        detect_fee_on_transfer(insns, cfg, &selector_entries, &mut evidence);
        detect_blacklist_guard(insns, cfg, &selector_entries, &mut evidence);
        detect_pausable(insns, cfg, &selector_entries, &mut evidence);
        detect_rebasing_balance_of(insns, cfg, &selector_entries, &mut evidence);
        detect_privileged_mint(insns, cfg, &selector_entries, &mut evidence);
        detect_permit(&selector_entries, &mut evidence);
    }

    let traits: Vec<TraitEvidence> = evidence
        .into_iter()
        .map(|(kind, (selectors, pcs))| TraitEvidence {
            kind,
            selectors: selectors.into_iter().collect(),
            evidence_pcs: pcs.into_iter().collect(),
        })
        .collect();

    let risk_tier = if traits.is_empty() {
        RiskTier::Standard
    } else if traits.iter().any(|t| is_high_risk_trait(t.kind)) {
        RiskTier::HighRisk
    } else {
        RiskTier::Caution
    };

    TokenRiskReport {
        schema_version: 1,
        codehash,
        bytecode_len,
        is_erc20,
        erc20_selectors: erc20_selector_strings,
        traits,
        risk_tier,
    }
}

fn add_evidence(
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
    kind: TokenTrait,
    selectors: impl IntoIterator<Item = u32>,
    pcs: impl IntoIterator<Item = usize>,
) {
    let entry = evidence.entry(kind).or_default();
    for sel in selectors {
        entry.0.insert(selector_string(sel));
    }
    for pc in pcs {
        entry.1.insert(pc);
    }
}

fn region_blocks(cfg: &ControlFlowGraph, entry_pc: usize) -> Vec<&BasicBlock> {
    cfg.reachable_from(entry_pc, 1024)
        .into_iter()
        .filter_map(|pc| cfg.blocks.get(&pc))
        .collect()
}

fn block_slice<'a>(insns: &'a [Instruction], blk: &BasicBlock) -> &'a [Instruction] {
    &insns[blk.insn_start..blk.insn_end]
}

fn block_has_op(insns: &[Instruction], region: &[&BasicBlock], byte: u8) -> bool {
    region.iter().any(|blk| {
        block_slice(insns, blk)
            .iter()
            .any(|i| i.opcode.byte == byte)
    })
}

/// True if a branch target reaches a block ending in REVERT/INVALID (allowing one direct
/// jump hop, e.g. a shared revert thunk).
fn target_leads_to_revert(target_pc: usize, cfg: &ControlFlowGraph) -> bool {
    let is_revert_block = |pc: usize| cfg.blocks.get(&pc).is_some_and(|b| b.ends_with_revert);
    if is_revert_block(target_pc) {
        return true;
    }
    cfg.blocks.get(&target_pc).is_some_and(|target| {
        target.edges.len() == 1
            && target.edges[0].kind == EdgeKind::Jump
            && is_revert_block(target.edges[0].target_pc)
    })
}

/// For a JUMPI block, returns `Some(true)` when the taken (condition != 0) branch is the
/// revert path and `Some(false)` when the fallthrough (condition == 0) branch is the revert
/// path. Returns `None` when neither or both branches revert.
fn jumpi_revert_direction(blk: &BasicBlock, cfg: &ControlFlowGraph) -> Option<bool> {
    let mut true_revert = false;
    let mut false_revert = false;
    for edge in &blk.edges {
        if !target_leads_to_revert(edge.target_pc, cfg) {
            continue;
        }
        match edge.kind {
            EdgeKind::ConditionalJumpTrue => true_revert = true,
            EdgeKind::ConditionalJumpFalse => false_revert = true,
            _ => {}
        }
    }
    match (true_revert, false_revert) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

fn has_numeric_comparison(slice: &[Instruction]) -> bool {
    slice.iter().any(|i| {
        matches!(
            i.opcode.byte,
            0x03 // SUB
            | 0x05 // SDIV
            | 0x07 // SMOD
            | 0x10 // LT
            | 0x11 // GT
            | 0x12 // SLT
            | 0x13 // SGT
            | 0x1a // BYTE
        )
    })
}

fn guard_condition_negated(slice: &[Instruction], load_idx: usize, jumpi_idx: usize) -> bool {
    let mut negated = false;
    let mut prev_was_zero = false;
    for insn in &slice[load_idx + 1..jumpi_idx] {
        let is_zero_push =
            insn.opcode.byte == 0x5f || (insn.opcode.is_push() && insn.imm_as_u64() == Some(0));
        match insn.opcode.byte {
            0x15 => {
                negated = !negated;
                prev_was_zero = false;
            }
            0x14 => {
                if prev_was_zero {
                    negated = !negated;
                }
                prev_was_zero = false;
            }
            _ => prev_was_zero = is_zero_push,
        }
    }
    negated
}

/// Returns true when a JUMPI guard reverts on a non-zero mapping value (blacklist/freeze),
/// rather than reverting on zero (whitelist).
fn guard_reverts_on_nonzero(
    blk: &BasicBlock,
    cfg: &ControlFlowGraph,
    slice: &[Instruction],
    load_idx: usize,
) -> bool {
    let Some(last) = slice.last() else {
        return false;
    };
    if last.opcode.byte != 0x57 {
        return false;
    }
    let jumpi_idx = slice.len() - 1;
    let Some(revert_on_true) = jumpi_revert_direction(blk, cfg) else {
        return false;
    };
    let negated = guard_condition_negated(slice, load_idx, jumpi_idx);
    (revert_on_true && !negated) || (!revert_on_true && negated)
}

fn block_has_mapping_keccak_before(slice: &[Instruction], idx: usize, window: usize) -> bool {
    let start = idx.saturating_sub(window);
    slice[start..idx].iter().any(|i| i.opcode.byte == 0x20)
}

const FLAG_KECCAK_KEY: u8 = 1 << 0;
const FLAG_MAPPING_VAL: u8 = 1 << 1;
const FLAG_SCALAR_VAL: u8 = 1 << 2;

#[derive(Clone, Copy, Default)]
struct Prov {
    flags: u8,
    imm: Option<u64>,
}

#[derive(Default)]
struct BlockFlow {
    mapping_sload_pcs: Vec<usize>,
    scalar_sloads: Vec<(usize, Option<u64>)>,
    mapping_sstore_pcs: Vec<usize>,
    scalar_sstores: Vec<(usize, Option<u64>)>,
    muldiv_pcs: Vec<usize>,
    rebasing_arith_pcs: Vec<usize>,
}

/// Lightweight stack provenance simulation for one basic block. It distinguishes mapping
/// loads/stores (key derived from KECCAK256, independent of Solidity/Vyper memory layout
/// order) from scalar slot loads/stores, and detects MUL/DIV that combine a mapping-derived
/// value with a scalar-SLOAD-derived value.
fn analyze_block_flow(slice: &[Instruction]) -> BlockFlow {
    let mut flow = BlockFlow::default();
    let mut stack: Vec<Prov> = Vec::new();
    let pop = |stack: &mut Vec<Prov>| stack.pop().unwrap_or_default();
    for (idx, insn) in slice.iter().enumerate() {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Prov {
                flags: 0,
                imm: Some(0),
            }),
            0x60..=0x7f => stack.push(Prov {
                flags: 0,
                imm: insn.imm_as_u64(),
            }),
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let v = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    Prov::default()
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
                let _ = pop(&mut stack);
            }
            0x20 => {
                let _offset = pop(&mut stack);
                let _size = pop(&mut stack);
                stack.push(Prov {
                    flags: FLAG_KECCAK_KEY,
                    imm: None,
                });
            }
            0x54 => {
                let key = pop(&mut stack);
                let is_mapping = key.flags & FLAG_KECCAK_KEY != 0
                    || (key.imm.is_none() && block_has_mapping_keccak_before(slice, idx, 12));
                if is_mapping {
                    flow.mapping_sload_pcs.push(insn.pc);
                    stack.push(Prov {
                        flags: FLAG_MAPPING_VAL,
                        imm: None,
                    });
                } else {
                    flow.scalar_sloads.push((insn.pc, key.imm));
                    stack.push(Prov {
                        flags: FLAG_SCALAR_VAL,
                        imm: None,
                    });
                }
            }
            0x55 => {
                let key = pop(&mut stack);
                let _value = pop(&mut stack);
                let is_mapping = key.flags & FLAG_KECCAK_KEY != 0
                    || (key.imm.is_none() && block_has_mapping_keccak_before(slice, idx, 48));
                if is_mapping {
                    flow.mapping_sstore_pcs.push(insn.pc);
                } else {
                    flow.scalar_sstores.push((insn.pc, key.imm));
                }
            }
            0x02 | 0x04 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                flow.muldiv_pcs.push(insn.pc);
                let combines_mapping_scalar = (a.flags & FLAG_MAPPING_VAL != 0
                    && b.flags & FLAG_SCALAR_VAL != 0)
                    || (b.flags & FLAG_MAPPING_VAL != 0 && a.flags & FLAG_SCALAR_VAL != 0);
                if combines_mapping_scalar {
                    flow.rebasing_arith_pcs.push(insn.pc);
                }
                stack.push(Prov {
                    flags: a.flags | b.flags,
                    imm: None,
                });
            }
            _ => {
                let mut combined = 0u8;
                for _ in 0..insn.opcode.inputs {
                    combined |= pop(&mut stack).flags;
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Prov {
                        flags: combined,
                        imm: None,
                    });
                }
            }
        }
    }
    flow
}

fn last_mapping_sload(slice: &[Instruction], flow: &BlockFlow) -> Option<(usize, usize)> {
    slice.iter().enumerate().rev().find_map(|(idx, insn)| {
        flow.mapping_sload_pcs
            .iter()
            .find(|pc| **pc == insn.pc)
            .map(|pc| (idx, *pc))
    })
}

fn last_scalar_sload(
    slice: &[Instruction],
    flow: &BlockFlow,
) -> Option<(usize, usize, Option<u64>)> {
    slice.iter().enumerate().rev().find_map(|(idx, insn)| {
        flow.scalar_sloads
            .iter()
            .find(|(pc, _)| *pc == insn.pc)
            .map(|(pc, slot)| (idx, *pc, *slot))
    })
}

enum ReturnExit {
    Stop,
    ReturnSize(Option<u64>),
    Other,
}

/// Stack-simulate a block's constants to recover the size argument of its terminal RETURN.
fn block_return_exit(slice: &[Instruction]) -> ReturnExit {
    let Some(last) = slice.last() else {
        return ReturnExit::Other;
    };
    match last.opcode.byte {
        0x00 => return ReturnExit::Stop,
        0xf3 => {}
        _ => return ReturnExit::Other,
    }

    let mut stack: Vec<Option<u64>> = Vec::new();
    let pop = |stack: &mut Vec<Option<u64>>| stack.pop().unwrap_or(None);
    for insn in slice {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Some(0)),
            0x60..=0x7f => stack.push(insn.imm_as_u64()),
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let v = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    None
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
                let _ = pop(&mut stack);
            }
            0xf3 => {
                let _offset = pop(&mut stack);
                let size = pop(&mut stack);
                return ReturnExit::ReturnSize(size);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(None);
                }
            }
        }
    }
    ReturnExit::Other
}

fn detect_void_return(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    for sel in [SEL_TRANSFER, SEL_TRANSFER_FROM, SEL_APPROVE] {
        let Some(&entry_pc) = selector_entries.get(&sel) else {
            continue;
        };
        let region = region_blocks(cfg, entry_pc);
        let mut has_bool_return = false;
        let mut void_pcs = Vec::new();
        for blk in &region {
            let slice = block_slice(insns, blk);
            match block_return_exit(slice) {
                ReturnExit::Stop => {
                    if let Some(last) = slice.last() {
                        void_pcs.push(last.pc);
                    }
                }
                ReturnExit::ReturnSize(Some(0x20)) => has_bool_return = true,
                ReturnExit::ReturnSize(Some(0)) => {
                    if let Some(last) = slice.last() {
                        void_pcs.push(last.pc);
                    }
                }
                _ => {}
            }
        }
        if !has_bool_return && !void_pcs.is_empty() {
            add_evidence(evidence, TokenTrait::VoidReturnTransfer, [sel], void_pcs);
        }
    }
}

fn detect_fee_on_transfer(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    for sel in [SEL_TRANSFER, SEL_TRANSFER_FROM] {
        let Some(&entry_pc) = selector_entries.get(&sel) else {
            continue;
        };
        let region = region_blocks(cfg, entry_pc);
        let mut has_muldiv = false;
        let mut mapping_writes = 0usize;
        let mut scalar_writes = 0usize;
        let mut ev_pcs = Vec::new();
        for blk in &region {
            let flow = analyze_block_flow(block_slice(insns, blk));
            if !flow.muldiv_pcs.is_empty() {
                has_muldiv = true;
                ev_pcs.extend(flow.muldiv_pcs);
            }
            mapping_writes += flow.mapping_sstore_pcs.len();
            scalar_writes += flow.scalar_sstores.len();
            ev_pcs.extend(flow.mapping_sstore_pcs);
            ev_pcs.extend(flow.scalar_sstores.into_iter().map(|(pc, _)| pc));
        }
        if !has_muldiv {
            continue;
        }
        // A plain ERC-20 transfer writes sender + recipient balances (2 mapping slots), and
        // transferFrom additionally decrements allowance (3). A fee token needs an extra
        // write beyond that baseline: a treasury/fee-recipient mapping credit or a scalar
        // burn/totalSupply update. This rejects checked arithmetic and share-scaling in
        // clean rebasing tokens without a separate fee credit.
        let baseline_mapping_writes = if sel == SEL_TRANSFER { 2 } else { 3 };
        let extra_mapping_write = mapping_writes > baseline_mapping_writes;
        let extra_scalar_write = mapping_writes >= baseline_mapping_writes && scalar_writes > 0;
        if extra_mapping_write || extra_scalar_write {
            add_evidence(evidence, TokenTrait::FeeOnTransfer, [sel], ev_pcs);
        }
    }
}

fn detect_blacklist_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    for sel in [SEL_TRANSFER, SEL_TRANSFER_FROM] {
        let Some(&entry_pc) = selector_entries.get(&sel) else {
            continue;
        };
        let region = region_blocks(cfg, entry_pc);
        let mut ev_pcs = Vec::new();
        for blk in &region {
            let slice = block_slice(insns, blk);
            let Some(last) = slice.last() else {
                continue;
            };
            if last.opcode.byte != 0x57 {
                continue;
            }
            let flow = analyze_block_flow(slice);
            let Some((load_idx, load_pc)) = last_mapping_sload(slice, &flow) else {
                continue;
            };
            if (slice.len() - 1).saturating_sub(load_idx) > 8 {
                continue;
            }
            // A blacklist guard tests the boolean mapping value directly (`SLOAD; JUMPI`,
            // with or without an ISZERO) and reverts when it is non-zero. Balance/allowance
            // checks also read a mapping, but contain a numeric comparison (`LT`/`GT`/`SUB`)
            // against the amount.
            if has_numeric_comparison(slice) {
                continue;
            }
            if !guard_reverts_on_nonzero(blk, cfg, slice, load_idx) {
                continue;
            }
            ev_pcs.push(load_pc);
            ev_pcs.push(last.pc);
        }
        if !ev_pcs.is_empty() {
            add_evidence(evidence, TokenTrait::BlacklistGuard, [sel], ev_pcs);
        }
    }
}

fn detect_pausable(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    let pause_present =
        selector_entries.contains_key(&SEL_PAUSE) || selector_entries.contains_key(&SEL_UNPAUSE);
    if !pause_present {
        return;
    }

    // Only slots actually written by pause()/unpause() can be the global pause flag.
    // This excludes unrelated guards such as an owner address slot or a reentrancy lock.
    let mut pause_slots: BTreeSet<u64> = BTreeSet::new();
    for sel in [SEL_PAUSE, SEL_UNPAUSE] {
        let Some(&entry_pc) = selector_entries.get(&sel) else {
            continue;
        };
        for blk in region_blocks(cfg, entry_pc) {
            let flow = analyze_block_flow(block_slice(insns, blk));
            for (_, slot) in flow.scalar_sstores {
                if let Some(slot) = slot {
                    pause_slots.insert(slot);
                }
            }
        }
    }
    if pause_slots.is_empty() {
        return;
    }

    let mut guarded_selectors: Vec<u32> = Vec::new();
    let mut ev_pcs = Vec::new();
    for sel in [SEL_TRANSFER, SEL_TRANSFER_FROM] {
        let Some(&entry_pc) = selector_entries.get(&sel) else {
            continue;
        };
        let region = region_blocks(cfg, entry_pc);
        // A nonreentrant lock is written inside the guarded function itself; a pause flag is
        // only read there and written by pause()/unpause().
        let mut region_written_slots: BTreeSet<u64> = BTreeSet::new();
        for blk in &region {
            let flow = analyze_block_flow(block_slice(insns, blk));
            for (_, slot) in flow.scalar_sstores {
                if let Some(slot) = slot {
                    region_written_slots.insert(slot);
                }
            }
        }
        let mut found = false;
        for blk in &region {
            let slice = block_slice(insns, blk);
            let Some(last) = slice.last() else {
                continue;
            };
            if last.opcode.byte != 0x57 {
                continue;
            }
            let flow = analyze_block_flow(slice);
            let Some((load_idx, load_pc, slot)) = last_scalar_sload(slice, &flow) else {
                continue;
            };
            let Some(slot) = slot else {
                continue;
            };
            if !pause_slots.contains(&slot) || region_written_slots.contains(&slot) {
                continue;
            }
            if (slice.len() - 1).saturating_sub(load_idx) > 8 {
                continue;
            }
            if has_numeric_comparison(slice) {
                continue;
            }
            if !guard_reverts_on_nonzero(blk, cfg, slice, load_idx) {
                continue;
            }
            found = true;
            ev_pcs.push(load_pc);
            ev_pcs.push(last.pc);
        }
        if found {
            guarded_selectors.push(sel);
        }
    }

    if !guarded_selectors.is_empty() {
        let mut all_selectors = guarded_selectors;
        if selector_entries.contains_key(&SEL_PAUSE) {
            all_selectors.push(SEL_PAUSE);
        }
        if selector_entries.contains_key(&SEL_UNPAUSE) {
            all_selectors.push(SEL_UNPAUSE);
        }
        let mut pcs: Vec<usize> = ev_pcs.clone();
        if let Some(&pc) = selector_entries.get(&SEL_PAUSE) {
            pcs.push(pc);
        }
        if let Some(&pc) = selector_entries.get(&SEL_UNPAUSE) {
            pcs.push(pc);
        }
        add_evidence(evidence, TokenTrait::Pausable, all_selectors, pcs);
    }
}

fn detect_rebasing_balance_of(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    let Some(&entry_pc) = selector_entries.get(&SEL_BALANCE_OF) else {
        return;
    };
    let region = region_blocks(cfg, entry_pc);
    let mut found = false;
    let mut ev_pcs = Vec::new();
    for blk in &region {
        let flow = analyze_block_flow(block_slice(insns, blk));
        if flow.rebasing_arith_pcs.is_empty() {
            continue;
        }
        found = true;
        ev_pcs.extend(flow.mapping_sload_pcs);
        ev_pcs.extend(flow.scalar_sloads.into_iter().map(|(pc, _)| pc));
        ev_pcs.extend(flow.rebasing_arith_pcs);
    }
    if found {
        add_evidence(
            evidence,
            TokenTrait::RebasingBalanceOf,
            [SEL_BALANCE_OF],
            ev_pcs,
        );
    }
}

fn detect_privileged_mint(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    for (&sel, &entry_pc) in selector_entries {
        let is_standard_mint = sel == SEL_MINT;
        let is_candidate_custom = !is_core_erc20_selector(sel)
            && !matches!(sel, SEL_MINT | SEL_PAUSE | SEL_UNPAUSE | SEL_PERMIT)
            && !is_nft_selector(sel);
        if !is_standard_mint && !is_candidate_custom {
            continue;
        }
        let region = region_blocks(cfg, entry_pc);
        let mut mapping_writes = 0usize;
        let mut scalar_writes = 0usize;
        let mut ev_pcs = Vec::new();
        let mut has_revert_guard = false;
        for blk in &region {
            let slice = block_slice(insns, blk);
            let flow = analyze_block_flow(slice);
            mapping_writes += flow.mapping_sstore_pcs.len();
            scalar_writes += flow.scalar_sstores.len();
            ev_pcs.extend(flow.mapping_sstore_pcs);
            ev_pcs.extend(flow.scalar_sstores.into_iter().map(|(pc, _)| pc));
            if slice.last().is_some_and(|i| i.opcode.byte == 0x57)
                && jumpi_revert_direction(blk, cfg).is_some()
            {
                has_revert_guard = true;
            }
        }
        let has_state_write = mapping_writes + scalar_writes > 0;
        if is_standard_mint {
            // Flag both guarded mints and unprotected public mint(address,uint256)
            // entrypoints as high risk.
            if has_state_write {
                ev_pcs.push(entry_pc);
                add_evidence(evidence, TokenTrait::PrivilegedMint, [sel], ev_pcs);
            }
        } else if is_candidate_custom
            && mapping_writes > 0
            && scalar_writes > 0
            && block_has_op(insns, &region, 0x33)
            && has_revert_guard
        {
            ev_pcs.push(entry_pc);
            add_evidence(evidence, TokenTrait::PrivilegedMint, [sel], ev_pcs);
        }
    }
}

fn detect_permit(
    selector_entries: &BTreeMap<u32, usize>,
    evidence: &mut BTreeMap<TokenTrait, (BTreeSet<String>, BTreeSet<usize>)>,
) {
    if let Some(&entry_pc) = selector_entries.get(&SEL_PERMIT) {
        add_evidence(
            evidence,
            TokenTrait::HasErc2612Permit,
            [SEL_PERMIT],
            [entry_pc],
        );
    }
}

// ---------------------------------------------------------------------------
// Test-only bytecode assembler and fixture builders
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

    fn ops(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push2(&mut self, value: u16) {
        self.op(0x61);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push4_selector(&mut self, selector: u32) {
        self.op(0x63);
        self.code.extend_from_slice(&selector.to_be_bytes());
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(
            self.labels.insert(name.to_string(), pc).is_none(),
            "duplicate label {name}"
        );
        self.op(0x5b);
    }

    fn jump(&mut self, target: &str) {
        self.op(0x61);
        self.fixups.push((self.code.len(), target.to_string()));
        self.code.extend_from_slice(&[0, 0]);
        self.op(0x56);
    }

    fn jumpi(&mut self, target: &str) {
        self.op(0x61);
        self.fixups.push((self.code.len(), target.to_string()));
        self.code.extend_from_slice(&[0, 0]);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let pc = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            assert!(pc <= u16::MAX as usize, "label {label} out of PUSH2 range");
            let bytes = (pc as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_mapping_slot(asm: &mut Asm, slot: u8) {
    // Key is on the stack: mem[0x00] = key; mem[0x20] = slot; keccak256(0x00, 0x40).
    asm.op(0x5f);
    asm.op(0x52);
    asm.push1(slot);
    asm.push1(0x20);
    asm.op(0x52);
    asm.push1(0x40);
    asm.op(0x5f);
    asm.op(0x20);
}

fn emit_mapping_slot_vyper(asm: &mut Asm, slot: u8) {
    // Vyper layout: mem[0x00] = slot; mem[0x20] = key; keccak256(0x00, 0x40).
    asm.push1(0x20);
    asm.op(0x52);
    asm.push1(slot);
    asm.op(0x5f);
    asm.op(0x52);
    asm.push1(0x40);
    asm.op(0x5f);
    asm.op(0x20);
}

fn emit_calldata_word(asm: &mut Asm, offset: u8) {
    asm.push1(offset);
    asm.op(0x35);
}

fn emit_inline_revert(asm: &mut Asm) {
    asm.ops(&[0x5f, 0x5f, 0xfd]);
}

fn emit_revert_guard(asm: &mut Asm, ok_label: &str) {
    asm.jumpi(ok_label);
    emit_inline_revert(asm);
    asm.label(ok_label);
}

fn emit_balance_guard(
    asm: &mut Asm,
    key_offset: Option<u8>,
    balance_slot: u8,
    amount_offset: u8,
    ok_label: &str,
) {
    match key_offset {
        Some(offset) => emit_calldata_word(asm, offset),
        None => asm.op(0x33),
    }
    emit_mapping_slot(asm, balance_slot);
    asm.op(0x54);
    emit_calldata_word(asm, amount_offset);
    asm.op(0x11); // GT
    asm.op(0x15); // ISZERO
    emit_revert_guard(asm, ok_label);
}

fn emit_allowance_guard(asm: &mut Asm, ok_label: &str) {
    emit_calldata_word(asm, 0x04);
    emit_mapping_slot(asm, 3);
    asm.op(0x54);
    emit_calldata_word(asm, 0x44);
    asm.op(0x11); // GT
    asm.op(0x15); // ISZERO
    emit_revert_guard(asm, ok_label);
}

fn emit_debit_caller(asm: &mut Asm, balance_slot: u8, amount_offset: u8) {
    asm.op(0x33);
    emit_mapping_slot(asm, balance_slot);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(asm, amount_offset);
    asm.op(0x03); // SUB
    asm.op(0x90); // SWAP1
    asm.op(0x55); // SSTORE
}

fn emit_debit_calldata(asm: &mut Asm, key_offset: u8, balance_slot: u8, amount_offset: u8) {
    emit_calldata_word(asm, key_offset);
    emit_mapping_slot(asm, balance_slot);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(asm, amount_offset);
    asm.op(0x03); // SUB
    asm.op(0x90); // SWAP1
    asm.op(0x55);
}

fn emit_credit_calldata(asm: &mut Asm, key_offset: u8, balance_slot: u8, amount_offset: u8) {
    emit_calldata_word(asm, key_offset);
    emit_mapping_slot(asm, balance_slot);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(asm, amount_offset);
    asm.op(0x01); // ADD
    asm.op(0x90); // SWAP1
    asm.op(0x55);
}

fn emit_return_true(asm: &mut Asm) {
    asm.push1(0x01);
    asm.op(0x5f);
    asm.op(0x52);
    asm.push1(0x20);
    asm.op(0x5f);
    asm.op(0xf3);
}

fn emit_return_word(asm: &mut Asm) {
    asm.op(0x5f);
    asm.op(0x52);
    asm.push1(0x20);
    asm.op(0x5f);
    asm.op(0xf3);
}

fn emit_return_void_explicit(asm: &mut Asm) {
    asm.ops(&[0x5f, 0x5f, 0xf3]);
}

fn emit_dispatcher(asm: &mut Asm, selectors: &[(u32, &str)], revert_label: &str) {
    asm.ops(&[0x36, 0x60, 0x04, 0x10]); // CALLDATASIZE < 4 guard
    asm.jumpi(revert_label);
    asm.ops(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]); // selector = calldataload(0) >> 224
    for (idx, (selector, label)) in selectors.iter().enumerate() {
        asm.op(0x80);
        asm.push4_selector(*selector);
        asm.op(0x14);
        asm.jumpi(label);
        if idx + 1 == selectors.len() {
            asm.jump(revert_label);
        }
    }
}

fn emit_revert_label(asm: &mut Asm, revert_label: &str) {
    asm.label(revert_label);
    emit_inline_revert(asm);
}

fn emit_standard_erc20_body(asm: &mut Asm) {
    // transfer(address,uint256)
    asm.label("transfer");
    emit_balance_guard(asm, None, 1, 0x24, "transfer_bal_ok");
    emit_debit_caller(asm, 1, 0x24);
    emit_credit_calldata(asm, 0x04, 1, 0x24);
    emit_return_true(asm);

    // transferFrom(address,address,uint256)
    asm.label("transfer_from");
    emit_allowance_guard(asm, "tf_allow_ok");
    emit_balance_guard(asm, Some(0x04), 1, 0x44, "tf_bal_ok");
    // Decrease allowance mapping.
    emit_calldata_word(asm, 0x04);
    emit_mapping_slot(asm, 3);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(asm, 0x44);
    asm.op(0x03);
    asm.op(0x90);
    asm.op(0x55);
    emit_debit_calldata(asm, 0x04, 1, 0x44);
    emit_credit_calldata(asm, 0x24, 1, 0x44);
    emit_return_true(asm);

    // approve(address,uint256)
    asm.label("approve");
    emit_calldata_word(asm, 0x04);
    emit_mapping_slot(asm, 3);
    emit_calldata_word(asm, 0x24);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_true(asm);

    // balanceOf(address)
    asm.label("balance_of");
    emit_calldata_word(asm, 0x04);
    emit_mapping_slot(asm, 2);
    asm.op(0x54);
    emit_return_word(asm);

    // totalSupply()
    asm.label("total_supply");
    asm.push1(0x00);
    asm.op(0x54);
    emit_return_word(asm);

    // allowance(address,address)
    asm.label("allowance");
    emit_calldata_word(asm, 0x04);
    emit_mapping_slot(asm, 3);
    asm.op(0x54);
    emit_return_word(asm);
}

fn clean_standard_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_APPROVE, "approve"),
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TOTAL_SUPPLY, "total_supply"),
        (SEL_ALLOWANCE, "allowance"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");
    emit_standard_erc20_body(&mut asm);
    asm.finish()
}

fn usdt_style_void_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_APPROVE, "approve"),
        (SEL_BALANCE_OF, "balance_of"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    // transfer ends in STOP (no return value).
    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    asm.op(0x00);

    // approve ends in RETURN(0, 0).
    asm.label("approve");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 3);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_void_explicit(&mut asm);

    // transferFrom also ends in RETURN(0, 0).
    asm.label("transfer_from");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_void_explicit(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn fee_on_transfer_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_BALANCE_OF, "balance_of"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // fee = amount * feeBps / 10000, stored at mem[0x80].
    emit_calldata_word(&mut asm, 0x24);
    asm.push1(5);
    asm.op(0x54);
    asm.op(0x02); // MUL
    asm.push2(10_000);
    asm.op(0x04); // DIV
    asm.push1(0x80);
    asm.op(0x52); // mem[0x80] = fee
    // sender debit
    emit_debit_caller(&mut asm, 1, 0x24);
    // recipient net credit = amount - fee
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.push1(0x80);
    asm.op(0x51); // MLOAD fee
    asm.op(0x03); // SUB
    asm.op(0x01); // ADD
    asm.op(0x90);
    asm.op(0x55);
    // fee recipient credit (third mapping write)
    asm.push1(6);
    asm.op(0x54);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_true(&mut asm);

    asm.label("transfer_from");
    emit_allowance_guard(&mut asm, "fee_tf_allow_ok");
    // fee = amount * feeBps / 10000, stored at mem[0x80].
    emit_calldata_word(&mut asm, 0x44);
    asm.push1(5);
    asm.op(0x54);
    asm.op(0x02);
    asm.push2(10_000);
    asm.op(0x04);
    asm.push1(0x80);
    asm.op(0x52);
    // Decrease allowance mapping (write 1).
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 3);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x44);
    asm.op(0x03);
    asm.op(0x90);
    asm.op(0x55);
    // sender debit (write 2)
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    // recipient net credit (write 3)
    emit_calldata_word(&mut asm, 0x24);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x44);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x03);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    // fee recipient credit (write 4)
    asm.push1(6);
    asm.op(0x54);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn blacklist_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_BALANCE_OF, "balance_of"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // Blacklist boolean mapping guard on `to`.
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "bl_transfer_ok");
    // Normal numeric balance guard (must not be confused with blacklist).
    emit_balance_guard(&mut asm, None, 1, 0x24, "bl_bal_ok");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("transfer_from");
    // Blacklist on `from` and `to`.
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "bl_tf_from_ok");
    emit_calldata_word(&mut asm, 0x24);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "bl_tf_to_ok");
    emit_allowance_guard(&mut asm, "bl_tf_allow_ok");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn pausable_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_PAUSE, "pause"),
        (SEL_UNPAUSE, "unpause"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    asm.push1(0x00);
    asm.op(0x54); // scalar paused slot
    asm.op(0x15);
    emit_revert_guard(&mut asm, "pause_transfer_ok");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("transfer_from");
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "pause_tf_ok");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_true(&mut asm);

    asm.label("pause");
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x55); // paused = 1
    asm.op(0x00);

    asm.label("unpause");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x55); // paused = 0
    asm.op(0x00);
    asm.finish()
}

fn rebasing_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TRANSFER, "transfer"),
        (SEL_TOTAL_SUPPLY, "total_supply"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    // balanceOf = shares * totalPooledEther / totalShares
    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54); // shares
    asm.push1(0x04);
    asm.op(0x54); // totalPooledEther (global scalar)
    asm.op(0x02); // MUL
    asm.push1(0x05);
    asm.op(0x54); // totalShares (global scalar)
    asm.op(0x04); // DIV
    emit_return_word(&mut asm);

    asm.label("transfer");
    // Convert amount to shares with benign rebasing share-scaling (no fee credit).
    // shares = amount * totalShares / totalAssets, stored at mem[0x80].
    emit_calldata_word(&mut asm, 0x24);
    asm.push1(0x05);
    asm.op(0x54);
    asm.op(0x02); // MUL
    asm.push1(0x04);
    asm.op(0x54);
    asm.op(0x04); // DIV
    asm.push1(0x80);
    asm.op(0x52);
    // Debit caller shares (mapping write 1).
    asm.op(0x33);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x80);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x03);
    asm.op(0x90);
    asm.op(0x55);
    // Credit recipient shares (mapping write 2).
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x80);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_true(&mut asm);

    asm.label("total_supply");
    asm.push1(0x04);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn mint_permit_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TRANSFER, "transfer"),
        (SEL_MINT, "mint"),
        (SEL_PERMIT, "permit"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("mint");
    // onlyOwner guard: require(msg.sender == owner)
    asm.op(0x33);
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x14); // EQ
    emit_revert_guard(&mut asm, "mint_owner_ok");
    // totalSupply scalar SSTORE
    asm.push1(0x05);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    // balance mapping SSTORE for `to`
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("permit");
    asm.ops(&[0x5f, 0x5f, 0xf3]);

    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn non_erc20_contract() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(0xdead_beef, "set_value"), (0xcafe_babe, "get_value")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("set_value");
    asm.push1(0x07);
    asm.push1(0x00);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("get_value");
    asm.push1(0x00);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn multi_trait_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_PAUSE, "pause"),
        (SEL_UNPAUSE, "unpause"),
        (SEL_MINT, "mint"),
        (SEL_PERMIT, "permit"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // pause guard
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "multi_pause_ok");
    // blacklist guard
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "multi_bl_ok");
    // fee math + three mapping writes
    emit_calldata_word(&mut asm, 0x24);
    asm.push1(5);
    asm.op(0x54);
    asm.op(0x02);
    asm.push2(10_000);
    asm.op(0x04);
    asm.push1(0x80);
    asm.op(0x52); // mem[0x80] = fee
    emit_debit_caller(&mut asm, 1, 0x24);
    // recipient net credit
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x03);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    // fee recipient credit
    asm.push1(6);
    asm.op(0x54);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    asm.push1(0x80);
    asm.op(0x51);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_true(&mut asm);

    asm.label("pause");
    asm.push1(0x01);
    asm.push1(0x00);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("unpause");
    asm.push1(0x00);
    asm.push1(0x00);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("mint");
    asm.op(0x33);
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x14);
    emit_revert_guard(&mut asm, "multi_mint_ok");
    // totalSupply scalar write
    asm.push1(0x05);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    // balance mapping write
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("permit");
    emit_return_void_explicit(&mut asm);
    asm.finish()
}

fn partial_void_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_APPROVE, "approve"),
        (SEL_BALANCE_OF, "balance_of"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("transfer_from");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_true(&mut asm);

    // Legacy token: approve stores allowance but exits with STOP (void).
    asm.label("approve");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 3);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn always_false_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(SEL_TRANSFER, "transfer"), (SEL_BALANCE_OF, "balance_of")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    // Returns a 32-byte zero word (bool false), not a void return.
    asm.label("transfer");
    emit_return_word(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn revert_branch_bool_return_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(SEL_TRANSFER, "transfer"), (SEL_BALANCE_OF, "balance_of")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x15); // ISZERO
    asm.jumpi("transfer_error");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);
    asm.label("transfer_error");
    emit_inline_revert(&mut asm); // REVERT(0, 0) on error branch

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn whitelist_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(SEL_TRANSFER, "transfer"), (SEL_BALANCE_OF, "balance_of")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // Whitelist guard: revert when the mapping value is zero.
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15); // ISZERO
    asm.jumpi("revert");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn vyper_order_blacklist_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(SEL_TRANSFER, "transfer"), (SEL_BALANCE_OF, "balance_of")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // Vyper-order mapping key: keccak256(slot, addr).
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot_vyper(&mut asm, 9);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "vy_bl_ok");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn reentrancy_guarded_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_TRANSFER, "transfer"),
        (SEL_PAUSE, "pause"),
        (SEL_UNPAUSE, "unpause"),
        (SEL_BALANCE_OF, "balance_of"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // Nonreentrant guard on lock slot 7 (not the pause slot 0).
    asm.push1(7);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "re_transfer_ok");
    // Enter lock: lock = 2.
    asm.push1(2);
    asm.push1(7);
    asm.op(0x55);
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    // Exit lock: lock = 1.
    asm.push1(1);
    asm.push1(7);
    asm.op(0x55);
    emit_return_true(&mut asm);

    asm.label("pause");
    asm.push1(1);
    asm.push1(0);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("unpause");
    asm.push1(0);
    asm.push1(0);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn erc721_nft() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TRANSFER_FROM, "transfer_from"),
        (SEL_APPROVE, "approve"),
        (SEL_OWNER_OF, "owner_of"),
        (SEL_TOKEN_URI, "token_uri"),
        (SEL_GET_APPROVED, "get_approved"),
        (SEL_SET_APPROVAL_FOR_ALL, "set_approval_for_all"),
        (SEL_IS_APPROVED_FOR_ALL, "is_approved_for_all"),
        (SEL_SAFE_TRANSFER_FROM, "safe_transfer_from"),
        (SEL_SAFE_TRANSFER_FROM_DATA, "safe_transfer_from_data"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 1);
    asm.op(0x54);
    emit_return_word(&mut asm);

    asm.label("transfer_from");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_void_explicit(&mut asm);

    asm.label("approve");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 3);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x90);
    asm.op(0x55);
    emit_return_void_explicit(&mut asm);

    asm.label("owner_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);

    asm.label("token_uri");
    emit_return_word(&mut asm);

    asm.label("get_approved");
    emit_return_word(&mut asm);

    asm.label("set_approval_for_all");
    asm.push1(1);
    asm.push1(4);
    asm.op(0x55);
    emit_return_void_explicit(&mut asm);

    asm.label("is_approved_for_all");
    emit_return_word(&mut asm);

    asm.label("safe_transfer_from");
    emit_return_void_explicit(&mut asm);

    asm.label("safe_transfer_from_data");
    emit_return_void_explicit(&mut asm);
    asm.finish()
}

fn unprotected_mint_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TRANSFER, "transfer"),
        (SEL_MINT, "mint"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    // Unprotected public mint: no caller/owner guard.
    asm.label("mint");
    asm.push1(0x05);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn custom_guarded_mint_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        (SEL_BALANCE_OF, "balance_of"),
        (SEL_TRANSFER, "transfer"),
        (0x1a2b_3c4d, "issue"),
    ];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("issue");
    asm.op(0x33);
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x14);
    emit_revert_guard(&mut asm, "issue_owner_ok");
    // totalSupply scalar write
    asm.push1(0x05);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    // balance mapping write
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x80);
    asm.op(0x54);
    emit_calldata_word(&mut asm, 0x24);
    asm.op(0x01);
    asm.op(0x90);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);
    asm.finish()
}

fn constant_decimal_balance_erc20() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [(SEL_BALANCE_OF, "balance_of"), (SEL_TRANSFER, "transfer")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    asm.push2(10_000);
    asm.op(0x02); // MUL by constant, no second SLOAD
    emit_return_word(&mut asm);

    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);
    asm.finish()
}

fn trait_kinds(report: &TokenRiskReport) -> BTreeSet<TokenTrait> {
    report.traits.iter().map(|t| t.kind).collect()
}

fn find_trait(report: &TokenRiskReport, kind: TokenTrait) -> Option<&TraitEvidence> {
    report.traits.iter().find(|t| t.kind == kind)
}

fn assert_report_is_sorted(report: &TokenRiskReport) {
    for t in &report.traits {
        let mut sorted_selectors = t.selectors.clone();
        sorted_selectors.sort();
        assert_eq!(t.selectors, sorted_selectors);
        let mut sorted_pcs = t.evidence_pcs.clone();
        sorted_pcs.sort_unstable();
        sorted_pcs.dedup();
        assert_eq!(t.evidence_pcs, sorted_pcs);
    }
    let mut sorted_erc20 = report.erc20_selectors.clone();
    sorted_erc20.sort();
    assert_eq!(report.erc20_selectors, sorted_erc20);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn clean_standard_erc20_is_standard() {
    let report = analyze_token_risk(&clean_standard_erc20());
    assert_eq!(report.schema_version, 1);
    assert!(report.is_erc20);
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert!(
        report.traits.is_empty(),
        "unexpected traits: {:?}",
        report.traits
    );
    assert_eq!(report.erc20_selectors.len(), 6);
    assert!(report.erc20_selectors.contains(&"0xa9059cbb".to_string()));
    assert!(report.erc20_selectors.contains(&"0x70a08231".to_string()));
    assert_report_is_sorted(&report);
}

#[test]
fn usdt_void_return_transfer_detected() {
    let report = analyze_token_risk(&usdt_style_void_erc20());
    assert_eq!(report.risk_tier, RiskTier::Caution);
    let ev = find_trait(&report, TokenTrait::VoidReturnTransfer).expect("void trait");
    assert_eq!(
        ev.selectors,
        vec![
            "0x095ea7b3".to_string(),
            "0x23b872dd".to_string(),
            "0xa9059cbb".to_string()
        ]
    );
    assert!(!ev.evidence_pcs.is_empty());
    assert_eq!(
        trait_kinds(&report),
        BTreeSet::from([TokenTrait::VoidReturnTransfer])
    );
    assert_report_is_sorted(&report);
}

#[test]
fn void_return_stop_vs_return_zero_paths() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[(SEL_TRANSFER, "transfer"), (SEL_APPROVE, "approve")],
        "revert",
    );
    emit_revert_label(&mut asm, "revert");
    asm.label("transfer");
    emit_debit_caller(&mut asm, 1, 0x24);
    asm.op(0x00); // STOP
    asm.label("approve");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 3);
    asm.op(0x54);
    asm.op(0x50);
    emit_return_void_explicit(&mut asm); // RETURN(0, 0)
    let report = analyze_token_risk(&asm.finish());
    let ev = find_trait(&report, TokenTrait::VoidReturnTransfer).unwrap();
    assert_eq!(
        ev.selectors,
        vec!["0x095ea7b3".to_string(), "0xa9059cbb".to_string()]
    );
    assert!(ev.evidence_pcs.len() >= 2);
}

#[test]
fn standard_bool_returns_do_not_trigger_void_trait() {
    let report = analyze_token_risk(&clean_standard_erc20());
    assert!(find_trait(&report, TokenTrait::VoidReturnTransfer).is_none());
    assert!(find_trait(&report, TokenTrait::FeeOnTransfer).is_none());
}

#[test]
fn fee_on_transfer_detected() {
    let report = analyze_token_risk(&fee_on_transfer_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let ev = find_trait(&report, TokenTrait::FeeOnTransfer).expect("fee trait");
    assert!(ev.selectors.contains(&"0xa9059cbb".to_string()));
    assert!(ev.evidence_pcs.len() >= 3);
    assert!(find_trait(&report, TokenTrait::VoidReturnTransfer).is_none());
    assert!(find_trait(&report, TokenTrait::BlacklistGuard).is_none());
    assert_report_is_sorted(&report);
}

#[test]
fn fee_detector_ignores_plain_standard_arithmetic_free_transfer() {
    let report = analyze_token_risk(&clean_standard_erc20());
    assert!(find_trait(&report, TokenTrait::FeeOnTransfer).is_none());
}

#[test]
fn blacklist_guard_detected_on_transfer_and_transfer_from() {
    let report = analyze_token_risk(&blacklist_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let ev = find_trait(&report, TokenTrait::BlacklistGuard).expect("blacklist trait");
    assert!(ev.selectors.contains(&"0xa9059cbb".to_string()));
    assert!(ev.selectors.contains(&"0x23b872dd".to_string()));
    assert!(ev.evidence_pcs.len() >= 4);
    assert_report_is_sorted(&report);
}

#[test]
fn blacklist_does_not_false_positive_on_balance_check() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_TRANSFER, "transfer")], "revert");
    emit_revert_label(&mut asm, "revert");
    asm.label("transfer");
    emit_balance_guard(&mut asm, None, 1, 0x24, "bal_only_ok");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);
    let report = analyze_token_risk(&asm.finish());
    assert!(find_trait(&report, TokenTrait::BlacklistGuard).is_none());
    assert_eq!(report.risk_tier, RiskTier::Standard);
}

#[test]
fn blacklist_does_not_false_positive_on_allowance_check() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_TRANSFER_FROM, "transfer_from")], "revert");
    emit_revert_label(&mut asm, "revert");
    asm.label("transfer_from");
    emit_allowance_guard(&mut asm, "allow_only_ok");
    emit_debit_calldata(&mut asm, 0x04, 1, 0x44);
    emit_credit_calldata(&mut asm, 0x24, 1, 0x44);
    emit_return_true(&mut asm);
    let report = analyze_token_risk(&asm.finish());
    assert!(find_trait(&report, TokenTrait::BlacklistGuard).is_none());
    assert_eq!(report.risk_tier, RiskTier::Standard);
}

#[test]
fn pausable_detected_with_pause_and_unpause_selectors() {
    let report = analyze_token_risk(&pausable_erc20());
    assert_eq!(report.risk_tier, RiskTier::Caution);
    let ev = find_trait(&report, TokenTrait::Pausable).expect("pausable trait");
    assert!(ev.selectors.contains(&"0x8456cb59".to_string()));
    assert!(ev.selectors.contains(&"0x3f4ba83a".to_string()));
    assert!(ev.selectors.contains(&"0xa9059cbb".to_string()));
    assert!(ev.evidence_pcs.len() >= 4);
    assert!(!ev.evidence_pcs.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn pause_guard_without_pause_selectors_is_not_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(SEL_TRANSFER, "transfer")], "revert");
    emit_revert_label(&mut asm, "revert");
    asm.label("transfer");
    asm.push1(0x00);
    asm.op(0x54);
    asm.op(0x15);
    emit_revert_guard(&mut asm, "guard_ok");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);
    let report = analyze_token_risk(&asm.finish());
    assert!(find_trait(&report, TokenTrait::Pausable).is_none());
    assert!(find_trait(&report, TokenTrait::BlacklistGuard).is_none());
}

#[test]
fn rebasing_balance_of_detected() {
    let report = analyze_token_risk(&rebasing_erc20());
    assert_eq!(report.risk_tier, RiskTier::Caution);
    let ev = find_trait(&report, TokenTrait::RebasingBalanceOf).expect("rebasing trait");
    assert_eq!(ev.selectors, vec!["0x70a08231".to_string()]);
    assert!(ev.evidence_pcs.len() >= 4);
    assert_report_is_sorted(&report);
}

#[test]
fn standard_balance_of_is_not_rebasing() {
    let report = analyze_token_risk(&clean_standard_erc20());
    assert!(find_trait(&report, TokenTrait::RebasingBalanceOf).is_none());
}

#[test]
fn privileged_mint_and_erc2612_permit_detected() {
    let report = analyze_token_risk(&mint_permit_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let mint = find_trait(&report, TokenTrait::PrivilegedMint).expect("mint trait");
    assert_eq!(mint.selectors, vec!["0x40c10f19".to_string()]);
    assert!(!mint.evidence_pcs.is_empty());
    let permit = find_trait(&report, TokenTrait::HasErc2612Permit).expect("permit trait");
    assert_eq!(permit.selectors, vec!["0xd505accf".to_string()]);
    assert_eq!(permit.evidence_pcs.len(), 1);
    assert_report_is_sorted(&report);
}

#[test]
fn non_erc20_negative_control() {
    let report = analyze_token_risk(&non_erc20_contract());
    assert!(!report.is_erc20);
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert!(report.traits.is_empty());
    assert!(report.erc20_selectors.is_empty());
}

#[test]
fn empty_bytecode_is_safe() {
    let report = analyze_token_risk(&[]);
    assert_eq!(report.bytecode_len, 0);
    assert!(!report.is_erc20);
    assert!(report.traits.is_empty());
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert_eq!(report.codehash.len(), 66);
    assert_eq!(
        report.codehash,
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn truncated_push_and_malformed_bytecode_do_not_panic() {
    let cases: &[&[u8]] = &[
        &[0x7f, 0x01, 0x02],
        &[0x63, 0xaa, 0xbb],
        &[0x5b],
        &[0xff, 0xfe, 0xfd],
        &[0x61],
    ];
    for code in cases {
        let report = analyze_token_risk(code);
        assert_eq!(report.bytecode_len, code.len());
        assert_eq!(report.schema_version, 1);
    }
}

#[test]
fn adversarial_24k_bytecode_bounded_and_deterministic() {
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let code: Vec<u8> = (0..24 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect();
    assert_eq!(code.len(), 24 * 1024);

    let start = Instant::now();
    let first = analyze_token_risk(&code);
    let elapsed = start.elapsed();
    let second = analyze_token_risk(&code);

    assert_eq!(first.bytecode_len, 24 * 1024);
    assert_eq!(first, second);
    assert!(
        elapsed < Duration::from_secs(20),
        "analysis took too long: {elapsed:?}"
    );
    assert_report_is_sorted(&first);
}

#[test]
fn deterministic_json_report_and_schema() {
    let code = multi_trait_erc20();
    let report_a = analyze_token_risk(&code);
    let report_b = analyze_token_risk(&code);
    let json_a = serde_json::to_string(&report_a).unwrap();
    let json_b = serde_json::to_string(&report_b).unwrap();
    assert_eq!(json_a, json_b);
    assert_eq!(report_a, report_b);

    let value: serde_json::Value = serde_json::from_str(&json_a).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["risk_tier"], "HighRisk");
    assert_eq!(value["is_erc20"], true);
    assert!(value["codehash"].as_str().unwrap().starts_with("0x"));
    let traits = value["traits"].as_array().unwrap();
    assert!(!traits.is_empty());
    for t in traits {
        assert!(t["trait"].is_string());
        assert!(t["selectors"].is_array());
        assert!(t["evidence_pcs"].is_array());
    }
    assert_report_is_sorted(&report_a);
}

#[test]
fn multiple_risk_traits_combine_into_high_risk_report() {
    let report = analyze_token_risk(&multi_trait_erc20());
    let kinds = trait_kinds(&report);
    assert!(kinds.contains(&TokenTrait::FeeOnTransfer));
    assert!(kinds.contains(&TokenTrait::BlacklistGuard));
    assert!(kinds.contains(&TokenTrait::Pausable));
    assert!(kinds.contains(&TokenTrait::PrivilegedMint));
    assert!(kinds.contains(&TokenTrait::HasErc2612Permit));
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    assert_report_is_sorted(&report);
}

#[test]
fn reentrancy_lock_is_not_misclassified_as_pausable() {
    let report = analyze_token_risk(&reentrancy_guarded_erc20());
    assert!(
        find_trait(&report, TokenTrait::Pausable).is_none(),
        "nonreentrant lock must not be treated as a pause flag: {:?}",
        report.traits
    );
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert!(report.traits.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn erc721_nft_is_not_misclassified_as_weird_erc20() {
    let report = analyze_token_risk(&erc721_nft());
    assert!(!report.is_erc20);
    assert!(report.erc20_selectors.is_empty());
    assert!(report.traits.is_empty());
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert_report_is_sorted(&report);
}

#[test]
fn revert_zero_error_branch_is_not_void_return() {
    let report = analyze_token_risk(&revert_branch_bool_return_erc20());
    assert!(
        find_trait(&report, TokenTrait::VoidReturnTransfer).is_none(),
        "REVERT(0,0) error branch alongside bool success return must not be flagged"
    );
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert_report_is_sorted(&report);
}

#[test]
fn clean_rebasing_token_is_not_fee_on_transfer() {
    let report = analyze_token_risk(&rebasing_erc20());
    assert!(
        find_trait(&report, TokenTrait::FeeOnTransfer).is_none(),
        "share scaling without a fee/treasury credit must not be flagged as fee-on-transfer"
    );
    assert!(find_trait(&report, TokenTrait::RebasingBalanceOf).is_some());
    assert_eq!(report.risk_tier, RiskTier::Caution);
    assert_report_is_sorted(&report);
}

#[test]
fn unprotected_public_mint_is_high_risk() {
    let report = analyze_token_risk(&unprotected_mint_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let mint = find_trait(&report, TokenTrait::PrivilegedMint).expect("unprotected mint trait");
    assert_eq!(mint.selectors, vec!["0x40c10f19".to_string()]);
    assert!(!mint.evidence_pcs.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn custom_owner_guarded_mint_selector_detected() {
    let report = analyze_token_risk(&custom_guarded_mint_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let mint = find_trait(&report, TokenTrait::PrivilegedMint).expect("custom mint trait");
    assert_eq!(mint.selectors, vec!["0x1a2b3c4d".to_string()]);
    assert!(!mint.evidence_pcs.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn vyper_order_blacklist_mapping_guard_detected() {
    let report = analyze_token_risk(&vyper_order_blacklist_erc20());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let ev = find_trait(&report, TokenTrait::BlacklistGuard).expect("vyper blacklist trait");
    assert!(ev.selectors.contains(&"0xa9059cbb".to_string()));
    assert!(ev.evidence_pcs.len() >= 2);
    assert_report_is_sorted(&report);
}

#[test]
fn whitelist_guard_is_not_blacklist() {
    let report = analyze_token_risk(&whitelist_erc20());
    assert!(
        find_trait(&report, TokenTrait::BlacklistGuard).is_none(),
        "revert-on-zero whitelist must not be reported as a blacklist guard"
    );
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert!(report.traits.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn partial_void_return_lists_only_offending_selector() {
    let report = analyze_token_risk(&partial_void_erc20());
    assert_eq!(report.risk_tier, RiskTier::Caution);
    let ev = find_trait(&report, TokenTrait::VoidReturnTransfer).expect("partial void trait");
    assert_eq!(ev.selectors, vec!["0x095ea7b3".to_string()]);
    assert!(!ev.evidence_pcs.is_empty());
    assert_report_is_sorted(&report);
}

#[test]
fn always_returns_false_bool_is_not_void_return() {
    let report = analyze_token_risk(&always_false_erc20());
    assert!(find_trait(&report, TokenTrait::VoidReturnTransfer).is_none());
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert_report_is_sorted(&report);
}

#[test]
fn constant_decimal_shift_balance_of_is_not_rebasing() {
    let report = analyze_token_risk(&constant_decimal_balance_erc20());
    assert!(
        find_trait(&report, TokenTrait::RebasingBalanceOf).is_none(),
        "mapping load multiplied by a constant is not share rebasing"
    );
    assert_eq!(report.risk_tier, RiskTier::Standard);
    assert_report_is_sorted(&report);
}

#[test]
fn embedded_data_section_bytes_are_safe_and_deterministic() {
    let mut code = clean_standard_erc20();
    // Append unreachable data/PUSH32 payload containing bytes that look like opcodes,
    // selectors, and revert terminators.
    code.push(0x7f);
    code.extend_from_slice(&[
        0xa9, 0x05, 0x9c, 0xbb, 0x23, 0xb8, 0x72, 0xdd, 0xfd, 0xfe, 0x00, 0x57, 0xf3, 0x54, 0x55,
        0x20,
    ]);
    code.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff]);
    let first = analyze_token_risk(&code);
    let second = analyze_token_risk(&code);
    assert_eq!(first, second);
    assert_eq!(first.bytecode_len, code.len());
    assert!(first.is_erc20);
    assert_report_is_sorted(&first);
    let json_a = serde_json::to_string(&first).unwrap();
    let json_b = serde_json::to_string(&second).unwrap();
    assert_eq!(json_a, json_b);
}

#[test]
fn direct_nonzero_blacklist_jumpi_to_revert_detected() {
    let mut asm = Asm::new();
    let selectors = [(SEL_TRANSFER, "transfer"), (SEL_BALANCE_OF, "balance_of")];
    emit_dispatcher(&mut asm, &selectors, "revert");
    emit_revert_label(&mut asm, "revert");

    asm.label("transfer");
    // `if (blacklisted[to]) revert;` compiled as SLOAD; PUSH revert; JUMPI (no ISZERO).
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 9);
    asm.op(0x54);
    asm.jumpi("revert");
    emit_debit_caller(&mut asm, 1, 0x24);
    emit_credit_calldata(&mut asm, 0x04, 1, 0x24);
    emit_return_true(&mut asm);

    asm.label("balance_of");
    emit_calldata_word(&mut asm, 0x04);
    emit_mapping_slot(&mut asm, 2);
    asm.op(0x54);
    emit_return_word(&mut asm);

    let report = analyze_token_risk(&asm.finish());
    assert_eq!(report.risk_tier, RiskTier::HighRisk);
    let ev = find_trait(&report, TokenTrait::BlacklistGuard).expect("direct blacklist trait");
    assert!(ev.selectors.contains(&"0xa9059cbb".to_string()));
    assert_report_is_sorted(&report);
}
