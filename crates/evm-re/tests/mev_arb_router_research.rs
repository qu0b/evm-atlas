//! Stage-3 research prototype: MEV searcher, compact non-ABI dispatcher, and
//! multicall / payable DELEGATECALL-in-loop analyzer.
//!
//! This test target lives entirely under `crates/evm-re/tests/` and only consumes
//! public `evm_re` APIs (`disassemble`, `metadata::strip_metadata`,
//! `cfg::ControlFlowGraph`, `keccak256_hex`, `decode_hex_bytecode`, and
//! `analyze_bytecode`). It recognizes:
//!
//! - Compact / non-ABI command dispatchers extracting a 1-byte command via
//!   `BYTE(0, CALLDATALOAD(0))`, `SHR(248, CALLDATALOAD(0))`, or
//!   `CALLDATALOAD(0) & 0xff`, or a 2-byte command via `SHR(240, CALLDATALOAD(0))`,
//!   recovering the sorted, deduplicated `command -> target_pc` table.
//! - MEV searchers / PBS builder-bribe bots: `CALL(COINBASE, value)`,
//!   `BASEFEE`/`GASPRICE`/`GAS`/`NUMBER`/`BLOCKHASH` awareness, outbound
//!   Uniswap V2/V3 and WETH selectors, and atomic `BALANCE`/`SELFBALANCE`
//!   profit assertions.
//! - Multicall / batch loops with `CALL`/`DELEGATECALL`/`STATICCALL` inside a
//!   `CALLDATALOAD`-bounded loop, flagging payable `DELEGATECALL` loops without
//!   a `CALLVALUE == 0` guard as Critical and certifying guarded delegatecall,
//!   `CALL`-based, or staticcall-only Multicall3 loops as Safe.
//!
//! The report is deterministic JSON. Empty, truncated, unreachable data sections,
//! and adversarial 24 KiB bytecode are handled with bounded work and zero panics.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::decode_hex_bytecode;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const SELECTOR_UNISWAP_V2_SWAP: u32 = 0x022c_0d9f;
const SELECTOR_UNISWAP_V3_SWAP: u32 = 0x128a_cb08;
const SELECTOR_WETH_DEPOSIT: u32 = 0xd0e3_0db0;
const SELECTOR_WETH_WITHDRAW: u32 = 0x2e1a_7d4d;
const SELECTOR_BALANCE_OF: u32 = 0x70a0_8231;
const SELECTOR_MULTICALL_BYTES: u32 = 0xac96_50d8;
const SELECTOR_MULTICALL_BYTES_VALUE: u32 = 0x5ae4_01dc;
const SELECTOR_AGGREGATE3: u32 = 0x82ad_56cb;
const SELECTOR_AGGREGATE3_VALUE: u32 = 0x174d_ea71;

const MAX_TAGS: usize = 128;
const MAX_BLOCK_VISITS: usize = 4096;
const MAX_EDGE_SCAN: usize = 8192;
const MAX_BACK_EDGES: usize = 512;
const MAX_LOOP_REGION: usize = 512;
const MAX_LOOP_BUDGET: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContractClass {
    MevSearcherBot,
    CompactCommandRouter,
    MulticallRouter,
    StandardContract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CompactDispatchKind {
    Byte0,
    Shr248,
    Shr240,
    And0xff,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CompactCommand {
    /// 1-byte or 2-byte command id, depending on [`CompactDispatchKind`].
    pub command: u16,
    pub target_pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BuilderBribe {
    pub call_pc: usize,
    pub static_value: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DexCallKind {
    UniswapV2Swap,
    UniswapV3Swap,
    WethDeposit,
    WethWithdraw,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DexCall {
    pub kind: DexCallKind,
    pub selector: String,
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MevSignals {
    pub uses_coinbase: bool,
    pub checks_basefee: bool,
    pub checks_gasprice: bool,
    pub checks_gas: bool,
    pub checks_blockhash: bool,
    pub checks_number: bool,
    pub has_profit_assertion_guard: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MulticallSafety {
    NotApplicable,
    Safe,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MulticallAnalysis {
    pub is_multicall_router: bool,
    pub selectors: Vec<String>,
    pub loop_pcs: Vec<usize>,
    pub delegatecall_loop_pcs: Vec<usize>,
    pub has_delegatecall_in_loop: bool,
    pub has_call_in_loop: bool,
    pub has_staticcall_in_loop: bool,
    pub has_callvalue_zero_guard: bool,
    pub safety: MulticallSafety,
    pub safety_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingCode {
    PayableDelegatecallLoop,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub code: FindingCode,
    pub severity: Severity,
    pub pc: Option<usize>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MevRouterReport {
    pub raw_len: usize,
    pub codehash: String,
    pub class: ContractClass,
    pub compact_dispatch_kinds: Vec<CompactDispatchKind>,
    pub compact_commands: Vec<CompactCommand>,
    pub builder_bribes: Vec<BuilderBribe>,
    pub mev_signals: MevSignals,
    pub dex_calls: Vec<DexCall>,
    pub multicall: MulticallAnalysis,
    pub findings: Vec<SecurityFinding>,
}

/// Serialize a report to deterministic pretty JSON.
pub fn report_to_json(report: &MevRouterReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackTag {
    Const(u64),
    CalldataLoad0,
    CommandByte,
    CommandWord,
    Coinbase,
    CallValue,
    CallValueIsZero,
    Other,
}

fn pop_tag(stack: &mut Vec<StackTag>) -> StackTag {
    stack.pop().unwrap_or(StackTag::Other)
}

fn push_tag(stack: &mut Vec<StackTag>, tag: StackTag) {
    if stack.len() >= MAX_TAGS {
        if let Some(last) = stack.last_mut() {
            *last = StackTag::Other;
        }
        return;
    }
    stack.push(tag);
}

fn push_immediate_tag(stack: &mut Vec<StackTag>, insn: &Instruction) {
    let tag = match insn.imm_as_u64() {
        Some(v) => StackTag::Const(v),
        None => StackTag::Other,
    };
    push_tag(stack, tag);
}

fn dup_tag(stack: &mut Vec<StackTag>, depth: usize) {
    let tag = if stack.len() > depth {
        stack[stack.len() - 1 - depth]
    } else {
        StackTag::Other
    };
    push_tag(stack, tag);
}

fn swap_tag(stack: &mut [StackTag], depth: usize) {
    if stack.len() > depth {
        let top = stack.len() - 1;
        stack.swap(top, top - depth);
    }
}

fn apply_generic_stack(stack: &mut Vec<StackTag>, insn: &Instruction) {
    for _ in 0..insn.opcode.inputs {
        let _ = pop_tag(stack);
    }
    for _ in 0..insn.opcode.outputs {
        push_tag(stack, StackTag::Other);
    }
}

fn merge_stacks(existing: &mut Vec<StackTag>, incoming: &[StackTag]) -> bool {
    let max_len = existing.len().max(incoming.len()).min(MAX_TAGS);
    let mut merged = Vec::with_capacity(max_len);
    for offset in 0..max_len {
        let a = existing
            .len()
            .checked_sub(offset + 1)
            .and_then(|i| existing.get(i).copied())
            .unwrap_or(StackTag::Other);
        let b = incoming
            .len()
            .checked_sub(offset + 1)
            .and_then(|i| incoming.get(i).copied())
            .unwrap_or(StackTag::Other);
        // Build top-aligned; reverse at the end.
        merged.push(if a == b { a } else { StackTag::Other });
    }
    merged.reverse();
    if merged == *existing {
        false
    } else {
        *existing = merged;
        true
    }
}

fn reachable_blocks(cfg: &ControlFlowGraph) -> BTreeSet<usize> {
    cfg.reachable_from(0, cfg.blocks.len().max(1))
}

fn reachable_instructions<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> Vec<&'a Instruction> {
    let mut out = Vec::new();
    for blk in cfg.blocks.values() {
        if reachable.contains(&blk.start_pc) {
            out.extend(insns[blk.insn_start..blk.insn_end].iter());
        }
    }
    out
}

#[derive(Default)]
struct AbstractFacts {
    compact_kinds: BTreeSet<CompactDispatchKind>,
    compact_commands: BTreeSet<(u16, usize)>,
    builder_bribes: BTreeMap<usize, Option<u64>>,
}

fn branch_target_after_compare(slice: &[Instruction], idx: usize) -> Option<usize> {
    let push = slice.get(idx + 1)?;
    if !push.opcode.is_push() {
        return None;
    }
    let target = push.imm_as_u64().and_then(|v| usize::try_from(v).ok())?;
    let jumpi = slice.get(idx + 2)?;
    if jumpi.opcode.byte == 0x57 {
        Some(target)
    } else {
        None
    }
}

fn collect_abstract_facts(insns: &[Instruction], cfg: &ControlFlowGraph) -> AbstractFacts {
    let mut facts = AbstractFacts::default();
    if !cfg.blocks.contains_key(&0) {
        return facts;
    }

    let mut in_stacks: BTreeMap<usize, Vec<StackTag>> = BTreeMap::new();
    let mut worklist: VecDeque<usize> = VecDeque::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();
    in_stacks.insert(0, Vec::new());
    worklist.push_back(0);
    queued.insert(0);

    let mut visits = 0usize;
    while let Some(block_pc) = worklist.pop_front() {
        queued.remove(&block_pc);
        visits += 1;
        if visits > MAX_BLOCK_VISITS {
            break;
        }
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let mut stack = in_stacks.get(&block_pc).cloned().unwrap_or_default();
        let slice = &insns[blk.insn_start..blk.insn_end];

        for (idx, insn) in slice.iter().enumerate() {
            let byte = insn.opcode.byte;
            match byte {
                0x5f..=0x7f => push_immediate_tag(&mut stack, insn),
                0x80..=0x8f => {
                    let depth = usize::from(byte - 0x80);
                    dup_tag(&mut stack, depth);
                }
                0x90..=0x9f => {
                    let depth = usize::from(byte - 0x90 + 1);
                    swap_tag(&mut stack, depth);
                }
                0x50 => {
                    let _ = pop_tag(&mut stack);
                }
                0x35 => {
                    let offset = pop_tag(&mut stack);
                    let tag = if offset == StackTag::Const(0) {
                        StackTag::CalldataLoad0
                    } else {
                        StackTag::Other
                    };
                    push_tag(&mut stack, tag);
                }
                0x1a => {
                    // BYTE(index, value)
                    let index = pop_tag(&mut stack);
                    let value = pop_tag(&mut stack);
                    if index == StackTag::Const(0) && value == StackTag::CalldataLoad0 {
                        facts.compact_kinds.insert(CompactDispatchKind::Byte0);
                        push_tag(&mut stack, StackTag::CommandByte);
                    } else {
                        push_tag(&mut stack, StackTag::Other);
                    }
                }
                0x1c => {
                    // SHR(shift, value): 248 extracts a 1-byte command, 240 a
                    // 2-byte command. Standard 4-byte Solidity dispatchers use
                    // shift 224 and must never be classified as compact.
                    let shift = pop_tag(&mut stack);
                    let value = pop_tag(&mut stack);
                    if value == StackTag::CalldataLoad0 && shift == StackTag::Const(248) {
                        facts.compact_kinds.insert(CompactDispatchKind::Shr248);
                        push_tag(&mut stack, StackTag::CommandByte);
                    } else if value == StackTag::CalldataLoad0 && shift == StackTag::Const(240) {
                        facts.compact_kinds.insert(CompactDispatchKind::Shr240);
                        push_tag(&mut stack, StackTag::CommandWord);
                    } else {
                        push_tag(&mut stack, StackTag::Other);
                    }
                }
                0x16 => {
                    // AND(mask, value)
                    let mask = pop_tag(&mut stack);
                    let value = pop_tag(&mut stack);
                    if mask == StackTag::Const(0xff) && value == StackTag::CalldataLoad0 {
                        facts.compact_kinds.insert(CompactDispatchKind::And0xff);
                        push_tag(&mut stack, StackTag::CommandByte);
                    } else {
                        push_tag(&mut stack, StackTag::Other);
                    }
                }
                0x14 => {
                    // EQ: detect `CommandByte/CommandWord == constant` comparisons.
                    let lhs = pop_tag(&mut stack);
                    let rhs = pop_tag(&mut stack);
                    let command = match (lhs, rhs) {
                        (StackTag::CommandByte, StackTag::Const(c))
                        | (StackTag::Const(c), StackTag::CommandByte)
                            if c <= 0xff =>
                        {
                            Some(c as u16)
                        }
                        (StackTag::CommandWord, StackTag::Const(c))
                        | (StackTag::Const(c), StackTag::CommandWord)
                            if c <= 0xffff =>
                        {
                            Some(c as u16)
                        }
                        _ => None,
                    };
                    if let Some(command) = command
                        && let Some(target) = branch_target_after_compare(slice, idx)
                        && cfg.valid_jumpdests.contains(&target)
                    {
                        facts.compact_commands.insert((command, target));
                    }
                    push_tag(&mut stack, StackTag::Other);
                }
                0x15 => {
                    // ISZERO(CommandByte/CommandWord) is a `command == 0` test.
                    let value = pop_tag(&mut stack);
                    if matches!(value, StackTag::CommandByte | StackTag::CommandWord)
                        && let Some(target) = branch_target_after_compare(slice, idx)
                        && cfg.valid_jumpdests.contains(&target)
                    {
                        facts.compact_commands.insert((0, target));
                    }
                    push_tag(&mut stack, StackTag::Other);
                }
                0x34 => push_tag(&mut stack, StackTag::CallValue),
                0x41 => push_tag(&mut stack, StackTag::Coinbase),
                0xf1 => {
                    // CALL(gas, to, value, in_off, in_size, out_off, out_size)
                    let _gas = pop_tag(&mut stack);
                    let to = pop_tag(&mut stack);
                    let value = pop_tag(&mut stack);
                    for _ in 0..4 {
                        let _ = pop_tag(&mut stack);
                    }
                    if to == StackTag::Coinbase && value != StackTag::Const(0) {
                        let static_value = match value {
                            StackTag::Const(v) => Some(v),
                            _ => None,
                        };
                        facts.builder_bribes.insert(insn.pc, static_value);
                    }
                    push_tag(&mut stack, StackTag::Other);
                }
                0xfa | 0xf4 => {
                    for _ in 0..6 {
                        let _ = pop_tag(&mut stack);
                    }
                    push_tag(&mut stack, StackTag::Other);
                }
                _ => apply_generic_stack(&mut stack, insn),
            }
        }

        for edge in &blk.edges {
            let target = edge.target_pc;
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            let changed = match in_stacks.get_mut(&target) {
                Some(existing) => merge_stacks(existing, &stack),
                None => {
                    in_stacks.insert(target, stack.clone());
                    true
                }
            };
            if changed && queued.insert(target) {
                worklist.push_back(target);
            }
        }
    }

    facts
}

fn push_selector(insn: &Instruction) -> Option<u32> {
    if !insn.opcode.is_push() || insn.immediate.is_empty() {
        return None;
    }
    let len = insn.immediate.len();
    if len < 4 {
        return None;
    }
    if insn.immediate[..len - 4].iter().any(|&b| b != 0) {
        return None;
    }
    let lower = &insn.immediate[len - 4..];
    Some(u32::from_be_bytes([lower[0], lower[1], lower[2], lower[3]]))
}

fn detect_dex_calls(insns: &[&Instruction]) -> Vec<DexCall> {
    let has_external_call = insns.iter().any(|i| {
        matches!(
            i.opcode.byte,
            0xf1 | 0xf2 | 0xf4 | 0xfa // CALL / CALLCODE / DELEGATECALL / STATICCALL
        )
    });
    if !has_external_call {
        return Vec::new();
    }
    let mut calls = Vec::new();
    for &insn in insns {
        let Some(selector) = push_selector(insn) else {
            continue;
        };
        let kind = match selector {
            SELECTOR_UNISWAP_V2_SWAP => Some(DexCallKind::UniswapV2Swap),
            SELECTOR_UNISWAP_V3_SWAP => Some(DexCallKind::UniswapV3Swap),
            SELECTOR_WETH_DEPOSIT => Some(DexCallKind::WethDeposit),
            SELECTOR_WETH_WITHDRAW => Some(DexCallKind::WethWithdraw),
            _ => None,
        };
        if let Some(kind) = kind {
            calls.push(DexCall {
                kind,
                selector: format!("0x{selector:08x}"),
                pc: insn.pc,
            });
        }
    }
    calls.sort();
    calls.dedup();
    calls
}

fn edge_reaches_revert(cfg: &ControlFlowGraph, pc: usize, depth: u8) -> bool {
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    if blk.ends_with_revert {
        return true;
    }
    if depth >= 2 {
        return false;
    }
    blk.edges
        .iter()
        .any(|edge| edge_reaches_revert(cfg, edge.target_pc, depth + 1))
}

fn block_always_reverts(cfg: &ControlFlowGraph, pc: usize, depth: u8) -> bool {
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    if blk.ends_with_revert {
        return true;
    }
    if blk.ends_with_return || blk.ends_with_stop || depth >= 4 || blk.edges.is_empty() {
        return false;
    }
    blk.edges
        .iter()
        .all(|edge| block_always_reverts(cfg, edge.target_pc, depth + 1))
}

fn detect_profit_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    let mut saw_balance_source = false;
    for blk in cfg.blocks.values() {
        if !reachable.contains(&blk.start_pc) {
            continue;
        }
        let slice = &insns[blk.insn_start..blk.insn_end];
        if slice.iter().any(|i| matches!(i.opcode.byte, 0x31 | 0x47)) {
            // BALANCE(ADDRESS) or SELFBALANCE
            saw_balance_source = true;
        }
        for (idx, insn) in slice.iter().enumerate() {
            if push_selector(insn) == Some(SELECTOR_BALANCE_OF)
                && slice[idx + 1..]
                    .iter()
                    .take(32)
                    .any(|i| matches!(i.opcode.byte, 0xf1 | 0xf4 | 0xfa))
            {
                saw_balance_source = true;
            }
        }
    }
    if !saw_balance_source {
        return false;
    }

    for blk in cfg.blocks.values() {
        if !reachable.contains(&blk.start_pc) {
            continue;
        }
        let slice = &insns[blk.insn_start..blk.insn_end];
        let has_comparison = slice.iter().any(|i| matches!(i.opcode.byte, 0x10..=0x14));
        let ends_with_jumpi = slice.last().is_some_and(|i| i.opcode.byte == 0x57);
        if has_comparison
            && ends_with_jumpi
            && blk
                .edges
                .iter()
                .any(|edge| edge_reaches_revert(cfg, edge.target_pc, 0))
        {
            return true;
        }
    }
    false
}

#[derive(Debug)]
struct LoopRegion {
    header: usize,
    blocks: BTreeSet<usize>,
}

fn find_loops(cfg: &ControlFlowGraph, reachable: &BTreeSet<usize>) -> Vec<LoopRegion> {
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut scanned = 0usize;
    for (&src, blk) in &cfg.blocks {
        if !reachable.contains(&src) {
            continue;
        }
        for edge in &blk.edges {
            if !reachable.contains(&edge.target_pc) {
                continue;
            }
            if scanned >= MAX_EDGE_SCAN {
                break;
            }
            scanned += 1;
            preds.entry(edge.target_pc).or_default().push(src);
        }
        if scanned >= MAX_EDGE_SCAN {
            break;
        }
    }

    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut back_edges = 0usize;
    let mut budget = MAX_LOOP_BUDGET;
    for (&src, blk) in &cfg.blocks {
        if !reachable.contains(&src) {
            continue;
        }
        for edge in &blk.edges {
            if back_edges >= MAX_BACK_EDGES || budget == 0 {
                break;
            }
            if !reachable.contains(&edge.target_pc) {
                continue;
            }
            if edge.target_pc > src || !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            back_edges += 1;
            let header = edge.target_pc;
            let region = loops.entry(header).or_default();
            region.insert(src);
            region.insert(header);
            let mut visited = BTreeSet::new();
            visited.insert(src);
            let mut queue = VecDeque::new();
            queue.push_back(src);
            while let Some(cur) = queue.pop_front() {
                if budget == 0 || region.len() >= MAX_LOOP_REGION {
                    break;
                }
                budget -= 1;
                if cur == header {
                    continue;
                }
                if let Some(ps) = preds.get(&cur) {
                    for &pred in ps {
                        if pred >= header && visited.insert(pred) {
                            region.insert(pred);
                            queue.push_back(pred);
                        }
                    }
                }
            }
        }
    }

    loops
        .into_iter()
        .map(|(header, blocks)| LoopRegion { header, blocks })
        .collect()
}

fn detect_callvalue_zero_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> bool {
    for blk in cfg.blocks.values() {
        if !reachable.contains(&blk.start_pc) {
            continue;
        }
        let slice = &insns[blk.insn_start..blk.insn_end];
        if !slice.iter().any(|i| i.opcode.byte == 0x34) {
            continue;
        }
        if slice.last().is_none_or(|i| i.opcode.byte != 0x57) {
            continue;
        }

        let mut stack: Vec<StackTag> = Vec::new();
        let mut jumpi_condition = StackTag::Other;
        for insn in slice {
            let byte = insn.opcode.byte;
            match byte {
                0x5f..=0x7f => push_immediate_tag(&mut stack, insn),
                0x80..=0x8f => dup_tag(&mut stack, usize::from(byte - 0x80)),
                0x90..=0x9f => swap_tag(&mut stack, usize::from(byte - 0x90 + 1)),
                0x50 => {
                    let _ = pop_tag(&mut stack);
                }
                0x34 => push_tag(&mut stack, StackTag::CallValue),
                0x15 => {
                    // ISZERO(CALLVALUE)
                    let value = pop_tag(&mut stack);
                    let out = match value {
                        StackTag::CallValue => StackTag::CallValueIsZero,
                        StackTag::CallValueIsZero => StackTag::CallValue,
                        _ => StackTag::Other,
                    };
                    push_tag(&mut stack, out);
                }
                0x14 => {
                    // EQ(CALLVALUE, 0) is true when callvalue == 0, same as ISZERO.
                    let lhs = pop_tag(&mut stack);
                    let rhs = pop_tag(&mut stack);
                    let out = match (lhs, rhs) {
                        (StackTag::CallValue, StackTag::Const(0))
                        | (StackTag::Const(0), StackTag::CallValue) => StackTag::CallValueIsZero,
                        _ => StackTag::Other,
                    };
                    push_tag(&mut stack, out);
                }
                0x57 => {
                    // JUMPI pops destination then condition.
                    let _dest = pop_tag(&mut stack);
                    jumpi_condition = pop_tag(&mut stack);
                }
                _ => apply_generic_stack(&mut stack, insn),
            }
        }

        // Polarity must actually revert on nonzero CALLVALUE:
        // - `CALLVALUE -> JUMPI(revert)`: true branch must reach revert.
        // - `CALLVALUE -> ISZERO -> JUMPI(allow); REVERT`: false/fallthrough
        //   branch must reach revert.
        let guard_taken = match jumpi_condition {
            StackTag::CallValue => blk
                .edges
                .iter()
                .find(|edge| edge.kind == EdgeKind::ConditionalJumpTrue)
                .is_some_and(|edge| block_always_reverts(cfg, edge.target_pc, 0)),
            StackTag::CallValueIsZero => blk
                .edges
                .iter()
                .find(|edge| edge.kind == EdgeKind::ConditionalJumpFalse)
                .is_some_and(|edge| block_always_reverts(cfg, edge.target_pc, 0)),
            _ => false,
        };
        if guard_taken {
            return true;
        }
    }
    false
}

fn detect_multicall(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    reachable_insns: &[&Instruction],
) -> MulticallAnalysis {
    let mut selectors: BTreeSet<String> = BTreeSet::new();
    for &insn in reachable_insns {
        if let Some(selector) = push_selector(insn)
            && matches!(
                selector,
                SELECTOR_MULTICALL_BYTES
                    | SELECTOR_MULTICALL_BYTES_VALUE
                    | SELECTOR_AGGREGATE3
                    | SELECTOR_AGGREGATE3_VALUE
            )
        {
            selectors.insert(format!("0x{selector:08x}"));
        }
    }

    let loops = find_loops(cfg, reachable);
    let mut loop_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut delegatecall_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut has_delegatecall_in_loop = false;
    let mut has_call_in_loop = false;
    let mut has_staticcall_in_loop = false;

    for lp in &loops {
        let mut calldata_bounded = false;
        let mut dc_pcs: Vec<usize> = Vec::new();
        let mut has_call = false;
        let mut has_staticcall = false;
        for &pc in &lp.blocks {
            if !reachable.contains(&pc) {
                continue;
            }
            let Some(blk) = cfg.blocks.get(&pc) else {
                continue;
            };
            for insn in &insns[blk.insn_start..blk.insn_end] {
                match insn.opcode.byte {
                    0x35 | 0x36 => calldata_bounded = true,
                    0xf4 => dc_pcs.push(insn.pc),
                    0xf1 => has_call = true,
                    0xfa => has_staticcall = true,
                    _ => {}
                }
            }
        }
        if calldata_bounded && (!dc_pcs.is_empty() || has_call || has_staticcall) {
            loop_pcs.insert(lp.header);
            if !dc_pcs.is_empty() {
                has_delegatecall_in_loop = true;
                delegatecall_pcs.extend(dc_pcs);
            }
            if has_call {
                has_call_in_loop = true;
            }
            if has_staticcall {
                has_staticcall_in_loop = true;
            }
        }
    }

    let has_callvalue_zero_guard = detect_callvalue_zero_guard(insns, cfg, reachable);
    let is_multicall_router = !selectors.is_empty()
        || has_delegatecall_in_loop
        || has_call_in_loop
        || has_staticcall_in_loop;
    let vulnerable = has_delegatecall_in_loop && !has_callvalue_zero_guard;
    let safety = if !is_multicall_router {
        MulticallSafety::NotApplicable
    } else if vulnerable {
        MulticallSafety::Critical
    } else {
        MulticallSafety::Safe
    };
    let safety_reason = match safety {
        MulticallSafety::NotApplicable => None,
        MulticallSafety::Critical => Some("payable_delegatecall_loop".to_string()),
        MulticallSafety::Safe if has_delegatecall_in_loop => {
            Some("callvalue_guarded_delegatecall_loop".to_string())
        }
        MulticallSafety::Safe if has_staticcall_in_loop => {
            Some("staticcall_only_multicall".to_string())
        }
        MulticallSafety::Safe => Some("call_only_batch_loop_or_selector".to_string()),
    };

    MulticallAnalysis {
        is_multicall_router,
        selectors: selectors.into_iter().collect(),
        loop_pcs: loop_pcs.into_iter().collect(),
        delegatecall_loop_pcs: delegatecall_pcs.into_iter().collect(),
        has_delegatecall_in_loop,
        has_call_in_loop,
        has_staticcall_in_loop,
        has_callvalue_zero_guard,
        safety,
        safety_reason,
    }
}

fn classify(
    commands: &[CompactCommand],
    bribes: &[BuilderBribe],
    signals: &MevSignals,
    dex_calls: &[DexCall],
    multicall: &MulticallAnalysis,
) -> ContractClass {
    let mev_pattern = !bribes.is_empty()
        || (!dex_calls.is_empty()
            && (signals.checks_basefee
                || signals.checks_gasprice
                || signals.has_profit_assertion_guard));
    if mev_pattern {
        ContractClass::MevSearcherBot
    } else if !commands.is_empty() {
        ContractClass::CompactCommandRouter
    } else if multicall.is_multicall_router {
        ContractClass::MulticallRouter
    } else {
        ContractClass::StandardContract
    }
}

/// Analyze raw runtime bytecode and emit a deterministic MEV / router report.
pub fn analyze_mev_router(raw: &[u8]) -> MevRouterReport {
    let codehash = keccak256_hex(raw);
    let (exec_slice, _metadata) = strip_metadata(raw);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let facts = collect_abstract_facts(&insns, &cfg);
    let compact_dispatch_kinds: Vec<CompactDispatchKind> =
        facts.compact_kinds.into_iter().collect();
    let compact_commands: Vec<CompactCommand> = facts
        .compact_commands
        .into_iter()
        .map(|(command, target_pc)| CompactCommand { command, target_pc })
        .collect();
    let builder_bribes: Vec<BuilderBribe> = facts
        .builder_bribes
        .into_iter()
        .map(|(call_pc, static_value)| BuilderBribe {
            call_pc,
            static_value,
        })
        .collect();

    // Ignore unreachable code and data sections appended after halting
    // instructions when scanning for MEV opcode signals, DEX selectors, profit
    // guards, and loops.
    let reachable = reachable_blocks(&cfg);
    let reachable_insns = reachable_instructions(&insns, &cfg, &reachable);

    let signals = MevSignals {
        uses_coinbase: reachable_insns.iter().any(|i| i.opcode.byte == 0x41),
        checks_basefee: reachable_insns.iter().any(|i| i.opcode.byte == 0x48),
        checks_gasprice: reachable_insns.iter().any(|i| i.opcode.byte == 0x3a),
        checks_gas: reachable_insns.iter().any(|i| i.opcode.byte == 0x5a),
        checks_blockhash: reachable_insns.iter().any(|i| i.opcode.byte == 0x40),
        checks_number: reachable_insns.iter().any(|i| i.opcode.byte == 0x43),
        has_profit_assertion_guard: detect_profit_guard(&insns, &cfg, &reachable),
    };
    let dex_calls = detect_dex_calls(&reachable_insns);
    let multicall = detect_multicall(&insns, &cfg, &reachable, &reachable_insns);

    let mut findings = Vec::new();
    if multicall.safety == MulticallSafety::Critical {
        findings.push(SecurityFinding {
            code: FindingCode::PayableDelegatecallLoop,
            severity: Severity::Critical,
            pc: multicall.delegatecall_loop_pcs.first().copied(),
            description: "payable DELEGATECALL loop without a CALLVALUE == 0 guard can reuse msg.value across iterations".to_string(),
        });
    }
    findings.sort();

    let class = classify(
        &compact_commands,
        &builder_bribes,
        &signals,
        &dex_calls,
        &multicall,
    );

    MevRouterReport {
        raw_len: raw.len(),
        codehash,
        class,
        compact_dispatch_kinds,
        compact_commands,
        builder_bribes,
        mev_signals: signals,
        dex_calls,
        multicall,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Offline test assembler and fixtures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn pc(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.push(&[value]);
    }

    fn push4(&mut self, value: u32) {
        self.push(&value.to_be_bytes());
    }

    fn push2_label(&mut self, label: &str) {
        self.op(0x61);
        let imm_pc = self.pc();
        self.op(0x00);
        self.op(0x00);
        self.fixups.push((imm_pc, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.pc();
        self.op(0x5b);
        self.labels.insert(name.to_string(), pc);
    }

    fn jump(&mut self, label: &str) {
        self.push2_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push2_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> (Vec<u8>, BTreeMap<String, usize>) {
        for (imm_pc, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unknown fixture label: {label}"));
            assert!(target <= usize::from(u16::MAX));
            let bytes = (target as u16).to_be_bytes();
            self.code[imm_pc] = bytes[0];
            self.code[imm_pc + 1] = bytes[1];
        }
        (self.code, self.labels)
    }
}

fn compact_dispatch_fixture(
    mode: CompactDispatchKind,
    order: [u16; 3],
) -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut a = Asm::default();
    a.push0();
    a.op(0x35); // CALLDATALOAD(0)
    match mode {
        CompactDispatchKind::Byte0 => {
            a.push0();
            a.op(0x1a);
        }
        CompactDispatchKind::Shr248 => {
            a.push1(0xf8);
            a.op(0x1c);
        }
        CompactDispatchKind::Shr240 => {
            a.push1(0xf0);
            a.op(0x1c);
        }
        CompactDispatchKind::And0xff => {
            a.push1(0xff);
            a.op(0x16);
        }
    }
    for cmd in order {
        a.op(0x80); // DUP1
        if cmd == 0 {
            a.op(0x15); // ISZERO fast-path for command 0
        } else {
            if mode == CompactDispatchKind::Shr240 {
                a.push(&cmd.to_be_bytes());
            } else {
                a.push1(u8::try_from(cmd).expect("1-byte fixture command"));
            }
            a.op(0x14);
        }
        a.jumpi(&format!("cmd{cmd}"));
    }
    a.push0();
    a.push0();
    a.op(0xfd);
    for cmd in order.into_iter().collect::<BTreeSet<_>>() {
        a.label(&format!("cmd{cmd}"));
        a.push0();
        a.push0();
        a.op(0xf3);
    }
    a.finish()
}

fn mev_bot_fixture() -> (Vec<u8>, BTreeMap<String, usize>) {
    let mut a = Asm::default();
    // Gas / MEV environment awareness.
    a.op(0x48); // BASEFEE
    a.op(0x50);
    a.op(0x3a); // GASPRICE
    a.op(0x50);
    a.op(0x43); // NUMBER
    a.op(0x50);
    a.op(0x5a); // GAS
    a.op(0x50);
    a.push1(0x01);
    a.op(0x40); // BLOCKHASH
    a.op(0x50);

    // Builder bribe: CALL(COINBASE, value = 0x10).
    a.push0(); // out_size
    a.push0(); // out_offset
    a.push0(); // in_size
    a.push0(); // in_offset
    a.push1(0x10); // value
    a.op(0x41); // COINBASE
    a.push1(0xff); // gas
    a.op(0xf1); // CALL
    a.op(0x50);

    // Outbound DEX selectors.
    for selector in [
        SELECTOR_UNISWAP_V2_SWAP,
        SELECTOR_UNISWAP_V3_SWAP,
        SELECTOR_WETH_DEPOSIT,
        SELECTOR_WETH_WITHDRAW,
    ] {
        a.push4(selector);
        a.op(0x50);
    }

    // Atomic profit assertion: BALANCE(ADDRESS) pre/post, LT, JUMPI revert.
    a.op(0x30); // ADDRESS
    a.op(0x31); // BALANCE
    a.op(0x30);
    a.op(0x31);
    a.op(0x10); // LT
    a.jumpi("revert");
    a.push0();
    a.push0();
    a.op(0xf3);
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish()
}

fn zero_value_coinbase_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.push0();
    a.push0();
    a.push0();
    a.push0();
    a.push0(); // value = 0
    a.op(0x41); // COINBASE
    a.push1(0x20);
    a.op(0xf1);
    a.op(0x50);
    a.op(0x00);
    a.finish().0
}

fn symbolic_value_coinbase_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.push0();
    a.push0();
    a.push0();
    a.push0();
    a.op(0x34); // CALLVALUE as value
    a.op(0x41); // COINBASE
    a.push1(0x20);
    a.op(0xf1);
    a.op(0x50);
    a.op(0x00);
    a.finish().0
}

fn balance_of_profit_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.push4(SELECTOR_BALANCE_OF);
    a.op(0x50);
    a.push0(); // out_size
    a.push0(); // out_offset
    a.push0(); // in_size
    a.push0(); // in_offset
    a.push1(0x01); // to
    a.push1(0x30); // gas
    a.op(0xfa); // STATICCALL
    a.op(0x50);
    a.push1(0x05);
    a.op(0x10); // LT
    a.jumpi("revert");
    a.push0();
    a.push0();
    a.op(0xf3);
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish().0
}

fn multicall_fixture(selector: u32, with_callvalue_guard: bool, use_staticcall: bool) -> Vec<u8> {
    let mut a = Asm::default();
    if with_callvalue_guard {
        a.op(0x34); // CALLVALUE
        a.jumpi("revert"); // nonzero -> revert
    }
    // Standard selector extraction followed by selector compare.
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4(selector);
    a.op(0x14);
    a.jumpi("multicall");
    a.push0();
    a.push0();
    a.op(0xfd);

    a.label("loop");
    a.push0();
    a.op(0x35); // CALLDATALOAD(0)
    a.op(0x50);
    a.push0(); // out_size
    a.push0(); // out_offset
    a.push0(); // in_size
    a.push0(); // in_offset
    a.push1(0x01); // to
    a.push1(0xff); // gas
    a.op(if use_staticcall { 0xfa } else { 0xf4 }); // STATICCALL or DELEGATECALL
    a.op(0x50);
    a.op(0x36); // CALLDATASIZE
    a.push0();
    a.op(0x11); // GT
    a.jumpi("loop");
    a.push0();
    a.push0();
    a.op(0xf3);

    a.label("multicall");
    a.jump("loop");

    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish().0
}

fn erc20_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(0x36); // CALLDATASIZE
    a.push1(0x04);
    a.op(0x10); // LT
    a.jumpi("revert");
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c); // SHR 224 standard selector
    a.op(0x80);
    a.push4(SELECTOR_BALANCE_OF);
    a.op(0x14);
    a.jumpi("balance_of");
    a.op(0x80);
    a.push4(0x1816_0ddd);
    a.op(0x14);
    a.jumpi("total_supply");
    a.op(0x80);
    a.push4(0xa905_9cbb);
    a.op(0x14);
    a.jumpi("transfer");
    a.push0();
    a.push0();
    a.op(0xfd);

    a.label("balance_of");
    a.push0();
    a.op(0x54);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);

    a.label("total_supply");
    a.push1(0x01);
    a.op(0x54);
    a.push0();
    a.op(0x52);
    a.push1(0x20);
    a.push0();
    a.op(0xf3);

    a.label("transfer");
    a.push0();
    a.push0();
    a.op(0xf3);

    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish().0
}

fn calldatasize_only_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(0x36); // CALLDATASIZE
    a.push1(0x01);
    a.op(0x10);
    a.jumpi("ok");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.label("ok");
    a.op(0x00);
    a.finish().0
}

fn div224_dispatcher_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.push0();
    a.op(0x35);
    let mut divisor = [0u8; 29];
    divisor[0] = 0x01; // 2^224
    a.push(&divisor);
    a.op(0x04); // DIV
    a.op(0x80);
    a.push4(SELECTOR_BALANCE_OF);
    a.op(0x14);
    a.jumpi("balance_of");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.label("balance_of");
    a.push0();
    a.push0();
    a.op(0xf3);
    a.finish().0
}

fn eip1967_payable_proxy_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    let slot =
        decode_hex_bytecode("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
            .expect("valid EIP-1967 slot hex");
    a.push(&slot);
    a.op(0x54); // SLOAD
    a.op(0x50); // POP
    // Payable fallback forwards with a single DELEGATECALL, no loop.
    a.push0(); // out_size
    a.push0(); // out_offset
    a.push0(); // in_size
    a.push0(); // in_offset
    a.push1(0x01); // implementation target placeholder
    a.push1(0xff); // gas
    a.op(0xf4); // DELEGATECALL
    a.op(0x50); // POP success
    a.push0();
    a.push0();
    a.op(0xf3); // RETURN
    a.finish().0
}

fn selfbalance_profit_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.op(0x47); // SELFBALANCE
    a.op(0x47); // SELFBALANCE
    a.op(0x10); // LT
    a.jumpi("revert");
    a.push0();
    a.push0();
    a.op(0xf3);
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish().0
}

fn mixed_coinbase_calls_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    // CALL(gas, COINBASE, 0, ...): zero value, NOT a builder bribe.
    for _ in 0..4 {
        a.push0();
    }
    a.push0(); // value = 0
    a.op(0x41); // COINBASE
    a.push1(0x20); // gas
    a.op(0xf1); // CALL
    a.op(0x50);

    // CALL(gas, COINBASE, 0x10, ...): nonzero builder bribe.
    for _ in 0..4 {
        a.push0();
    }
    a.push1(0x10); // value
    a.op(0x41);
    a.push1(0x20);
    a.op(0xf1);
    a.op(0x50);

    // CALL(gas, COINBASE, CALLVALUE, ...): symbolic builder bribe.
    for _ in 0..4 {
        a.push0();
    }
    a.op(0x34); // CALLVALUE as value
    a.op(0x41);
    a.push1(0x20);
    a.op(0xf1);
    a.op(0x50);
    a.op(0x00);
    a.finish().0
}

fn emit_multicall_body(a: &mut Asm, selector: u32, call_op: u8) {
    // Standard 4-byte selector extraction followed by selector compare.
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4(selector);
    a.op(0x14);
    a.jumpi("multicall");
    a.push0();
    a.push0();
    a.op(0xfd);

    a.label("loop");
    a.push0();
    a.op(0x35); // CALLDATALOAD(0)
    a.op(0x50);
    a.push0(); // out_size
    a.push0(); // out_offset
    a.push0(); // in_size
    a.push0(); // in_offset
    if call_op == 0xf1 {
        a.push0(); // explicit value per CALL
    }
    a.push1(0x01); // to
    a.push1(0xff); // gas
    a.op(call_op);
    a.op(0x50);
    a.op(0x36); // CALLDATASIZE
    a.push0();
    a.op(0x11); // GT
    a.jumpi("loop");
    a.push0();
    a.push0();
    a.op(0xf3);

    a.label("multicall");
    a.jump("loop");
}

fn multicall_call_loop_fixture(selector: u32) -> Vec<u8> {
    let mut a = Asm::default();
    emit_multicall_body(&mut a, selector, 0xf1);
    a.finish().0
}

fn multicall_iszero_guard_fixture(selector: u32) -> Vec<u8> {
    let mut a = Asm::default();
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO(CALLVALUE)
    a.jumpi("allow");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.label("allow");
    emit_multicall_body(&mut a, selector, 0xf4);
    a.finish().0
}

fn multicall_inverted_callvalue_guard_fixture(selector: u32) -> Vec<u8> {
    let mut a = Asm::default();
    a.op(0x34); // CALLVALUE
    a.jumpi("allow"); // wrong polarity: nonzero jumps to the allowed path
    a.push0();
    a.push0();
    a.op(0xfd); // zero reverts here
    a.label("allow");
    emit_multicall_body(&mut a, selector, 0xf4);
    a.finish().0
}

fn only_owner_payable_multicall_fixture(selector: u32) -> Vec<u8> {
    let mut a = Asm::default();
    a.push1(0x01); // owner constant
    a.op(0x33); // CALLER
    a.op(0x14); // EQ
    a.jumpi("allow");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.label("allow");
    emit_multicall_body(&mut a, selector, 0xf4);
    a.finish().0
}

fn data_section_non_fp_fixture() -> Vec<u8> {
    let mut a = Asm::default();
    a.push0();
    a.push0();
    a.op(0xf3); // RETURN
    let (mut code, _) = a.finish();
    // Unreachable appended data section containing COINBASE (0x41) and
    // BASEFEE (0x48) bytes that must not be treated as executable signals.
    code.extend_from_slice(&[0x41, 0x48, 0x41, 0x48, 0x41, 0x48]);
    code
}

fn adversarial_code(len: usize) -> Vec<u8> {
    const POOL: [u8; 16] = [
        0x5b, 0x5b, 0x57, 0x56, 0x35, 0x36, 0x1a, 0x1c, 0x16, 0xf1, 0xf4, 0xfa, 0x34, 0x41, 0x31,
        0xfd,
    ];
    let mut out = Vec::with_capacity(len);
    let mut state: u32 = 0x9e37_79b9;
    while out.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let idx = usize::try_from(state >> 24).unwrap_or(0) % POOL.len();
        out.push(POOL[idx]);
    }
    out.truncate(len);
    out
}

fn command_tuples(report: &MevRouterReport) -> Vec<(u16, usize)> {
    report
        .compact_commands
        .iter()
        .map(|c| (c.command, c.target_pc))
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn compact_byte0_dispatcher_recovers_exact_commands() {
    let (code, labels) = compact_dispatch_fixture(CompactDispatchKind::Byte0, [0, 1, 2]);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::CompactCommandRouter);
    assert_eq!(
        report.compact_dispatch_kinds,
        vec![CompactDispatchKind::Byte0]
    );
    assert_eq!(
        command_tuples(&report),
        vec![
            (0x00, labels["cmd0"]),
            (0x01, labels["cmd1"]),
            (0x02, labels["cmd2"]),
        ]
    );
}

#[test]
fn compact_shr248_dispatcher_recovers_exact_commands() {
    let (code, labels) = compact_dispatch_fixture(CompactDispatchKind::Shr248, [0, 1, 2]);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::CompactCommandRouter);
    assert_eq!(
        report.compact_dispatch_kinds,
        vec![CompactDispatchKind::Shr248]
    );
    assert_eq!(
        command_tuples(&report),
        vec![
            (0x00, labels["cmd0"]),
            (0x01, labels["cmd1"]),
            (0x02, labels["cmd2"]),
        ]
    );
}

#[test]
fn compact_and_ff_dispatcher_recovers_exact_commands() {
    let (code, labels) = compact_dispatch_fixture(CompactDispatchKind::And0xff, [0, 1, 2]);
    let report = analyze_mev_router(&code);
    assert_eq!(
        report.compact_dispatch_kinds,
        vec![CompactDispatchKind::And0xff]
    );
    assert_eq!(
        command_tuples(&report),
        vec![
            (0x00, labels["cmd0"]),
            (0x01, labels["cmd1"]),
            (0x02, labels["cmd2"]),
        ]
    );
}

#[test]
fn compact_commands_are_sorted_deterministically_for_unsorted_dispatch_chain() {
    let (code, labels) = compact_dispatch_fixture(CompactDispatchKind::Shr248, [2, 0, 1]);
    let report = analyze_mev_router(&code);
    assert_eq!(
        command_tuples(&report),
        vec![
            (0x00, labels["cmd0"]),
            (0x01, labels["cmd1"]),
            (0x02, labels["cmd2"]),
        ]
    );
}

#[test]
fn standard_abi_selector_dispatcher_is_not_compact() {
    let code = erc20_fixture();
    let report = analyze_mev_router(&code);
    assert!(report.compact_dispatch_kinds.is_empty());
    assert!(report.compact_commands.is_empty());
    assert_eq!(report.class, ContractClass::StandardContract);
}

#[test]
fn calldatasize_branch_without_command_extraction_is_not_compact() {
    let code = calldatasize_only_fixture();
    let report = analyze_mev_router(&code);
    assert!(report.compact_dispatch_kinds.is_empty());
    assert!(report.compact_commands.is_empty());
    assert_eq!(report.class, ContractClass::StandardContract);
}

#[test]
fn mev_bot_detects_builder_bribe_coinbase_call() {
    let (code, _labels) = mev_bot_fixture();
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::MevSearcherBot);
    assert_eq!(report.builder_bribes.len(), 1);
    assert_eq!(report.builder_bribes[0].static_value, Some(0x10));
    let insns = disassemble(&code);
    assert!(
        insns
            .iter()
            .any(|i| { i.pc == report.builder_bribes[0].call_pc && i.opcode.byte == 0xf1 })
    );
}

#[test]
fn mev_bot_detects_gas_and_block_awareness_signals() {
    let (code, _labels) = mev_bot_fixture();
    let report = analyze_mev_router(&code);
    let signals = &report.mev_signals;
    assert!(signals.uses_coinbase);
    assert!(signals.checks_basefee);
    assert!(signals.checks_gasprice);
    assert!(signals.checks_gas);
    assert!(signals.checks_blockhash);
    assert!(signals.checks_number);
    assert!(signals.has_profit_assertion_guard);
}

#[test]
fn mev_bot_detects_all_outbound_dex_selectors() {
    let (code, _labels) = mev_bot_fixture();
    let report = analyze_mev_router(&code);
    let kinds: Vec<DexCallKind> = report.dex_calls.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&DexCallKind::UniswapV2Swap));
    assert!(kinds.contains(&DexCallKind::UniswapV3Swap));
    assert!(kinds.contains(&DexCallKind::WethDeposit));
    assert!(kinds.contains(&DexCallKind::WethWithdraw));
    let selectors: Vec<&str> = report
        .dex_calls
        .iter()
        .map(|c| c.selector.as_str())
        .collect();
    assert_eq!(
        selectors,
        vec!["0x022c0d9f", "0x128acb08", "0xd0e30db0", "0x2e1a7d4d"]
    );
}

#[test]
fn mev_bot_detects_balance_profit_assertion_guard() {
    let (code, _labels) = mev_bot_fixture();
    let report = analyze_mev_router(&code);
    assert!(report.mev_signals.has_profit_assertion_guard);
}

#[test]
fn balance_of_staticcall_profit_guard_is_detected() {
    let code = balance_of_profit_fixture();
    let report = analyze_mev_router(&code);
    assert!(report.mev_signals.has_profit_assertion_guard);
}

#[test]
fn zero_value_coinbase_call_is_not_a_builder_bribe() {
    let code = zero_value_coinbase_fixture();
    let report = analyze_mev_router(&code);
    assert!(report.builder_bribes.is_empty());
    assert_eq!(report.class, ContractClass::StandardContract);
}

#[test]
fn symbolic_value_coinbase_call_is_flagged_as_builder_bribe() {
    let code = symbolic_value_coinbase_fixture();
    let report = analyze_mev_router(&code);
    assert_eq!(report.builder_bribes.len(), 1);
    assert_eq!(report.builder_bribes[0].static_value, None);
}

#[test]
fn payable_delegatecall_multicall_loop_is_critical() {
    let code = multicall_fixture(SELECTOR_MULTICALL_BYTES, false, false);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert_eq!(report.multicall.selectors, vec!["0xac9650d8"]);
    assert!(report.multicall.has_delegatecall_in_loop);
    assert!(!report.multicall.has_callvalue_zero_guard);
    assert_eq!(report.multicall.safety, MulticallSafety::Critical);
    assert_eq!(
        report.multicall.safety_reason.as_deref(),
        Some("payable_delegatecall_loop")
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::PayableDelegatecallLoop
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(
        report.findings[0].pc,
        report.multicall.delegatecall_loop_pcs.first().copied()
    );
}

#[test]
fn callvalue_guarded_multicall_loop_is_certified_safe() {
    let code = multicall_fixture(SELECTOR_MULTICALL_BYTES, true, false);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert!(report.multicall.has_delegatecall_in_loop);
    assert!(report.multicall.has_callvalue_zero_guard);
    assert_eq!(report.multicall.safety, MulticallSafety::Safe);
    assert_eq!(
        report.multicall.safety_reason.as_deref(),
        Some("callvalue_guarded_delegatecall_loop")
    );
    assert!(report.findings.is_empty());
}

#[test]
fn staticcall_multicall3_loop_is_certified_safe() {
    let code = multicall_fixture(SELECTOR_AGGREGATE3, false, true);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert_eq!(report.multicall.selectors, vec!["0x82ad56cb"]);
    assert!(report.multicall.has_staticcall_in_loop);
    assert!(!report.multicall.has_delegatecall_in_loop);
    assert_eq!(report.multicall.safety, MulticallSafety::Safe);
    assert_eq!(
        report.multicall.safety_reason.as_deref(),
        Some("staticcall_only_multicall")
    );
    assert!(report.findings.is_empty());
}

#[test]
fn plain_erc20_is_standard_contract_with_zero_mev_or_multicall_findings() {
    let code = erc20_fixture();
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::StandardContract);
    assert!(report.compact_dispatch_kinds.is_empty());
    assert!(report.compact_commands.is_empty());
    assert!(report.builder_bribes.is_empty());
    assert!(report.dex_calls.is_empty());
    assert!(report.findings.is_empty());
    assert!(!report.multicall.is_multicall_router);
    assert_eq!(report.multicall.safety, MulticallSafety::NotApplicable);
    assert_eq!(report.mev_signals, MevSignals::default());
}

#[test]
fn empty_bytecode_is_handled_without_panics() {
    let report = analyze_mev_router(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.class, ContractClass::StandardContract);
    assert!(report.compact_commands.is_empty());
    assert!(report.builder_bribes.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.multicall.safety, MulticallSafety::NotApplicable);
    let json = report_to_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["class"], "StandardContract");
}

#[test]
fn truncated_push_bytecode_is_handled_without_panics() {
    let code = [0x7f, 0xaa, 0x61];
    let report = analyze_mev_router(&code);
    assert_eq!(report.raw_len, 3);
    assert_eq!(report.class, ContractClass::StandardContract);
    assert!(report.compact_commands.is_empty());
    assert!(report.findings.is_empty());
    // The public Stage 1+2 pipeline also accepts malformed truncated PUSH data.
    let (analysis, _insns, _cfg) = analyze_bytecode(&code);
    assert_eq!(analysis.raw_len, 3);
    let decoded = decode_hex_bytecode("0x7faa61").expect("valid hex");
    assert_eq!(decoded, code);
}

#[test]
fn twenty_four_kib_adversarial_bytecode_is_bounded_and_deterministic() {
    let code = adversarial_code(24 * 1024);
    assert_eq!(code.len(), 24 * 1024);
    let start = Instant::now();
    let first = analyze_mev_router(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 5,
        "adversarial analysis took too long: {elapsed:?}"
    );
    let second = analyze_mev_router(&code);
    assert_eq!(first, second);
    assert_eq!(first.raw_len, 24 * 1024);
    assert_eq!(first.codehash, keccak256_hex(&code));
}

fn selector_of(signature: &str) -> u32 {
    let hash = keccak256_hex(signature.as_bytes());
    let bytes = decode_hex_bytecode(&hash[..10]).expect("selector hex");
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[test]
fn selectors_match_keccak256_signatures() {
    assert_eq!(
        SELECTOR_UNISWAP_V2_SWAP,
        selector_of("swap(uint256,uint256,address,bytes)")
    );
    assert_eq!(
        SELECTOR_UNISWAP_V3_SWAP,
        selector_of("swap(address,bool,int256,uint160,bytes)")
    );
    assert_eq!(SELECTOR_WETH_DEPOSIT, selector_of("deposit()"));
    assert_eq!(SELECTOR_WETH_WITHDRAW, selector_of("withdraw(uint256)"));
    assert_eq!(SELECTOR_BALANCE_OF, selector_of("balanceOf(address)"));
    assert_eq!(SELECTOR_MULTICALL_BYTES, selector_of("multicall(bytes[])"));
    assert_eq!(
        SELECTOR_MULTICALL_BYTES_VALUE,
        selector_of("multicall(uint256,bytes[])")
    );
    assert_eq!(
        SELECTOR_AGGREGATE3,
        selector_of("aggregate3((address,bool,bytes)[])")
    );
    assert_eq!(
        SELECTOR_AGGREGATE3_VALUE,
        selector_of("aggregate3Value((address,bool,uint256,bytes)[])")
    );
}

#[test]
fn compact_shr240_dispatcher_recovers_sorted_two_byte_commands() {
    let (code, labels) =
        compact_dispatch_fixture(CompactDispatchKind::Shr240, [0x0102, 0x0000, 0x00ff]);
    let report = analyze_mev_router(&code);
    assert_eq!(report.class, ContractClass::CompactCommandRouter);
    assert_eq!(
        report.compact_dispatch_kinds,
        vec![CompactDispatchKind::Shr240]
    );
    assert_eq!(
        command_tuples(&report),
        vec![
            (0x0000, labels["cmd0"]),
            (0x00ff, labels["cmd255"]),
            (0x0102, labels["cmd258"]),
        ]
    );
    assert!(report.compact_commands.windows(2).all(|w| w[0] < w[1]));
    let insns = disassemble(&code);
    for cmd in &report.compact_commands {
        assert!(
            insns
                .iter()
                .any(|i| i.pc == cmd.target_pc && i.opcode.byte == 0x5b),
            "target pc must be a JUMPDEST"
        );
    }
}

#[test]
fn standard_shr224_and_div224_dispatchers_are_not_compact() {
    for code in [erc20_fixture(), div224_dispatcher_fixture()] {
        let report = analyze_mev_router(&code);
        assert!(report.compact_dispatch_kinds.is_empty());
        assert!(report.compact_commands.is_empty());
        assert_eq!(report.class, ContractClass::StandardContract);
    }
}

#[test]
fn eip1967_payable_fallback_proxy_single_delegatecall_is_not_flagged() {
    let code = eip1967_payable_proxy_fixture();
    let report = analyze_mev_router(&code);
    assert!(!report.multicall.has_delegatecall_in_loop);
    assert!(!report.multicall.is_multicall_router);
    assert!(report.multicall.loop_pcs.is_empty());
    assert!(report.multicall.delegatecall_loop_pcs.is_empty());
    assert_eq!(report.multicall.safety, MulticallSafety::NotApplicable);
    assert!(report.findings.is_empty());
    assert_eq!(report.class, ContractClass::StandardContract);
    let (analysis, _insns, _cfg) = analyze_bytecode(&code);
    assert!(analysis.proxy.has_delegatecall);
}

#[test]
fn coinbase_zero_value_call_is_not_bribe_but_nonzero_and_symbolic_are() {
    let report = analyze_mev_router(&mixed_coinbase_calls_fixture());
    let bribes: Vec<Option<u64>> = report
        .builder_bribes
        .iter()
        .map(|bribe| bribe.static_value)
        .collect();
    assert_eq!(bribes, vec![Some(0x10), None]);
    assert_eq!(report.builder_bribes.len(), 2);
    assert_eq!(report.class, ContractClass::MevSearcherBot);
}

#[test]
fn selfbalance_profit_assertion_guard_is_detected() {
    let report = analyze_mev_router(&selfbalance_profit_fixture());
    assert!(report.mev_signals.has_profit_assertion_guard);
    assert!(!report.mev_signals.uses_coinbase);
}

#[test]
fn callvalue_iszero_guard_with_revert_fallthrough_certifies_safe() {
    let report = analyze_mev_router(&multicall_iszero_guard_fixture(SELECTOR_MULTICALL_BYTES));
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert!(report.multicall.has_delegatecall_in_loop);
    assert!(report.multicall.has_callvalue_zero_guard);
    assert_eq!(report.multicall.safety, MulticallSafety::Safe);
    assert_eq!(
        report.multicall.safety_reason.as_deref(),
        Some("callvalue_guarded_delegatecall_loop")
    );
    assert!(report.findings.is_empty());
}

#[test]
fn callvalue_inverted_polarity_guard_is_still_critical() {
    let report = analyze_mev_router(&multicall_inverted_callvalue_guard_fixture(
        SELECTOR_MULTICALL_BYTES,
    ));
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert!(report.multicall.has_delegatecall_in_loop);
    assert!(!report.multicall.has_callvalue_zero_guard);
    assert_eq!(report.multicall.safety, MulticallSafety::Critical);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::PayableDelegatecallLoop
    );
}

#[test]
fn only_owner_guarded_payable_delegatecall_loop_remains_critical() {
    let report = analyze_mev_router(&only_owner_payable_multicall_fixture(
        SELECTOR_MULTICALL_BYTES,
    ));
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert!(report.multicall.has_delegatecall_in_loop);
    assert!(!report.multicall.has_callvalue_zero_guard);
    assert_eq!(report.multicall.safety, MulticallSafety::Critical);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::PayableDelegatecallLoop
    );
}

#[test]
fn call_only_multicall_loop_is_certified_safe() {
    let report = analyze_mev_router(&multicall_call_loop_fixture(SELECTOR_MULTICALL_BYTES));
    assert_eq!(report.class, ContractClass::MulticallRouter);
    assert!(report.multicall.has_call_in_loop);
    assert!(!report.multicall.has_delegatecall_in_loop);
    assert!(!report.multicall.has_staticcall_in_loop);
    assert_eq!(report.multicall.safety, MulticallSafety::Safe);
    assert_eq!(
        report.multicall.safety_reason.as_deref(),
        Some("call_only_batch_loop_or_selector")
    );
    assert!(report.findings.is_empty());
}

#[test]
fn multicall_deadline_and_aggregate3value_selectors_are_recognized() {
    for selector in [SELECTOR_MULTICALL_BYTES_VALUE, SELECTOR_AGGREGATE3_VALUE] {
        let report = analyze_mev_router(&multicall_call_loop_fixture(selector));
        assert_eq!(report.class, ContractClass::MulticallRouter);
        assert_eq!(
            report.multicall.selectors,
            vec![format!("0x{selector:08x}")]
        );
    }
}

#[test]
fn unreachable_data_section_coinbase_and_basefee_bytes_are_not_false_positives() {
    let code = data_section_non_fp_fixture();
    let report = analyze_mev_router(&code);
    assert_eq!(report.raw_len, code.len());
    assert_eq!(report.mev_signals, MevSignals::default());
    assert!(!report.mev_signals.uses_coinbase);
    assert!(!report.mev_signals.checks_basefee);
    assert!(report.builder_bribes.is_empty());
    assert!(report.dex_calls.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.class, ContractClass::StandardContract);
}

#[test]
fn json_report_is_deterministic_and_structured_for_all_fixtures() {
    let (compact_code, _) = compact_dispatch_fixture(CompactDispatchKind::Byte0, [0, 1, 2]);
    let (mev_code, _) = mev_bot_fixture();
    let fixtures = [
        compact_code,
        mev_code,
        multicall_fixture(SELECTOR_MULTICALL_BYTES, false, false),
        multicall_fixture(SELECTOR_MULTICALL_BYTES, true, false),
        multicall_fixture(SELECTOR_AGGREGATE3, false, true),
        erc20_fixture(),
        Vec::new(),
    ];
    for code in fixtures {
        let first = analyze_mev_router(&code);
        let second = analyze_mev_router(&code);
        assert_eq!(first, second);
        let json_a = report_to_json(&first);
        let json_b = report_to_json(&second);
        assert_eq!(json_a, json_b);
        let parsed: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON");
        assert!(parsed.get("class").is_some());
        assert!(parsed.get("compact_commands").is_some());
        assert!(parsed.get("builder_bribes").is_some());
        assert!(parsed.get("mev_signals").is_some());
        assert!(parsed.get("dex_calls").is_some());
        assert!(parsed.get("multicall").is_some());
        assert!(parsed.get("findings").is_some());
    }
}
