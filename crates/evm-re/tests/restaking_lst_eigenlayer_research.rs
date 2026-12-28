//! Stage-3 research prototype: stateless security analyzer for Ethereum Beacon staking,
//! Liquid Staking Tokens (LSTs), EigenLayer restaking and withdrawal queues.
//!
//! This file is intentionally self-contained so it stays conflict-free with Wave-1 work.
//! It reuses the public disassembler, CFG, dispatcher and metadata-stripping APIs from
//! `evm_re` and only analyzes statically reachable executable code.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::{analyze_bytecode, keccak256_hex};
use serde::Serialize;

// ---------------------------------------------------------------------------
// Canonical constants
// ---------------------------------------------------------------------------

/// Canonical Ethereum Beacon Deposit Contract address, padded to 20 bytes.
const BEACON_DEPOSIT_ADDRESS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30,
    0x3d, 0x77, 0x05, 0xfa,
];

const SEL_DEPOSIT: u32 = 0x2289_5118; // deposit(bytes,bytes,bytes,bytes32)
const SEL_DEPOSIT_INTO_STRATEGY: u32 = 0xe7a0_50aa; // depositIntoStrategy(address,address,uint256)
const SEL_QUEUE_WITHDRAWALS: u32 = 0x0dd8_dd02; // queueWithdrawals((address[],uint256[],address)[])
const SEL_QUEUE_WITHDRAWALS_V2: u32 = 0xf4ef_a83e; // queueWithdrawals((address[],uint256[],address,address)[])
const SEL_COMPLETE_QUEUED_WITHDRAWALS: u32 = 0x4403_95c6; // completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[],address[][],bool[])
const SEL_COMPLETE_QUEUED_WITHDRAWALS_V2: u32 = 0x5f34_3215; // completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[])
const SEL_SUBMIT: u32 = 0xa190_3eab; // submit(address)
const SEL_GET_SHARES_BY_POOLED_ETH: u32 = 0x1920_8451; // getSharesByPooledEth(uint256)
const SEL_GET_POOLED_ETH_BY_SHARES: u32 = 0x7a28_fb88; // getPooledEthByShares(uint256)
const SEL_REQUEST_WITHDRAWALS: u32 = 0xd668_1042; // requestWithdrawals(uint256[],address)
const SEL_REQUEST_WITHDRAWAL: u32 = 0x9ee6_79e8; // requestWithdrawal(uint256)
const SEL_CLAIM_WITHDRAWAL: u32 = 0xf844_4436; // claimWithdrawal(uint256)
const SEL_CLAIM_WITHDRAWALS: u32 = 0x48e3_0f54; // claimWithdrawals(uint256[])

const MAX_FUNCTIONS_ANALYZED: usize = 128;
const MAX_BLOCKS_PER_FUNCTION: usize = 512;
const MAX_BLOCKS_CONTRACT_SCAN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorCategory {
    BeaconDeposit,
    EigenStrategy,
    EigenDelegation,
    Lst,
    WithdrawalQueue,
}

impl SelectorCategory {
    fn label(self) -> &'static str {
        match self {
            SelectorCategory::BeaconDeposit => "beacon_deposit",
            SelectorCategory::EigenStrategy => "eigenlayer_strategy_manager",
            SelectorCategory::EigenDelegation => "eigenlayer_delegation_manager",
            SelectorCategory::Lst => "lst",
            SelectorCategory::WithdrawalQueue => "withdrawal_queue",
        }
    }
}

struct KnownSelector {
    selector: u32,
    signature: &'static str,
    category: SelectorCategory,
}

const KNOWN_SELECTORS: &[KnownSelector] = &[
    KnownSelector {
        selector: SEL_DEPOSIT,
        signature: "deposit(bytes,bytes,bytes,bytes32)",
        category: SelectorCategory::BeaconDeposit,
    },
    KnownSelector {
        selector: SEL_DEPOSIT_INTO_STRATEGY,
        signature: "depositIntoStrategy(address,address,uint256)",
        category: SelectorCategory::EigenStrategy,
    },
    KnownSelector {
        selector: SEL_QUEUE_WITHDRAWALS,
        signature: "queueWithdrawals((address[],uint256[],address)[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_QUEUE_WITHDRAWALS_V2,
        signature: "queueWithdrawals((address[],uint256[],address,address)[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_COMPLETE_QUEUED_WITHDRAWALS,
        signature: "completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[],address[][],bool[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_COMPLETE_QUEUED_WITHDRAWALS_V2,
        signature: "completeQueuedWithdrawals((address[],uint256[],address,address,uint256[],uint256[])[])",
        category: SelectorCategory::EigenDelegation,
    },
    KnownSelector {
        selector: SEL_SUBMIT,
        signature: "submit(address)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_GET_SHARES_BY_POOLED_ETH,
        signature: "getSharesByPooledEth(uint256)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_GET_POOLED_ETH_BY_SHARES,
        signature: "getPooledEthByShares(uint256)",
        category: SelectorCategory::Lst,
    },
    KnownSelector {
        selector: SEL_REQUEST_WITHDRAWALS,
        signature: "requestWithdrawals(uint256[],address)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_REQUEST_WITHDRAWAL,
        signature: "requestWithdrawal(uint256)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_CLAIM_WITHDRAWAL,
        signature: "claimWithdrawal(uint256)",
        category: SelectorCategory::WithdrawalQueue,
    },
    KnownSelector {
        selector: SEL_CLAIM_WITHDRAWALS,
        signature: "claimWithdrawals(uint256[])",
        category: SelectorCategory::WithdrawalQueue,
    },
];

fn is_claim_selector(selector: u32) -> bool {
    matches!(
        selector,
        SEL_CLAIM_WITHDRAWAL
            | SEL_CLAIM_WITHDRAWALS
            | SEL_COMPLETE_QUEUED_WITHDRAWALS
            | SEL_COMPLETE_QUEUED_WITHDRAWALS_V2
    )
}

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum ContractClassification {
    BeaconStakingPool,
    LiquidStakingToken,
    EigenLayerRestaking,
    WithdrawalQueue,
    Other,
}

/// Severity variant order is the ranking order: Critical > High > Medium > Info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct EntrypointHit {
    selector: String,
    signature: String,
    category: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SecurityFinding {
    id: String,
    severity: Severity,
    function_selector: String,
    entry_pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct RestakingSecurityReport {
    schema_version: &'static str,
    codehash: String,
    bytecode_len: usize,
    classification: ContractClassification,
    beacon_deposit_address_detected: bool,
    beacon_deposit_selector_detected: bool,
    eigenlayer_strategy_manager_detected: bool,
    eigenlayer_delegation_manager_detected: bool,
    detected_entrypoints: Vec<EntrypointHit>,
    functions_analyzed: usize,
    findings: Vec<SecurityFinding>,
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

fn selector_from_hex(selector: &str) -> Option<u32> {
    let raw = selector.strip_prefix("0x")?;
    u32::from_str_radix(raw, 16).ok()
}

fn pushed_selector4(insn: &Instruction) -> Option<u32> {
    if (0x60..=0x63).contains(&insn.opcode.byte) {
        let bytes = insn.imm_as_selector4()?;
        Some(u32::from_be_bytes(bytes))
    } else {
        None
    }
}

fn push_is_beacon_address(insn: &Instruction) -> bool {
    if !insn.opcode.is_push() || insn.immediate.is_empty() || insn.immediate.len() > 32 {
        return false;
    }
    let Some(word) = insn.imm_as_word32() else {
        return false;
    };
    word[12..32] == BEACON_DEPOSIT_ADDRESS
}

fn reachable_instruction_refs<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> Vec<&'a Instruction> {
    let mut out = Vec::new();
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for insn in &insns[block.insn_start..block.insn_end] {
                out.push(insn);
            }
        }
    }
    out
}

fn block_reaches_revert(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if depth == 0 || block.edges.len() != 1 {
        return false;
    }
    let edge = &block.edges[0];
    matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough)
        && block_reaches_revert(cfg, edge.target_pc, depth - 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoolKind {
    Delay {
        true_when_early: bool,
    },
    CallerEq {
        true_when_equal: bool,
    },
    StorageNonZero {
        slot: Option<u64>,
        true_when_nonzero: bool,
    },
    StorageCmp {
        slot: Option<u64>,
    },
    Other,
}

impl BoolKind {
    fn negate(self) -> Self {
        match self {
            BoolKind::Delay { true_when_early } => BoolKind::Delay {
                true_when_early: !true_when_early,
            },
            BoolKind::CallerEq { true_when_equal } => BoolKind::CallerEq {
                true_when_equal: !true_when_equal,
            },
            BoolKind::StorageNonZero {
                slot,
                true_when_nonzero,
            } => BoolKind::StorageNonZero {
                slot,
                true_when_nonzero: !true_when_nonzero,
            },
            BoolKind::StorageCmp { slot } => BoolKind::StorageCmp { slot },
            BoolKind::Other => BoolKind::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sym {
    Other,
    Const(u64),
    Time,
    Caller,
    Storage(Option<u64>),
    Bool(BoolKind),
}

#[derive(Debug, Default)]
struct BlockFacts {
    sloads: Vec<(usize, Option<u64>)>,
    sstores: Vec<(usize, Option<u64>)>,
    tload_pcs: Vec<usize>,
    tstore_pcs: Vec<usize>,
    jumpi: Option<(usize, BoolKind)>,
}

fn pop_sym(stack: &mut Vec<Sym>) -> Sym {
    stack.pop().unwrap_or(Sym::Other)
}

fn slot_of(sym: Sym) -> Option<u64> {
    match sym {
        Sym::Const(v) => Some(v),
        _ => None,
    }
}

fn simulate_block(insns: &[Instruction], block: &BasicBlock) -> BlockFacts {
    let mut facts = BlockFacts::default();
    let mut stack: Vec<Sym> = Vec::new();
    let slice = &insns[block.insn_start..block.insn_end];
    for insn in slice {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(Sym::Const(0)),
            0x60..=0x7f => stack.push(insn.imm_as_u64().map(Sym::Const).unwrap_or(Sym::Other)),
            0x42 | 0x43 => stack.push(Sym::Time),
            0x33 => stack.push(Sym::Caller),
            0x54 => {
                let key = pop_sym(&mut stack);
                let slot = slot_of(key);
                facts.sloads.push((insn.pc, slot));
                stack.push(Sym::Storage(slot));
            }
            0x55 => {
                let key = pop_sym(&mut stack);
                let _value = pop_sym(&mut stack);
                facts.sstores.push((insn.pc, slot_of(key)));
            }
            0x5c => {
                let _key = pop_sym(&mut stack);
                facts.tload_pcs.push(insn.pc);
                stack.push(Sym::Other);
            }
            0x5d => {
                let _key = pop_sym(&mut stack);
                let _value = pop_sym(&mut stack);
                facts.tstore_pcs.push(insn.pc);
            }
            0x14 => {
                let a = pop_sym(&mut stack);
                let b = pop_sym(&mut stack);
                let out = match (a, b) {
                    (Sym::Caller, Sym::Caller) => Sym::Bool(BoolKind::Other),
                    (Sym::Caller, _) | (_, Sym::Caller) => Sym::Bool(BoolKind::CallerEq {
                        true_when_equal: true,
                    }),
                    (Sym::Storage(slot), Sym::Const(0)) | (Sym::Const(0), Sym::Storage(slot)) => {
                        Sym::Bool(BoolKind::StorageNonZero {
                            slot,
                            true_when_nonzero: false,
                        })
                    }
                    (Sym::Storage(slot), Sym::Const(_)) | (Sym::Const(_), Sym::Storage(slot)) => {
                        Sym::Bool(BoolKind::StorageCmp { slot })
                    }
                    (Sym::Const(x), Sym::Const(y)) => Sym::Const(if x == y { 1 } else { 0 }),
                    _ => Sym::Bool(BoolKind::Other),
                };
                stack.push(out);
            }
            0x10 | 0x11 => {
                let a = pop_sym(&mut stack);
                let second = pop_sym(&mut stack);
                let is_lt = b == 0x10;
                let out = match (a, second) {
                    (Sym::Time, other) if other != Sym::Time => Sym::Bool(BoolKind::Delay {
                        true_when_early: is_lt,
                    }),
                    (other, Sym::Time) if other != Sym::Time => Sym::Bool(BoolKind::Delay {
                        true_when_early: !is_lt,
                    }),
                    _ => Sym::Bool(BoolKind::Other),
                };
                stack.push(out);
            }
            0x15 => {
                let a = pop_sym(&mut stack);
                let out = match a {
                    Sym::Bool(kind) => Sym::Bool(kind.negate()),
                    Sym::Storage(slot) => Sym::Bool(BoolKind::StorageNonZero {
                        slot,
                        true_when_nonzero: false,
                    }),
                    Sym::Const(x) => Sym::Const(if x == 0 { 1 } else { 0 }),
                    _ => Sym::Bool(BoolKind::Other),
                };
                stack.push(out);
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = stack
                    .len()
                    .checked_sub(depth + 1)
                    .and_then(|idx| stack.get(idx).copied())
                    .unwrap_or(Sym::Other);
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let len = stack.len();
                if len > depth {
                    stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x57 => {
                let _dest = pop_sym(&mut stack);
                let cond = pop_sym(&mut stack);
                let kind = match cond {
                    Sym::Bool(kind) => kind,
                    Sym::Storage(slot) => BoolKind::StorageNonZero {
                        slot,
                        true_when_nonzero: true,
                    },
                    _ => BoolKind::Other,
                };
                facts.jumpi = Some((insn.pc, kind));
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                for _ in 0..insn.opcode.inputs {
                    pop_sym(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Sym::Other);
                }
            }
        }
    }
    facts
}

fn block_jumpi_branches(cfg: &ControlFlowGraph, block: &BasicBlock) -> (bool, bool) {
    let mut true_reverts = false;
    let mut false_reverts = false;
    for edge in &block.edges {
        match edge.kind {
            EdgeKind::ConditionalJumpTrue => {
                true_reverts |= block_reaches_revert(cfg, edge.target_pc, 2);
            }
            EdgeKind::ConditionalJumpFalse => {
                false_reverts |= block_reaches_revert(cfg, edge.target_pc, 2);
            }
            _ => {}
        }
    }
    (true_reverts, false_reverts)
}

fn compute_dominators(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    entry_pc: usize,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    if !reachable.contains(&entry_pc) {
        return dom;
    }
    for &pc in reachable {
        if pc == entry_pc {
            dom.insert(pc, BTreeSet::from([pc]));
        } else {
            dom.insert(pc, reachable.clone());
        }
    }
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &other in reachable {
        if let Some(block) = cfg.blocks.get(&other) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().push(other);
                }
            }
        }
    }
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds < MAX_BLOCKS_PER_FUNCTION {
        changed = false;
        rounds += 1;
        for &pc in reachable {
            if pc == entry_pc {
                continue;
            }
            let Some(block_preds) = preds.get(&pc) else {
                continue;
            };
            let mut iter = block_preds.iter().copied();
            let Some(first) = iter.next() else {
                continue;
            };
            let mut new_dom = dom.get(&first).cloned().unwrap_or_default();
            for pred in iter {
                if let Some(pred_dom) = dom.get(&pred) {
                    new_dom = new_dom.intersection(pred_dom).copied().collect();
                }
            }
            new_dom.insert(pc);
            if dom.get(&pc) != Some(&new_dom) {
                dom.insert(pc, new_dom);
                changed = true;
            }
        }
    }
    dom
}

fn guard_dominates_call(
    guard_block_pc: usize,
    guard_insn_pc: usize,
    call_block_pc: usize,
    call_insn_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    if guard_block_pc == call_block_pc {
        guard_insn_pc < call_insn_pc
    } else {
        dominators
            .get(&call_block_pc)
            .is_some_and(|set| set.contains(&guard_block_pc))
    }
}

fn instruction_block_pc(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    insns: &[Instruction],
    target_pc: usize,
) -> Option<usize> {
    reachable.iter().copied().find(|&pc| {
        cfg.blocks.get(&pc).is_some_and(|block| {
            insns[block.insn_start..block.insn_end]
                .iter()
                .any(|insn| insn.pc == target_pc)
        })
    })
}

struct FunctionBlockFacts {
    block_pc: usize,
    facts: BlockFacts,
    true_reverts: bool,
    false_reverts: bool,
}

fn find_delay_guard(
    blocks: &[FunctionBlockFacts],
    call_block_pc: Option<usize>,
    call_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    let Some(call_block_pc) = call_block_pc else {
        return false;
    };
    for block in blocks {
        let Some((jumpi_pc, kind)) = block.facts.jumpi else {
            continue;
        };
        let BoolKind::Delay { true_when_early } = kind else {
            continue;
        };
        let safe =
            (true_when_early && block.true_reverts) || (!true_when_early && block.false_reverts);
        if !safe {
            continue;
        }
        if guard_dominates_call(block.block_pc, jumpi_pc, call_block_pc, call_pc, dominators) {
            return true;
        }
    }
    false
}

fn find_caller_guard(
    blocks: &[FunctionBlockFacts],
    call_block_pc: Option<usize>,
    call_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    let Some(call_block_pc) = call_block_pc else {
        return false;
    };
    for block in blocks {
        let Some((jumpi_pc, kind)) = block.facts.jumpi else {
            continue;
        };
        let BoolKind::CallerEq { true_when_equal } = kind else {
            continue;
        };
        let safe =
            (!true_when_equal && block.true_reverts) || (true_when_equal && block.false_reverts);
        if !safe {
            continue;
        }
        if guard_dominates_call(block.block_pc, jumpi_pc, call_block_pc, call_pc, dominators) {
            return true;
        }
    }
    false
}

fn slots_match(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    }
}

fn claim_guard_slots(
    blocks: &[FunctionBlockFacts],
    call_block_pc: Option<usize>,
    call_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> Vec<Option<u64>> {
    let Some(call_block_pc) = call_block_pc else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    for block in blocks {
        let Some((jumpi_pc, kind)) = block.facts.jumpi else {
            continue;
        };
        let BoolKind::StorageNonZero {
            slot,
            true_when_nonzero,
        } = kind
        else {
            continue;
        };
        let reverts_on_claimed = (true_when_nonzero && block.true_reverts)
            || (!true_when_nonzero && block.false_reverts);
        if !reverts_on_claimed {
            continue;
        }
        if guard_dominates_call(block.block_pc, jumpi_pc, call_block_pc, call_pc, dominators) {
            slots.push(slot);
        }
    }
    slots
}

fn pre_call_sstores(
    blocks: &[FunctionBlockFacts],
    call_block_pc: Option<usize>,
    call_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> Vec<Option<u64>> {
    let Some(call_block_pc) = call_block_pc else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    for block in blocks {
        for &(pc, slot) in &block.facts.sstores {
            if guard_dominates_call(block.block_pc, pc, call_block_pc, call_pc, dominators) {
                slots.push(slot);
            }
        }
    }
    slots
}

fn post_call_sstores(blocks: &[FunctionBlockFacts], call_pc: usize) -> Vec<(usize, Option<u64>)> {
    let mut out = Vec::new();
    for block in blocks {
        for &(pc, slot) in &block.facts.sstores {
            if pc > call_pc {
                out.push((pc, slot));
            }
        }
    }
    out
}

fn has_storage_reentrancy_lock(
    blocks: &[FunctionBlockFacts],
    call_block_pc: Option<usize>,
    call_pc: usize,
    dominators: &BTreeMap<usize, BTreeSet<usize>>,
) -> bool {
    let Some(call_block_pc) = call_block_pc else {
        return false;
    };
    let pre_stores = pre_call_sstores(blocks, Some(call_block_pc), call_pc, dominators);
    let post_stores = post_call_sstores(blocks, call_pc);
    if pre_stores.is_empty() || post_stores.is_empty() {
        return false;
    }
    let mut guard_slots = Vec::new();
    for block in blocks {
        let Some((jumpi_pc, kind)) = block.facts.jumpi else {
            continue;
        };
        let slot = match kind {
            BoolKind::StorageNonZero { slot, .. } | BoolKind::StorageCmp { slot } => slot,
            _ => continue,
        };
        if guard_dominates_call(block.block_pc, jumpi_pc, call_block_pc, call_pc, dominators) {
            guard_slots.push(slot);
        }
    }
    post_stores.iter().any(|&(_, post_slot)| {
        pre_stores
            .iter()
            .any(|&pre_slot| slots_match(post_slot, pre_slot))
            && guard_slots
                .iter()
                .any(|&guard_slot| slots_match(post_slot, guard_slot))
    })
}

fn has_transient_reentrancy_lock(blocks: &[FunctionBlockFacts], call_pc: usize) -> bool {
    let has_tload_before = blocks
        .iter()
        .any(|block| block.facts.tload_pcs.iter().any(|&pc| pc < call_pc));
    let has_tstore_before = blocks
        .iter()
        .any(|block| block.facts.tstore_pcs.iter().any(|&pc| pc < call_pc));
    let has_tstore_after = blocks
        .iter()
        .any(|block| block.facts.tstore_pcs.iter().any(|&pc| pc > call_pc));
    has_tload_before && has_tstore_before && has_tstore_after
}

fn function_calls_beacon_deposit(body: &[&Instruction]) -> bool {
    let has_address = body.iter().any(|insn| push_is_beacon_address(insn));
    let has_selector = body
        .iter()
        .any(|insn| pushed_selector4(insn) == Some(SEL_DEPOSIT));
    let has_call = body.iter().any(|insn| insn.opcode.byte == 0xf1);
    has_address && has_selector && has_call
}

fn uses_calldata_credentials(body: &[&Instruction]) -> bool {
    body.iter()
        .any(|insn| matches!(insn.opcode.byte, 0x35 | 0x37))
}

/// A permissionless deposit router (Lido/RocketPool style) can safely accept arbitrary callers
/// when the withdrawal credentials are constructed by the contract itself from its own vault
/// address (e.g. `ADDRESS` plus a `0x01` execution-credential prefix) instead of trusting
/// calldata-supplied credentials.
fn uses_own_credentials(body: &[&Instruction]) -> bool {
    let has_address = body.iter().any(|insn| insn.opcode.byte == 0x30);
    if has_address {
        return true;
    }
    body.iter().any(|insn| {
        if !insn.opcode.is_push() {
            return false;
        }
        let credential_prefix_21 = insn.immediate.len() >= 21
            && insn.immediate[0] == 0x01
            && insn.immediate[1..].iter().any(|&b| b != 0);
        let credential_word = insn
            .imm_as_word32()
            .is_some_and(|word| word[0] == 0x01 && word[12..32].iter().any(|&b| b != 0));
        credential_prefix_21 || credential_word
    })
}

fn analyze_restaking_security(raw_bytecode: &[u8]) -> RestakingSecurityReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);

    let contract_reachable = cfg.reachable_from(0, MAX_BLOCKS_CONTRACT_SCAN);
    let contract_insns = reachable_instruction_refs(&insns, &cfg, &contract_reachable);

    let mut known_selectors: BTreeSet<u32> = BTreeSet::new();
    for insn in &contract_insns {
        if let Some(selector) = pushed_selector4(insn)
            && KNOWN_SELECTORS
                .iter()
                .any(|known| known.selector == selector)
        {
            known_selectors.insert(selector);
        }
    }

    let beacon_deposit_address_detected = contract_insns
        .iter()
        .any(|insn| push_is_beacon_address(insn));
    let beacon_deposit_selector_detected = known_selectors.contains(&SEL_DEPOSIT);
    let eigenlayer_strategy_manager_detected = known_selectors.contains(&SEL_DEPOSIT_INTO_STRATEGY);
    let eigenlayer_delegation_manager_detected = known_selectors.contains(&SEL_QUEUE_WITHDRAWALS)
        || known_selectors.contains(&SEL_QUEUE_WITHDRAWALS_V2)
        || known_selectors.contains(&SEL_COMPLETE_QUEUED_WITHDRAWALS)
        || known_selectors.contains(&SEL_COMPLETE_QUEUED_WITHDRAWALS_V2);

    let has_eigen = eigenlayer_strategy_manager_detected || eigenlayer_delegation_manager_detected;
    let has_withdrawal_queue = known_selectors.iter().any(|selector| {
        KNOWN_SELECTORS.iter().any(|known| {
            known.selector == *selector && known.category == SelectorCategory::WithdrawalQueue
        })
    });
    let has_lst = known_selectors.iter().any(|selector| {
        KNOWN_SELECTORS
            .iter()
            .any(|known| known.selector == *selector && known.category == SelectorCategory::Lst)
    });
    let has_beacon = beacon_deposit_address_detected || beacon_deposit_selector_detected;

    let classification = if has_eigen {
        ContractClassification::EigenLayerRestaking
    } else if has_withdrawal_queue {
        ContractClassification::WithdrawalQueue
    } else if has_lst {
        ContractClassification::LiquidStakingToken
    } else if has_beacon {
        ContractClassification::BeaconStakingPool
    } else {
        ContractClassification::Other
    };

    let mut detected_entrypoints: Vec<EntrypointHit> = known_selectors
        .iter()
        .filter_map(|selector| {
            KNOWN_SELECTORS
                .iter()
                .find(|known| known.selector == *selector)
                .map(|known| EntrypointHit {
                    selector: format!("0x{selector:08x}"),
                    signature: known.signature.to_string(),
                    category: known.category.label().to_string(),
                })
        })
        .collect();
    detected_entrypoints.sort();

    // Function entries come from the public dispatcher recovery. If there is executable code
    // but no recovered dispatcher, analyze PC 0 once so raw/direct snippets stay covered.
    let mut functions: Vec<(String, u32, usize)> = analysis
        .dispatch
        .functions
        .iter()
        .take(MAX_FUNCTIONS_ANALYZED)
        .filter_map(|function| {
            let selector = selector_from_hex(&function.selector)?;
            Some((function.selector.clone(), selector, function.entry_pc))
        })
        .collect();
    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        functions.push(("0x00000000".to_string(), 0, 0));
    }

    let mut findings: Vec<SecurityFinding> = Vec::new();
    for (selector_hex, selector, entry_pc) in &functions {
        let reachable = cfg.reachable_from(*entry_pc, MAX_BLOCKS_PER_FUNCTION);
        let body = reachable_instruction_refs(&insns, &cfg, &reachable);
        let is_claim = is_claim_selector(*selector);
        let beacon_deposit_call = function_calls_beacon_deposit(&body);
        if !is_claim && !beacon_deposit_call {
            continue;
        }

        let first_call_pc = body
            .iter()
            .find(|insn| insn.opcode.byte == 0xf1)
            .map(|insn| insn.pc);
        let call_block_pc = first_call_pc
            .and_then(|call_pc| instruction_block_pc(&cfg, &reachable, &insns, call_pc));
        let dominators = compute_dominators(&cfg, &reachable, *entry_pc);
        let block_facts: Vec<FunctionBlockFacts> = reachable
            .iter()
            .filter_map(|&pc| {
                let block = cfg.blocks.get(&pc)?;
                let facts = simulate_block(&insns, block);
                let (true_reverts, false_reverts) = block_jumpi_branches(&cfg, block);
                Some(FunctionBlockFacts {
                    block_pc: pc,
                    facts,
                    true_reverts,
                    false_reverts,
                })
            })
            .collect();

        if is_claim && let Some(call_pc) = first_call_pc {
            let delay_guard = find_delay_guard(&block_facts, call_block_pc, call_pc, &dominators);
            let claim_slots = claim_guard_slots(&block_facts, call_block_pc, call_pc, &dominators);
            let pre_stores = pre_call_sstores(&block_facts, call_block_pc, call_pc, &dominators);
            let has_double_claim_guard = claim_slots.iter().any(|&claim_slot| {
                pre_stores
                    .iter()
                    .any(|&pre_slot| slots_match(claim_slot, pre_slot))
            });
            let post_stores = post_call_sstores(&block_facts, call_pc);
            let sstore_after = !post_stores.is_empty();
            let reentrancy_lock = has_transient_reentrancy_lock(&block_facts, call_pc)
                || has_storage_reentrancy_lock(&block_facts, call_block_pc, call_pc, &dominators);

            if !delay_guard {
                findings.push(SecurityFinding {
                    id: "MissingWithdrawalDelay".to_string(),
                    severity: Severity::High,
                    function_selector: selector_hex.clone(),
                    entry_pc: *entry_pc,
                    detail: "withdrawal claim/complete performs an outbound CALL without a block.number/block.timestamp delay guard".to_string(),
                });
            }
            if !has_double_claim_guard {
                findings.push(SecurityFinding {
                    id: "MissingWithdrawalDoubleClaimGuard".to_string(),
                    severity: Severity::Critical,
                    function_selector: selector_hex.clone(),
                    entry_pc: *entry_pc,
                    detail: "withdrawal claim/complete lacks both a pre-transfer SLOAD guard and a pre-transfer SSTORE claimed/deleted mark on the same withdrawal-request slot".to_string(),
                });
            }
            if sstore_after && !reentrancy_lock {
                findings.push(SecurityFinding {
                    id: "WithdrawalReentrancy".to_string(),
                    severity: Severity::High,
                    function_selector: selector_hex.clone(),
                    entry_pc: *entry_pc,
                    detail: "withdrawal state is written after the outbound CALL without a storage or transient reentrancy lock".to_string(),
                });
            }
        }

        if beacon_deposit_call
            && uses_calldata_credentials(&body)
            && !uses_own_credentials(&body)
            && first_call_pc.is_some_and(|call_pc| {
                !find_caller_guard(&block_facts, call_block_pc, call_pc, &dominators)
            })
        {
            findings.push(SecurityFinding {
                id: "UnprotectedValidatorDeposit".to_string(),
                severity: Severity::Critical,
                function_selector: selector_hex.clone(),
                entry_pc: *entry_pc,
                detail: "public function forwards calldata credentials to the Beacon deposit contract without a CALLER owner/operator guard".to_string(),
            });
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.function_selector.cmp(&b.function_selector))
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
    });
    findings.dedup();

    RestakingSecurityReport {
        schema_version: "restaking-security/v1",
        codehash: analysis.codehash,
        bytecode_len: raw_bytecode.len(),
        classification,
        beacon_deposit_address_detected,
        beacon_deposit_selector_detected,
        eigenlayer_strategy_manager_detected,
        eigenlayer_delegation_manager_detected,
        detected_entrypoints,
        functions_analyzed: functions.len(),
        findings,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler helpers
// ---------------------------------------------------------------------------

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

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(value);
        self
    }

    fn push4(&mut self, value: u32) -> &mut Self {
        self.code.push(0x63);
        self.code.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn push_n(&mut self, bytes: &[u8]) -> &mut Self {
        assert!((1..=32).contains(&bytes.len()));
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.op(0x5f)
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let pc = self.code.len();
        self.code.push(0x5b);
        self.labels.insert(name.to_string(), pc);
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.code.push(0x61);
        let patch = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((patch, name.to_string()));
        self
    }

    fn jump(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.op(0x56)
    }

    fn jumpi(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.op(0x57)
    }

    fn build(mut self) -> Vec<u8> {
        for (patch, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unresolved asm label {name}"));
            let bytes = u16::try_from(target)
                .unwrap_or_else(|_| panic!("asm target out of range: {target}"))
                .to_be_bytes();
            self.code[patch..patch + 2].copy_from_slice(&bytes);
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(u32, &str)]) {
    asm.op(0x36).push1(4).op(0x10);
    asm.jumpi("dispatch_revert");
    asm.push0().op(0x35).push1(0xe0).op(0x1c);
    for (selector, label) in entries {
        asm.op(0x80).push4(*selector).op(0x14);
        asm.jumpi(label);
    }
    asm.jump("dispatch_revert");
}

fn finish_dispatcher(asm: &mut Asm) {
    asm.label("dispatch_revert").push0().push0().op(0xfd);
}

#[derive(Debug, Clone, Copy, Default)]
struct ClaimSpec {
    delay_guard: bool,
    inverted_delay_guard: bool,
    claim_check: bool,
    mark_before_call: bool,
    mark_after_call: bool,
    mark_other_slot: bool,
    event_timestamp: bool,
    storage_reentrancy_lock: bool,
    transient_reentrancy_lock: bool,
}

fn emit_claim_body(asm: &mut Asm, label: &str, spec: ClaimSpec) {
    let revert_label = format!("{label}_revert");
    asm.label(label);

    if spec.storage_reentrancy_lock {
        // require(lock != 2)
        asm.push1(0x10).op(0x54).push1(0x02).op(0x14);
        asm.jumpi(&revert_label);
        // lock = 2
        asm.push1(0x02).push1(0x10).op(0x55);
    }
    if spec.transient_reentrancy_lock {
        // require(tload(lock) == 0)
        asm.push1(0x11).op(0x5c);
        asm.jumpi(&revert_label);
        // tstore(lock, 1)
        asm.push1(0x01).push1(0x11).op(0x5d);
    }
    if spec.event_timestamp {
        // Emit block.timestamp in a LOG1 event only; not a delay comparison.
        asm.op(0x42).push1(0x00).op(0x52);
        asm.push1(0x01).push1(0x20).push1(0x00).op(0xa1);
    }
    if spec.delay_guard {
        // require(block.number >= unlock): LT(NUMBER, unlock) -> revert
        asm.push1(0x01).op(0x54).op(0x43).op(0x10);
        asm.jumpi(&revert_label);
    }
    if spec.inverted_delay_guard {
        // Inverted: GT(NUMBER, unlock) -> revert allows early withdrawals.
        asm.push1(0x01).op(0x54).op(0x43).op(0x11);
        asm.jumpi(&revert_label);
    }
    if spec.claim_check {
        // require(claimed[request] == 0)
        asm.push1(0x02).op(0x54);
        asm.jumpi(&revert_label);
    }
    let mark_slot = if spec.mark_other_slot { 0x03 } else { 0x02 };
    if spec.mark_before_call {
        // claimed = 1
        asm.push1(0x01).push1(mark_slot).op(0x55);
    }

    // Outbound ETH/token CALL (retSize, retOffset, argsSize, argsOffset, value, to, gas).
    asm.push0()
        .push0()
        .push0()
        .push0()
        .push1(0x01)
        .push1(0x04)
        .op(0x5a)
        .op(0xf1)
        .op(0x50);

    if spec.mark_after_call {
        asm.push1(0x01).push1(mark_slot).op(0x55);
    }
    if spec.storage_reentrancy_lock {
        asm.push1(0x01).push1(0x10).op(0x55);
    }
    if spec.transient_reentrancy_lock {
        asm.push0().push1(0x11).op(0x5d);
    }
    asm.op(0x00);

    asm.label(&revert_label).push0().push0().op(0xfd);
}

fn build_withdrawal_claim(selector: u32, spec: ClaimSpec) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(selector, "claim")]);
    emit_claim_body(&mut asm, "claim", spec);
    finish_dispatcher(&mut asm);
    asm.build()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BeaconGuard {
    None,
    Correct,
    Inverted,
}

fn emit_beacon_deposit_body(
    asm: &mut Asm,
    label: &str,
    guard: BeaconGuard,
    own_credentials: bool,
    address_bytes: &[u8],
) {
    let revert_label = format!("{label}_revert");
    asm.label(label);

    match guard {
        BeaconGuard::None => {}
        BeaconGuard::Correct => {
            // require(msg.sender == operator)
            asm.op(0x33).push1(0x01).op(0x14).op(0x15);
            asm.jumpi(&revert_label);
        }
        BeaconGuard::Inverted => {
            // Inverted: revert when msg.sender == operator, leaving everyone else unguarded.
            asm.op(0x33).push1(0x01).op(0x14);
            asm.jumpi(&revert_label);
        }
    }

    if own_credentials {
        // Build 0x01 || 11 zero bytes || address(this) withdrawal credentials in memory.
        asm.op(0x30).push1(0x58).op(0x1b);
        asm.push1(0x01).push1(0xf8).op(0x1b);
        asm.op(0x17);
        asm.push1(0x80).op(0x52);
        // Untrusted calldata is still used for pubkey/signature, not credentials.
        asm.push1(0x04).op(0x35).op(0x50);
    } else {
        // Read credentials from calldata and stage the deposit selector.
        asm.push1(0x04).op(0x35).op(0x50);
    }
    asm.push4(SEL_DEPOSIT).push0().op(0x52);

    // CALL beaconContract.deposit{value: 1}(...).
    asm.push0()
        .push0()
        .push0()
        .push0()
        .push1(0x01)
        .push_n(address_bytes)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);

    asm.label(&revert_label).push0().push0().op(0xfd);
}

fn build_beacon_deposit_with(
    guard: BeaconGuard,
    own_credentials: bool,
    address_bytes: &[u8],
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(0x1234_5678, "deposit_wrapper")]);
    emit_beacon_deposit_body(
        &mut asm,
        "deposit_wrapper",
        guard,
        own_credentials,
        address_bytes,
    );
    finish_dispatcher(&mut asm);
    asm.build()
}

fn build_beacon_deposit(guarded: bool, address_bytes: &[u8]) -> Vec<u8> {
    let guard = if guarded {
        BeaconGuard::Correct
    } else {
        BeaconGuard::None
    };
    build_beacon_deposit_with(guard, false, address_bytes)
}

fn finding_ids(report: &RestakingSecurityReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_exact_keccak256_signatures() {
    for known in KNOWN_SELECTORS {
        let hash = keccak256_hex(known.signature.as_bytes());
        let expected = format!("0x{:08x}", known.selector);
        assert_eq!(
            &hash[..10],
            expected,
            "selector mismatch for {}",
            known.signature
        );
    }
    assert_eq!(format!("{SEL_DEPOSIT:08x}"), "22895118");
    assert_eq!(format!("{SEL_SUBMIT:08x}"), "a1903eab");
    assert!(Severity::Critical < Severity::High);
    assert!(Severity::High < Severity::Medium);
    assert!(Severity::Medium < Severity::Info);
}

#[test]
fn sound_withdrawal_queue_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::WithdrawalQueue
    );
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
    assert!(report.functions_analyzed >= 1);
}

#[test]
fn missing_withdrawal_delay_flags_high() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: false,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::WithdrawalQueue
    );
    assert_eq!(finding_ids(&report), vec!["MissingWithdrawalDelay"]);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].function_selector, "0xf8444436");
}

#[test]
fn missing_double_claim_guard_flags_critical() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: false,
            mark_before_call: false,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn post_call_state_update_flags_reentrancy_and_double_claim() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard", "WithdrawalReentrancy",]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[1].severity, Severity::High);
}

#[test]
fn nonreentrant_locked_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            storage_reentrancy_lock: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn transient_locked_claim_is_safe() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            transient_reentrancy_lock: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn guarded_beacon_deposit_push20_is_safe() {
    let code = build_beacon_deposit(true, &BEACON_DEPOSIT_ADDRESS);
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(report.beacon_deposit_address_detected);
    assert!(report.beacon_deposit_selector_detected);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn unprotected_beacon_deposit_push16_is_critical() {
    let code = build_beacon_deposit(false, &BEACON_DEPOSIT_ADDRESS[4..]);
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(report.beacon_deposit_address_detected);
    assert_eq!(finding_ids(&report), vec!["UnprotectedValidatorDeposit"]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].function_selector, "0x12345678");
}

#[test]
fn beacon_deposit_address_push_widths_detected() {
    let mut padded32 = [0u8; 32];
    padded32[12..32].copy_from_slice(&BEACON_DEPOSIT_ADDRESS);

    let variants: Vec<&[u8]> = vec![
        &BEACON_DEPOSIT_ADDRESS[4..], // PUSH16
        &BEACON_DEPOSIT_ADDRESS,      // PUSH20
        &padded32,                    // PUSH32
    ];
    for bytes in variants {
        let mut asm = Asm::new();
        asm.push_n(bytes).push4(SEL_DEPOSIT).op(0x00);
        let report = analyze_restaking_security(&asm.build());
        assert!(
            report.beacon_deposit_address_detected,
            "width {} not detected",
            bytes.len()
        );
        assert_eq!(
            report.classification,
            ContractClassification::BeaconStakingPool
        );
        assert!(report.findings.is_empty());
    }
}

#[test]
fn eigenlayer_restaking_entrypoints_detected() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_DEPOSIT_INTO_STRATEGY, "deposit_strategy"),
            (SEL_QUEUE_WITHDRAWALS, "queue"),
            (SEL_COMPLETE_QUEUED_WITHDRAWALS, "complete"),
        ],
    );
    asm.label("deposit_strategy").op(0x00);
    asm.label("queue").op(0x00);
    asm.label("complete").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(
        report.classification,
        ContractClassification::EigenLayerRestaking
    );
    assert!(report.eigenlayer_strategy_manager_detected);
    assert!(report.eigenlayer_delegation_manager_detected);
    assert_eq!(report.detected_entrypoints.len(), 3);
    assert!(report.findings.is_empty());
}

#[test]
fn complete_queued_withdrawals_claim_is_audited() {
    let code = build_withdrawal_claim(
        SEL_COMPLETE_QUEUED_WITHDRAWALS,
        ClaimSpec {
            delay_guard: false,
            claim_check: false,
            mark_before_call: false,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::EigenLayerRestaking
    );
    assert_eq!(
        finding_ids(&report),
        vec![
            "MissingWithdrawalDoubleClaimGuard",
            "MissingWithdrawalDelay",
        ]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[1].severity, Severity::High);
}

#[test]
fn lst_share_conversion_entrypoints_detected() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (SEL_SUBMIT, "submit"),
            (SEL_GET_SHARES_BY_POOLED_ETH, "shares"),
            (SEL_GET_POOLED_ETH_BY_SHARES, "pooled"),
        ],
    );
    asm.label("submit").op(0x00);
    asm.label("shares").op(0x00);
    asm.label("pooled").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(
        report.classification,
        ContractClassification::LiquidStakingToken
    );
    let selectors: Vec<&str> = report
        .detected_entrypoints
        .iter()
        .map(|hit| hit.selector.as_str())
        .collect();
    assert!(selectors.contains(&"0xa1903eab"));
    assert!(selectors.contains(&"0x19208451"));
    assert!(selectors.contains(&"0x7a28fb88"));
    assert!(report.findings.is_empty());
}

#[test]
fn plain_erc20_negative_control() {
    let mut asm = Asm::new();
    emit_dispatcher(
        &mut asm,
        &[
            (0x1816_0ddd, "total_supply"),
            (0x70a0_8231, "balance_of"),
            (0xa905_9cbb, "transfer"),
        ],
    );
    asm.label("total_supply").op(0x00);
    asm.label("balance_of").op(0x00);
    asm.label("transfer").op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());

    assert_eq!(report.classification, ContractClassification::Other);
    assert!(report.detected_entrypoints.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn trailing_unreachable_data_section_not_flagged() {
    let mut code = vec![0x00]; // STOP: everything after is unreachable data
    code.extend_from_slice(&[0x6f]);
    code.extend_from_slice(&BEACON_DEPOSIT_ADDRESS[4..]);
    code.extend_from_slice(&[0x63]);
    code.extend_from_slice(&SEL_DEPOSIT.to_be_bytes());
    code.extend_from_slice(&[0x63]);
    code.extend_from_slice(&SEL_CLAIM_WITHDRAWAL.to_be_bytes());
    code.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x60, 0x01, 0x73]);
    code.extend_from_slice(&BEACON_DEPOSIT_ADDRESS);
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);

    let report = analyze_restaking_security(&code);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(!report.beacon_deposit_address_detected);
    assert!(!report.beacon_deposit_selector_detected);
    assert!(report.findings.is_empty());
}

#[test]
fn solidity_metadata_tail_not_flagged() {
    // Executable: STOP. Tail: valid CBOR metadata map {"ipfs": bytes(34)}.
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22]);
    let mut ipfs_digest = [0u8; 34];
    ipfs_digest[0..16].copy_from_slice(&BEACON_DEPOSIT_ADDRESS[4..]);
    ipfs_digest[16..20].copy_from_slice(&SEL_DEPOSIT.to_be_bytes());
    ipfs_digest[20..24].copy_from_slice(&SEL_CLAIM_WITHDRAWAL.to_be_bytes());
    payload.extend_from_slice(&ipfs_digest);

    let mut code = vec![0x00];
    code.extend_from_slice(&payload);
    code.extend_from_slice(&(payload.len() as u16).to_be_bytes());

    let report = analyze_restaking_security(&code);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(!report.beacon_deposit_address_detected);
    assert!(!report.beacon_deposit_selector_detected);
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_bounded_and_safe() {
    let report = analyze_restaking_security(&[]);
    assert_eq!(report.classification, ContractClassification::Other);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.functions_analyzed, 0);
    assert!(report.findings.is_empty());
    assert_eq!(report.codehash, keccak256_hex(&[]));
}

#[test]
fn large_adversarial_bytecode_is_bounded_and_panic_free() {
    let pattern = [
        0xfe, 0x5b, 0x7f, 0xff, 0x35, 0x57, 0x60, 0x00, 0x56, 0x61, 0xff, 0xff, 0x10, 0xfd, 0x00,
        0x5d,
    ];
    let target_len = 24 * 1024;
    let mut code = Vec::with_capacity(target_len);
    for i in 0..target_len {
        code.push(pattern[i % pattern.len()]);
    }

    let start = Instant::now();
    let report = analyze_restaking_security(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, target_len);
    assert_eq!(report.classification, ContractClassification::Other);
    assert!(report.findings.is_empty());
}

#[test]
fn report_json_is_deterministic() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: true,
            ..ClaimSpec::default()
        },
    );
    let first = analyze_restaking_security(&code);
    let second = analyze_restaking_security(&code);
    let first_json = serde_json::to_string(&first).expect("serialize report");
    let second_json = serde_json::to_string(&second).expect("serialize report");
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"MissingWithdrawalDoubleClaimGuard\""));
    assert!(first_json.contains("\"WithdrawalReentrancy\""));
    assert!(first_json.contains("\"schema_version\":\"restaking-security/v1\""));
}

#[test]
fn hardcoded_vault_address_beacon_deposit_is_safe() {
    let code = build_beacon_deposit_with(BeaconGuard::None, true, &BEACON_DEPOSIT_ADDRESS[4..]);
    let report = analyze_restaking_security(&code);
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(report.beacon_deposit_address_detected);
    assert!(report.beacon_deposit_selector_detected);
    assert!(
        report.findings.is_empty(),
        "permissionless deposit router with own ADDRESS credentials must not be flagged: {:?}",
        report.findings
    );
}

#[test]
fn hardcoded_credential_constant_beacon_deposit_is_safe() {
    let mut credential = [0u8; 32];
    credential[0] = 0x01;
    for byte in &mut credential[12..32] {
        *byte = 0x42;
    }
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, &[(0x1234_5678, "deposit_wrapper")]);
    asm.label("deposit_wrapper");
    asm.push_n(&credential).push1(0x00).op(0x52);
    asm.push1(0x04).op(0x35).op(0x50);
    asm.push4(SEL_DEPOSIT).push0().op(0x52);
    asm.push0()
        .push0()
        .push0()
        .push0()
        .push1(0x01)
        .push_n(&BEACON_DEPOSIT_ADDRESS[4..])
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);
    finish_dispatcher(&mut asm);
    let report = analyze_restaking_security(&asm.build());
    assert_eq!(
        report.classification,
        ContractClassification::BeaconStakingPool
    );
    assert!(
        report.findings.is_empty(),
        "hardcoded credential must not be flagged: {:?}",
        report.findings
    );
}

#[test]
fn calldata_credential_beacon_deposit_is_unprotected() {
    let code = build_beacon_deposit_with(BeaconGuard::None, false, &BEACON_DEPOSIT_ADDRESS);
    let report = analyze_restaking_security(&code);
    assert_eq!(finding_ids(&report), vec!["UnprotectedValidatorDeposit"]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn inverted_beacon_operator_guard_still_flags_unprotected_deposit() {
    let code = build_beacon_deposit_with(BeaconGuard::Inverted, false, &BEACON_DEPOSIT_ADDRESS);
    let report = analyze_restaking_security(&code);
    assert_eq!(finding_ids(&report), vec!["UnprotectedValidatorDeposit"]);
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn inverted_withdrawal_delay_guard_still_flags_missing_delay() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            inverted_delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(finding_ids(&report), vec!["MissingWithdrawalDelay"]);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn event_only_timestamp_still_flags_missing_withdrawal_delay() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            event_timestamp: true,
            claim_check: true,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(finding_ids(&report), vec!["MissingWithdrawalDelay"]);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn check_only_withdrawal_claim_flags_missing_double_claim_guard() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: false,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn write_only_withdrawal_claim_flags_missing_double_claim_guard() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: false,
            mark_before_call: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn mismatched_claim_and_mark_slots_flag_double_claim_guard() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: true,
            mark_other_slot: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn transient_locked_post_call_mark_is_not_reentrancy() {
    let code = build_withdrawal_claim(
        SEL_CLAIM_WITHDRAWAL,
        ClaimSpec {
            delay_guard: true,
            claim_check: true,
            mark_before_call: false,
            mark_after_call: true,
            transient_reentrancy_lock: true,
            ..ClaimSpec::default()
        },
    );
    let report = analyze_restaking_security(&code);
    assert_eq!(
        finding_ids(&report),
        vec!["MissingWithdrawalDoubleClaimGuard"]
    );
    assert!(!finding_ids(&report).contains(&"WithdrawalReentrancy"));
}
