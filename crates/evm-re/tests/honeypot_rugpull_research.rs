//! Stage-3 research prototype: bytecode-level honeypot, hidden-backdoor and rugpull detector.
//!
//! This standalone research module lives in an integration test so it stays conflict-free with
//! the Wave-1 `evm-re` pipeline changes. It only consumes public `evm-re` APIs and reports
//! deterministic evidence (opcode PCs and function selectors) for unverified mainnet bytecode.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::proxy::{ProxyKind, detect_proxy};
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_ANALYZED_FUNCTIONS: usize = 128;

const TRANSFER_SELECTOR: &str = "0xa9059cbb";
const TRANSFER_FROM_SELECTOR: &str = "0x23b872dd";
const APPROVE_SELECTOR: &str = "0x095ea7b3";
const BALANCE_OF_SELECTOR: &str = "0x70a08231";
const ALLOWANCE_SELECTOR: &str = "0xdd62ed3e";
const TOTAL_SUPPLY_SELECTOR: &str = "0x18160ddd";
const WITHDRAW_SELECTOR: &str = "0x3ccfd60b";
const WITHDRAW_UINT_SELECTOR: &str = "0x2e1a7d4d";

/// Well-known canonical mainnet contracts that legitimately appear as embedded addresses.
const CANONICAL_ADDRESSES: &[&str] = &[
    "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", // WETH
    "7a250d5630b4cf539739df2c5dacb4c659f2488d", // Uniswap V2 Router02
    "e592427a0aece92de3edee1f18e0157c05861564", // Uniswap V3 SwapRouter
    "68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap V3 SwapRouter02
    "5ff137d4b0fdcd49dca30c7cf57e578a026d2789", // ERC-4337 EntryPoint v0.6
    "0000000071727de22e5e9d8baf0edac6f37da032", // ERC-4337 EntryPoint v0.7
    "000000000022d473030f116ddee9f6b43ac78ba3", // Uniswap Permit2
    "000000000000000000000000000000000000dead", // conventional burn address
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum HoneypotVerdict {
    Clean,
    Suspicious,
    LikelyHoneypot,
    ConfirmedBackdoor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    HardcodedAddressGate,
    OriginGate,
    OriginUsage,
    TransferRevertTrap,
    TransferKillSwitch,
    TemporalTransferLock,
    UnconditionalTransferRevert,
    TransferSilentDrop,
    TransferSilentZeroCredit,
    HiddenSelfdestruct,
    HiddenEthDrain,
    DisguisedDelegatecall,
    UnexpectedDelegatecall,
    SelfdestructPresent,
    KnownSelectorEthDrain,
    NonCanonicalAddressConstant,
}

impl FindingKind {
    fn is_critical(self) -> bool {
        matches!(
            self,
            FindingKind::HardcodedAddressGate
                | FindingKind::HiddenSelfdestruct
                | FindingKind::HiddenEthDrain
                | FindingKind::DisguisedDelegatecall
        )
    }

    fn is_high(self) -> bool {
        matches!(
            self,
            FindingKind::OriginGate
                | FindingKind::TransferRevertTrap
                | FindingKind::TransferKillSwitch
                | FindingKind::TemporalTransferLock
                | FindingKind::UnconditionalTransferRevert
                | FindingKind::TransferSilentDrop
                | FindingKind::TransferSilentZeroCredit
        )
    }

    /// Calibrated per-finding risk contribution in `[0.0, 1.0]`.
    fn base_score(self) -> f64 {
        match self {
            FindingKind::HardcodedAddressGate => 0.88,
            FindingKind::HiddenSelfdestruct => 0.95,
            FindingKind::HiddenEthDrain => 0.93,
            FindingKind::DisguisedDelegatecall => 0.92,
            FindingKind::OriginGate => 0.74,
            FindingKind::TransferRevertTrap => 0.78,
            FindingKind::TransferKillSwitch => 0.76,
            FindingKind::TemporalTransferLock => 0.72,
            FindingKind::UnconditionalTransferRevert => 0.76,
            FindingKind::TransferSilentDrop => 0.74,
            FindingKind::TransferSilentZeroCredit => 0.79,
            FindingKind::OriginUsage => 0.38,
            FindingKind::UnexpectedDelegatecall => 0.42,
            FindingKind::SelfdestructPresent => 0.5,
            FindingKind::KnownSelectorEthDrain => 0.45,
            FindingKind::NonCanonicalAddressConstant => 0.32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RiskEvidence {
    pub kind: FindingKind,
    pub pc: usize,
    pub selector: Option<String>,
    pub related_pc: Option<usize>,
    pub address: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HoneypotRiskReport {
    pub codehash: String,
    pub bytecode_len: usize,
    pub exec_len: usize,
    pub is_erc20_like: bool,
    pub selectors: Vec<String>,
    pub verdict: HoneypotVerdict,
    /// Calibrated risk confidence in `[0.0, 1.0]` (`0.0` for `Clean`).
    pub confidence: f64,
    pub evidence: Vec<RiskEvidence>,
}

/// Analyze runtime bytecode for honeypot, rugpull and hidden-backdoor primitives.
pub fn analyze_honeypot_risk(raw_bytecode: &[u8]) -> HoneypotRiskReport {
    let codehash = keccak256_hex(raw_bytecode);
    if raw_bytecode.is_empty() {
        return HoneypotRiskReport {
            codehash,
            bytecode_len: 0,
            exec_len: 0,
            is_erc20_like: false,
            selectors: Vec::new(),
            verdict: HoneypotVerdict::Clean,
            confidence: 0.0,
            evidence: Vec::new(),
        };
    }

    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let proxy = detect_proxy(raw_bytecode, &insns);

    let selector_to_entry: BTreeMap<String, usize> = dispatch
        .functions
        .iter()
        .map(|f| (f.selector.to_ascii_lowercase(), f.entry_pc))
        .collect();
    let selector_set: BTreeSet<String> = selector_to_entry.keys().cloned().collect();
    let is_erc20_like = is_erc20_like(&selector_set);

    // Find function bodies and attach selector context to every reachable instruction PC.
    let mut pc_selectors: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut func_reach: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut global_blocks = reachable_blocks(&insns, &cfg, 0, MAX_REACHABLE_BLOCKS);
    for (selector, entry_pc) in selector_to_entry.iter().take(MAX_ANALYZED_FUNCTIONS) {
        let blocks = reachable_blocks(&insns, &cfg, *entry_pc, MAX_REACHABLE_BLOCKS);
        for &block_pc in &blocks {
            if let Some(block) = cfg.blocks.get(&block_pc) {
                for insn in &insns[block.insn_start..block.insn_end] {
                    pc_selectors
                        .entry(insn.pc)
                        .or_default()
                        .insert(selector.clone());
                }
            }
        }
        global_blocks.extend(blocks.iter().copied());
        func_reach.insert(selector.clone(), blocks);
    }
    global_blocks.retain(|pc| cfg.blocks.contains_key(pc));

    // Evaluate every reachable basic block once. Unreachable data bytes are never evaluated.
    let mut summaries: BTreeMap<usize, BlockEffects> = BTreeMap::new();
    for &block_pc in &global_blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            summaries.insert(block_pc, evaluate_block(&insns, block));
        }
    }

    finalize_report(
        codehash,
        raw_bytecode.len(),
        exec_slice.len(),
        insns,
        cfg,
        proxy.kind,
        selector_to_entry,
        selector_set,
        is_erc20_like,
        pc_selectors,
        func_reach,
        summaries,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    codehash: String,
    bytecode_len: usize,
    exec_len: usize,
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    proxy_kind: ProxyKind,
    selector_to_entry: BTreeMap<String, usize>,
    selector_set: BTreeSet<String>,
    is_erc20_like: bool,
    pc_selectors: BTreeMap<usize, BTreeSet<String>>,
    func_reach: BTreeMap<String, BTreeSet<usize>>,
    summaries: BTreeMap<usize, BlockEffects>,
) -> HoneypotRiskReport {
    let mut evidence: BTreeSet<RiskEvidence> = BTreeSet::new();
    let mut reported_addr_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut reported_origin_pcs: BTreeSet<usize> = BTreeSet::new();
    let legitimate_proxy = is_recognized_proxy(&proxy_kind);

    // 1. Branch gates: tx.origin / hardcoded address / transfer traps / kill-switches / time locks.
    for (block_pc, summary) in &summaries {
        let Some(block) = cfg.blocks.get(block_pc) else {
            continue;
        };
        let _ = block;
        for branch in &summary.branches {
            let selector = selector_for_pc(&pc_selectors, branch.pc);
            let facts = collect_expr_facts(&branch.cond);
            let in_transfer = selector
                .as_deref()
                .is_some_and(is_transfer_or_transfer_from);
            let in_privileged = selector.as_deref().is_some_and(is_privileged_selector);
            let is_fallback = selector.is_none();

            let deny_revert = branch
                .true_target
                .is_some_and(|t| leads_to_revert(&cfg, &summaries, t, 4))
                || branch
                    .false_target
                    .is_some_and(|t| leads_to_revert(&cfg, &summaries, t, 4));
            let silent_drop = branch
                .true_target
                .is_some_and(|t| leads_to_silent_success(&cfg, &summaries, t, 3))
                || branch
                    .false_target
                    .is_some_and(|t| leads_to_silent_success(&cfg, &summaries, t, 3));

            // `require(tx.origin == msg.sender)` is an EOA-only guard, not an attacker gate.
            let benign_origin_only = facts.origin_eq_caller
                && facts.caller_pc.is_some()
                && facts.origin_pc.is_some()
                && facts.interesting_addrs.is_empty()
                && facts.static_sload_pcs.is_empty()
                && facts.timestamp_pc.is_none()
                && facts.number_pc.is_none();
            let has_security_condition = !benign_origin_only
                && (facts.caller_pc.is_some()
                    || facts.origin_pc.is_some()
                    || !facts.interesting_addrs.is_empty()
                    || !facts.static_sload_pcs.is_empty());
            if benign_origin_only && let Some(origin_pc) = facts.origin_pc {
                reported_origin_pcs.insert(origin_pc);
            }

            // Hardcoded non-canonical address compared with caller/origin.
            if facts.has_comparison && (facts.caller_pc.is_some() || facts.origin_pc.is_some()) {
                for (addr, addr_pc) in &facts.interesting_addrs {
                    reported_addr_pcs.insert(*addr_pc);
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::HardcodedAddressGate,
                        pc: *addr_pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: Some(format!("0x{}", hex::encode(addr))),
                        detail: format!(
                            "hardcoded non-canonical address gates control flow at PC {}",
                            branch.pc
                        ),
                    });
                }
            }

            // tx.origin used in an access-control comparison.
            if let Some(origin_pc) = facts.origin_pc
                && facts.has_comparison
                && !benign_origin_only
                && (in_privileged || is_fallback || deny_revert)
            {
                reported_origin_pcs.insert(origin_pc);
                evidence.insert(RiskEvidence {
                    kind: FindingKind::OriginGate,
                    pc: origin_pc,
                    selector: selector.clone(),
                    related_pc: Some(branch.pc),
                    address: None,
                    detail: format!(
                        "tx.origin comparison gates control flow at PC {}",
                        branch.pc
                    ),
                });
            }

            if in_transfer {
                if deny_revert && has_security_condition {
                    let pc = facts
                        .caller_pc
                        .or(facts.origin_pc)
                        .or_else(|| facts.static_sload_pcs.first().copied())
                        .or_else(|| facts.interesting_addrs.first().map(|(_, p)| *p))
                        .unwrap_or(branch.pc);
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::TransferRevertTrap,
                        pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: None,
                        detail: format!(
                            "transfer path can revert on caller/origin/owner gate at PC {}",
                            branch.pc
                        ),
                    });
                }

                if let Some(&sload_pc) = facts.static_sload_pcs.first() {
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::TransferKillSwitch,
                        pc: sload_pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: None,
                        detail: format!(
                            "transfer path gates on static storage slot at PC {}",
                            branch.pc
                        ),
                    });
                }

                if (facts.timestamp_pc.is_some() || facts.number_pc.is_some())
                    && facts.has_comparison
                    && deny_revert
                {
                    let pc = facts.timestamp_pc.or(facts.number_pc).unwrap_or(branch.pc);
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::TemporalTransferLock,
                        pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: None,
                        detail: format!(
                            "block.timestamp/block.number gates transfer revert at PC {}",
                            branch.pc
                        ),
                    });
                }

                if silent_drop
                    && !benign_origin_only
                    && (facts.caller_pc.is_some()
                        || facts.origin_pc.is_some()
                        || !facts.interesting_addrs.is_empty())
                {
                    let pc = facts
                        .caller_pc
                        .or(facts.origin_pc)
                        .or_else(|| facts.interesting_addrs.first().map(|(_, p)| *p))
                        .unwrap_or(branch.pc);
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::TransferSilentDrop,
                        pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: None,
                        detail: format!(
                            "non-owner transfer branch silently succeeds without state change at PC {}",
                            branch.pc
                        ),
                    });
                }

                // Silent zero-credit honeypot: a security-gated branch reaches success without
                // ever crediting the recipient balance slot on that path.
                let selector_str = selector.as_deref().unwrap_or_default();
                let has_credit_store =
                    recipient_calldata_offset(selector_str).is_some_and(|offset| {
                        func_reach.get(selector_str).is_some_and(|blocks| {
                            function_has_recipient_credit(&summaries, blocks, offset)
                        })
                    });
                if has_security_condition
                    && has_credit_store
                    && losses_recipient_credit_on_success(&cfg, &summaries, branch, selector_str)
                {
                    let pc = facts
                        .caller_pc
                        .or(facts.origin_pc)
                        .or_else(|| facts.static_sload_pcs.first().copied())
                        .or_else(|| facts.interesting_addrs.first().map(|(_, p)| *p))
                        .unwrap_or(branch.pc);
                    evidence.insert(RiskEvidence {
                        kind: FindingKind::TransferSilentZeroCredit,
                        pc,
                        selector: selector.clone(),
                        related_pc: Some(branch.pc),
                        address: None,
                        detail: format!(
                            "security-gated transfer path succeeds without crediting recipient at PC {}",
                            branch.pc
                        ),
                    });
                }
            }
        }
    }

    // 2. Scan reachable instructions for origin usage & unreported non-canonical PUSH20 constants.
    let mut origins: Vec<usize> = Vec::new();
    let mut push20s: Vec<(usize, [u8; 20])> = Vec::new();
    for &block_pc in summaries.keys() {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.byte == 0x32 {
                origins.push(insn.pc);
            }
            if insn.opcode.byte == 0x73 && insn.immediate.len() == 20 {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&insn.immediate);
                if !is_canonical_or_special_address(&addr) {
                    push20s.push((insn.pc, addr));
                }
            }
        }
    }
    origins.sort_unstable();
    origins.dedup();
    for origin_pc in origins {
        if reported_origin_pcs.contains(&origin_pc) {
            continue;
        }
        let selector = selector_for_pc(&pc_selectors, origin_pc);
        evidence.insert(RiskEvidence {
            kind: FindingKind::OriginUsage,
            pc: origin_pc,
            selector,
            related_pc: None,
            address: None,
            detail: "tx.origin is read on a reachable execution path".to_string(),
        });
    }
    for (addr_pc, addr) in push20s {
        if reported_addr_pcs.contains(&addr_pc) {
            continue;
        }
        let selector = selector_for_pc(&pc_selectors, addr_pc);
        let privileged_or_fallback = selector.as_deref().is_none_or(is_privileged_selector);
        if privileged_or_fallback && !legitimate_proxy {
            evidence.insert(RiskEvidence {
                kind: FindingKind::NonCanonicalAddressConstant,
                pc: addr_pc,
                selector,
                related_pc: None,
                address: Some(format!("0x{}", hex::encode(addr))),
                detail: "non-canonical hardcoded address in privileged/fallback code".to_string(),
            });
        }
    }

    // 3. External calls: hidden fallback ETH drains using SELFBALANCE / BALANCE(ADDRESS).
    for summary in summaries.values() {
        for call in &summary.calls {
            let value_facts = collect_expr_facts(&call.value);
            let Some(balance_pc) = value_facts.self_or_contract_balance_pcs.first().copied() else {
                continue;
            };
            let selector = selector_for_pc(&pc_selectors, call.pc);
            let target_facts = collect_expr_facts(&call.target);
            let target_addr = target_facts.interesting_addrs.first().copied();
            if let Some((_, addr_pc)) = target_addr {
                reported_addr_pcs.insert(addr_pc);
            }
            let explicit_withdraw_to_caller = selector.as_deref().is_some_and(is_withdraw_selector)
                && target_facts.caller_pc.is_some()
                && target_addr.is_none()
                && !is_erc20_like
                && selector
                    .as_deref()
                    .and_then(|s| func_reach.get(s))
                    .is_some_and(|blocks| {
                        function_has_authorization_gate(&cfg, &summaries, blocks)
                    });
            if explicit_withdraw_to_caller {
                continue;
            }
            let suspicious_context = selector.is_none() || is_erc20_like || target_addr.is_some();
            let (kind, detail) = if suspicious_context {
                (
                    FindingKind::HiddenEthDrain,
                    format!(
                        "CALL drains SELFBALANCE/BALANCE(ADDRESS) at PC {} to {}",
                        call.pc,
                        if target_addr.is_some() {
                            "hardcoded address"
                        } else {
                            "dynamic target"
                        }
                    ),
                )
            } else {
                (
                    FindingKind::KnownSelectorEthDrain,
                    format!(
                        "known selector sends contract balance via CALL at PC {}",
                        call.pc
                    ),
                )
            };
            evidence.insert(RiskEvidence {
                kind,
                pc: call.pc,
                selector,
                related_pc: Some(balance_pc),
                address: target_addr.map(|(a, _)| format!("0x{}", hex::encode(a))),
                detail,
            });
        }
    }

    // 4. DELEGATECALL backdoors (excluding recognized EIP-1967/EIP-1167/EIP-1822 proxies).
    if !legitimate_proxy {
        for summary in summaries.values() {
            for dc in &summary.delegatecalls {
                let selector = selector_for_pc(&pc_selectors, dc.pc);
                let target_facts = collect_expr_facts(&dc.target);
                let high_risk_target = !target_facts.interesting_addrs.is_empty()
                    || !target_facts.calldata_pcs.is_empty()
                    || !target_facts.sload_pcs.is_empty()
                    || target_facts.caller_pc.is_some()
                    || target_facts.origin_pc.is_some();
                let desc = if !target_facts.interesting_addrs.is_empty() {
                    "hardcoded address"
                } else if !target_facts.calldata_pcs.is_empty() {
                    "calldata-supplied address"
                } else if !target_facts.sload_pcs.is_empty() {
                    "storage-controlled address"
                } else if target_facts.caller_pc.is_some() || target_facts.origin_pc.is_some() {
                    "caller-supplied address"
                } else {
                    "dynamic address"
                };
                let target_pc = target_facts
                    .interesting_addrs
                    .first()
                    .map(|(_, p)| *p)
                    .or_else(|| target_facts.calldata_pcs.first().copied())
                    .or_else(|| target_facts.sload_pcs.first().copied())
                    .or(target_facts.caller_pc)
                    .or(target_facts.origin_pc);
                if let Some((_, addr_pc)) = target_facts.interesting_addrs.first() {
                    reported_addr_pcs.insert(*addr_pc);
                }
                let kind = if is_erc20_like || selector.is_none() || high_risk_target {
                    FindingKind::DisguisedDelegatecall
                } else {
                    FindingKind::UnexpectedDelegatecall
                };
                evidence.insert(RiskEvidence {
                    kind,
                    pc: dc.pc,
                    selector,
                    related_pc: target_pc,
                    address: target_facts
                        .interesting_addrs
                        .first()
                        .map(|(a, _)| format!("0x{}", hex::encode(a))),
                    detail: format!("DELEGATECALL to {desc} at PC {}", dc.pc),
                });
            }
        }
    }

    // 5. SELFDESTRUCT backdoors.
    for summary in summaries.values() {
        for sd in &summary.selfdestructs {
            let selector = selector_for_pc(&pc_selectors, sd.pc);
            let beneficiary_facts = collect_expr_facts(&sd.beneficiary);
            let risky_beneficiary = !beneficiary_facts.interesting_addrs.is_empty()
                || beneficiary_facts.caller_pc.is_some()
                || beneficiary_facts.origin_pc.is_some();
            let (kind, detail) = if selector.is_none() || is_erc20_like || risky_beneficiary {
                (
                    FindingKind::HiddenSelfdestruct,
                    format!("SELFDESTRUCT reachable at PC {}", sd.pc),
                )
            } else {
                (
                    FindingKind::SelfdestructPresent,
                    format!("SELFDESTRUCT in known selector at PC {}", sd.pc),
                )
            };
            if let Some((_, addr_pc)) = beneficiary_facts.interesting_addrs.first() {
                reported_addr_pcs.insert(*addr_pc);
            }
            evidence.insert(RiskEvidence {
                kind,
                pc: sd.pc,
                selector,
                related_pc: beneficiary_facts.interesting_addrs.first().map(|(_, p)| *p),
                address: beneficiary_facts
                    .interesting_addrs
                    .first()
                    .map(|(a, _)| format!("0x{}", hex::encode(a))),
                detail,
            });
        }
    }

    // 6. Unconditionally reverting transfer/transferFrom selectors.
    for selector in [TRANSFER_SELECTOR, TRANSFER_FROM_SELECTOR] {
        let Some(entry_pc) = selector_to_entry.get(selector).copied() else {
            continue;
        };
        let Some(blocks) = func_reach.get(selector) else {
            continue;
        };
        let mut saw_revert = false;
        let mut saw_success_or_state = false;
        for block_pc in blocks {
            if let Some(summary) = summaries.get(block_pc) {
                saw_revert |= summary.has_revert;
                saw_success_or_state |= summary.has_state_modifying || summary.has_success_terminal;
            }
        }
        if saw_revert && !saw_success_or_state {
            evidence.insert(RiskEvidence {
                kind: FindingKind::UnconditionalTransferRevert,
                pc: entry_pc,
                selector: Some(selector.to_string()),
                related_pc: None,
                address: None,
                detail: format!("{selector} unconditionally reverts on every reachable path"),
            });
        }
    }

    let evidence_vec: Vec<RiskEvidence> = evidence.into_iter().collect();
    let verdict = if evidence_vec.iter().any(|e| e.kind.is_critical()) {
        HoneypotVerdict::ConfirmedBackdoor
    } else if evidence_vec.iter().any(|e| e.kind.is_high()) {
        HoneypotVerdict::LikelyHoneypot
    } else if evidence_vec.is_empty() {
        HoneypotVerdict::Clean
    } else {
        HoneypotVerdict::Suspicious
    };

    let mut scores: Vec<f64> = evidence_vec.iter().map(|e| e.kind.base_score()).collect();
    scores.sort_by(|a, b| b.total_cmp(a));
    let confidence = if let Some((&first, rest)) = scores.split_first() {
        let mut value = first;
        for &score in rest {
            value += (1.0 - value) * score * 0.15;
        }
        (value.clamp(0.0, 0.99) * 100.0).round() / 100.0
    } else {
        0.0
    };

    let selectors: Vec<String> = selector_set.into_iter().collect();
    let _ = selector_to_entry;

    HoneypotRiskReport {
        codehash,
        bytecode_len,
        exec_len,
        is_erc20_like,
        selectors,
        verdict,
        confidence,
        evidence: evidence_vec,
    }
}

fn is_erc20_like(selectors: &BTreeSet<String>) -> bool {
    let has_transfer = selectors.contains(TRANSFER_SELECTOR);
    let has_transfer_from = selectors.contains(TRANSFER_FROM_SELECTOR);
    let has_balance_of = selectors.contains(BALANCE_OF_SELECTOR);
    let has_approve = selectors.contains(APPROVE_SELECTOR);
    let has_allowance = selectors.contains(ALLOWANCE_SELECTOR);
    let has_total_supply = selectors.contains(TOTAL_SUPPLY_SELECTOR);
    (has_transfer && (has_balance_of || has_approve || has_total_supply || has_allowance))
        || (has_transfer_from && (has_balance_of || has_approve || has_allowance))
}

fn is_transfer_or_transfer_from(selector: &str) -> bool {
    selector == TRANSFER_SELECTOR || selector == TRANSFER_FROM_SELECTOR
}

fn is_withdraw_selector(selector: &str) -> bool {
    selector == WITHDRAW_SELECTOR || selector == WITHDRAW_UINT_SELECTOR
}

fn is_privileged_selector(selector: &str) -> bool {
    is_transfer_or_transfer_from(selector) || is_withdraw_selector(selector)
}

fn is_recognized_proxy(kind: &ProxyKind) -> bool {
    matches!(
        kind,
        ProxyKind::Eip1167MinimalProxy
            | ProxyKind::Eip7702Delegation
            | ProxyKind::Eip1967TransparentOrUups
            | ProxyKind::Eip1967BeaconProxy
            | ProxyKind::Eip1822Uups
            | ProxyKind::ZeppelinOsLegacyProxy
            | ProxyKind::Eip2535Diamond
    )
}

fn is_canonical_or_special_address(addr: &[u8; 20]) -> bool {
    // Zero address and the all-ones word-mask are not attacker constants.
    if addr.iter().all(|&b| b == 0) || addr.iter().all(|&b| b == 0xff) {
        return true;
    }
    let hex_addr = hex::encode(addr);
    CANONICAL_ADDRESSES
        .iter()
        .any(|canonical| hex_addr.eq_ignore_ascii_case(canonical))
}

fn selector_for_pc(pc_selectors: &BTreeMap<usize, BTreeSet<String>>, pc: usize) -> Option<String> {
    pc_selectors
        .get(&pc)
        .and_then(|selectors| selectors.iter().next().cloned())
}

fn reachable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    start_pc: usize,
    max_blocks: usize,
) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    if !cfg.blocks.contains_key(&start_pc) || max_blocks == 0 {
        return visited;
    }
    let mut queue = VecDeque::new();
    visited.insert(start_pc);
    queue.push_back(start_pc);
    while let Some(block_pc) = queue.pop_front() {
        if visited.len() >= max_blocks {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
        // Follow static internal-call targets that are real JUMPDESTs.
        for insn in &insns[block.insn_start..block.insn_end] {
            if !insn.opcode.is_push() {
                continue;
            }
            if let Some(target) = insn.imm_as_u64().and_then(|v| usize::try_from(v).ok())
                && cfg.valid_jumpdests.contains(&target)
                && cfg.blocks.contains_key(&target)
                && visited.insert(target)
            {
                queue.push_back(target);
            }
        }
    }
    visited
}

fn leads_to_revert(
    cfg: &ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockEffects>,
    start: usize,
    max_depth: usize,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![(start, max_depth)];
    while let Some((pc, depth)) = stack.pop() {
        if !visited.insert(pc) {
            continue;
        }
        let Some(summary) = summaries.get(&pc) else {
            continue;
        };
        if summary.has_revert {
            return true;
        }
        if depth == 0
            || summary.has_success_terminal
            || summary.has_state_modifying
            || summary.has_revert
        {
            continue;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                stack.push((edge.target_pc, depth - 1));
            }
        }
    }
    false
}

fn leads_to_silent_success(
    cfg: &ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockEffects>,
    start: usize,
    max_depth: usize,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start);
    queue.push_back((start, max_depth));
    while let Some((pc, depth)) = queue.pop_front() {
        let Some(summary) = summaries.get(&pc) else {
            continue;
        };
        if summary.has_revert || summary.has_state_modifying {
            continue;
        }
        if summary.has_success_terminal {
            return true;
        }
        if depth == 0 {
            continue;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if visited.insert(edge.target_pc) {
                    queue.push_back((edge.target_pc, depth - 1));
                }
            }
        }
    }
    false
}

fn recipient_calldata_offset(selector: &str) -> Option<u64> {
    if selector == TRANSFER_SELECTOR {
        Some(4)
    } else if selector == TRANSFER_FROM_SELECTOR {
        Some(0x24)
    } else {
        None
    }
}

fn contains_calldata_offset(value: &AVal, offset: u64) -> bool {
    match value {
        AVal::CalldataLoad(inner, _) => {
            inner.as_u64() == Some(offset) || contains_calldata_offset(inner, offset)
        }
        AVal::MappingSlot { key, slot, .. } => {
            contains_calldata_offset(key, offset) || contains_calldata_offset(slot, offset)
        }
        AVal::SLoad(inner, _) | AVal::BalanceOf(inner, _) => {
            contains_calldata_offset(inner, offset)
        }
        AVal::Bin { lhs, rhs, .. } => {
            contains_calldata_offset(lhs, offset) || contains_calldata_offset(rhs, offset)
        }
        AVal::Unary { arg, .. } => contains_calldata_offset(arg, offset),
        _ => false,
    }
}

fn leads_to_success_without_credit(
    cfg: &ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockEffects>,
    start: usize,
    max_depth: usize,
    credit_offset: u64,
) -> bool {
    let mut visited: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, usize, bool)> = VecDeque::new();
    visited.insert((start, false));
    queue.push_back((start, max_depth, false));
    while let Some((pc, depth, saw_credit)) = queue.pop_front() {
        let Some(summary) = summaries.get(&pc) else {
            continue;
        };
        if summary.has_revert {
            continue;
        }
        let credited = saw_credit
            || summary
                .sstores
                .iter()
                .any(|store| contains_calldata_offset(&store.slot, credit_offset));
        if summary.has_success_terminal {
            if !credited {
                return true;
            }
            continue;
        }
        if depth == 0 {
            continue;
        }
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if visited.insert((edge.target_pc, credited)) {
                    queue.push_back((edge.target_pc, depth - 1, credited));
                }
            }
        }
    }
    false
}

fn function_has_recipient_credit(
    summaries: &BTreeMap<usize, BlockEffects>,
    blocks: &BTreeSet<usize>,
    credit_offset: u64,
) -> bool {
    blocks.iter().any(|pc| {
        summaries.get(pc).is_some_and(|summary| {
            summary
                .sstores
                .iter()
                .any(|store| contains_calldata_offset(&store.slot, credit_offset))
        })
    })
}

fn losses_recipient_credit_on_success(
    cfg: &ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockEffects>,
    branch: &BranchEv,
    selector: &str,
) -> bool {
    let Some(offset) = recipient_calldata_offset(selector) else {
        return false;
    };
    branch
        .true_target
        .is_some_and(|t| leads_to_success_without_credit(cfg, summaries, t, 10, offset))
        || branch
            .false_target
            .is_some_and(|t| leads_to_success_without_credit(cfg, summaries, t, 10, offset))
}

fn function_has_authorization_gate(
    cfg: &ControlFlowGraph,
    summaries: &BTreeMap<usize, BlockEffects>,
    blocks: &BTreeSet<usize>,
) -> bool {
    for block_pc in blocks {
        let Some(summary) = summaries.get(block_pc) else {
            continue;
        };
        for branch in &summary.branches {
            let facts = collect_expr_facts(&branch.cond);
            let has_auth_subject = facts.caller_pc.is_some() || facts.origin_pc.is_some();
            if !has_auth_subject {
                continue;
            }
            if branch
                .true_target
                .is_some_and(|t| leads_to_revert(cfg, summaries, t, 4))
                || branch
                    .false_target
                    .is_some_and(|t| leads_to_revert(cfg, summaries, t, 4))
            {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Lightweight per-block abstract stack evaluator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BranchEv {
    pc: usize,
    cond: AVal,
    true_target: Option<usize>,
    false_target: Option<usize>,
}

#[derive(Debug, Clone)]
struct CallEv {
    pc: usize,
    target: AVal,
    value: AVal,
}

#[derive(Debug, Clone)]
struct DelegateCallEv {
    pc: usize,
    target: AVal,
}

#[derive(Debug, Clone)]
struct SelfDestructEv {
    pc: usize,
    beneficiary: AVal,
}

#[derive(Debug, Clone)]
struct StoreEv {
    slot: AVal,
}

#[derive(Debug, Clone, Default)]
struct BlockEffects {
    branches: Vec<BranchEv>,
    calls: Vec<CallEv>,
    delegatecalls: Vec<DelegateCallEv>,
    selfdestructs: Vec<SelfDestructEv>,
    sstores: Vec<StoreEv>,
    has_state_modifying: bool,
    has_revert: bool,
    has_success_terminal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AVal {
    ConstU64(u64),
    ConstBig([u8; 32]),
    Addr([u8; 20], usize),
    Caller(usize),
    Origin(usize),
    Address(usize),
    Timestamp(usize),
    Number(usize),
    SelfBalance(usize),
    BalanceOf(Box<AVal>, usize),
    CallValue(usize),
    CalldataLoad(Box<AVal>, usize),
    CalldataSize(usize),
    SLoad(Box<AVal>, usize),
    MappingSlot {
        key: Box<AVal>,
        slot: Box<AVal>,
        pc: usize,
    },
    Bin {
        op: &'static str,
        lhs: Box<AVal>,
        rhs: Box<AVal>,
        pc: usize,
    },
    Unary {
        op: &'static str,
        arg: Box<AVal>,
        pc: usize,
    },
    Unknown,
}

impl AVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            AVal::ConstU64(value) => Some(*value),
            AVal::ConstBig(bytes) => {
                if bytes[..24].iter().any(|&b| b != 0) {
                    return None;
                }
                let mut tail = [0u8; 8];
                tail.copy_from_slice(&bytes[24..32]);
                Some(u64::from_be_bytes(tail))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct ExprFacts {
    caller_pc: Option<usize>,
    origin_pc: Option<usize>,
    timestamp_pc: Option<usize>,
    number_pc: Option<usize>,
    interesting_addrs: Vec<([u8; 20], usize)>,
    static_sload_pcs: Vec<usize>,
    sload_pcs: Vec<usize>,
    calldata_pcs: Vec<usize>,
    self_or_contract_balance_pcs: Vec<usize>,
    has_comparison: bool,
    origin_eq_caller: bool,
}

fn collect_expr_facts(value: &AVal) -> ExprFacts {
    let mut facts = ExprFacts::default();
    collect_expr_facts_into(value, &mut facts);
    facts
}

fn collect_expr_facts_into(value: &AVal, facts: &mut ExprFacts) {
    match value {
        AVal::Addr(addr, pc) => {
            if !is_canonical_or_special_address(addr) {
                facts.interesting_addrs.push((*addr, *pc));
            }
        }
        AVal::Caller(pc) => {
            if facts.caller_pc.is_none() {
                facts.caller_pc = Some(*pc);
            }
        }
        AVal::Origin(pc) => {
            if facts.origin_pc.is_none() {
                facts.origin_pc = Some(*pc);
            }
        }
        AVal::Timestamp(pc) => {
            if facts.timestamp_pc.is_none() {
                facts.timestamp_pc = Some(*pc);
            }
        }
        AVal::Number(pc) => {
            if facts.number_pc.is_none() {
                facts.number_pc = Some(*pc);
            }
        }
        AVal::SelfBalance(pc) => {
            facts.self_or_contract_balance_pcs.push(*pc);
        }
        AVal::BalanceOf(inner, pc) => {
            if matches!(inner.as_ref(), AVal::Address(_)) {
                facts.self_or_contract_balance_pcs.push(*pc);
            }
            collect_expr_facts_into(inner, facts);
        }
        AVal::CalldataLoad(inner, pc) => {
            facts.calldata_pcs.push(*pc);
            collect_expr_facts_into(inner, facts);
        }
        AVal::SLoad(slot, pc) => {
            facts.sload_pcs.push(*pc);
            let slot_is_static = matches!(slot.as_ref(), AVal::ConstU64(_) | AVal::ConstBig(_));
            if slot_is_static {
                facts.static_sload_pcs.push(*pc);
            }
            collect_expr_facts_into(slot, facts);
        }
        AVal::Bin {
            op,
            lhs,
            rhs,
            pc: _,
        } => {
            if matches!(*op, "EQ" | "SUB" | "XOR" | "LT" | "GT" | "SLT" | "SGT") {
                facts.has_comparison = true;
            }
            if *op == "EQ"
                && ((expr_contains_origin(lhs) && expr_contains_caller(rhs))
                    || (expr_contains_caller(lhs) && expr_contains_origin(rhs)))
            {
                facts.origin_eq_caller = true;
            }
            collect_expr_facts_into(lhs, facts);
            collect_expr_facts_into(rhs, facts);
        }
        AVal::Unary { arg, .. } => collect_expr_facts_into(arg, facts),
        // Storage-mapping hashes are treated as opaque keys here so that a balance lookup
        // keyed by CALLER is not misread as an access-control gate.
        AVal::MappingSlot { .. } => {}
        AVal::ConstU64(_)
        | AVal::ConstBig(_)
        | AVal::Address(_)
        | AVal::CallValue(_)
        | AVal::CalldataSize(_)
        | AVal::Unknown => {}
    }
}

fn expr_contains_origin(value: &AVal) -> bool {
    match value {
        AVal::Origin(_) => true,
        AVal::Bin { lhs, rhs, .. } => expr_contains_origin(lhs) || expr_contains_origin(rhs),
        AVal::Unary { arg, .. } => expr_contains_origin(arg),
        _ => false,
    }
}

fn expr_contains_caller(value: &AVal) -> bool {
    match value {
        AVal::Caller(_) => true,
        AVal::Bin { lhs, rhs, .. } => expr_contains_caller(lhs) || expr_contains_caller(rhs),
        AVal::Unary { arg, .. } => expr_contains_caller(arg),
        _ => false,
    }
}

fn pop_unknown(stack: &mut Vec<AVal>) -> AVal {
    stack.pop().unwrap_or(AVal::Unknown)
}

fn push_const_immediate(stack: &mut Vec<AVal>, insn: &Instruction) {
    if insn.opcode.byte == 0x73 && insn.immediate.len() == 20 {
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&insn.immediate);
        stack.push(AVal::Addr(addr, insn.pc));
        return;
    }
    if let Some(value) = insn.imm_as_u64() {
        stack.push(AVal::ConstU64(value));
        return;
    }
    if let Some(word) = insn.imm_as_word32() {
        stack.push(AVal::ConstBig(word));
        return;
    }
    stack.push(AVal::Unknown);
}

fn evaluate_block(insns: &[Instruction], block: &BasicBlock) -> BlockEffects {
    let mut effects = BlockEffects::default();
    let mut stack: Vec<AVal> = Vec::new();
    let mut memory: BTreeMap<u64, AVal> = BTreeMap::new();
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

    for insn in &insns[block.insn_start..block.insn_end] {
        let byte = insn.opcode.byte;
        let pc = insn.pc;
        match byte {
            0x5f => stack.push(AVal::ConstU64(0)),
            0x60..=0x7f => push_const_immediate(&mut stack, insn),
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let value = stack[stack.len() - 1 - depth].clone();
                    stack.push(value);
                } else {
                    stack.push(AVal::Unknown);
                }
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_unknown(&mut stack);
            }
            0x30 => stack.push(AVal::Address(pc)),
            0x31 => {
                let addr = pop_unknown(&mut stack);
                stack.push(AVal::BalanceOf(Box::new(addr), pc));
            }
            0x32 => stack.push(AVal::Origin(pc)),
            0x33 => stack.push(AVal::Caller(pc)),
            0x34 => stack.push(AVal::CallValue(pc)),
            0x35 => {
                let offset = pop_unknown(&mut stack);
                stack.push(AVal::CalldataLoad(Box::new(offset), pc));
            }
            0x36 => stack.push(AVal::CalldataSize(pc)),
            0x42 => stack.push(AVal::Timestamp(pc)),
            0x43 => stack.push(AVal::Number(pc)),
            0x47 => stack.push(AVal::SelfBalance(pc)),
            0x51 => {
                let offset = pop_unknown(&mut stack);
                let value = offset
                    .as_u64()
                    .and_then(|slot| memory.get(&slot).cloned())
                    .unwrap_or(AVal::Unknown);
                stack.push(value);
            }
            0x52 => {
                let offset = pop_unknown(&mut stack);
                let value = pop_unknown(&mut stack);
                if let Some(slot) = offset.as_u64() {
                    memory.insert(slot, value);
                }
            }
            0x53 => {
                let _ = pop_unknown(&mut stack);
                let _ = pop_unknown(&mut stack);
            }
            0x54 => {
                let slot = pop_unknown(&mut stack);
                stack.push(AVal::SLoad(Box::new(slot), pc));
            }
            0x55 => {
                let slot = pop_unknown(&mut stack);
                let _value = pop_unknown(&mut stack);
                effects.sstores.push(StoreEv { slot });
                effects.has_state_modifying = true;
            }
            0x56 => {
                let _dest = pop_unknown(&mut stack);
            }
            0x57 => {
                let _dest = pop_unknown(&mut stack);
                let cond = pop_unknown(&mut stack);
                effects.branches.push(BranchEv {
                    pc,
                    cond,
                    true_target,
                    false_target,
                });
            }
            0x20 => {
                let offset = pop_unknown(&mut stack);
                let size = pop_unknown(&mut stack);
                let mapping_hash = match (offset.as_u64(), size.as_u64()) {
                    (Some(0), Some(0x40)) => match (memory.get(&0), memory.get(&0x20)) {
                        (Some(key), Some(slot)) => Some(AVal::MappingSlot {
                            key: Box::new(key.clone()),
                            slot: Box::new(slot.clone()),
                            pc,
                        }),
                        _ => None,
                    },
                    _ => None,
                };
                stack.push(mapping_hash.unwrap_or(AVal::Unknown));
            }
            0x00 => {
                effects.has_success_terminal = true;
            }
            0xf3 => {
                let _offset = pop_unknown(&mut stack);
                let _size = pop_unknown(&mut stack);
                effects.has_success_terminal = true;
            }
            0xfd | 0xfe => {
                let _offset = pop_unknown(&mut stack);
                let _size = pop_unknown(&mut stack);
                effects.has_revert = true;
            }
            0xf0 | 0xf5 => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_unknown(&mut stack);
                }
                stack.push(AVal::Unknown);
                effects.has_state_modifying = true;
            }
            0xf1 | 0xf2 => {
                let _gas = pop_unknown(&mut stack);
                let target = pop_unknown(&mut stack);
                let value = pop_unknown(&mut stack);
                for _ in 0..4 {
                    let _ = pop_unknown(&mut stack);
                }
                effects.calls.push(CallEv { pc, target, value });
                effects.has_state_modifying = true;
                stack.push(AVal::Unknown);
            }
            0xf4 => {
                let _gas = pop_unknown(&mut stack);
                let target = pop_unknown(&mut stack);
                for _ in 0..4 {
                    let _ = pop_unknown(&mut stack);
                }
                effects.delegatecalls.push(DelegateCallEv { pc, target });
                effects.has_state_modifying = true;
                stack.push(AVal::Unknown);
            }
            0xfa => {
                for _ in 0..6 {
                    let _ = pop_unknown(&mut stack);
                }
                stack.push(AVal::Unknown);
            }
            0xff => {
                let beneficiary = pop_unknown(&mut stack);
                effects
                    .selfdestructs
                    .push(SelfDestructEv { pc, beneficiary });
                effects.has_state_modifying = true;
            }
            0xa0..=0xa4 => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_unknown(&mut stack);
                }
                effects.has_state_modifying = true;
            }
            _ if insn.opcode.inputs == 2 && insn.opcode.outputs == 1 => {
                let lhs = pop_unknown(&mut stack);
                let rhs = pop_unknown(&mut stack);
                stack.push(AVal::Bin {
                    op: insn.opcode.name,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    pc,
                });
            }
            _ if insn.opcode.inputs == 1 && insn.opcode.outputs == 1 => {
                let arg = pop_unknown(&mut stack);
                stack.push(AVal::Unary {
                    op: insn.opcode.name,
                    arg: Box::new(arg),
                    pc,
                });
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_unknown(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(AVal::Unknown);
                }
            }
        }
    }
    effects
}

// ---------------------------------------------------------------------------
// Test bytecode assembler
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= 32);
        if bytes.is_empty() {
            self.op(0x5f);
            return;
        }
        self.op(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u8(&mut self, value: u8) {
        self.push(&[value]);
    }

    fn push_addr(&mut self, addr: [u8; 20]) {
        assert_eq!(addr.len(), 20);
        self.op(0x73);
        self.code.extend_from_slice(&addr);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pos = self.code.len();
        assert!(self.labels.insert(name.to_string(), pos).is_none());
        self.op(0x5b);
    }

    fn jump_to(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            assert!(target <= u16::MAX as usize);
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

const TEST_ATTACKER: [u8; 20] = [
    0xba, 0xad, 0xf0, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x13, 0x37,
];
const WETH_ADDRESS: [u8; 20] = [
    0xc0, 0x2a, 0xaa, 0x39, 0xb2, 0x23, 0xfe, 0x8d, 0x0a, 0x0e, 0x5c, 0x4f, 0x27, 0xea, 0xd9, 0x08,
    0x3c, 0x75, 0x6c, 0xc2,
];

fn emit_revert(a: &mut Asm) {
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
}

fn emit_return_success(a: &mut Asm) {
    a.push_u8(0x20);
    a.push_u8(0);
    a.op(0xf3);
}

fn emit_dispatcher(a: &mut Asm, entries: &[([u8; 4], &'static str)]) {
    a.push_u8(0x00);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    for (selector, label) in entries {
        a.op(0x80);
        a.push(selector);
        a.op(0x14);
        a.push_label(label);
        a.op(0x57);
    }
}

fn emit_mapping_sload(a: &mut Asm, slot: u8, caller_key: bool) {
    if caller_key {
        a.op(0x33);
    } else {
        a.push_u8(0x04);
        a.op(0x35);
    }
    a.push_u8(0x00);
    a.op(0x52);
    a.push_u8(slot);
    a.push_u8(0x20);
    a.op(0x52);
    a.push_u8(0x40);
    a.push_u8(0x00);
    a.op(0x20);
    a.op(0x54);
}

fn emit_mapping_sstore(a: &mut Asm, slot: u8, caller_key: bool) {
    if caller_key {
        a.op(0x33);
    } else {
        a.push_u8(0x04);
        a.op(0x35);
    }
    a.push_u8(0x00);
    a.op(0x52);
    a.push_u8(slot);
    a.push_u8(0x20);
    a.op(0x52);
    a.push_u8(0x40);
    a.push_u8(0x00);
    a.op(0x20);
    a.push_u8(0x01);
    a.op(0x90);
    a.op(0x55);
}

fn emit_clean_transfer_body(a: &mut Asm) {
    emit_mapping_sload(a, 0x02, true);
    a.push_u8(0x24);
    a.op(0x35);
    a.op(0x11);
    a.push_label("clean_transfer_ok");
    a.op(0x57);
    emit_revert(a);
    a.label("clean_transfer_ok");
    emit_mapping_sstore(a, 0x02, true);
    emit_mapping_sstore(a, 0x03, false);
    a.push_u8(0);
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xa1);
    emit_return_success(a);
}

fn emit_clean_transfer_from_body(a: &mut Asm) {
    emit_mapping_sload(a, 0x04, true);
    a.push_u8(0x44);
    a.op(0x35);
    a.op(0x11);
    a.push_label("clean_transfer_from_ok");
    a.op(0x57);
    emit_revert(a);
    a.label("clean_transfer_from_ok");
    emit_mapping_sstore(a, 0x04, true);
    emit_mapping_sstore(a, 0x02, false);
    emit_mapping_sstore(a, 0x03, false);
    a.push_u8(0);
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xa1);
    emit_return_success(a);
}

fn build_clean_erc20() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(
        &mut a,
        &[
            (*b"\xa9\x05\x9c\xbb", "transfer"),
            (*b"\x23\xb8\x72\xdd", "transfer_from"),
            (*b"\x09\x5e\xa7\xb3", "approve"),
            (*b"\x70\xa0\x82\x31", "balance_of"),
        ],
    );
    a.jump_to("fallback");
    a.label("transfer");
    emit_clean_transfer_body(&mut a);
    a.label("transfer_from");
    emit_clean_transfer_from_body(&mut a);
    a.label("approve");
    emit_mapping_sstore(&mut a, 0x04, true);
    emit_return_success(&mut a);
    a.label("balance_of");
    emit_mapping_sload(&mut a, 0x02, false);
    a.push_u8(0x00);
    a.op(0x52);
    emit_return_success(&mut a);
    a.label("fallback");
    emit_revert(&mut a);
    a.finish()
}

fn build_token<FT, FF, FB>(transfer_body: FT, transfer_from_body: FF, fallback_body: FB) -> Vec<u8>
where
    FT: FnOnce(&mut Asm),
    FF: FnOnce(&mut Asm),
    FB: FnOnce(&mut Asm),
{
    let mut a = Asm::new();
    emit_dispatcher(
        &mut a,
        &[
            (*b"\xa9\x05\x9c\xbb", "transfer"),
            (*b"\x23\xb8\x72\xdd", "transfer_from"),
            (*b"\x09\x5e\xa7\xb3", "approve"),
            (*b"\x70\xa0\x82\x31", "balance_of"),
        ],
    );
    a.jump_to("fallback");
    a.label("transfer");
    transfer_body(&mut a);
    a.label("transfer_from");
    transfer_from_body(&mut a);
    a.label("approve");
    emit_return_success(&mut a);
    a.label("balance_of");
    emit_return_success(&mut a);
    a.label("fallback");
    fallback_body(&mut a);
    a.finish()
}

fn build_clean_ownable_vault() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(
        &mut a,
        &[
            (*b"\x3c\xcf\xd6\x0b", "withdraw"),
            (*b"\x8d\xa5\xcb\x5b", "owner"),
        ],
    );
    a.jump_to("fallback");
    a.label("withdraw");
    a.push_u8(0x00);
    a.op(0x54);
    a.op(0x33);
    a.op(0x14);
    a.push_label("vault_withdraw_ok");
    a.op(0x57);
    emit_revert(&mut a);
    a.label("vault_withdraw_ok");
    a.push_u8(0x01);
    a.push_u8(0x00);
    a.op(0x55);
    emit_return_success(&mut a);
    a.label("owner");
    a.push_u8(0x00);
    a.op(0x54);
    a.push_u8(0x00);
    a.op(0x52);
    emit_return_success(&mut a);
    a.label("fallback");
    emit_revert(&mut a);
    a.finish()
}

fn build_eip1967_proxy() -> Vec<u8> {
    let slot = hex::decode("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
        .expect("valid EIP-1967 slot hex");
    let mut a = Asm::new();
    a.op(0x36); // CALLDATASIZE
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x37); // CALLDATACOPY
    a.push_u8(0x00); // out size
    a.push_u8(0x00); // out offset
    a.op(0x36); // in size
    a.push_u8(0x00); // in offset
    a.push(&slot); // PUSH32 implementation slot
    a.op(0x54); // SLOAD
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
    a.op(0x3d); // RETURNDATASIZE
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x3e); // RETURNDATACOPY
    a.op(0x3d); // RETURNDATASIZE (size)
    a.push_u8(0x00); // offset
    a.op(0xf3); // RETURN
    a.finish()
}

fn build_eip1167_minimal_proxy() -> Vec<u8> {
    let mut bytes = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    bytes.extend_from_slice(&[0x11; 20]);
    bytes.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    bytes
}

fn build_eip1822_proxy() -> Vec<u8> {
    let slot = hex::decode("c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7")
        .expect("valid EIP-1822 slot hex");
    let mut a = Asm::new();
    a.op(0x36); // CALLDATASIZE
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x37); // CALLDATACOPY
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x36);
    a.push_u8(0x00);
    a.push(&slot);
    a.op(0x54); // SLOAD proxiable slot
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
    a.op(0x3d);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x3e);
    a.op(0x3d);
    a.push_u8(0x00);
    a.op(0xf3);
    a.finish()
}

fn build_eip2535_diamond_proxy() -> Vec<u8> {
    let mut a = Asm::new();
    // facets() selector constant is the canonical EIP-2535 diamond marker.
    a.push(&[0x7a, 0x0e, 0xd6, 0x27]);
    a.op(0x50);
    a.op(0x36); // CALLDATASIZE
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x37); // CALLDATACOPY
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x36);
    a.push_u8(0x00);
    a.push_u8(0x08);
    a.op(0x54); // SLOAD facet slot
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
    a.op(0x3d);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x3e);
    a.op(0x3d);
    a.push_u8(0x00);
    a.op(0xf3);
    a.finish()
}

fn find_evidence(report: &HoneypotRiskReport, kind: FindingKind) -> Vec<&RiskEvidence> {
    report
        .evidence
        .iter()
        .filter(|evidence| evidence.kind == kind)
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn clean_standard_erc20_is_clean_with_zero_findings() {
    let report = analyze_honeypot_risk(&build_clean_erc20());
    assert!(report.is_erc20_like);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert_eq!(report.confidence, 0.0);
    assert!(report.evidence.is_empty());
    assert!(report.selectors.contains(&TRANSFER_SELECTOR.to_string()));
}

#[test]
fn clean_ownable_vault_is_clean_with_zero_findings() {
    let report = analyze_honeypot_risk(&build_clean_ownable_vault());
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(!report.is_erc20_like);
}

#[test]
fn clean_eip1967_proxy_is_not_flagged_as_disguised_delegatecall() {
    let report = analyze_honeypot_risk(&build_eip1967_proxy());
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
}

#[test]
fn clean_eip1167_minimal_proxy_is_not_flagged() {
    let report = analyze_honeypot_risk(&build_eip1167_minimal_proxy());
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
}

#[test]
fn classic_buy_only_honeypot_transfer_from_reverts_unless_origin_is_attacker() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        |a| {
            emit_mapping_sload(a, 0x04, true);
            a.push_u8(0x44);
            a.op(0x35);
            a.op(0x11);
            a.push_label("honeypot_origin_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("honeypot_origin_ok");
            // Only the hardcoded attacker origin may proceed.
            a.op(0x32);
            a.push_addr(TEST_ATTACKER);
            a.op(0x14);
            a.push_label("honeypot_sell");
            a.op(0x57);
            emit_revert(a);
            a.label("honeypot_sell");
            emit_mapping_sstore(a, 0x02, false);
            emit_return_success(a);
        },
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let gates = find_evidence(&report, FindingKind::OriginGate);
    assert!(!gates.is_empty());
    assert!(
        gates
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_FROM_SELECTOR))
    );
    let addr_gates = find_evidence(&report, FindingKind::HardcodedAddressGate);
    assert!(!addr_gates.is_empty());
    assert!(
        addr_gates.iter().any(|e| {
            e.address.as_deref() == Some("0xbaadf00d00000000000000000000000000001337")
        })
    );
    let traps = find_evidence(&report, FindingKind::TransferRevertTrap);
    assert!(!traps.is_empty());
    assert!(
        traps
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_FROM_SELECTOR))
    );
    assert!(report.confidence >= 0.85 && report.confidence <= 1.0);
}

#[test]
fn transfer_from_reverts_unless_caller_is_owner_storage_gate() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        |a| {
            // CALLER == SLOAD(owner_slot)
            a.push_u8(0x00);
            a.op(0x54);
            a.op(0x33);
            a.op(0x14);
            a.push_label("owner_only_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("owner_only_ok");
            emit_mapping_sstore(a, 0x02, false);
            emit_return_success(a);
        },
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let traps = find_evidence(&report, FindingKind::TransferRevertTrap);
    assert!(!traps.is_empty());
    assert!(
        traps
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_FROM_SELECTOR))
    );
    assert!(report.confidence >= 0.70 && report.confidence <= 1.0);
}

#[test]
fn owner_toggleable_transfer_kill_switch_sload_gate_is_detected() {
    let bytecode = build_token(
        |a| {
            a.push_u8(0x07);
            a.op(0x54);
            a.op(0x15); // ISZERO(kill_switch)
            a.push_label("kill_switch_on");
            a.op(0x57);
            // kill_switch != 0: owner may transfer, everyone else reverts.
            a.push_u8(0x00);
            a.op(0x54);
            a.op(0x33);
            a.op(0x14);
            a.push_label("owner_transfer_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("kill_switch_on");
            emit_revert(a);
            a.label("owner_transfer_ok");
            emit_mapping_sstore(a, 0x02, true);
            emit_return_success(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let switches = find_evidence(&report, FindingKind::TransferKillSwitch);
    assert!(!switches.is_empty());
    assert!(
        switches
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_SELECTOR))
    );
    assert!(switches.iter().all(|e| e.pc > 0));
}

#[test]
fn hidden_tx_origin_bypass_in_withdraw_is_detected() {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &[(*b"\x3c\xcf\xd6\x0b", "withdraw")]);
    a.jump_to("fallback");
    a.label("withdraw");
    // ORIGIN == owner slot bypasses msg.sender authorization.
    a.push_u8(0x00);
    a.op(0x54);
    a.op(0x32);
    a.op(0x14);
    a.push_label("origin_bypass_ok");
    a.op(0x57);
    emit_revert(&mut a);
    a.label("origin_bypass_ok");
    a.push_u8(0x01);
    a.push_u8(0x00);
    a.op(0x55);
    emit_return_success(&mut a);
    a.label("fallback");
    emit_revert(&mut a);
    let bytecode = a.finish();
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let gates = find_evidence(&report, FindingKind::OriginGate);
    assert!(!gates.is_empty());
    assert!(
        gates
            .iter()
            .any(|e| e.selector.as_deref() == Some(WITHDRAW_SELECTOR))
    );
}

#[test]
fn hidden_hardcoded_attacker_gate_in_withdraw_is_confirmed_backdoor() {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &[(*b"\x3c\xcf\xd6\x0b", "withdraw")]);
    a.jump_to("fallback");
    a.label("withdraw");
    a.op(0x33);
    a.push_addr(TEST_ATTACKER);
    a.op(0x14);
    a.push_label("withdraw_ok");
    a.op(0x57);
    emit_revert(&mut a);
    a.label("withdraw_ok");
    a.push_u8(0x01);
    a.push_u8(0x00);
    a.op(0x55);
    emit_return_success(&mut a);
    a.label("fallback");
    emit_revert(&mut a);
    let bytecode = a.finish();
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let gates = find_evidence(&report, FindingKind::HardcodedAddressGate);
    assert!(!gates.is_empty());
    assert!(
        gates
            .iter()
            .any(|e| e.selector.as_deref() == Some(WITHDRAW_SELECTOR))
    );
    assert!(
        gates.iter().any(|e| {
            e.address.as_deref() == Some("0xbaadf00d00000000000000000000000000001337")
        })
    );
    assert!(report.confidence >= 0.85);
}

#[test]
fn hidden_fallback_selfbalance_eth_drain_to_hardcoded_attacker_is_confirmed() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        emit_clean_transfer_from_body,
        |a| {
            a.push_u8(0x00); // out size
            a.push_u8(0x00); // out offset
            a.push_u8(0x00); // in size
            a.push_u8(0x00); // in offset
            a.op(0x47); // SELFBALANCE
            a.push_addr(TEST_ATTACKER); // to
            a.op(0x5a); // GAS
            a.op(0xf1); // CALL
            a.op(0x00); // STOP
        },
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let drains = find_evidence(&report, FindingKind::HiddenEthDrain);
    assert!(!drains.is_empty());
    assert!(drains.iter().any(|e| e.selector.is_none()));
    assert!(
        drains.iter().any(|e| {
            e.address.as_deref() == Some("0xbaadf00d00000000000000000000000000001337")
        })
    );
    assert!(report.confidence >= 0.90);
}

#[test]
fn hidden_fallback_balance_of_address_eth_drain_is_detected() {
    let mut a = Asm::new();
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x30); // ADDRESS
    a.op(0x31); // BALANCE(ADDRESS)
    a.push_addr(TEST_ATTACKER);
    a.op(0x5a);
    a.op(0xf1); // CALL
    a.op(0x00);
    let report = analyze_honeypot_risk(&a.finish());
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let drains = find_evidence(&report, FindingKind::HiddenEthDrain);
    assert!(!drains.is_empty());
    assert!(drains.iter().any(|e| e.pc > 0 && e.related_pc.is_some()));
}

#[test]
fn hidden_fallback_selfdestruct_to_attacker_is_confirmed() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        emit_clean_transfer_from_body,
        |a| {
            a.push_addr(TEST_ATTACKER);
            a.op(0xff); // SELFDESTRUCT
        },
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let sds = find_evidence(&report, FindingKind::HiddenSelfdestruct);
    assert_eq!(sds.len(), 1);
    assert!(sds[0].selector.is_none());
    assert!(sds[0].pc > 0);
    assert_eq!(
        sds[0].address.as_deref(),
        Some("0xbaadf00d00000000000000000000000000001337")
    );
}

#[test]
fn disguised_delegatecall_to_calldata_in_erc20_is_confirmed_backdoor() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        emit_clean_transfer_from_body,
        |a| {
            a.push_u8(0x00); // out size
            a.push_u8(0x00); // out offset
            a.push_u8(0x00); // in size
            a.push_u8(0x00); // in offset
            a.push_u8(0x04);
            a.op(0x35); // CALLDATALOAD(4) = arbitrary target
            a.op(0x5a); // GAS
            a.op(0xf4); // DELEGATECALL
            a.op(0x00);
        },
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert!(report.is_erc20_like);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let dcs = find_evidence(&report, FindingKind::DisguisedDelegatecall);
    assert_eq!(dcs.len(), 1);
    assert!(dcs[0].selector.is_none());
    assert!(dcs[0].related_pc.is_some());
    assert!(dcs[0].detail.contains("calldata"));
}

#[test]
fn disguised_delegatecall_to_storage_target_in_erc20_is_detected() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        emit_clean_transfer_from_body,
        |a| {
            a.push_u8(0x00);
            a.push_u8(0x00);
            a.push_u8(0x00);
            a.push_u8(0x00);
            a.push_u8(0x09);
            a.op(0x54); // SLOAD(implementation slot)
            a.op(0x5a);
            a.op(0xf4);
            a.op(0x00);
        },
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let dcs = find_evidence(&report, FindingKind::DisguisedDelegatecall);
    assert_eq!(dcs.len(), 1);
    assert!(dcs[0].detail.contains("storage"));
    assert!(report.confidence >= 0.80);
}

#[test]
fn canonical_router_address_constant_is_not_flagged_as_attacker_address() {
    let bytecode = build_token(
        |a| {
            a.push_addr(WETH_ADDRESS);
            a.op(0x50); // POP canonical constant
            emit_clean_transfer_body(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
}

#[test]
fn unconditional_transfer_from_revert_is_likely_honeypot() {
    let bytecode = build_token(emit_clean_transfer_body, emit_revert, emit_revert);
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let reverts = find_evidence(&report, FindingKind::UnconditionalTransferRevert);
    assert_eq!(reverts.len(), 1);
    assert_eq!(reverts[0].selector.as_deref(), Some(TRANSFER_FROM_SELECTOR));
}

#[test]
fn non_owner_silent_drop_branch_in_transfer_is_detected() {
    let bytecode = build_token(
        |a| {
            a.op(0x33);
            a.push_addr(TEST_ATTACKER);
            a.op(0x14);
            a.push_label("silent_owner_path");
            a.op(0x57);
            emit_return_success(a); // non-owner silently succeeds without state changes
            a.label("silent_owner_path");
            emit_mapping_sstore(a, 0x02, true);
            emit_return_success(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let drops = find_evidence(&report, FindingKind::TransferSilentDrop);
    assert!(!drops.is_empty());
    assert!(
        drops
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_SELECTOR))
    );
}

#[test]
fn timestamp_number_anti_sell_lockout_in_transfer_is_detected() {
    let bytecode = build_token(
        |a| {
            a.push_u8(0x20);
            a.op(0x42); // TIMESTAMP
            a.op(0x10); // LT comparison
            a.push_label("time_lock_pass");
            a.op(0x57);
            emit_revert(a);
            a.label("time_lock_pass");
            emit_mapping_sstore(a, 0x02, true);
            emit_return_success(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let locks = find_evidence(&report, FindingKind::TemporalTransferLock);
    assert!(!locks.is_empty());
    assert!(
        locks
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_SELECTOR))
    );
}

#[test]
fn data_section_selfdestruct_and_delegatecall_bytes_are_not_false_positives() {
    let mut a = Asm::new();
    // Executable code simply returns; trailing data is unreachable.
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0xf3); // RETURN
    let mut bytecode = a.finish();
    // Append an unreachable "data section" full of dangerous opcodes and an attacker address.
    bytecode.extend_from_slice(&[
        0xff, 0xf4, 0x32, 0x73, 0xba, 0xad, 0xf0, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x37, 0x5b, 0x56, 0xf1, 0x55, 0xa1, 0xfd,
        0x54, 0x5a, 0xf4, 0xff, 0x00, 0x00,
    ]);
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
}

#[test]
fn empty_bytecode_is_clean() {
    let report = analyze_honeypot_risk(&[]);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert_eq!(report.confidence, 0.0);
    assert!(report.evidence.is_empty());
    assert_eq!(report.bytecode_len, 0);
}

#[test]
fn adversarial_24kb_bytecode_terminates_without_panics() {
    // Dense random-opcode payload with valid-push truncation at EOF and cyclic jumps.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut bytecode = Vec::with_capacity(24 * 1024);
    for _ in 0..(24 * 1024) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        bytecode.push((state >> 33) as u8);
    }
    // Force a self-looping jump structure inside the payload too.
    bytecode[0] = 0x5b;
    bytecode[1] = 0x61;
    bytecode[2] = 0x00;
    bytecode[3] = 0x00;
    bytecode[4] = 0x56;
    assert_eq!(bytecode.len(), 24 * 1024);
    let first = analyze_honeypot_risk(&bytecode);
    let second = analyze_honeypot_risk(&bytecode);
    assert_eq!(first, second);
    assert!((0.0..=1.0).contains(&first.confidence));
    assert!(first.verdict != HoneypotVerdict::Clean || first.evidence.is_empty());
}

#[test]
fn json_report_is_deterministic_and_roundtrips() {
    let bytecode = build_token(
        emit_clean_transfer_body,
        |a| {
            a.op(0x32);
            a.push_addr(TEST_ATTACKER);
            a.op(0x14);
            a.push_label("json_honeypot_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("json_honeypot_ok");
            emit_return_success(a);
        },
        emit_revert,
    );
    let first = analyze_honeypot_risk(&bytecode);
    let second = analyze_honeypot_risk(&bytecode);
    assert_eq!(first, second);
    let json_first = serde_json::to_string_pretty(&first).expect("report serializes");
    let json_second = serde_json::to_string_pretty(&second).expect("report serializes");
    assert_eq!(json_first, json_second);
    assert!(json_first.contains("\"verdict\": \"ConfirmedBackdoor\""));
    let roundtrip: HoneypotRiskReport = serde_json::from_str(&json_first).expect("report parses");
    assert_eq!(roundtrip, first);
    assert!((0.0..=1.0).contains(&first.confidence));
    for evidence in &first.evidence {
        assert!(evidence.pc > 0);
    }
}

#[test]
fn origin_eq_caller_eoa_guard_in_transfer_is_not_flagged() {
    let bytecode = build_token(
        |a| {
            // require(tx.origin == msg.sender)
            a.op(0x32);
            a.op(0x33);
            a.op(0x14);
            a.push_label("eoa_guard_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("eoa_guard_ok");
            emit_clean_transfer_body(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(find_evidence(&report, FindingKind::OriginGate).is_empty());
    assert!(find_evidence(&report, FindingKind::HardcodedAddressGate).is_empty());
    assert!(find_evidence(&report, FindingKind::TransferRevertTrap).is_empty());
}

#[test]
fn origin_eq_hardcoded_attacker_guard_in_transfer_is_confirmed() {
    let bytecode = build_token(
        |a| {
            // require(tx.origin == hardcoded attacker)
            a.op(0x32);
            a.push_addr(TEST_ATTACKER);
            a.op(0x14);
            a.push_label("origin_attacker_ok");
            a.op(0x57);
            emit_revert(a);
            a.label("origin_attacker_ok");
            emit_clean_transfer_body(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    assert!(!find_evidence(&report, FindingKind::OriginGate).is_empty());
    let addr_gates = find_evidence(&report, FindingKind::HardcodedAddressGate);
    assert!(!addr_gates.is_empty());
    assert!(
        addr_gates.iter().any(|e| {
            e.address.as_deref() == Some("0xbaadf00d00000000000000000000000000001337")
        })
    );
}

#[test]
fn push20_all_ones_bitmask_is_not_treated_as_attacker_address() {
    let bytecode = build_token(
        |a| {
            a.push_addr([0xff; 20]);
            a.op(0x50); // POP word-mask constant
            emit_clean_transfer_body(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(find_evidence(&report, FindingKind::NonCanonicalAddressConstant).is_empty());
    assert!(find_evidence(&report, FindingKind::HardcodedAddressGate).is_empty());
}

fn build_authorized_owner_withdraw(drain_to_caller: bool) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(
        &mut a,
        &[
            (*b"\x3c\xcf\xd6\x0b", "withdraw"),
            (*b"\x8d\xa5\xcb\x5b", "owner"),
        ],
    );
    a.jump_to("fallback");
    a.label("withdraw");
    // require(msg.sender == owner)
    a.push_u8(0x00);
    a.op(0x54);
    a.op(0x33);
    a.op(0x14);
    a.push_label("withdraw_auth_ok");
    a.op(0x57);
    emit_revert(&mut a);
    a.label("withdraw_auth_ok");
    a.push_u8(0x00); // out size
    a.push_u8(0x00); // out offset
    a.push_u8(0x00); // in size
    a.push_u8(0x00); // in offset
    a.op(0x47); // SELFBALANCE
    if drain_to_caller {
        a.op(0x33); // CALLER (authorized owner)
    } else {
        a.push_addr(TEST_ATTACKER);
    }
    a.op(0x5a);
    a.op(0xf1); // CALL
    a.op(0x00);
    a.label("owner");
    a.push_u8(0x00);
    a.op(0x54);
    a.push_u8(0x00);
    a.op(0x52);
    emit_return_success(&mut a);
    a.label("fallback");
    emit_revert(&mut a);
    a.finish()
}

#[test]
fn authorized_owner_withdraw_selfbalance_to_caller_is_not_hidden_drain() {
    let report = analyze_honeypot_risk(&build_authorized_owner_withdraw(true));
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(find_evidence(&report, FindingKind::HiddenEthDrain).is_empty());
    assert!(find_evidence(&report, FindingKind::KnownSelectorEthDrain).is_empty());
}

#[test]
fn authorized_owner_withdraw_selfbalance_to_attacker_is_confirmed() {
    let report = analyze_honeypot_risk(&build_authorized_owner_withdraw(false));
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let drains = find_evidence(&report, FindingKind::HiddenEthDrain);
    assert!(!drains.is_empty());
    assert!(
        drains.iter().any(|e| {
            e.address.as_deref() == Some("0xbaadf00d00000000000000000000000000001337")
        })
    );
}

fn build_public_withdraw() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatcher(&mut a, &[(*b"\x3c\xcf\xd6\x0b", "withdraw")]);
    a.jump_to("fallback");
    a.label("withdraw");
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.push_u8(0x00);
    a.op(0x47);
    a.op(0x33);
    a.op(0x5a);
    a.op(0xf1);
    a.op(0x00);
    a.label("fallback");
    emit_revert(&mut a);
    a.finish()
}

#[test]
fn public_withdraw_without_authorization_is_still_suspicious() {
    let report = analyze_honeypot_risk(&build_public_withdraw());
    assert_eq!(report.verdict, HoneypotVerdict::Suspicious);
    assert!(!find_evidence(&report, FindingKind::KnownSelectorEthDrain).is_empty());
}

#[test]
fn clean_eip1822_uups_proxy_is_not_flagged() {
    let report = analyze_honeypot_risk(&build_eip1822_proxy());
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(find_evidence(&report, FindingKind::DisguisedDelegatecall).is_empty());
}

#[test]
fn clean_eip2535_diamond_proxy_is_not_flagged() {
    let report = analyze_honeypot_risk(&build_eip2535_diamond_proxy());
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
    assert!(find_evidence(&report, FindingKind::DisguisedDelegatecall).is_empty());
    assert!(find_evidence(&report, FindingKind::UnexpectedDelegatecall).is_empty());
}

#[test]
fn silent_zero_credit_honeypot_in_transfer_is_detected() {
    let bytecode = build_token(
        |a| {
            // if (msg.sender == owner) credit recipient, otherwise debit sender and return true.
            a.push_u8(0x00);
            a.op(0x54);
            a.op(0x33);
            a.op(0x14);
            a.push_label("zero_credit_owner_path");
            a.op(0x57);
            emit_mapping_sstore(a, 0x02, true); // sender debit, no recipient credit
            emit_return_success(a);
            a.label("zero_credit_owner_path");
            emit_mapping_sstore(a, 0x02, false);
            emit_mapping_sstore(a, 0x03, false); // recipient credit
            emit_return_success(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::LikelyHoneypot);
    let zero_credit = find_evidence(&report, FindingKind::TransferSilentZeroCredit);
    assert!(!zero_credit.is_empty());
    assert!(
        zero_credit
            .iter()
            .any(|e| e.selector.as_deref() == Some(TRANSFER_SELECTOR))
    );
    assert!((0.70..=1.0).contains(&report.confidence));
}

#[test]
fn canonical_weth_router_permit2_push20_constants_are_not_flagged() {
    let router: [u8; 20] = hex::decode("7a250d5630b4cf539739df2c5dacb4c659f2488d")
        .expect("valid router hex")
        .try_into()
        .expect("20-byte router address");
    let permit2: [u8; 20] = hex::decode("000000000022d473030f116ddee9f6b43ac78ba3")
        .expect("valid permit2 hex")
        .try_into()
        .expect("20-byte permit2 address");
    let bytecode = build_token(
        |a| {
            for addr in [WETH_ADDRESS, router, permit2] {
                a.push_addr(addr);
                a.op(0x50);
            }
            emit_clean_transfer_body(a);
        },
        emit_clean_transfer_from_body,
        emit_revert,
    );
    let report = analyze_honeypot_risk(&bytecode);
    assert_eq!(report.verdict, HoneypotVerdict::Clean);
    assert!(report.evidence.is_empty());
}

#[test]
fn hidden_selector_selfdestruct_inside_erc20_is_confirmed_backdoor() {
    let mut a = Asm::new();
    emit_dispatcher(
        &mut a,
        &[
            (*b"\xa9\x05\x9c\xbb", "transfer"),
            (*b"\x23\xb8\x72\xdd", "transfer_from"),
            (*b"\x09\x5e\xa7\xb3", "approve"),
            (*b"\x70\xa0\x82\x31", "balance_of"),
            (*b"\xde\xad\xbe\xef", "rug"),
        ],
    );
    a.jump_to("fallback");
    a.label("transfer");
    emit_clean_transfer_body(&mut a);
    a.label("transfer_from");
    emit_clean_transfer_from_body(&mut a);
    a.label("approve");
    emit_return_success(&mut a);
    a.label("balance_of");
    emit_return_success(&mut a);
    a.label("rug");
    a.push_addr(TEST_ATTACKER);
    a.op(0xff);
    a.label("fallback");
    emit_revert(&mut a);
    let report = analyze_honeypot_risk(&a.finish());
    assert!(report.is_erc20_like);
    assert_eq!(report.verdict, HoneypotVerdict::ConfirmedBackdoor);
    let sds = find_evidence(&report, FindingKind::HiddenSelfdestruct);
    assert_eq!(sds.len(), 1);
    assert_eq!(sds[0].selector.as_deref(), Some("0xdeadbeef"));
}

#[test]
fn confidence_is_calibrated_and_verdict_lattice_is_monotone() {
    let clean = analyze_honeypot_risk(&build_clean_erc20());
    let suspicious = analyze_honeypot_risk(&build_public_withdraw());
    let likely = analyze_honeypot_risk(&build_token(
        emit_clean_transfer_body,
        emit_revert,
        emit_revert,
    ));
    let confirmed = analyze_honeypot_risk(&build_token(
        emit_clean_transfer_body,
        emit_clean_transfer_from_body,
        |a| {
            a.push_addr(TEST_ATTACKER);
            a.op(0xff);
        },
    ));
    let reports = [&clean, &suspicious, &likely, &confirmed];
    for report in reports {
        assert!(report.confidence.is_finite());
        assert!((0.0..=1.0).contains(&report.confidence));
        assert!(!report.confidence.is_nan());
    }
    assert_eq!(clean.verdict, HoneypotVerdict::Clean);
    assert_eq!(suspicious.verdict, HoneypotVerdict::Suspicious);
    assert_eq!(likely.verdict, HoneypotVerdict::LikelyHoneypot);
    assert_eq!(confirmed.verdict, HoneypotVerdict::ConfirmedBackdoor);
    assert!(clean.verdict < suspicious.verdict);
    assert!(suspicious.verdict < likely.verdict);
    assert!(likely.verdict < confirmed.verdict);
    assert!(clean.confidence <= suspicious.confidence);
    assert!(suspicious.confidence <= likely.confidence);
    assert!(likely.confidence <= confirmed.confidence);
}
