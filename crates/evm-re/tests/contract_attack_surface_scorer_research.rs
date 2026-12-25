//! Stage-3 research: Unified Multi-Signal Contract Attack-Surface & Audit-Priority Triage Scorer.
//!
//! This standalone research test module prototypes an explainable, bounded 0..=100 contract
//! triage scorer on top of `evm_re::{analyze_bytecode, disasm, cfg}`. It performs all signal
//! extraction strictly over statically reachable basic blocks (trailing data / CBOR metadata
//! bytes after a terminator can never inflate risk), computes five bounded category sub-scores,
//! aggregates them with diminishing-returns integer saturation, records every positive signal and
//! mitigation credit as an attribution, and supports deterministic batch corpus queue ranking.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use evm_re::cfg::{BasicBlock, ControlFlowGraph};
use evm_re::disasm::Instruction;
use evm_re::proxy::ProxyKind;
use evm_re::{ContractAnalysis, analyze_bytecode};
use serde::{Deserialize, Serialize};

const EIP1967_IMPL_SLOT: &str = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
const ZEPPELINOS_IMPL_SLOT: &str =
    "7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZEPPELINOS_ADMIN_SLOT: &str =
    "10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

const MAX_REACHABLE_BLOCKS_PAD: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskTier {
    Minimal,
    Low,
    Moderate,
    High,
    Critical,
}

impl RiskTier {
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=14 => Self::Minimal,
            15..=34 => Self::Low,
            35..=59 => Self::Moderate,
            60..=79 => Self::High,
            _ => Self::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalCategory {
    Privilege,
    ExternalCall,
    Upgradeability,
    StateReentrancy,
    ComplexityObfuscation,
}

impl SignalCategory {
    fn index(self) -> usize {
        match self {
            Self::Privilege => 0,
            Self::ExternalCall => 1,
            Self::Upgradeability => 2,
            Self::StateReentrancy => 3,
            Self::ComplexityObfuscation => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalAttribution {
    pub signal_id: String,
    pub category: SignalCategory,
    pub delta: i32,
    pub evidence_pc: Option<usize>,
    pub summary: String,
    pub mitigation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubScores {
    pub privilege_risk: u32,
    pub external_call_risk: u32,
    pub upgradeability_risk: u32,
    pub state_reentrancy_risk: u32,
    pub complexity_obfuscation_risk: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractFeatures {
    pub reachable_instructions: usize,
    pub reachable_blocks: usize,
    pub reachable_edges: usize,
    pub cyclomatic_complexity: usize,
    pub selector_count: usize,
    pub log_count: usize,
    pub has_fallback_or_receive: bool,
    pub dynamic_jump_blocks: usize,
    pub dynamic_jump_ratio_permille: u32,
    pub has_metadata: bool,
    pub metadata_compiler: Option<String>,
    pub trailing_unreachable_data: bool,
    pub proxy_kind: ProxyKind,
    pub eip1967_impl_slot: bool,
    pub eip1967_beacon_slot: bool,
    pub eip1967_admin_slot: bool,
    pub eip1822_slot: bool,
    pub zeppelin_impl_slot: bool,
    pub zeppelin_admin_slot: bool,
    pub diamond_facets_selector: bool,
    pub caller_guard_dominating: bool,
    pub caller_guard_evidence_pc: Option<usize>,
    pub tx_origin_auth: bool,
    pub tx_origin_evidence_pc: Option<usize>,
    pub origin_caller_eoa_check: bool,
    pub origin_caller_evidence_pc: Option<usize>,
    pub privileged_sink_count: usize,
    pub guarded_privileged_sink_count: usize,
    pub unprotected_selfdestruct_count: usize,
    pub unprotected_delegatecall_count: usize,
    pub unprotected_callcode_count: usize,
    pub unprotected_privileged_sstore_count: usize,
    pub selfdestruct_count: usize,
    pub call_count: usize,
    pub call_with_value_count: usize,
    pub callvalue_count: usize,
    pub payable_entrypoint_count: usize,
    pub delegatecall_count: usize,
    pub arbitrary_delegatecall_count: usize,
    pub fixed_proxy_delegatecall_count: usize,
    pub generic_delegatecall_count: usize,
    pub callcode_count: usize,
    pub staticcall_count: usize,
    pub create_count: usize,
    pub create2_count: usize,
    pub unchecked_call_count: usize,
    pub sstore_count: usize,
    pub cei_violation_count: usize,
    pub has_transient_lock: bool,
    pub has_storage_lock: bool,
    pub reentrancy_lock_evidence_pc: Option<usize>,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractScorecard {
    pub contract_id: String,
    pub codehash: String,
    pub bytecode_len: usize,
    pub score: u32,
    pub tier: RiskTier,
    pub critical_signal_count: usize,
    pub sub_scores: SubScores,
    pub attributions: Vec<SignalAttribution>,
    pub features: ContractFeatures,
}

#[derive(Debug, Clone)]
pub struct CorpusEntry {
    pub contract_id: String,
    pub bytecode: Vec<u8>,
}

impl CorpusEntry {
    pub fn new(contract_id: impl Into<String>, bytecode: impl Into<Vec<u8>>) -> Self {
        Self {
            contract_id: contract_id.into(),
            bytecode: bytecode.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusTriageReport {
    pub total_contracts: usize,
    pub tier_counts: BTreeMap<String, usize>,
    pub queue: Vec<ContractScorecard>,
}

impl CorpusTriageReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Extract reachable-only multi-signal attack-surface features from runtime bytecode.
pub fn extract_contract_features(bytecode: &[u8]) -> ContractFeatures {
    let (analysis, insns, cfg) = analyze_bytecode(bytecode);
    extract_features(&analysis, &insns, &cfg, bytecode)
}

/// Score a single contract and return its explainable scorecard.
pub fn score_contract(contract_id: &str, bytecode: &[u8]) -> ContractScorecard {
    let (analysis, insns, cfg) = analyze_bytecode(bytecode);
    let features = extract_features(&analysis, &insns, &cfg, bytecode);
    score_features(contract_id, &analysis.codehash, bytecode.len(), features)
}

/// Rank a batch of contracts into a deterministic audit-priority queue.
pub fn rank_corpus(entries: &[CorpusEntry]) -> CorpusTriageReport {
    let mut queue: Vec<ContractScorecard> = entries
        .iter()
        .map(|entry| score_contract(&entry.contract_id, &entry.bytecode))
        .collect();
    sort_scorecards(&mut queue);

    let mut tier_counts: BTreeMap<String, usize> = BTreeMap::new();
    for tier in [
        RiskTier::Minimal,
        RiskTier::Low,
        RiskTier::Moderate,
        RiskTier::High,
        RiskTier::Critical,
    ] {
        tier_counts.insert(tier.as_str().to_string(), 0);
    }
    for card in &queue {
        if let Some(count) = tier_counts.get_mut(card.tier.as_str()) {
            *count += 1;
        }
    }

    CorpusTriageReport {
        total_contracts: queue.len(),
        tier_counts,
        queue,
    }
}

/// Deterministic ordering: score desc, critical signal count desc, contract_id asc, codehash asc.
pub fn sort_scorecards(cards: &mut [ContractScorecard]) {
    cards.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.critical_signal_count.cmp(&a.critical_signal_count))
            .then_with(|| a.contract_id.cmp(&b.contract_id))
            .then_with(|| a.codehash.cmp(&b.codehash))
    });
}

fn extract_features(
    analysis: &ContractAnalysis,
    all_insns: &[Instruction],
    cfg: &ControlFlowGraph,
    bytecode: &[u8],
) -> ContractFeatures {
    let max_blocks = cfg.blocks.len().saturating_add(MAX_REACHABLE_BLOCKS_PAD);
    let reachable_blocks = cfg.reachable_from(0, max_blocks);

    let mut reachable_insns: Vec<&Instruction> = Vec::new();
    for &block_pc in &reachable_blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for insn in &all_insns[block.insn_start..block.insn_end] {
                reachable_insns.push(insn);
            }
        }
    }
    reachable_insns.sort_by_key(|insn| insn.pc);

    let reachable_code_end = reachable_insns
        .iter()
        .map(|insn| insn.pc + insn.byte_len())
        .max()
        .unwrap_or(0);
    let trailing_unreachable_data = bytecode.len() > reachable_code_end;

    let block_count = reachable_blocks.len();
    let mut edge_count = 0usize;
    let mut dynamic_jump_blocks = 0usize;
    for &block_pc in &reachable_blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            edge_count += block
                .edges
                .iter()
                .filter(|edge| reachable_blocks.contains(&edge.target_pc))
                .count();
            if block.has_dynamic_jump {
                dynamic_jump_blocks += 1;
            }
        }
    }
    let cyclomatic_complexity = if block_count == 0 {
        0
    } else {
        edge_count.saturating_add(2).saturating_sub(block_count)
    };
    let dynamic_jump_ratio_permille = u32::try_from(
        dynamic_jump_blocks
            .saturating_mul(1000)
            .checked_div(block_count)
            .unwrap_or(0),
    )
    .unwrap_or(u32::MAX);

    let mut eip1967_impl_slot = false;
    let mut eip1967_beacon_slot = false;
    let mut eip1967_admin_slot = false;
    let mut eip1822_slot = false;
    let mut zeppelin_impl_slot = false;
    let mut zeppelin_admin_slot = false;
    let mut diamond_facets_selector = false;

    let mut selfdestruct_count = 0usize;
    let mut call_count = 0usize;
    let mut callvalue_count = 0usize;
    let mut payable_entrypoint_count = 0usize;
    let mut delegatecall_count = 0usize;
    let mut staticcall_count = 0usize;
    let mut create_count = 0usize;
    let mut create2_count = 0usize;
    let mut sstore_count = 0usize;
    let mut log_count = 0usize;
    let mut delegatecall_forwarding_pattern = false;
    let mut state_modifying_seen = false;

    for (idx, insn) in reachable_insns.iter().enumerate() {
        let byte = insn.opcode.byte;
        if byte == 0x7f && insn.immediate.len() == 32 {
            let slot_hex = hex::encode(&insn.immediate);
            match slot_hex.as_str() {
                EIP1967_IMPL_SLOT => eip1967_impl_slot = true,
                EIP1967_BEACON_SLOT => eip1967_beacon_slot = true,
                EIP1967_ADMIN_SLOT => eip1967_admin_slot = true,
                EIP1822_PROXIABLE_SLOT => eip1822_slot = true,
                ZEPPELINOS_IMPL_SLOT => zeppelin_impl_slot = true,
                ZEPPELINOS_ADMIN_SLOT => zeppelin_admin_slot = true,
                _ => {}
            }
        }
        if byte == 0x63 && insn.immediate.as_slice() == [0x7a, 0x0e, 0xd6, 0x27] {
            diamond_facets_selector = true;
        }

        match byte {
            0x34 => {
                callvalue_count += 1;
                if !is_nonpayable_guard(&reachable_insns, idx) {
                    payable_entrypoint_count += 1;
                }
            }
            0x55 => {
                sstore_count += 1;
                state_modifying_seen = true;
            }
            0x5d => {
                state_modifying_seen = true;
            }
            0xa0..=0xa4 => {
                log_count += 1;
                state_modifying_seen = true;
            }
            0xf0 => {
                create_count += 1;
                state_modifying_seen = true;
            }
            0xf1 => {
                call_count += 1;
                state_modifying_seen = true;
            }
            0xf2 => {
                state_modifying_seen = true;
            }
            0xf4 => {
                delegatecall_count += 1;
                state_modifying_seen = true;
                let before_start = idx.saturating_sub(24);
                let after_end = (idx + 25).min(reachable_insns.len());
                let before_has_copy = reachable_insns[before_start..idx]
                    .iter()
                    .any(|i| i.opcode.byte == 0x37);
                let after_has_copy = reachable_insns[(idx + 1)..after_end]
                    .iter()
                    .any(|i| i.opcode.byte == 0x3e);
                if before_has_copy && after_has_copy {
                    delegatecall_forwarding_pattern = true;
                }
            }
            0xf5 => {
                create2_count += 1;
                state_modifying_seen = true;
            }
            0xfa => {
                staticcall_count += 1;
            }
            0xff => {
                selfdestruct_count += 1;
                state_modifying_seen = true;
            }
            _ => {}
        }
    }

    let proxy_kind = classify_proxy_kind(
        bytecode,
        analysis,
        delegatecall_count,
        delegatecall_forwarding_pattern,
        eip1967_impl_slot,
        eip1967_beacon_slot,
        eip1822_slot,
        zeppelin_impl_slot,
        diamond_facets_selector,
    );

    // Polarity-checked dominating CALLER guards and distinct ORIGIN checks.
    let mut guard_map: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut caller_guard_evidence_pc: Option<usize> = None;
    let mut tx_origin_evidence_pc: Option<usize> = None;
    let mut origin_caller_evidence_pc: Option<usize> = None;
    for &block_pc in &reachable_blocks {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let caller_guards = detect_guards_in_block(block, all_insns, cfg, 0x33, true);
        if !caller_guards.is_empty() {
            guard_map.insert(
                block_pc,
                caller_guards.iter().map(|guard| guard.jumpi_idx).collect(),
            );
            let pc = caller_guards
                .iter()
                .map(|guard| guard.anchor_pc)
                .min()
                .unwrap_or(block_pc);
            caller_guard_evidence_pc =
                Some(caller_guard_evidence_pc.map_or(pc, |existing| existing.min(pc)));
        }
        let (origin_auth, origin_eoa) = detect_origin_checks_in_block(block, all_insns, cfg);
        if let Some(guard) = origin_auth.iter().min_by_key(|guard| guard.anchor_pc) {
            tx_origin_evidence_pc =
                Some(tx_origin_evidence_pc.map_or(guard.anchor_pc, |pc| pc.min(guard.anchor_pc)));
        }
        if let Some(guard) = origin_eoa.iter().min_by_key(|guard| guard.anchor_pc) {
            origin_caller_evidence_pc = Some(
                origin_caller_evidence_pc.map_or(guard.anchor_pc, |pc| pc.min(guard.anchor_pc)),
            );
        }
    }
    let caller_guard_dominating = !guard_map.is_empty();
    let tx_origin_auth = tx_origin_evidence_pc.is_some();
    let origin_caller_eoa_check = origin_caller_evidence_pc.is_some();

    // Blocks reachable from entry without passing through a valid CALLER guard.
    let mut unguarded_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut bfs = VecDeque::new();
    if reachable_blocks.contains(&0) {
        bfs.push_back(0usize);
    }
    while let Some(block_pc) = bfs.pop_front() {
        if !unguarded_blocks.insert(block_pc) {
            continue;
        }
        if guard_map.contains_key(&block_pc) {
            continue;
        }
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for edge in &block.edges {
                if reachable_blocks.contains(&edge.target_pc) {
                    bfs.push_back(edge.target_pc);
                }
            }
        }
    }

    let mut pc_block_local: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for &block_pc in &reachable_blocks {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            for (local_idx, insn) in all_insns[block.insn_start..block.insn_end]
                .iter()
                .enumerate()
            {
                pc_block_local.insert(insn.pc, (block_pc, local_idx));
            }
        }
    }

    let mut call_with_value_count = 0usize;
    let mut arbitrary_delegatecall_count = 0usize;
    let mut fixed_proxy_delegatecall_count = 0usize;
    let mut generic_delegatecall_count = 0usize;
    let mut callcode_count = 0usize;
    let mut unchecked_call_count = 0usize;
    let mut cei_sequence_count = 0usize;
    let mut last_external_call_idx: Option<usize> = None;

    for (idx, insn) in reachable_insns.iter().enumerate() {
        let byte = insn.opcode.byte;
        match byte {
            0xf1 => {
                if has_callvalue_argument(&reachable_insns, idx) {
                    call_with_value_count += 1;
                }
                if !call_return_checked(&reachable_insns, idx, cfg, all_insns) {
                    unchecked_call_count += 1;
                }
                last_external_call_idx = Some(idx);
            }
            0xf2 => {
                callcode_count += 1;
                if has_callvalue_argument(&reachable_insns, idx) {
                    call_with_value_count += 1;
                }
                if !call_return_checked(&reachable_insns, idx, cfg, all_insns) {
                    unchecked_call_count += 1;
                }
                last_external_call_idx = Some(idx);
            }
            0xf4 => {
                if has_calldata_target(&reachable_insns, idx) {
                    arbitrary_delegatecall_count += 1;
                } else if is_fixed_delegatecall(&reachable_insns, idx, &proxy_kind) {
                    fixed_proxy_delegatecall_count += 1;
                } else {
                    generic_delegatecall_count += 1;
                }
                if !call_return_checked(&reachable_insns, idx, cfg, all_insns) {
                    unchecked_call_count += 1;
                }
                last_external_call_idx = Some(idx);
            }
            0x55 => {
                if let Some(call_idx) = last_external_call_idx
                    && idx.saturating_sub(call_idx) <= 48
                {
                    cei_sequence_count += 1;
                    last_external_call_idx = None;
                }
            }
            _ => {}
        }
    }

    let transient_lock_pc = detect_conditional_lock(&reachable_insns, 0x5c, 0x5d, cfg, all_insns);
    let has_transient_lock = transient_lock_pc.is_some();
    let storage_lock_pc = if has_transient_lock {
        None
    } else {
        detect_conditional_lock(&reachable_insns, 0x54, 0x55, cfg, all_insns)
    };
    let has_storage_lock = storage_lock_pc.is_some();
    let reentrancy_lock_evidence_pc = transient_lock_pc.or(storage_lock_pc);
    let has_reentrancy_lock = has_transient_lock || has_storage_lock;
    let has_external_call = call_count + callcode_count + delegatecall_count > 0;
    let lock_effective = has_reentrancy_lock && has_external_call && sstore_count > 0;
    let cei_violation_count = if lock_effective {
        0
    } else {
        cei_sequence_count
    };

    let mut unprotected_selfdestruct_count = 0usize;
    let mut unprotected_delegatecall_count = 0usize;
    let mut unprotected_callcode_count = 0usize;
    let mut unprotected_privileged_sstore_count = 0usize;
    let mut privileged_sstore_count = 0usize;

    for (idx, insn) in reachable_insns.iter().enumerate() {
        let byte = insn.opcode.byte;
        let (block_pc, local_idx) = pc_block_local
            .get(&insn.pc)
            .copied()
            .unwrap_or((0usize, 0usize));
        let guarded = is_pc_guarded(block_pc, local_idx, &unguarded_blocks, &guard_map);

        match byte {
            0xff => {
                if !guarded {
                    unprotected_selfdestruct_count += 1;
                }
            }
            0xf4 => {
                if !is_fixed_delegatecall(&reachable_insns, idx, &proxy_kind) && !guarded {
                    unprotected_delegatecall_count += 1;
                }
            }
            0xf2 => {
                if !guarded {
                    unprotected_callcode_count += 1;
                }
            }
            0x55 if is_privileged_sstore_slot(&reachable_insns, idx) => {
                privileged_sstore_count += 1;
                if !guarded {
                    unprotected_privileged_sstore_count += 1;
                }
            }
            _ => {}
        }
    }

    let privileged_sink_count = selfdestruct_count
        + delegatecall_count.saturating_sub(fixed_proxy_delegatecall_count)
        + callcode_count
        + privileged_sstore_count;
    let unprotected_privileged_sink_count = unprotected_selfdestruct_count
        + unprotected_delegatecall_count
        + unprotected_callcode_count
        + unprotected_privileged_sstore_count;
    let guarded_privileged_sink_count =
        privileged_sink_count.saturating_sub(unprotected_privileged_sink_count);

    let read_only = !reachable_insns.is_empty() && !state_modifying_seen;
    let has_metadata = analysis.metadata.is_some();
    let metadata_compiler = analysis
        .metadata
        .as_ref()
        .and_then(|meta| meta.compiler.clone());

    ContractFeatures {
        reachable_instructions: reachable_insns.len(),
        reachable_blocks: block_count,
        reachable_edges: edge_count,
        cyclomatic_complexity,
        selector_count: analysis.dispatch.functions.len(),
        log_count,
        has_fallback_or_receive: analysis.dispatch.has_fallback_or_receive,
        dynamic_jump_blocks,
        dynamic_jump_ratio_permille,
        has_metadata,
        metadata_compiler,
        trailing_unreachable_data,
        proxy_kind,
        eip1967_impl_slot,
        eip1967_beacon_slot,
        eip1967_admin_slot,
        eip1822_slot,
        zeppelin_impl_slot,
        zeppelin_admin_slot,
        diamond_facets_selector,
        caller_guard_dominating,
        caller_guard_evidence_pc,
        tx_origin_auth,
        tx_origin_evidence_pc,
        origin_caller_eoa_check,
        origin_caller_evidence_pc,
        privileged_sink_count,
        guarded_privileged_sink_count,
        unprotected_selfdestruct_count,
        unprotected_delegatecall_count,
        unprotected_callcode_count,
        unprotected_privileged_sstore_count,
        selfdestruct_count,
        call_count,
        call_with_value_count,
        callvalue_count,
        payable_entrypoint_count,
        delegatecall_count,
        arbitrary_delegatecall_count,
        fixed_proxy_delegatecall_count,
        generic_delegatecall_count,
        callcode_count,
        staticcall_count,
        create_count,
        create2_count,
        unchecked_call_count,
        sstore_count,
        cei_violation_count,
        has_transient_lock,
        has_storage_lock,
        reentrancy_lock_evidence_pc,
        read_only,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_proxy_kind(
    bytecode: &[u8],
    analysis: &ContractAnalysis,
    delegatecall_count: usize,
    delegatecall_forwarding_pattern: bool,
    eip1967_impl_slot: bool,
    eip1967_beacon_slot: bool,
    eip1822_slot: bool,
    zeppelin_impl_slot: bool,
    diamond_facets_selector: bool,
) -> ProxyKind {
    if bytecode.len() == 23 && bytecode.starts_with(&[0xef, 0x01, 0x00]) {
        return ProxyKind::Eip7702Delegation;
    }
    if analysis.proxy.kind == ProxyKind::Eip1167MinimalProxy {
        return ProxyKind::Eip1167MinimalProxy;
    }
    if delegatecall_count > 0 && eip1967_beacon_slot && !eip1967_impl_slot {
        return ProxyKind::Eip1967BeaconProxy;
    }
    if delegatecall_count > 0 && eip1967_impl_slot {
        return ProxyKind::Eip1967TransparentOrUups;
    }
    if delegatecall_count > 0 && eip1822_slot {
        return ProxyKind::Eip1822Uups;
    }
    if delegatecall_count > 0 && zeppelin_impl_slot {
        return ProxyKind::ZeppelinOsLegacyProxy;
    }
    if delegatecall_count > 0 && diamond_facets_selector {
        return ProxyKind::Eip2535Diamond;
    }
    if delegatecall_count > 0 && delegatecall_forwarding_pattern {
        return ProxyKind::CustomDelegatecallProxy;
    }
    ProxyKind::None
}

struct DetectedGuard {
    jumpi_idx: usize,
    anchor_pc: usize,
}

fn comparison_guard_is_well_polarized(
    comparison_opcode: u8,
    saw_iszero: bool,
    jidx: usize,
    block_insns: &[Instruction],
    cfg: &ControlFlowGraph,
    all_insns: &[Instruction],
) -> bool {
    let target_pc = if jidx > 0 && block_insns[jidx - 1].opcode.is_push() {
        block_insns[jidx - 1]
            .imm_as_u64()
            .and_then(|value| usize::try_from(value).ok())
    } else {
        None
    };
    let Some(target_pc) = target_pc else {
        return false;
    };
    let target_revertish = is_revertish_pc(cfg, all_insns, target_pc);
    let fallthrough_revertish = is_revertish_pc(cfg, all_insns, block_insns[jidx].pc + 1);
    // EQ yields 1 on equal; XOR/SUB yield 0 on equal. ISZERO flips the sense.
    let jump_on_equal = (comparison_opcode == 0x14) != saw_iszero;
    if jump_on_equal {
        !target_revertish && fallthrough_revertish
    } else {
        target_revertish
    }
}

fn detect_guards_in_block(
    block: &BasicBlock,
    all_insns: &[Instruction],
    cfg: &ControlFlowGraph,
    anchor_opcode: u8,
    require_polarity: bool,
) -> Vec<DetectedGuard> {
    let block_insns = &all_insns[block.insn_start..block.insn_end];
    let mut guards = Vec::new();
    for (idx, insn) in block_insns.iter().enumerate() {
        if insn.opcode.byte != anchor_opcode {
            continue;
        }
        let mut cmp: Option<(usize, u8)> = None;
        let mut saw_iszero = false;
        let mut jumpi_idx: Option<usize> = None;
        let search_end = (idx + 16).min(block_insns.len());
        for (j, candidate) in block_insns
            .iter()
            .enumerate()
            .take(search_end)
            .skip(idx + 1)
        {
            let byte = candidate.opcode.byte;
            if byte == 0x50 {
                break;
            }
            if cmp.is_none() {
                if matches!(byte, 0x14 | 0x18 | 0x03) {
                    cmp = Some((j, byte));
                } else if byte == 0x57 || matches!(byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) {
                    break;
                }
            } else if byte == 0x15 {
                saw_iszero = true;
            } else if byte == 0x57 {
                jumpi_idx = Some(j);
                break;
            } else if matches!(byte, 0x00 | 0xf3 | 0x55 | 0xfd | 0xfe | 0xff) {
                break;
            }
        }
        let (Some((cidx, comparison_opcode)), Some(jidx)) = (cmp, jumpi_idx) else {
            continue;
        };
        let compared_with_origin = (idx > 0 && block_insns[idx - 1].opcode.byte == 0x32)
            || block_insns[(idx + 1)..cidx]
                .iter()
                .any(|candidate| candidate.opcode.byte == 0x32);
        if compared_with_origin || jidx <= idx {
            continue;
        }
        if require_polarity
            && !comparison_guard_is_well_polarized(
                comparison_opcode,
                saw_iszero,
                jidx,
                block_insns,
                cfg,
                all_insns,
            )
        {
            continue;
        }
        guards.push(DetectedGuard {
            jumpi_idx: jidx,
            anchor_pc: insn.pc,
        });
    }
    guards
}

fn detect_origin_checks_in_block(
    block: &BasicBlock,
    all_insns: &[Instruction],
    _cfg: &ControlFlowGraph,
) -> (Vec<DetectedGuard>, Vec<DetectedGuard>) {
    let block_insns = &all_insns[block.insn_start..block.insn_end];
    let mut owner_auth = Vec::new();
    let mut eoa_check = Vec::new();
    for (idx, insn) in block_insns.iter().enumerate() {
        if insn.opcode.byte != 0x32 {
            continue;
        }
        let mut cmp_idx: Option<usize> = None;
        let search_end = (idx + 10).min(block_insns.len());
        for (j, candidate) in block_insns
            .iter()
            .enumerate()
            .take(search_end)
            .skip(idx + 1)
        {
            let byte = candidate.opcode.byte;
            if matches!(byte, 0x14 | 0x18 | 0x03) {
                cmp_idx = Some(j);
                break;
            }
            if byte == 0x50
                || byte == 0x57
                || matches!(byte, 0x00 | 0xf3 | 0xfd | 0x55 | 0xfe | 0xff)
            {
                break;
            }
        }
        let Some(cidx) = cmp_idx else {
            continue;
        };
        let mut jumpi_idx: Option<usize> = None;
        let jump_search_end = (cidx + 8).min(block_insns.len());
        for (j, candidate) in block_insns
            .iter()
            .enumerate()
            .take(jump_search_end)
            .skip(cidx + 1)
        {
            let byte = candidate.opcode.byte;
            if byte == 0x57 {
                jumpi_idx = Some(j);
                break;
            }
            if byte == 0x50 || matches!(byte, 0x00 | 0xf3 | 0xfd | 0x55 | 0xfe | 0xff) {
                break;
            }
        }
        let Some(jidx) = jumpi_idx else {
            continue;
        };
        let compared_with_caller = (idx > 0 && block_insns[idx - 1].opcode.byte == 0x33)
            || block_insns[(idx + 1)..cidx]
                .iter()
                .any(|candidate| candidate.opcode.byte == 0x33);
        let guard = DetectedGuard {
            jumpi_idx: jidx,
            anchor_pc: insn.pc,
        };
        if compared_with_caller {
            eoa_check.push(guard);
        } else {
            owner_auth.push(guard);
        }
    }
    (owner_auth, eoa_check)
}

fn is_revertish_pc(cfg: &ControlFlowGraph, all_insns: &[Instruction], pc: usize) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    all_insns[block.insn_start..block.insn_end]
        .iter()
        .any(|insn| matches!(insn.opcode.byte, 0xfd | 0xfe))
}

fn is_pc_guarded(
    block_pc: usize,
    local_idx: usize,
    unguarded_blocks: &BTreeSet<usize>,
    guard_map: &BTreeMap<usize, Vec<usize>>,
) -> bool {
    if !unguarded_blocks.contains(&block_pc) {
        return true;
    }
    match guard_map.get(&block_pc) {
        Some(guards) => guards.iter().any(|&guard_idx| guard_idx < local_idx),
        None => false,
    }
}

fn is_nonpayable_guard(insns: &[&Instruction], idx: usize) -> bool {
    let mut saw_iszero = false;
    let end = (idx + 6).min(insns.len());
    for insn in insns.iter().take(end).skip(idx + 1) {
        match insn.opcode.byte {
            0x15 => saw_iszero = true,
            0x57 => return saw_iszero,
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => return false,
            _ => {}
        }
    }
    false
}

fn has_callvalue_argument(insns: &[&Instruction], idx: usize) -> bool {
    let start = idx.saturating_sub(10);
    for j in start..idx {
        if insns[j].opcode.byte == 0x34 && !is_nonpayable_guard(insns, j) {
            return true;
        }
    }
    false
}

fn call_return_checked(
    insns: &[&Instruction],
    idx: usize,
    cfg: &ControlFlowGraph,
    all_insns: &[Instruction],
) -> bool {
    let end = (idx + 14).min(insns.len());
    let mut saw_iszero = false;
    for j in (idx + 1)..end {
        let byte = insns[j].opcode.byte;
        match byte {
            0x50 => return false,
            0x15 => saw_iszero = true,
            0x57 => {
                let target_pc = if j > 0 && insns[j - 1].opcode.is_push() {
                    insns[j - 1]
                        .imm_as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                } else {
                    None
                };
                let Some(target_pc) = target_pc else {
                    return false;
                };
                let target_revertish = is_revertish_pc(cfg, all_insns, target_pc);
                let fallthrough_revertish = is_revertish_pc(cfg, all_insns, insns[j].pc + 1);
                return if saw_iszero {
                    target_revertish
                } else {
                    !target_revertish && fallthrough_revertish
                };
            }
            0x00 | 0xf3 | 0x55 | 0xfd | 0xfe | 0xff => return false,
            _ => {}
        }
    }
    false
}

fn has_calldata_target(insns: &[&Instruction], idx: usize) -> bool {
    let start = idx.saturating_sub(24);
    (start..idx).any(|j| {
        if insns[j].opcode.byte != 0x35 {
            return false;
        }
        let is_selector_extract = j + 2 < insns.len()
            && insns[j + 1].opcode.byte == 0x60
            && insns[j + 1].immediate.as_slice() == [0xe0]
            && insns[j + 2].opcode.byte == 0x1c;
        !is_selector_extract
    })
}

fn is_known_proxy_slot_push(insn: &Instruction) -> bool {
    if insn.opcode.byte != 0x7f || insn.immediate.len() != 32 {
        return false;
    }
    let slot_hex = hex::encode(&insn.immediate);
    matches!(
        slot_hex.as_str(),
        EIP1967_IMPL_SLOT
            | EIP1967_BEACON_SLOT
            | EIP1967_ADMIN_SLOT
            | EIP1822_PROXIABLE_SLOT
            | ZEPPELINOS_IMPL_SLOT
            | ZEPPELINOS_ADMIN_SLOT
    )
}

fn is_fixed_proxy_kind(kind: &ProxyKind) -> bool {
    matches!(
        kind,
        ProxyKind::Eip1967TransparentOrUups
            | ProxyKind::Eip1967BeaconProxy
            | ProxyKind::Eip1822Uups
            | ProxyKind::ZeppelinOsLegacyProxy
            | ProxyKind::Eip2535Diamond
            | ProxyKind::Eip1167MinimalProxy
            | ProxyKind::Eip7702Delegation
    )
}

fn is_fixed_delegatecall(insns: &[&Instruction], idx: usize, proxy_kind: &ProxyKind) -> bool {
    if has_calldata_target(insns, idx) {
        return false;
    }
    if is_fixed_proxy_kind(proxy_kind) {
        return true;
    }
    let start = idx.saturating_sub(30);
    insns[start..idx]
        .iter()
        .any(|insn| is_known_proxy_slot_push(insn))
}

fn is_privileged_sstore_slot(insns: &[&Instruction], idx: usize) -> bool {
    let start = idx.saturating_sub(4);
    insns[start..idx].iter().any(|insn| {
        if insn.opcode.byte == 0x5f {
            return true;
        }
        if !insn.opcode.is_push() {
            return false;
        }
        if insn.immediate.iter().all(|&byte| byte == 0) {
            return true;
        }
        is_known_proxy_slot_push(insn)
    })
}

fn detect_conditional_lock(
    insns: &[&Instruction],
    load_opcode: u8,
    store_opcode: u8,
    cfg: &ControlFlowGraph,
    all_insns: &[Instruction],
) -> Option<usize> {
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte != load_opcode {
            continue;
        }
        let mut saw_comparison = false;
        let mut saw_binary_comparison = false;
        let mut saw_iszero = false;
        let mut jumpi_idx = None;
        let cmp_end = (idx + 8).min(insns.len());
        for (j, candidate) in insns.iter().enumerate().take(cmp_end).skip(idx + 1) {
            let byte = candidate.opcode.byte;
            if matches!(byte, 0x14 | 0x18 | 0x03) {
                saw_comparison = true;
                saw_binary_comparison = true;
            } else if byte == 0x15 {
                saw_comparison = true;
                saw_iszero = true;
            } else if byte == 0x57 && saw_comparison {
                jumpi_idx = Some(j);
                break;
            } else if byte == 0x50
                || byte == store_opcode
                || matches!(byte, 0x00 | 0xf3 | 0x55 | 0x5d | 0xfd | 0xfe | 0xff)
            {
                break;
            }
        }
        let Some(jidx) = jumpi_idx else {
            continue;
        };
        let target_pc = if jidx > 0 && insns[jidx - 1].opcode.is_push() {
            insns[jidx - 1]
                .imm_as_u64()
                .and_then(|value| usize::try_from(value).ok())
        } else {
            None
        };
        let Some(target_pc) = target_pc else {
            continue;
        };
        let target_revertish = is_revertish_pc(cfg, all_insns, target_pc);
        let fallthrough_revertish = is_revertish_pc(cfg, all_insns, insns[jidx].pc + 1);
        // A real lock check must conditionally divert one branch to revert; a decoy
        // jump whose both branches continue (or both revert) is not a lock.
        if target_revertish == fallthrough_revertish {
            continue;
        }
        // For LOAD; ISZERO; JUMPI, zero (unlocked) must continue and nonzero (locked)
        // must revert. An inverted ISZERO jump does not protect reentrancy.
        if saw_iszero && !saw_binary_comparison && (target_revertish || !fallthrough_revertish) {
            continue;
        }
        let after_store_end = (jidx + 24).min(insns.len());
        let has_store = insns[(jidx + 1)..after_store_end]
            .iter()
            .any(|candidate| candidate.opcode.byte == store_opcode);
        let after_call_end = (jidx + 48).min(insns.len());
        let has_call = insns[(jidx + 1)..after_call_end]
            .iter()
            .any(|candidate| matches!(candidate.opcode.byte, 0xf1 | 0xf2 | 0xf4));
        if has_store && has_call {
            return Some(insn.pc);
        }
    }
    None
}

struct AttributionWriter {
    attributions: Vec<SignalAttribution>,
    sums: [i32; 5],
}

impl AttributionWriter {
    fn new() -> Self {
        Self {
            attributions: Vec::new(),
            sums: [0; 5],
        }
    }

    fn add(
        &mut self,
        signal_id: &str,
        category: SignalCategory,
        delta: i32,
        evidence_pc: Option<usize>,
        summary: String,
        mitigation: bool,
    ) {
        self.sums[category.index()] += delta;
        self.attributions.push(SignalAttribution {
            signal_id: signal_id.to_string(),
            category,
            delta,
            evidence_pc,
            summary,
            mitigation,
        });
    }
}

fn score_features(
    contract_id: &str,
    codehash: &str,
    bytecode_len: usize,
    features: ContractFeatures,
) -> ContractScorecard {
    let mut writer = AttributionWriter::new();

    // Privilege & access-control concentration signals.
    if features.tx_origin_auth {
        writer.add(
            "TxOriginAuth",
            SignalCategory::Privilege,
            35,
            features.tx_origin_evidence_pc,
            "ORIGIN (tx.origin) participates in a privileged authorization comparison".to_string(),
            false,
        );
    }
    if features.origin_caller_eoa_check {
        writer.add(
            "TxOriginEqualsCallerEoaCheck",
            SignalCategory::Privilege,
            3,
            features.origin_caller_evidence_pc,
            "ORIGIN == CALLER EOA-only check (low/informational, not tx.origin auth)".to_string(),
            false,
        );
    }
    if features.unprotected_selfdestruct_count > 0 {
        let extra = features
            .unprotected_selfdestruct_count
            .saturating_sub(1)
            .min(4) as i32;
        writer.add(
            "UnprotectedSelfdestruct",
            SignalCategory::Privilege,
            55 + extra * 5,
            None,
            format!(
                "{} reachable SELFDESTRUCT sink(s) without a dominating CALLER guard",
                features.unprotected_selfdestruct_count
            ),
            false,
        );
    }
    if features.unprotected_delegatecall_count > 0 {
        let extra = features
            .unprotected_delegatecall_count
            .saturating_sub(1)
            .min(4) as i32;
        writer.add(
            "UnprotectedDelegatecall",
            SignalCategory::Privilege,
            22 + extra * 6,
            None,
            format!(
                "{} reachable non-fixed DELEGATECALL sink(s) without a dominating CALLER guard",
                features.unprotected_delegatecall_count
            ),
            false,
        );
    }
    if features.unprotected_callcode_count > 0 {
        let extra = features.unprotected_callcode_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "UnprotectedCallcode",
            SignalCategory::Privilege,
            24 + extra * 6,
            None,
            format!(
                "{} reachable CALLCODE sink(s) without a dominating CALLER guard",
                features.unprotected_callcode_count
            ),
            false,
        );
    }
    if features.unprotected_privileged_sstore_count > 0 {
        let extra = features
            .unprotected_privileged_sstore_count
            .saturating_sub(1)
            .min(4) as i32;
        writer.add(
            "UnprotectedPrivilegedSstore",
            SignalCategory::Privilege,
            14 + extra * 4,
            None,
            format!(
                "{} privileged/owner-slot SSTORE sink(s) without a dominating CALLER guard",
                features.unprotected_privileged_sstore_count
            ),
            false,
        );
    }
    let any_unprotected_privileged_sink = features.unprotected_selfdestruct_count > 0
        || features.unprotected_delegatecall_count > 0
        || features.unprotected_callcode_count > 0
        || features.unprotected_privileged_sstore_count > 0;
    if features.caller_guard_dominating
        && features.guarded_privileged_sink_count > 0
        && !any_unprotected_privileged_sink
    {
        writer.add(
            "CallerGuardDominating",
            SignalCategory::Privilege,
            -18,
            features.caller_guard_evidence_pc,
            "Polarity-checked CALLER comparison dominates the privileged sink path".to_string(),
            true,
        );
    }

    // External call & value signals.
    if features.call_with_value_count > 0 {
        let extra = features.call_with_value_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "CallWithValue",
            SignalCategory::ExternalCall,
            22 + extra * 4,
            None,
            format!(
                "{} reachable CALL/CALLCODE site(s) forward CALLVALUE",
                features.call_with_value_count
            ),
            false,
        );
    }
    if features.payable_entrypoint_count > 0 {
        let extra = features.payable_entrypoint_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "PayableEntrypoint",
            SignalCategory::ExternalCall,
            8 + extra * 2,
            None,
            format!(
                "{} CALLVALUE use(s) are not nonpayable prologue guards",
                features.payable_entrypoint_count
            ),
            false,
        );
    }
    if features.arbitrary_delegatecall_count > 0 {
        let extra = features
            .arbitrary_delegatecall_count
            .saturating_sub(1)
            .min(3) as i32;
        writer.add(
            "ArbitraryDelegatecall",
            SignalCategory::ExternalCall,
            55 + extra * 6,
            None,
            format!(
                "{} calldata-tainted DELEGATECALL site(s)",
                features.arbitrary_delegatecall_count
            ),
            false,
        );
    }
    if features.generic_delegatecall_count > 0 {
        let extra = features.generic_delegatecall_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "GenericDelegatecall",
            SignalCategory::ExternalCall,
            20 + extra * 4,
            None,
            format!(
                "{} DELEGATECALL site(s) not bound to a recognized proxy slot",
                features.generic_delegatecall_count
            ),
            false,
        );
    }
    if features.fixed_proxy_delegatecall_count > 0 {
        let extra = features
            .fixed_proxy_delegatecall_count
            .saturating_sub(1)
            .min(3) as i32;
        writer.add(
            "FixedSlotProxyDelegatecall",
            SignalCategory::ExternalCall,
            8 + extra * 2,
            None,
            format!(
                "{} DELEGATECALL site(s) bound to a fixed proxy implementation slot",
                features.fixed_proxy_delegatecall_count
            ),
            false,
        );
    }
    if features.callcode_count > 0 {
        let extra = features.callcode_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "CallcodeUsage",
            SignalCategory::ExternalCall,
            16 + extra * 4,
            None,
            format!("{} reachable CALLCODE opcode(s)", features.callcode_count),
            false,
        );
    }
    if features.create_count > 0 {
        let extra = features.create_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "CreateUsage",
            SignalCategory::ExternalCall,
            10 + extra * 3,
            None,
            format!("{} reachable CREATE opcode(s)", features.create_count),
            false,
        );
    }
    if features.create2_count > 0 {
        let extra = features.create2_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "Create2Usage",
            SignalCategory::ExternalCall,
            12 + extra * 3,
            None,
            format!("{} reachable CREATE2 opcode(s)", features.create2_count),
            false,
        );
    }
    if features.unchecked_call_count > 0 {
        let extra = features.unchecked_call_count.saturating_sub(1).min(4) as i32;
        writer.add(
            "UncheckedCallReturn",
            SignalCategory::ExternalCall,
            30 + extra * 5,
            None,
            format!(
                "{} low-level call site(s) lack a nearby return-status check",
                features.unchecked_call_count
            ),
            false,
        );
    }
    if features.staticcall_count > 0 {
        let delta = (1 + features.staticcall_count / 2).min(4) as i32;
        writer.add(
            "StaticcallUsage",
            SignalCategory::ExternalCall,
            delta,
            None,
            format!(
                "{} read-only STATICCALL opcode(s) (low/neutral weight)",
                features.staticcall_count
            ),
            false,
        );
    }

    // Upgradeability & delegation signals.
    match features.proxy_kind {
        ProxyKind::Eip1967TransparentOrUups => writer.add(
            "ProxyEip1967OrUups",
            SignalCategory::Upgradeability,
            34,
            None,
            "EIP-1967 transparent/UUPS delegatecall proxy pattern".to_string(),
            false,
        ),
        ProxyKind::Eip1967BeaconProxy => writer.add(
            "ProxyEip1967Beacon",
            SignalCategory::Upgradeability,
            36,
            None,
            "EIP-1967 beacon delegatecall proxy pattern".to_string(),
            false,
        ),
        ProxyKind::Eip1822Uups => writer.add(
            "ProxyEip1822",
            SignalCategory::Upgradeability,
            34,
            None,
            "EIP-1822 UUPS proxiable-slot proxy pattern".to_string(),
            false,
        ),
        ProxyKind::ZeppelinOsLegacyProxy => writer.add(
            "ProxyZeppelinLegacy",
            SignalCategory::Upgradeability,
            34,
            None,
            "ZeppelinOS legacy delegatecall proxy pattern".to_string(),
            false,
        ),
        ProxyKind::Eip2535Diamond => writer.add(
            "ProxyDiamondMultiFacet",
            SignalCategory::Upgradeability,
            38,
            None,
            "EIP-2535 Diamond multi-facet proxy pattern".to_string(),
            false,
        ),
        ProxyKind::Eip7702Delegation => writer.add(
            "ProxyEip7702Delegation",
            SignalCategory::Upgradeability,
            38,
            None,
            "EIP-7702 23-byte delegation designator (0xef0100 || address)".to_string(),
            false,
        ),
        ProxyKind::Eip1167MinimalProxy => writer.add(
            "ProxyEip1167Clone",
            SignalCategory::Upgradeability,
            16,
            None,
            "EIP-1167 minimal clone with statically embedded target".to_string(),
            false,
        ),
        ProxyKind::CustomDelegatecallProxy => writer.add(
            "ProxyCustomDelegatecall",
            SignalCategory::Upgradeability,
            25,
            None,
            "Custom delegatecall forwarding proxy without a standard slot".to_string(),
            false,
        ),
        ProxyKind::None => {}
    }
    if features.eip1967_impl_slot {
        writer.add(
            "Eip1967ImplementationSlot",
            SignalCategory::Upgradeability,
            8,
            None,
            "EIP-1967 implementation storage slot constant is reachable".to_string(),
            false,
        );
    }
    if features.eip1967_beacon_slot {
        writer.add(
            "Eip1967BeaconSlot",
            SignalCategory::Upgradeability,
            8,
            None,
            "EIP-1967 beacon storage slot constant is reachable".to_string(),
            false,
        );
    }
    if features.eip1967_admin_slot {
        writer.add(
            "Eip1967AdminSlot",
            SignalCategory::Upgradeability,
            12,
            None,
            "EIP-1967 admin storage slot constant is reachable (centralized upgrade control)"
                .to_string(),
            false,
        );
    }
    if features.eip1822_slot {
        writer.add(
            "Eip1822ProxiableSlot",
            SignalCategory::Upgradeability,
            8,
            None,
            "EIP-1822 proxiable storage slot constant is reachable".to_string(),
            false,
        );
    }
    if features.zeppelin_impl_slot {
        writer.add(
            "ZeppelinImplSlot",
            SignalCategory::Upgradeability,
            8,
            None,
            "ZeppelinOS implementation slot constant is reachable".to_string(),
            false,
        );
    }
    if features.zeppelin_admin_slot {
        writer.add(
            "ZeppelinAdminSlot",
            SignalCategory::Upgradeability,
            10,
            None,
            "ZeppelinOS admin slot constant is reachable".to_string(),
            false,
        );
    }
    if features.diamond_facets_selector {
        writer.add(
            "DiamondFacetsSelector",
            SignalCategory::Upgradeability,
            7,
            None,
            "EIP-2535 facets() selector constant is reachable".to_string(),
            false,
        );
    }

    // State & reentrancy signals.
    if features.cei_violation_count > 0 {
        let extra = features.cei_violation_count.saturating_sub(1).min(3) as i32;
        writer.add(
            "CeiViolationUnlocked",
            SignalCategory::StateReentrancy,
            48 + extra * 4,
            None,
            format!(
                "{} external-call-before-SSTORE sequence(s) without a reentrancy lock",
                features.cei_violation_count
            ),
            false,
        );
    }
    if features.has_transient_lock || features.has_storage_lock {
        let lock_effective = (features.has_transient_lock || features.has_storage_lock)
            && features.call_count + features.callcode_count + features.delegatecall_count > 0
            && features.sstore_count > 0;
        if lock_effective {
            writer.add(
                "ReentrancyLockPresent",
                SignalCategory::StateReentrancy,
                -18,
                features.reentrancy_lock_evidence_pc,
                if features.has_transient_lock {
                    "Transient TLOAD/TSTORE reentrancy guard present".to_string()
                } else {
                    "Storage SLOAD/SSTORE reentrancy guard present".to_string()
                },
                true,
            );
        }
    }

    // Complexity & obfuscation signals.
    let insn_volume = (features.reachable_instructions / 25).min(16) as i32;
    if insn_volume > 0 {
        writer.add(
            "ReachableInstructionVolume",
            SignalCategory::ComplexityObfuscation,
            insn_volume,
            None,
            format!("{} reachable instructions", features.reachable_instructions),
            false,
        );
    }
    let cfg_complexity =
        (features.reachable_blocks / 12 + features.cyclomatic_complexity / 12).min(16) as i32;
    if cfg_complexity > 0 {
        writer.add(
            "ControlFlowComplexity",
            SignalCategory::ComplexityObfuscation,
            cfg_complexity,
            None,
            format!(
                "{} reachable blocks / {} edges / cyclomatic {}",
                features.reachable_blocks, features.reachable_edges, features.cyclomatic_complexity
            ),
            false,
        );
    }
    if features.selector_count > 0 {
        let delta = (features.selector_count.saturating_mul(2)).min(12) as i32;
        writer.add(
            "SelectorSurface",
            SignalCategory::ComplexityObfuscation,
            delta,
            None,
            format!(
                "{} externally dispatchable selector(s)",
                features.selector_count
            ),
            false,
        );
    }
    if features.dynamic_jump_blocks > 0 {
        let delta = (features.dynamic_jump_ratio_permille.saturating_mul(22) / 1000).min(18) as i32;
        if delta > 0 {
            writer.add(
                "DynamicJumpDensity",
                SignalCategory::ComplexityObfuscation,
                delta,
                None,
                format!(
                    "{} dynamic-jump block(s), {} permille of reachable blocks",
                    features.dynamic_jump_blocks, features.dynamic_jump_ratio_permille
                ),
                false,
            );
        }
    }
    if features.has_fallback_or_receive {
        writer.add(
            "FallbackOrReceiveHandler",
            SignalCategory::ComplexityObfuscation,
            2,
            None,
            "Dispatcher exposes a fallback/receive handler".to_string(),
            false,
        );
    }
    if !features.has_metadata
        && !features.trailing_unreachable_data
        && features.reachable_instructions > 16
    {
        writer.add(
            "MissingCompilerMetadata",
            SignalCategory::ComplexityObfuscation,
            5,
            None,
            "Substantial reachable bytecode lacks parseable compiler metadata".to_string(),
            false,
        );
    }
    if features.read_only {
        writer.add(
            "ReadOnlyViewContract",
            SignalCategory::ComplexityObfuscation,
            -12,
            None,
            "No state-modifying opcodes are reachable (pure/view surface)".to_string(),
            true,
        );
    }

    let clamp = |value: i32| -> u32 { value.clamp(0, 100) as u32 };
    let sub_scores = SubScores {
        privilege_risk: clamp(writer.sums[0]),
        external_call_risk: clamp(writer.sums[1]),
        upgradeability_risk: clamp(writer.sums[2]),
        state_reentrancy_risk: clamp(writer.sums[3]),
        complexity_obfuscation_risk: clamp(writer.sums[4]),
    };

    let mut score = 0u32;
    for category_score in [
        sub_scores.privilege_risk,
        sub_scores.external_call_risk,
        sub_scores.upgradeability_risk,
        sub_scores.state_reentrancy_risk,
        sub_scores.complexity_obfuscation_risk,
    ] {
        score = 100 - ((100 - score) * (100 - category_score)) / 100;
    }
    // High-severity floors: mitigation credits from unrelated paths and low-weight
    // complexity/state signals must never hide these concrete sink risks.
    if features.tx_origin_auth
        || features.unprotected_selfdestruct_count > 0
        || features.arbitrary_delegatecall_count > 0
    {
        score = score.max(60);
    }
    score = score.min(100);
    let tier = RiskTier::from_score(score);
    let critical_signal_count = writer
        .attributions
        .iter()
        .filter(|attribution| attribution.delta >= 20)
        .count();

    ContractScorecard {
        contract_id: contract_id.to_string(),
        codehash: codehash.to_string(),
        bytecode_len,
        score,
        tier,
        critical_signal_count,
        sub_scores,
        attributions: writer.attributions,
        features,
    }
}

// ============================================================================
// Offline bytecode fixtures and calibration tests
// ============================================================================

fn push20(address_byte: u8) -> Vec<u8> {
    let mut out = vec![0x73];
    out.extend(std::iter::repeat_n(address_byte, 20));
    out
}

/// Build a linear CALLER auth guard with a revert block target: `CALLER == owner` required.
fn caller_guard_prefix(revert_pc: u8) -> Vec<u8> {
    let mut out = vec![0x33];
    out.extend(push20(0xaa));
    out.extend([0x14, 0x15, 0x60, revert_pc, 0x57]);
    out
}

/// Build an ORIGIN auth guard prefix: `tx.origin == owner` comparison with a JUMPI.
fn origin_guard_prefix(target_pc: u8) -> Vec<u8> {
    let mut out = vec![0x32];
    out.extend(push20(0xbb));
    out.extend([0x14, 0x15, 0x60, target_pc, 0x57]);
    out
}

fn with_caller_guard(body: &[u8]) -> Vec<u8> {
    let guard_len = 27usize;
    let revert_pc = guard_len + body.len();
    let mut out = caller_guard_prefix(u8::try_from(revert_pc).expect("fixture address fits"));
    out.extend_from_slice(body);
    out.extend([0x5b, 0xfd]);
    out
}

fn with_origin_guard(body: &[u8]) -> Vec<u8> {
    let guard_len = 27usize;
    let revert_pc = guard_len + body.len();
    let mut out = origin_guard_prefix(u8::try_from(revert_pc).expect("fixture address fits"));
    out.extend_from_slice(body);
    out.extend([0x5b, 0xfd]);
    out
}

/// Build a minimal selector dispatcher where every selector jumps to one shared body block.
fn with_dispatcher_build<F>(selectors: &[[u8; 4]], build_body: F) -> Vec<u8>
where
    F: FnOnce(usize) -> Vec<u8>,
{
    let mut code: Vec<u8> = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c];
    let mut target_offsets = Vec::new();
    for (idx, selector) in selectors.iter().enumerate() {
        if idx > 0 {
            code.push(0x80);
        }
        code.push(0x63);
        code.extend_from_slice(selector);
        code.extend([0x14, 0x60, 0x00, 0x57]);
        let imm_index = code.len() - 2;
        target_offsets.push(imm_index);
    }
    code.extend([0x5f, 0x5f, 0xfd]);
    let body_pc = code.len();
    for offset in target_offsets {
        code[offset] = u8::try_from(body_pc).expect("fixture body pc fits");
    }
    let body = build_body(body_pc);
    code.extend_from_slice(&body);
    code
}

fn with_dispatcher(selectors: &[[u8; 4]], body: &[u8]) -> Vec<u8> {
    with_dispatcher_build(selectors, |_| body.to_vec())
}

/// Emit a conditional lock check (`LOAD; ISZERO; JUMPI ok; REVERT; ok: STORE lock=1`)
/// that passes the conditional-revert lock detector.
fn emit_conditional_lock_guard(
    body: &mut Vec<u8>,
    base_pc: usize,
    load_opcode: u8,
    store_opcode: u8,
) {
    body.push(load_opcode);
    body.push(0x15); // ISZERO
    body.push(0x60);
    let imm_idx = body.len();
    body.push(0x00);
    body.push(0x57); // JUMPI ok
    body.extend([0x5f, 0x5f, 0xfd]); // revert when locked
    let ok_pc = base_pc + body.len();
    body.push(0x5b); // JUMPDEST ok
    body[imm_idx] = u8::try_from(ok_pc).expect("fixture lock pc fits");
    body.extend([0x60, 0x01, 0x60, 0x05, store_opcode]); // acquire lock at slot 5
}

/// Emit a return-status checked external call using the `JUMPI(ok); REVERT` polarity.
fn emit_checked_call(body: &mut Vec<u8>, base_pc: usize, call_opcode: u8) {
    body.push(call_opcode);
    body.push(0x60);
    let imm_idx = body.len();
    body.push(0x00);
    body.push(0x57); // JUMPI ok on success
    body.extend([0x5f, 0x5f, 0xfd]); // revert on call failure
    let ok_pc = base_pc + body.len();
    body.push(0x5b); // JUMPDEST ok
    body[imm_idx] = u8::try_from(ok_pc).expect("fixture call pc fits");
}

fn pure_math_fixture() -> Vec<u8> {
    // PUSH1 2 PUSH1 3 ADD PUSH0 MSTORE PUSH1 0x20 PUSH0 RETURN
    vec![
        0x60, 0x02, 0x60, 0x03, 0x01, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3,
    ]
}

fn view_staticcall_fixture() -> Vec<u8> {
    // PUSH0 PUSH0 PUSH0 PUSH0 STATICCALL POP PUSH1 0x20 PUSH0 RETURN
    vec![0x5f, 0x5f, 0x5f, 0x5f, 0xfa, 0x50, 0x60, 0x20, 0x5f, 0xf3]
}

fn erc20_like_fixture() -> Vec<u8> {
    let body = [
        0x5b, // JUMPDEST
        0x60, 0x01, 0x60, 0x02, 0x55, // SSTORE non-privileged slot 2
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x60, 0x20, 0x52, // hash selector into memory
        0x60, 0x20, 0x60, 0x00, 0xa2, // LOG2 transfer event
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN
    ];
    with_dispatcher(
        &[
            [0xa9, 0x05, 0x9c, 0xbb], // transfer(address,uint256)
            [0x23, 0xb8, 0x72, 0xdd], // approve(address,uint256)
            [0x70, 0xa0, 0x82, 0x31], // balanceOf(address)
            [0xdd, 0x62, 0xed, 0x3e], // totalSupply()
        ],
        &body,
    )
}

fn guarded_vault_fixture() -> Vec<u8> {
    let selectors = [
        [0xd0, 0xe5, 0x30, 0xb6], // deposit()
        [0x3c, 0xc2, 0x52, 0x8a], // withdraw()
    ];
    with_dispatcher_build(&selectors, |body_pc| {
        let mut body = vec![0x5b]; // JUMPDEST
        emit_conditional_lock_guard(&mut body, body_pc, 0x5c, 0x5d);
        body.extend([0x34, 0x50]); // CALLVALUE payable receipt
        emit_checked_call(&mut body, body_pc, 0xf1); // CALL with return check
        body.extend([0x60, 0x01, 0x60, 0x02, 0x55]); // SSTORE non-privileged slot 2
        body.push(0x00); // STOP
        body
    })
}

fn storage_locked_vault_fixture() -> Vec<u8> {
    let mut code = vec![0x5b]; // JUMPDEST
    emit_conditional_lock_guard(&mut code, 0, 0x54, 0x55);
    emit_checked_call(&mut code, 0, 0xf1);
    code.extend([0x60, 0x01, 0x60, 0x05, 0x55]); // SSTORE lock release
    code.push(0x00); // STOP
    code
}

fn eip1967_proxy_fixture(include_admin_slot: bool) -> Vec<u8> {
    let mut code = vec![0x7f];
    code.extend(hex::decode(EIP1967_IMPL_SLOT).expect("valid slot hex"));
    code.extend([0x54, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f]);
    emit_checked_call(&mut code, 0, 0xf4);
    code.extend([0x5f, 0x5f, 0x3e]);
    if include_admin_slot {
        code.push(0x7f);
        code.extend(hex::decode(EIP1967_ADMIN_SLOT).expect("valid slot hex"));
        code.extend([0x54, 0x50]);
    }
    code.push(0x00);
    code
}

fn eip1822_proxy_fixture() -> Vec<u8> {
    let mut code = vec![0x7f];
    code.extend(hex::decode(EIP1822_PROXIABLE_SLOT).expect("valid slot hex"));
    code.extend([0x54, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f]);
    emit_checked_call(&mut code, 0, 0xf4);
    code.extend([0x5f, 0x5f, 0x3e, 0x00]);
    code
}

fn diamond_proxy_fixture() -> Vec<u8> {
    let mut code = vec![0x63, 0x7a, 0x0e, 0xd6, 0x27, 0x50]; // facets() selector constant
    code.extend([0x5f, 0x5f, 0x5f, 0x5f, 0x37]); // CALLDATACOPY before delegatecall
    code.extend([0x5f, 0x5f, 0x5f, 0x5f, 0x5f]);
    emit_checked_call(&mut code, 0, 0xf4);
    code.extend([0x5f, 0x5f, 0x3e, 0x00]); // RETURNDATACOPY after
    code
}

fn eip7702_fixture() -> Vec<u8> {
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend(std::iter::repeat_n(0x11u8, 20));
    code
}

fn eip1167_clone_fixture() -> Vec<u8> {
    let mut code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    code.extend(std::iter::repeat_n(0xbeu8, 20));
    code.extend([
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

fn unchecked_call_cei_fixture() -> Vec<u8> {
    // CALL with no return check, then SSTORE without a reentrancy lock.
    vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x50, // POP (no ISZERO/RETURNDATASIZE status check)
        0x60, 0x01, 0x60, 0x02, 0x55, // SSTORE slot 2 after external call
        0x00,
    ]
}

fn unguarded_selfdestruct_origin_fixture() -> Vec<u8> {
    let body = [
        0x5b, // JUMPDEST
        0x60, 0x03, 0xff, // SELFDESTRUCT unguarded
    ];
    with_origin_guard(&body)
}

fn critical_backdoor_fixture() -> Vec<u8> {
    let body = [
        0x5b, // JUMPDEST
        0x5f, 0x35, // PUSH0 CALLDATALOAD (calldata target taint)
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, // DELEGATECALL arbitrary
        0x50, // POP, no return check
        0x60, 0x03, 0xff, // unguarded SELFDESTRUCT
    ];
    with_origin_guard(&body)
}

fn unprotected_sink_baseline_fixture() -> Vec<u8> {
    vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x50, // unchecked return
        0x60, 0x07, 0x5f, 0x55, // privileged zero-slot SSTORE after call
        0x00,
    ]
}

fn guarded_locked_mitigation_fixture() -> Vec<u8> {
    let mut body = vec![0x5b]; // JUMPDEST
    emit_conditional_lock_guard(&mut body, 27, 0x5c, 0x5d);
    emit_checked_call(&mut body, 27, 0xf1);
    body.extend([0x60, 0x07, 0x5f, 0x55]); // privileged zero-slot SSTORE now guarded
    body.push(0x00);
    with_caller_guard(&body)
}

fn origin_caller_eoa_fixture() -> Vec<u8> {
    // ORIGIN == CALLER (EOA-only check) gating a normal SSTORE.
    let mut code = vec![0x32, 0x33, 0x14, 0x15, 0x60, 0x00, 0x57];
    code.extend([0x5b, 0x60, 0x01, 0x60, 0x02, 0x55, 0x00]);
    let revert_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[5] = revert_pc;
    code.extend([0x5b, 0xfd]);
    code
}

fn origin_owner_sstore_fixture() -> Vec<u8> {
    let body = [0x5b, 0x60, 0x01, 0x60, 0x02, 0x55, 0x00];
    with_origin_guard(&body)
}

fn origin_sload_owner_fixture() -> Vec<u8> {
    // ORIGIN compared against SLOAD(1), not CALLER.
    let mut code = vec![
        0x32, 0x60, 0x01, 0x54, 0x14, 0x15, 0x60, 0x00, 0x57, 0x5b, 0x00,
    ];
    let revert_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[7] = revert_pc;
    code.extend([0x5b, 0xfd]);
    code
}

fn staticcall_then_sstore_fixture() -> Vec<u8> {
    // Oracle STATICCALL query followed by a state update (not a CEI violation).
    vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xfa, // STATICCALL
        0x50, // POP
        0x60, 0x01, 0x60, 0x02, 0x55, // SSTORE slot 2
        0x00,
    ]
}

fn eip1967_slot_calldata_delegatecall_fixture() -> Vec<u8> {
    // Decoy EIP-1967 slot SLOAD followed by a CALLDATALOAD-derived DELEGATECALL.
    let mut code = vec![0x7f];
    code.extend(hex::decode(EIP1967_IMPL_SLOT).expect("valid slot hex"));
    code.extend([0x54, 0x50]); // SLOAD slot, POP
    code.extend([0x5f, 0x35]); // PUSH0 CALLDATALOAD target
    code.extend([0x5f, 0x5f, 0x5f, 0x5f, 0x5f]);
    emit_checked_call(&mut code, 0, 0xf4);
    code.extend([0x5f, 0x5f, 0x3e, 0x00]);
    code
}

fn unused_tstore_decoy_fixture() -> Vec<u8> {
    // TLOAD; POP with no comparison and an unused TSTORE (no real transient lock).
    vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x50, // unchecked return
        0x5c, 0x50, // TLOAD; POP (no TLOAD check)
        0x5f, 0x60, 0x01, 0x5d, // unused TSTORE
        0x60, 0x01, 0x60, 0x02, 0x55, // SSTORE after external call
        0x00,
    ]
}

fn decoy_guard_different_function_fixture() -> Vec<u8> {
    // Selector A reaches a CALLER-guarded privileged SSTORE; selector B reaches an
    // unguarded SELFDESTRUCT. The decoy guard must not grant global mitigation credit.
    let mut code = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c];
    code.push(0x80);
    code.push(0x63);
    code.extend([0x11, 0x11, 0x11, 0x11]);
    code.extend([0x14, 0x60, 0x00, 0x57]);
    let guard_imm = code.len() - 2;
    code.push(0x63);
    code.extend([0x22, 0x22, 0x22, 0x22]);
    code.extend([0x14, 0x60, 0x00, 0x57]);
    let sink_imm = code.len() - 2;
    code.extend([0x5f, 0x5f, 0xfd]);
    let guard_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[guard_imm] = guard_pc;
    code.push(0x5b);
    code.push(0x33);
    code.extend(push20(0xaa));
    code.extend([0x14, 0x15, 0x60, 0x00, 0x57]);
    let guard_revert_imm = code.len() - 2;
    code.extend([0x60, 0x07, 0x5f, 0x55, 0x00]); // guarded privileged SSTORE
    let guard_revert_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[guard_revert_imm] = guard_revert_pc;
    code.extend([0x5b, 0xfd]);
    let sink_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[sink_imm] = sink_pc;
    code.push(0x5b);
    code.extend([0x5f, 0xff]); // unguarded SELFDESTRUCT
    code
}

fn decoy_guard_after_delegatecall_fixture() -> Vec<u8> {
    // Unguarded calldata DELEGATECALL followed by a CALLER guard in the same path.
    let mut code = vec![
        0x5f, 0x35, // PUSH0 CALLDATALOAD target
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, // DELEGATECALL
        0x50, // POP
        0x33, // CALLER guard placed after the sink
    ];
    code.extend(push20(0xaa));
    code.extend([0x14, 0x15, 0x60, 0x00, 0x57]);
    let revert_imm = code.len() - 2;
    code.push(0x00);
    let revert_pc = u8::try_from(code.len()).expect("fixture address fits");
    code[revert_imm] = revert_pc;
    code.extend([0x5b, 0xfd]);
    code
}

fn valid_metadata_tail() -> Vec<u8> {
    // CBOR map {"solc": h'00081a'} followed by 2-byte big-endian length (10).
    vec![
        0xa1, 0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, 0x00, 0x0a,
    ]
}

#[test]
fn empty_bytecode_is_minimal_zero_score() {
    let card = score_contract("empty", &[]);
    assert_eq!(card.score, 0);
    assert_eq!(card.tier, RiskTier::Minimal);
    assert!(card.attributions.is_empty());
    assert_eq!(card.features.reachable_instructions, 0);
}

#[test]
fn pure_math_library_is_minimal_with_view_credit() {
    let card = score_contract("pure-math", &pure_math_fixture());
    assert_eq!(card.tier, RiskTier::Minimal);
    assert!(card.score <= 5);
    assert!(card.features.read_only);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "ReadOnlyViewContract" && a.delta < 0 && a.mitigation)
    );
}

#[test]
fn view_staticcall_oracle_read_is_low_or_minimal() {
    let card = score_contract("view-oracle", &view_staticcall_fixture());
    assert!(matches!(card.tier, RiskTier::Minimal | RiskTier::Low));
    assert!(card.features.staticcall_count >= 1);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "StaticcallUsage")
    );
}

#[test]
fn standard_erc20_like_contract_is_minimal_or_low() {
    let card = score_contract("erc20-like", &erc20_like_fixture());
    assert!(
        matches!(card.tier, RiskTier::Minimal | RiskTier::Low),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
    assert!(card.features.selector_count >= 4);
    assert!(!card.features.read_only);
    assert!(card.features.unprotected_selfdestruct_count == 0);
}

#[test]
fn guarded_reentrancy_locked_vault_is_low_or_moderate() {
    let card = score_contract("guarded-vault", &guarded_vault_fixture());
    assert!(
        matches!(card.tier, RiskTier::Low | RiskTier::Moderate),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
    assert!(card.features.has_transient_lock);
    assert_eq!(card.features.cei_violation_count, 0);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "ReentrancyLockPresent" && a.delta < 0 && a.mitigation)
    );
}

#[test]
fn storage_locked_vault_detects_storage_lock() {
    let card = score_contract("storage-locked-vault", &storage_locked_vault_fixture());
    assert!(card.features.has_storage_lock);
    assert_eq!(card.features.cei_violation_count, 0);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "ReentrancyLockPresent" && a.mitigation)
    );
}

#[test]
fn eip1967_proxy_is_moderate() {
    let card = score_contract("eip1967-proxy", &eip1967_proxy_fixture(false));
    assert_eq!(
        card.features.proxy_kind,
        ProxyKind::Eip1967TransparentOrUups
    );
    assert_eq!(card.tier, RiskTier::Moderate, "score={}", card.score);
    assert_eq!(card.features.fixed_proxy_delegatecall_count, 1);
}

#[test]
fn eip1967_admin_slot_increases_score() {
    let plain = score_contract("impl-only", &eip1967_proxy_fixture(false));
    let with_admin = score_contract("impl-admin", &eip1967_proxy_fixture(true));
    assert!(with_admin.score > plain.score);
    assert!(with_admin.features.eip1967_admin_slot);
    assert!(
        with_admin
            .attributions
            .iter()
            .any(|a| a.signal_id == "Eip1967AdminSlot")
    );
}

#[test]
fn eip7702_delegation_is_moderate() {
    let card = score_contract("eip7702", &eip7702_fixture());
    assert_eq!(card.features.proxy_kind, ProxyKind::Eip7702Delegation);
    assert_eq!(card.tier, RiskTier::Moderate, "score={}", card.score);
}

#[test]
fn eip1167_minimal_clone_is_low() {
    let card = score_contract("eip1167", &eip1167_clone_fixture());
    assert_eq!(card.features.proxy_kind, ProxyKind::Eip1167MinimalProxy);
    assert_eq!(card.tier, RiskTier::Low, "score={}", card.score);
    assert!(card.score < 35);
}

#[test]
fn eip1822_and_diamond_proxies_are_flagged() {
    let uups = score_contract("eip1822", &eip1822_proxy_fixture());
    assert_eq!(uups.features.proxy_kind, ProxyKind::Eip1822Uups);
    assert!(matches!(uups.tier, RiskTier::Moderate | RiskTier::High));

    let diamond = score_contract("diamond", &diamond_proxy_fixture());
    assert_eq!(diamond.features.proxy_kind, ProxyKind::Eip2535Diamond);
    assert!(diamond.features.diamond_facets_selector);
    assert!(matches!(diamond.tier, RiskTier::Moderate | RiskTier::High));
}

#[test]
fn unchecked_call_with_cei_violation_is_high() {
    let card = score_contract("unchecked-cei", &unchecked_call_cei_fixture());
    assert_eq!(card.tier, RiskTier::High, "score={}", card.score);
    assert!(card.features.unchecked_call_count >= 1);
    assert!(card.features.cei_violation_count >= 1);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "CeiViolationUnlocked" && a.delta > 0)
    );
}

#[test]
fn tx_origin_selfdestruct_and_arbitrary_delegatecall_is_critical() {
    let card = score_contract("backdoor", &critical_backdoor_fixture());
    assert_eq!(card.tier, RiskTier::Critical, "score={}", card.score);
    assert!(card.features.tx_origin_auth);
    assert!(card.features.unprotected_selfdestruct_count >= 1);
    assert!(card.features.arbitrary_delegatecall_count >= 1);
    let ids: BTreeSet<&str> = card
        .attributions
        .iter()
        .map(|a| a.signal_id.as_str())
        .collect();
    assert!(ids.contains("TxOriginAuth"));
    assert!(ids.contains("UnprotectedSelfdestruct"));
    assert!(ids.contains("ArbitraryDelegatecall"));
}

#[test]
fn calibration_chain_is_strictly_monotonic_across_ten_archetypes() {
    let fixtures: Vec<(&str, Vec<u8>)> = vec![
        ("01-pure-math", pure_math_fixture()),
        ("02-erc20", erc20_like_fixture()),
        ("03-eip1167", eip1167_clone_fixture()),
        ("04-guarded-vault", guarded_vault_fixture()),
        ("05-eip1967-proxy", eip1967_proxy_fixture(false)),
        ("06-diamond-proxy", diamond_proxy_fixture()),
        ("07-eip1967-admin", eip1967_proxy_fixture(true)),
        ("08-unchecked-cei", unchecked_call_cei_fixture()),
        (
            "09-origin-selfdestruct",
            unguarded_selfdestruct_origin_fixture(),
        ),
        ("10-critical-backdoor", critical_backdoor_fixture()),
    ];
    let scores: Vec<(&str, u32, RiskTier)> = fixtures
        .iter()
        .map(|(id, code)| {
            let card = score_contract(id, code);
            (*id, card.score, card.tier)
        })
        .collect();
    for pair in scores.windows(2) {
        assert!(
            pair[0].1 < pair[1].1,
            "expected strict monotonicity: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    assert_eq!(scores[0].2, RiskTier::Minimal);
    assert_eq!(scores[4].2, RiskTier::Moderate);
    assert_eq!(scores[7].2, RiskTier::High);
    assert_eq!(scores[9].2, RiskTier::Critical);
}

#[test]
fn caller_guard_and_reentrancy_lock_strictly_reduce_score() {
    let baseline = score_contract("baseline", &unprotected_sink_baseline_fixture());
    let mitigated = score_contract("mitigated", &guarded_locked_mitigation_fixture());
    assert!(
        mitigated.score < baseline.score,
        "mitigated score {} must be lower than baseline {}",
        mitigated.score,
        baseline.score
    );
    assert!(
        mitigated
            .attributions
            .iter()
            .any(|a| a.signal_id == "CallerGuardDominating" && a.delta < 0 && a.mitigation)
    );
    assert!(
        mitigated
            .attributions
            .iter()
            .any(|a| a.signal_id == "ReentrancyLockPresent" && a.delta < 0 && a.mitigation)
    );
    assert_eq!(baseline.features.cei_violation_count, 1);
    assert_eq!(mitigated.features.cei_violation_count, 0);
}

#[test]
fn inverted_polarity_caller_guard_does_not_earn_mitigation() {
    // CALLER == owner JUMPI straight to revert on the EQUAL branch (broken polarity).
    let mut code = vec![0x33];
    code.extend(push20(0xaa));
    code.extend([0x14, 0x60, 0x00, 0x57]);
    let body: [u8; 5] = [0x60, 0x01, 0x5f, 0x55, 0x00]; // privileged zero-slot SSTORE
    let revert_pc = code.len() + body.len();
    let imm_idx = code.len() - 2;
    code[imm_idx] = u8::try_from(revert_pc).expect("fixture address fits");
    code.extend(body);
    code.extend([0x5b, 0xfd]);
    let card = score_contract("broken-polarity", &code);
    assert!(!card.features.caller_guard_dominating);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "CallerGuardDominating")
    );
}

#[test]
fn data_section_and_metadata_anti_spoof_never_increases_score() {
    let baseline = score_contract("baseline", &erc20_like_fixture());
    let mut spoofed = erc20_like_fixture();
    spoofed.extend([0x00, 0xff, 0xf4, 0x32, 0x33, 0x55, 0x35, 0x57]);
    let card = score_contract("spoofed", &spoofed);
    assert!(
        card.score <= baseline.score,
        "spoofed {} > baseline {}",
        card.score,
        baseline.score
    );
    assert_eq!(card.features.selfdestruct_count, 0);
    assert!(!card.features.tx_origin_auth);
    assert_eq!(card.features.delegatecall_count, 0);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "UnprotectedSelfdestruct"
                && a.signal_id != "TxOriginAuth"
                && a.signal_id != "ArbitraryDelegatecall")
    );
}

#[test]
fn trailing_spoofed_proxy_slot_bytes_do_not_trigger_upgradeability() {
    let mut code = pure_math_fixture();
    code.push(0x00); // STOP terminates the reachable path
    code.extend([0x7f]);
    code.extend(hex::decode(EIP1967_IMPL_SLOT).expect("valid slot hex"));
    code.extend([0x54, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf4, 0x00]);
    let card = score_contract("slot-spoof", &code);
    assert!(!card.features.eip1967_impl_slot);
    assert_eq!(card.features.proxy_kind, ProxyKind::None);
    assert_eq!(card.features.delegatecall_count, 0);
    assert_eq!(card.tier, RiskTier::Minimal);
}

#[test]
fn valid_metadata_and_garbage_append_keep_score_stable() {
    let mut code = erc20_like_fixture();
    code.extend(valid_metadata_tail());
    let with_meta = score_contract("with-meta", &code);
    assert!(with_meta.features.has_metadata);
    assert_eq!(
        with_meta.features.metadata_compiler.as_deref(),
        Some("solc")
    );

    let mut spoofed = code.clone();
    spoofed.extend([0xff, 0xf4, 0x32]);
    let card = score_contract("meta-spoof", &spoofed);
    assert!(
        card.score <= with_meta.score,
        "metadata spoof {} > baseline {}",
        card.score,
        with_meta.score
    );
    assert_eq!(card.features.selfdestruct_count, 0);
    assert!(!card.features.tx_origin_auth);
}

#[test]
fn batch_ranking_orders_by_score_descending() {
    let entries = vec![
        CorpusEntry::new("pure", pure_math_fixture()),
        CorpusEntry::new("critical", critical_backdoor_fixture()),
        CorpusEntry::new("unchecked", unchecked_call_cei_fixture()),
        CorpusEntry::new("proxy", eip1967_proxy_fixture(false)),
        CorpusEntry::new("erc20", erc20_like_fixture()),
    ];
    let report = rank_corpus(&entries);
    assert_eq!(report.total_contracts, 5);
    let order: Vec<&str> = report
        .queue
        .iter()
        .map(|card| card.contract_id.as_str())
        .collect();
    assert_eq!(
        order,
        vec!["critical", "unchecked", "proxy", "erc20", "pure"]
    );
    for pair in report.queue.windows(2) {
        assert!(pair[0].score >= pair[1].score);
    }
    assert_eq!(report.tier_counts.get("critical").copied().unwrap_or(0), 1);
}

#[test]
fn batch_ranking_json_is_deterministic_under_input_shuffle() {
    let mut entries = vec![
        CorpusEntry::new("alpha", erc20_like_fixture()),
        CorpusEntry::new("beta", critical_backdoor_fixture()),
        CorpusEntry::new("gamma", guarded_vault_fixture()),
        CorpusEntry::new("delta", eip1967_proxy_fixture(false)),
        CorpusEntry::new("epsilon", pure_math_fixture()),
        CorpusEntry::new("zeta", unchecked_call_cei_fixture()),
    ];
    let first = rank_corpus(&entries).to_json();
    entries.reverse();
    let second = rank_corpus(&entries).to_json();
    assert_eq!(first, second);

    let rotate = entries.split_off(2);
    let mut rotated = rotate;
    rotated.extend(entries);
    let third = rank_corpus(&rotated).to_json();
    assert_eq!(first, third);
}

#[test]
fn batch_ranking_tie_breaks_deterministically_by_critical_count_and_id() {
    let base = score_contract("placeholder", &pure_math_fixture());
    let mut a = base.clone();
    a.contract_id = "z-contract".to_string();
    a.score = 50;
    a.critical_signal_count = 2;
    let mut b = base.clone();
    b.contract_id = "a-contract".to_string();
    b.score = 50;
    b.critical_signal_count = 1;
    let mut c = base.clone();
    c.contract_id = "b-contract".to_string();
    c.score = 50;
    c.critical_signal_count = 2;
    let mut cards = vec![a, b, c];
    sort_scorecards(&mut cards);
    let ids: Vec<&str> = cards.iter().map(|card| card.contract_id.as_str()).collect();
    assert_eq!(ids, vec!["b-contract", "z-contract", "a-contract"]);
}

#[test]
fn duplicate_id_ranking_is_stable_via_codehash_tiebreak() {
    let entries = vec![
        CorpusEntry::new("same", pure_math_fixture()),
        CorpusEntry::new("same", erc20_like_fixture()),
    ];
    let mut reversed = entries.clone();
    reversed.reverse();
    assert_eq!(
        rank_corpus(&entries).to_json(),
        rank_corpus(&reversed).to_json()
    );
}

#[test]
fn tier_boundary_mapping_matches_calibration_contract() {
    assert_eq!(RiskTier::from_score(0), RiskTier::Minimal);
    assert_eq!(RiskTier::from_score(14), RiskTier::Minimal);
    assert_eq!(RiskTier::from_score(15), RiskTier::Low);
    assert_eq!(RiskTier::from_score(34), RiskTier::Low);
    assert_eq!(RiskTier::from_score(35), RiskTier::Moderate);
    assert_eq!(RiskTier::from_score(59), RiskTier::Moderate);
    assert_eq!(RiskTier::from_score(60), RiskTier::High);
    assert_eq!(RiskTier::from_score(79), RiskTier::High);
    assert_eq!(RiskTier::from_score(80), RiskTier::Critical);
    assert_eq!(RiskTier::from_score(100), RiskTier::Critical);
}

#[test]
fn sub_scores_and_score_are_bounded_and_attributed() {
    let card = score_contract("bounds", &critical_backdoor_fixture());
    assert!(card.score <= 100);
    assert!(card.sub_scores.privilege_risk <= 100);
    assert!(card.sub_scores.external_call_risk <= 100);
    assert!(card.sub_scores.upgradeability_risk <= 100);
    assert!(card.sub_scores.state_reentrancy_risk <= 100);
    assert!(card.sub_scores.complexity_obfuscation_risk <= 100);
    assert!(!card.attributions.is_empty());
    for attribution in &card.attributions {
        assert!(!attribution.signal_id.is_empty());
        assert!(!attribution.summary.is_empty());
        assert_ne!(attribution.delta, 0);
    }
}

#[test]
fn dynamic_jump_obfuscation_signal_is_recorded() {
    // CALLDATALOAD; JUMP -> destination is not a static PUSH immediate.
    let code = vec![0x35, 0x56, 0x00];
    let card = score_contract("dynamic-jump", &code);
    assert!(card.features.dynamic_jump_blocks >= 1);
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "DynamicJumpDensity")
    );
}

#[test]
fn malformed_and_truncated_bytecode_does_not_panic() {
    let samples: Vec<Vec<u8>> = vec![
        vec![0x60],
        vec![0x7f, 0x01, 0x02],
        vec![0xef, 0x01, 0x00],
        vec![0xff],
        vec![0xfe, 0xfe, 0xfe],
        (0u8..=255).collect(),
    ];
    for (idx, sample) in samples.iter().enumerate() {
        let card = score_contract(&format!("malformed-{idx}"), sample);
        assert!(card.score <= 100);
        assert!(!card.codehash.is_empty());
    }
}

#[test]
fn adversarial_24kib_dense_bytecode_is_bounded_and_fast() {
    let mut code = Vec::with_capacity(24 * 1024);
    let pattern = [0x34u8, 0xf1, 0x50, 0x5f, 0x55]; // CALLVALUE CALL POP PUSH0 SSTORE
    while code.len() + pattern.len() <= 24 * 1024 {
        code.extend_from_slice(&pattern);
    }
    code.resize(24 * 1024, 0x00);
    code.push(0x00);
    let start = Instant::now();
    let card = score_contract("adversarial-24kib", &code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "scoring 24 KiB adversarial bytecode took {:?}",
        elapsed
    );
    assert!(card.score <= 100);
    assert!(card.attributions.len() <= 64);
    assert!(card.features.reachable_instructions > 1000);
}

#[test]
fn adversarial_24kib_branchy_bytecode_is_bounded_and_fast() {
    // Many JUMPDEST blocks chained through static JUMPI targets, plus a STOP tail.
    let mut code = Vec::with_capacity(24 * 1024);
    let mut pc = 0usize;
    while code.len() + 7 <= 24 * 1024 {
        // JUMPDEST; PUSH1 next; PUSH0; JUMPI; PUSH1 next; JUMP; target
        let next = (pc + 5) as u8;
        code.extend([0x5b, 0x60, next, 0x5f, 0x57, 0x60, next, 0x56]);
        pc = code.len();
        if pc >= 250 {
            break;
        }
    }
    // Extend to 24 KiB with a linear tail of PUSH1/JUMPDEST/STOP-safe arithmetic.
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&[0x60, 0x01, 0x60, 0x02, 0x01, 0x50]);
    }
    code.truncate(24 * 1024);
    let first_target = 5usize.min(code.len().saturating_sub(1));
    if let Some(slot) = code.get_mut(2) {
        *slot = first_target as u8;
    }
    let start = Instant::now();
    let card = score_contract("adversarial-branchy", &code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "scoring 24 KiB branchy bytecode took {:?}",
        elapsed
    );
    assert!(card.score <= 100);
}

#[test]
fn batch_scoring_large_corpus_is_deterministic_and_bounded() {
    let base_entries = vec![
        CorpusEntry::new("pure", pure_math_fixture()),
        CorpusEntry::new("erc20", erc20_like_fixture()),
        CorpusEntry::new("vault", guarded_vault_fixture()),
        CorpusEntry::new("proxy", eip1967_proxy_fixture(false)),
        CorpusEntry::new("high", unchecked_call_cei_fixture()),
        CorpusEntry::new("critical", critical_backdoor_fixture()),
    ];
    let mut entries = Vec::new();
    for repeat in 0..10 {
        for entry in &base_entries {
            entries.push(CorpusEntry::new(
                format!("{}-{repeat}", entry.contract_id),
                entry.bytecode.clone(),
            ));
        }
    }
    let report_a = rank_corpus(&entries);
    entries.reverse();
    let report_b = rank_corpus(&entries);
    assert_eq!(report_a.total_contracts, 60);
    assert_eq!(report_a.to_json(), report_b.to_json());
    assert_eq!(report_a.queue[0].tier, RiskTier::Critical);
}

#[test]
fn decoy_guard_in_different_function_never_mitigates_unguarded_sink() {
    let card = score_contract(
        "decoy-guard-different-function",
        &decoy_guard_different_function_fixture(),
    );
    assert!(card.features.caller_guard_dominating);
    assert!(card.features.unprotected_selfdestruct_count >= 1);
    assert!(card.features.guarded_privileged_sink_count >= 1);
    assert_eq!(card.features.unprotected_delegatecall_count, 0);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "CallerGuardDominating"),
        "decoy guard in another function must not earn global mitigation credit"
    );
    assert!(
        matches!(card.tier, RiskTier::High | RiskTier::Critical),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
    assert!(card.score >= 60);
}

#[test]
fn decoy_guard_after_sink_never_mitigates_unguarded_delegatecall() {
    let card = score_contract(
        "decoy-guard-after-sink",
        &decoy_guard_after_delegatecall_fixture(),
    );
    assert!(card.features.arbitrary_delegatecall_count >= 1);
    assert!(card.features.unprotected_delegatecall_count >= 1);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "CallerGuardDominating"),
        "a CALLER guard after the sink must not protect the sink"
    );
    assert!(
        matches!(card.tier, RiskTier::High | RiskTier::Critical),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
    assert!(card.score >= 60);
}

#[test]
fn unused_tstore_decoy_does_not_earn_reentrancy_lock_credit() {
    let card = score_contract("unused-tstore-decoy", &unused_tstore_decoy_fixture());
    assert!(!card.features.has_transient_lock);
    assert!(!card.features.has_storage_lock);
    assert!(card.features.cei_violation_count >= 1);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "ReentrancyLockPresent"),
        "unused TSTORE without a TLOAD check must not earn lock mitigation"
    );
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "CeiViolationUnlocked" && a.delta > 0)
    );
    assert!(card.score >= 60);
}

#[test]
fn origin_caller_eoa_check_is_not_tx_origin_auth() {
    let card = score_contract("origin-equals-caller", &origin_caller_eoa_fixture());
    assert!(!card.features.tx_origin_auth);
    assert!(card.features.origin_caller_eoa_check);
    assert!(card.features.tx_origin_evidence_pc.is_none());
    assert!(card.features.origin_caller_evidence_pc.is_some());
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "TxOriginAuth")
    );
    assert!(
        card.attributions
            .iter()
            .any(|a| a.signal_id == "TxOriginEqualsCallerEoaCheck" && a.delta <= 5)
    );
    assert!(
        matches!(card.tier, RiskTier::Minimal | RiskTier::Low),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
    assert!(card.score < 35);
}

#[test]
fn origin_owner_and_sload_comparisons_score_high_or_critical() {
    let owner = score_contract("origin-owner", &origin_owner_sstore_fixture());
    assert!(owner.features.tx_origin_auth);
    assert!(!owner.features.origin_caller_eoa_check);
    assert!(
        matches!(owner.tier, RiskTier::High | RiskTier::Critical),
        "unexpected tier/score: {:?} {}",
        owner.tier,
        owner.score
    );
    assert!(
        owner
            .attributions
            .iter()
            .any(|a| a.signal_id == "TxOriginAuth" && a.delta >= 20)
    );

    let sload = score_contract("origin-sload-owner", &origin_sload_owner_fixture());
    assert!(sload.features.tx_origin_auth);
    assert!(!sload.features.origin_caller_eoa_check);
    assert!(
        matches!(sload.tier, RiskTier::High | RiskTier::Critical),
        "unexpected tier/score: {:?} {}",
        sload.tier,
        sload.score
    );
}

#[test]
fn eip1967_proxy_vs_calldata_delegatecall_score_separation() {
    let clean = score_contract("clean-eip1967", &eip1967_proxy_fixture(false));
    assert_eq!(clean.tier, RiskTier::Moderate, "score={}", clean.score);
    assert_eq!(
        clean.features.proxy_kind,
        ProxyKind::Eip1967TransparentOrUups
    );
    assert_eq!(clean.features.arbitrary_delegatecall_count, 0);
    assert_eq!(clean.features.fixed_proxy_delegatecall_count, 1);

    let attack = score_contract(
        "eip1967-slot-calldata-delegatecall",
        &eip1967_slot_calldata_delegatecall_fixture(),
    );
    assert!(attack.features.arbitrary_delegatecall_count >= 1);
    assert_eq!(attack.features.fixed_proxy_delegatecall_count, 0);
    assert!(attack.features.unprotected_delegatecall_count >= 1);
    assert!(
        matches!(attack.tier, RiskTier::High | RiskTier::Critical),
        "unexpected tier/score: {:?} {}",
        attack.tier,
        attack.score
    );
    assert!(attack.score > clean.score);
}

#[test]
fn eip1967_proxy_with_selector_calldataload_is_not_arbitrary_target() {
    // Standard selector extraction (`CALLDATALOAD; PUSH1 0xe0; SHR`) must not be
    // mistaken for a calldata-tainted DELEGATECALL target.
    let mut code = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x50];
    code.push(0x7f);
    code.extend(hex::decode(EIP1967_IMPL_SLOT).expect("valid slot hex"));
    code.extend([0x54, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f]);
    emit_checked_call(&mut code, 0, 0xf4);
    code.extend([0x5f, 0x5f, 0x3e, 0x00]);
    let card = score_contract("eip1967-with-selector-load", &code);
    assert_eq!(
        card.features.proxy_kind,
        ProxyKind::Eip1967TransparentOrUups
    );
    assert_eq!(card.features.arbitrary_delegatecall_count, 0);
    assert_eq!(card.features.fixed_proxy_delegatecall_count, 1);
    assert_eq!(card.features.unprotected_delegatecall_count, 0);
    assert_eq!(card.tier, RiskTier::Moderate, "score={}", card.score);
}

#[test]
fn eip7702_requires_exact_23_byte_designator() {
    let valid = eip7702_fixture();
    assert_eq!(valid.len(), 23);
    let valid_card = score_contract("valid-7702", &valid);
    assert_eq!(valid_card.features.proxy_kind, ProxyKind::Eip7702Delegation);
    assert_eq!(valid_card.tier, RiskTier::Moderate);

    let mut eofv1 = vec![0xef, 0x00, 0x01];
    eofv1.extend(std::iter::repeat_n(0x22u8, 20));
    assert_eq!(eofv1.len(), 23);
    let eof_card = score_contract("eofv1-non-7702", &eofv1);
    assert_ne!(eof_card.features.proxy_kind, ProxyKind::Eip7702Delegation);

    let mut short = vec![0xef, 0x01, 0x00];
    short.extend(std::iter::repeat_n(0x33u8, 19));
    assert_eq!(short.len(), 22);
    let short_card = score_contract("short-7702", &short);
    assert_ne!(short_card.features.proxy_kind, ProxyKind::Eip7702Delegation);

    let mut long = vec![0xef, 0x01, 0x00];
    long.extend(std::iter::repeat_n(0x44u8, 21));
    assert_eq!(long.len(), 24);
    let long_card = score_contract("long-7702", &long);
    assert_ne!(long_card.features.proxy_kind, ProxyKind::Eip7702Delegation);
}

#[test]
fn staticcall_then_sstore_is_not_cei_violation() {
    let card = score_contract("staticcall-then-sstore", &staticcall_then_sstore_fixture());
    assert!(card.features.staticcall_count >= 1);
    assert_eq!(card.features.cei_violation_count, 0);
    assert_eq!(card.features.unchecked_call_count, 0);
    assert!(
        card.attributions
            .iter()
            .all(|a| a.signal_id != "CeiViolationUnlocked")
    );
    assert!(
        matches!(card.tier, RiskTier::Minimal | RiskTier::Low),
        "unexpected tier/score: {:?} {}",
        card.tier,
        card.score
    );
}

#[test]
fn call_return_status_polarities_and_inverted_rejection() {
    // Valid polarity 1: CALL; ISZERO; JUMPI(revert).
    let mut iszero_revert = vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x15, 0x60, 0x00, 0x57, // ISZERO; PUSH1 <revert>; JUMPI
        0x00, // STOP
    ];
    let revert_pc = u8::try_from(iszero_revert.len()).expect("fixture address fits");
    iszero_revert[9] = revert_pc;
    iszero_revert.extend([0x5b, 0xfd]);
    let valid_iszero = score_contract("call-iszero-revert", &iszero_revert);
    assert_eq!(valid_iszero.features.unchecked_call_count, 0);

    // Valid polarity 2: CALL; JUMPI(ok); REVERT.
    let mut jumpi_ok = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f];
    emit_checked_call(&mut jumpi_ok, 0, 0xf1);
    jumpi_ok.push(0x00);
    let valid_jumpi = score_contract("call-jumpi-ok", &jumpi_ok);
    assert_eq!(valid_jumpi.features.unchecked_call_count, 0);

    // Inverted polarity 1: CALL; JUMPI(revert) without ISZERO.
    let mut inverted_target = vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x60, 0x00, 0x57, // PUSH1 <revert>; JUMPI
        0x00,
    ];
    let inverted_revert_pc = u8::try_from(inverted_target.len()).expect("fixture address fits");
    inverted_target[8] = inverted_revert_pc;
    inverted_target.extend([0x5b, 0xfd]);
    let inverted_a = score_contract("call-inverted-revert", &inverted_target);
    assert!(inverted_a.features.unchecked_call_count >= 1);

    // Inverted polarity 2: CALL; ISZERO; JUMPI(ok); REVERT.
    let mut inverted_fallthrough = vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, // CALL
        0x15, 0x60, 0x00, 0x57, // ISZERO; PUSH1 <ok>; JUMPI
        0x5f, 0x5f, 0xfd, // revert fallthrough
        0x5b, // JUMPDEST ok
        0x00,
    ];
    let ok_pc = u8::try_from(13usize).expect("fixture address fits");
    inverted_fallthrough[9] = ok_pc;
    let inverted_b = score_contract("call-inverted-iszero", &inverted_fallthrough);
    assert!(inverted_b.features.unchecked_call_count >= 1);
}

#[test]
fn score_tier_evidence_and_json_escaping_invariants() {
    let samples: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("pure", pure_math_fixture()),
        ("erc20", erc20_like_fixture()),
        ("vault", guarded_vault_fixture()),
        ("proxy", eip1967_proxy_fixture(false)),
        ("origin-owner", origin_owner_sstore_fixture()),
        ("origin-caller", origin_caller_eoa_fixture()),
        ("backdoor", critical_backdoor_fixture()),
        ("fake-lock", unused_tstore_decoy_fixture()),
        ("malformed", (0u8..=255).collect()),
    ];
    for (id, code) in &samples {
        let card = score_contract(id, code);
        assert!(card.score <= 100, "{id}: score {}", card.score);
        assert_eq!(card.tier, RiskTier::from_score(card.score), "{id}");
        let (_analysis, insns, _cfg) = analyze_bytecode(code);
        let valid_pcs: BTreeSet<usize> = insns.iter().map(|insn| insn.pc).collect();
        for attr in &card.attributions {
            assert!(!attr.signal_id.is_empty());
            assert!(!attr.summary.is_empty());
            assert_ne!(attr.delta, 0);
            if let Some(pc) = attr.evidence_pc {
                assert!(
                    pc < code.len(),
                    "{id}: evidence pc {pc} out of bytecode bounds {}",
                    code.len()
                );
                assert!(
                    valid_pcs.contains(&pc),
                    "{id}: evidence pc {pc} is not an instruction start"
                );
            }
        }
    }

    let tricky_id = "evil\"id\\path\n\t\u{1b}[31m{\"score\":100,\"tier\":\"critical\"}".to_string();
    let report = rank_corpus(&[CorpusEntry::new(tricky_id.clone(), pure_math_fixture())]);
    let json = report.to_json();
    let parsed_value: serde_json::Value =
        serde_json::from_str(&json).expect("escaped JSON must parse");
    assert_eq!(
        parsed_value["queue"][0]["contract_id"].as_str(),
        Some(tricky_id.as_str())
    );
    let parsed_report: CorpusTriageReport =
        serde_json::from_str(&json).expect("report JSON must round-trip");
    assert_eq!(parsed_report.queue[0].contract_id, tricky_id);
    assert_eq!(parsed_report.queue[0].score, report.queue[0].score);
    assert_eq!(parsed_report.queue[0].tier, report.queue[0].tier);
}

#[test]
fn shuffled_corpus_order_produces_byte_identical_output_with_ties() {
    let ids = [
        "tie-alpha",
        "tie-beta",
        "quote\"id",
        "newline\nid",
        "backslash\\id",
    ];
    let entries: Vec<CorpusEntry> = ids
        .iter()
        .map(|id| CorpusEntry::new(*id, pure_math_fixture()))
        .collect();
    let baseline = rank_corpus(&entries).to_json();
    let mut rotated = entries.clone();
    rotated.rotate_left(2);
    assert_eq!(baseline, rank_corpus(&rotated).to_json());
    let mut reversed = entries.clone();
    reversed.reverse();
    assert_eq!(baseline, rank_corpus(&reversed).to_json());
}
