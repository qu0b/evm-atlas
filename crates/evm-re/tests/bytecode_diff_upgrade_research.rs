//! Stage-3 research prototype: semantic runtime-bytecode differ for proxy-upgrade risk analysis.
//!
//! This standalone integration test module compares two EVM runtime bytecodes (`v1` vs proposed `v2`)
//! and produces a deterministic JSON + Markdown `UpgradeDiffReport` covering:
//! - selector surface diffs (`Added` / `Removed` / `Retained`),
//! - retained-function mutability escalation, normalized opcode similarity, access-control
//!   regressions, and newly introduced dangerous sinks,
//! - event `topic0` and storage-slot surface diffs,
//! - compiler metadata shifts while ignoring pure CBOR metadata-hash changes.

use evm_re::cfa::CfaResult;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use evm_re::ir::StorageAccessKind;
use evm_re::selector::{FunctionEntry, Mutability};
use evm_re::{ContractAnalysis, analyze_bytecode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

const MAX_FUNCTION_CFA_STATES: usize = 2_048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskTier {
    SafeRefactor,
    FeatureAddition,
    ElevatedRisk,
    CriticalRegression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Similarity {
    Unchanged,
    MinorPatch,
    MajorRewrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Elevated,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RegressionKind {
    AccessControlRegression,
    MutabilityEscalation,
    NewCreate,
    NewCreate2,
    NewDelegatecall,
    NewEip1967SlotWrite,
    NewSelfdestruct,
    PayabilityEscalation,
    RemovedSelector,
    TxOriginDowngrade,
}

impl RegressionKind {
    fn severity(self) -> Severity {
        match self {
            Self::AccessControlRegression
            | Self::NewDelegatecall
            | Self::NewEip1967SlotWrite
            | Self::NewSelfdestruct
            | Self::TxOriginDowngrade => Severity::Critical,
            Self::MutabilityEscalation
            | Self::NewCreate
            | Self::NewCreate2
            | Self::PayabilityEscalation
            | Self::RemovedSelector => Severity::Elevated,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Regression {
    pub kind: RegressionKind,
    pub severity: Severity,
    pub selector: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectorDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub retained: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DangerousSink {
    Create,
    Create2,
    Delegatecall,
    Eip1967AdminWrite,
    Eip1967BeaconWrite,
    Eip1967ImplementationWrite,
    Selfdestruct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDiff {
    pub selector: String,
    pub mutability_v1: Mutability,
    pub mutability_v2: Mutability,
    pub mutability_escalated: bool,
    pub similarity: Similarity,
    pub similarity_score_bps: u16,
    pub guarded_v1: bool,
    pub guarded_v2: bool,
    pub access_control_regression: bool,
    pub new_sinks: Vec<DangerousSink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSurfaceDiff {
    pub added_topic0: Vec<String>,
    pub removed_topic0: Vec<String>,
    pub retained_topic0: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSlotView {
    pub slot: String,
    pub is_mapping: bool,
    pub access: StorageAccessKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAccessChange {
    pub slot: String,
    pub is_mapping: bool,
    pub access_v1: StorageAccessKind,
    pub access_v2: StorageAccessKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSlotDiff {
    pub added: Vec<StorageSlotView>,
    pub removed: Vec<StorageSlotView>,
    pub changed_access: Vec<StorageAccessChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataDiff {
    pub executable_equal: bool,
    pub metadata_hash_changed: bool,
    pub compiler_changed: bool,
    pub compiler_version_changed: bool,
    pub compiler_v1: Option<String>,
    pub compiler_v2: Option<String>,
    pub compiler_version_v1: Option<String>,
    pub compiler_version_v2: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeDiffReport {
    pub schema_version: u32,
    pub risk_tier: RiskTier,
    pub v1_codehash: String,
    pub v2_codehash: String,
    pub selectors: SelectorDiff,
    pub functions: Vec<FunctionDiff>,
    pub regressions: Vec<Regression>,
    pub events: EventSurfaceDiff,
    pub storage: StorageSlotDiff,
    pub metadata: MetadataDiff,
}

impl UpgradeDiffReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("UpgradeDiffReport is serializable")
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        writeln!(out, "# Upgrade Diff Report").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "- Schema version: {}", self.schema_version).unwrap();
        writeln!(out, "- Risk tier: **{:?}**", self.risk_tier).unwrap();
        writeln!(out, "- v1 codehash: `{}`", self.v1_codehash).unwrap();
        writeln!(out, "- v2 codehash: `{}`", self.v2_codehash).unwrap();
        writeln!(out).unwrap();

        writeln!(out, "## Selector Surface").unwrap();
        write_string_list(&mut out, "Added", &self.selectors.added);
        write_string_list(&mut out, "Removed", &self.selectors.removed);
        write_string_list(&mut out, "Retained", &self.selectors.retained);
        writeln!(out).unwrap();

        writeln!(out, "## Retained Functions").unwrap();
        if self.functions.is_empty() {
            writeln!(out, "- None").unwrap();
        } else {
            for f in &self.functions {
                let sinks = if f.new_sinks.is_empty() {
                    "none".to_string()
                } else {
                    f.new_sinks
                        .iter()
                        .map(|s| sink_label(*s))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                writeln!(
                    out,
                    "- `{}`: mutability {:?} -> {:?} (escalated={}), similarity {:?} ({} bps), guarded {} -> {} (regression={}), new sinks: {}",
                    f.selector,
                    f.mutability_v1,
                    f.mutability_v2,
                    f.mutability_escalated,
                    f.similarity,
                    f.similarity_score_bps,
                    f.guarded_v1,
                    f.guarded_v2,
                    f.access_control_regression,
                    sinks
                )
                .unwrap();
            }
        }
        writeln!(out).unwrap();

        writeln!(out, "## Regressions").unwrap();
        if self.regressions.is_empty() {
            writeln!(out, "- None").unwrap();
        } else {
            for r in &self.regressions {
                writeln!(
                    out,
                    "- [{:?}] {:?} selector={} — {}",
                    r.severity,
                    r.kind,
                    r.selector.as_deref().unwrap_or("contract"),
                    r.detail
                )
                .unwrap();
            }
        }
        writeln!(out).unwrap();

        writeln!(out, "## Event Topics").unwrap();
        write_string_list(&mut out, "Added", &self.events.added_topic0);
        write_string_list(&mut out, "Removed", &self.events.removed_topic0);
        write_string_list(&mut out, "Retained", &self.events.retained_topic0);
        writeln!(out).unwrap();

        writeln!(out, "## Storage Slots").unwrap();
        if self.storage.added.is_empty()
            && self.storage.removed.is_empty()
            && self.storage.changed_access.is_empty()
        {
            writeln!(out, "- No storage-slot surface changes").unwrap();
        } else {
            for s in &self.storage.added {
                writeln!(
                    out,
                    "- Added: `{}` (mapping={}, access {:?})",
                    s.slot, s.is_mapping, s.access
                )
                .unwrap();
            }
            for s in &self.storage.removed {
                writeln!(
                    out,
                    "- Removed: `{}` (mapping={}, access {:?})",
                    s.slot, s.is_mapping, s.access
                )
                .unwrap();
            }
            for c in &self.storage.changed_access {
                writeln!(
                    out,
                    "- Access changed: `{}` (mapping={}) {:?} -> {:?}",
                    c.slot, c.is_mapping, c.access_v1, c.access_v2
                )
                .unwrap();
            }
        }
        writeln!(out).unwrap();

        writeln!(out, "## Metadata").unwrap();
        writeln!(
            out,
            "- Executable bytes equal: {}",
            self.metadata.executable_equal
        )
        .unwrap();
        writeln!(
            out,
            "- CBOR metadata hash changed: {}",
            self.metadata.metadata_hash_changed
        )
        .unwrap();
        writeln!(
            out,
            "- Compiler: {:?} -> {:?}",
            self.metadata.compiler_v1, self.metadata.compiler_v2
        )
        .unwrap();
        writeln!(
            out,
            "- Compiler version: {:?} -> {:?}",
            self.metadata.compiler_version_v1, self.metadata.compiler_version_v2
        )
        .unwrap();
        out
    }
}

fn write_string_list(out: &mut String, title: &str, items: &[String]) {
    if items.is_empty() {
        writeln!(out, "- {title}: none").unwrap();
    } else {
        writeln!(out, "- {title}: {}", items.join(", ")).unwrap();
    }
}

fn sink_label(sink: DangerousSink) -> &'static str {
    match sink {
        DangerousSink::Create => "CREATE",
        DangerousSink::Create2 => "CREATE2",
        DangerousSink::Delegatecall => "DELEGATECALL",
        DangerousSink::Eip1967AdminWrite => "EIP-1967 admin slot write",
        DangerousSink::Eip1967BeaconWrite => "EIP-1967 beacon slot write",
        DangerousSink::Eip1967ImplementationWrite => "EIP-1967 implementation slot write",
        DangerousSink::Selfdestruct => "SELFDESTRUCT",
    }
}

fn regression_kind_for_sink(sink: DangerousSink) -> RegressionKind {
    match sink {
        DangerousSink::Create => RegressionKind::NewCreate,
        DangerousSink::Create2 => RegressionKind::NewCreate2,
        DangerousSink::Delegatecall => RegressionKind::NewDelegatecall,
        DangerousSink::Eip1967AdminWrite
        | DangerousSink::Eip1967BeaconWrite
        | DangerousSink::Eip1967ImplementationWrite => RegressionKind::NewEip1967SlotWrite,
        DangerousSink::Selfdestruct => RegressionKind::NewSelfdestruct,
    }
}

fn mutability_escalation_kind(from: Mutability, to: Mutability) -> Option<RegressionKind> {
    use Mutability::{Nonpayable, Payable, Pure, View};
    match (from, to) {
        // Pure -> view only adds read capability; it is informational, not a security regression.
        (Pure, View) => None,
        (Pure | View, Nonpayable) => Some(RegressionKind::MutabilityEscalation),
        (Nonpayable, Payable) => Some(RegressionKind::PayabilityEscalation),
        // View/pure -> payable is still reported as a mutability escalation (also payable adds
        // value acceptance). Both are elevated, never critical.
        (Pure | View, Payable) => Some(RegressionKind::MutabilityEscalation),
        _ => None,
    }
}

/// Compare two runtime bytecodes and produce a deterministic upgrade-risk report.
pub fn diff_runtime_bytecodes(v1: &[u8], v2: &[u8]) -> UpgradeDiffReport {
    let (a1, insns1, cfg1) = analyze_bytecode(v1);
    let (a2, insns2, cfg2) = analyze_bytecode(v2);

    let map1 = selector_map(&a1);
    let map2 = selector_map(&a2);

    let keys1: BTreeSet<String> = map1.keys().cloned().collect();
    let keys2: BTreeSet<String> = map2.keys().cloned().collect();
    let selectors = SelectorDiff {
        added: keys2.difference(&keys1).cloned().collect(),
        removed: keys1.difference(&keys2).cloned().collect(),
        retained: keys1.intersection(&keys2).cloned().collect(),
    };

    let mut regressions: Vec<Regression> = Vec::new();
    for selector in &selectors.removed {
        regressions.push(Regression {
            kind: RegressionKind::RemovedSelector,
            severity: RegressionKind::RemovedSelector.severity(),
            selector: Some(selector.clone()),
            detail: "public selector present in v1 is absent from v2".to_string(),
        });
    }

    let mut functions = Vec::new();
    for selector in &selectors.retained {
        let Some(f1) = map1.get(selector) else {
            continue;
        };
        let Some(f2) = map2.get(selector) else {
            continue;
        };
        let blocks1 = reachable_blocks(&insns1, &cfg1, f1.entry_pc);
        let blocks2 = reachable_blocks(&insns2, &cfg2, f2.entry_pc);
        let tokens1 = normalized_tokens(&insns1, &cfg1, &blocks1);
        let tokens2 = normalized_tokens(&insns2, &cfg2, &blocks2);
        let (similarity, similarity_score_bps) = compare_tokens(&tokens1, &tokens2);

        let guard1 = analyze_access_guard(&insns1, &cfg1, f1.entry_pc, &blocks1);
        let guard2 = analyze_access_guard(&insns2, &cfg2, f2.entry_pc, &blocks2);
        let guarded1 = guard1.has_valid_caller;
        let guarded2 = guard2.has_valid_caller;
        let guard_moved_after_state =
            guarded1 && guarded2 && guard1.protected_state && !guard2.protected_state;
        let access_control_regression = (guarded1 && !guarded2) || guard_moved_after_state;

        let mutability_escalation = mutability_escalation_kind(f1.mutability, f2.mutability);
        let mutability_escalated = mutability_escalation.is_some();

        let sinks1 = detect_sinks(&insns1, &cfg1, &blocks1);
        let sinks2 = detect_sinks(&insns2, &cfg2, &blocks2);
        let new_sinks: Vec<DangerousSink> = sinks2.difference(&sinks1).copied().collect();

        if access_control_regression {
            let detail = if guard_moved_after_state {
                "CALLER guard in v2 executes after a state-modifying operation".to_string()
            } else if guard2.has_origin && !guard2.has_inverted_caller {
                "CALLER guard in v1 was downgraded to tx.origin in v2".to_string()
            } else if guard2.has_inverted_caller {
                "CALLER guard polarity was inverted in v2".to_string()
            } else {
                "CALLER guard present in v1 is missing in v2".to_string()
            };
            let kind = RegressionKind::AccessControlRegression;
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: Some(selector.clone()),
                detail,
            });
            if guarded1 && !guarded2 && guard2.has_origin {
                let kind = RegressionKind::TxOriginDowngrade;
                regressions.push(Regression {
                    kind,
                    severity: kind.severity(),
                    selector: Some(selector.clone()),
                    detail: "valid CALLER guard was replaced by a tx.origin guard".to_string(),
                });
            }
        }
        if let Some(kind) = mutability_escalation {
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: Some(selector.clone()),
                detail: format!("{:?} -> {:?}", f1.mutability, f2.mutability),
            });
        }
        for &sink in &new_sinks {
            let kind = regression_kind_for_sink(sink);
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: Some(selector.clone()),
                detail: format!("newly introduced {}", sink_label(sink)),
            });
        }

        functions.push(FunctionDiff {
            selector: selector.clone(),
            mutability_v1: f1.mutability,
            mutability_v2: f2.mutability,
            mutability_escalated,
            similarity,
            similarity_score_bps,
            guarded_v1: guarded1,
            guarded_v2: guarded2,
            access_control_regression,
            new_sinks,
        });
    }

    // Added selectors with dangerous sinks are high-signal even though they are not retained.
    for selector in &selectors.added {
        let Some(f2) = map2.get(selector) else {
            continue;
        };
        let blocks2 = reachable_blocks(&insns2, &cfg2, f2.entry_pc);
        for sink in detect_sinks(&insns2, &cfg2, &blocks2) {
            let kind = regression_kind_for_sink(sink);
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: Some(selector.clone()),
                detail: format!("newly added selector contains {}", sink_label(sink)),
            });
        }
    }

    // Contract-wide fallback catches newly introduced sinks outside recovered selector bodies
    // (fallback/receive paths or malformed dispatchers). Only statically reachable executable
    // blocks from PC 0 are considered; bytes after STOP/RETURN/REVERT (data sections, trailers)
    // are deliberately excluded so embedded 0xf4/0xff data never creates a false sink.
    let entry_blocks1 = reachable_blocks(&insns1, &cfg1, 0);
    let entry_blocks2 = reachable_blocks(&insns2, &cfg2, 0);
    let global_sinks1 = detect_sinks(&insns1, &cfg1, &entry_blocks1);
    let global_sinks2 = detect_sinks(&insns2, &cfg2, &entry_blocks2);
    for sink in global_sinks2.difference(&global_sinks1) {
        let kind = regression_kind_for_sink(*sink);
        if !regressions.iter().any(|r| r.kind == kind) {
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: None,
                detail: format!("newly introduced {} in runtime bytecode", sink_label(*sink)),
            });
        }
    }

    let events = diff_events(&a1, &a2);
    let storage = diff_storage(&a1, &a2);

    // A newly added (or newly writable) EIP-1967 reserved storage slot is a critical takeover
    // signal even when the stack simulation could not associate it with a selector body.
    let mut suspicious_slots: Vec<(String, &'static str)> = Vec::new();
    for slot in &storage.added {
        if matches!(
            slot.access,
            StorageAccessKind::Write | StorageAccessKind::ReadWrite
        ) && let Some(sink) = eip1967_sink_for_slot_hex(&slot.slot)
        {
            suspicious_slots.push((slot.slot.clone(), sink_label(sink)));
        }
    }
    for change in &storage.changed_access {
        if matches!(
            change.access_v2,
            StorageAccessKind::Write | StorageAccessKind::ReadWrite
        ) && let Some(sink) = eip1967_sink_for_slot_hex(&change.slot)
        {
            suspicious_slots.push((change.slot.clone(), sink_label(sink)));
        }
    }
    for (slot, label) in suspicious_slots {
        if !regressions
            .iter()
            .any(|r| r.kind == RegressionKind::NewEip1967SlotWrite)
        {
            let kind = RegressionKind::NewEip1967SlotWrite;
            regressions.push(Regression {
                kind,
                severity: kind.severity(),
                selector: None,
                detail: format!("newly added/touched storage slot {slot} collides with {label}"),
            });
        }
    }

    regressions.sort();
    regressions.dedup();

    let executable_equal = v1[..a1.exec_len] == v2[..a2.exec_len];
    let metadata = diff_metadata(&a1, &a2, executable_equal);

    let risk_tier = compute_risk_tier(&selectors, &functions, &regressions, &events, &storage);

    UpgradeDiffReport {
        schema_version: 1,
        risk_tier,
        v1_codehash: a1.codehash.clone(),
        v2_codehash: a2.codehash.clone(),
        selectors,
        functions,
        regressions,
        events,
        storage,
        metadata,
    }
}

fn compute_risk_tier(
    selectors: &SelectorDiff,
    functions: &[FunctionDiff],
    regressions: &[Regression],
    events: &EventSurfaceDiff,
    storage: &StorageSlotDiff,
) -> RiskTier {
    if regressions.iter().any(|r| r.severity == Severity::Critical) {
        return RiskTier::CriticalRegression;
    }
    if regressions.iter().any(|r| r.severity == Severity::Elevated)
        || !events.removed_topic0.is_empty()
        || !storage.removed.is_empty()
        || !storage.changed_access.is_empty()
    {
        return RiskTier::ElevatedRisk;
    }
    if !selectors.added.is_empty()
        || !events.added_topic0.is_empty()
        || !storage.added.is_empty()
        || functions
            .iter()
            .any(|f| f.similarity != Similarity::Unchanged)
    {
        return RiskTier::FeatureAddition;
    }
    RiskTier::SafeRefactor
}

fn selector_map(analysis: &ContractAnalysis) -> BTreeMap<String, FunctionEntry> {
    analysis
        .dispatch
        .functions
        .iter()
        .cloned()
        .map(|f| (f.selector.clone(), f))
        .collect()
}

fn reachable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> BTreeSet<usize> {
    let (blocks, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, MAX_FUNCTION_CFA_STATES);
    if blocks.is_empty() && cfg.blocks.contains_key(&entry_pc) {
        cfg.reachable_from(entry_pc, MAX_FUNCTION_CFA_STATES)
    } else {
        blocks
    }
}

fn normalized_tokens(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blocks: &BTreeSet<usize>,
) -> Vec<String> {
    let mut out = Vec::new();
    for &pc in blocks {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for insn in &insns[blk.insn_start..blk.insn_end] {
            let token = if insn.opcode.is_push() {
                "PUSH".to_string()
            } else {
                insn.opcode.name.to_string()
            };
            out.push(token);
        }
    }
    out
}

fn compare_tokens(a: &[String], b: &[String]) -> (Similarity, u16) {
    if a == b {
        return (Similarity::Unchanged, 10_000);
    }
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for t in a {
        counts.entry(t.as_str()).or_default().0 += 1;
    }
    for t in b {
        counts.entry(t.as_str()).or_default().1 += 1;
    }
    let mut intersection = 0usize;
    let mut union = 0usize;
    for &(ca, cb) in counts.values() {
        intersection += ca.min(cb);
        union += ca.max(cb);
    }
    let score = (intersection * 10_000)
        .checked_div(union)
        .map_or(10_000u16, |value| value as u16);
    let similarity = if score >= 7_000 {
        Similarity::MinorPatch
    } else {
        Similarity::MajorRewrite
    };
    (similarity, score)
}

#[derive(Debug, Default, Clone, Copy)]
struct AccessGuardAnalysis {
    has_valid_caller: bool,
    has_inverted_caller: bool,
    has_origin: bool,
    protected_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardVerdict {
    ValidCaller,
    InvertedCaller,
    ValidOrigin,
    InvertedOrigin,
}

fn analyze_access_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    blocks: &BTreeSet<usize>,
) -> AccessGuardAnalysis {
    let mut result = AccessGuardAnalysis::default();
    let mut guard_blocks = BTreeSet::new();
    for &pc in blocks {
        if let Some(verdict) = classify_guard_block(insns, cfg, pc) {
            match verdict {
                GuardVerdict::ValidCaller => {
                    result.has_valid_caller = true;
                    guard_blocks.insert(pc);
                }
                GuardVerdict::InvertedCaller => result.has_inverted_caller = true,
                GuardVerdict::ValidOrigin | GuardVerdict::InvertedOrigin => {
                    result.has_origin = true;
                }
            }
        }
    }
    if result.has_valid_caller {
        result.protected_state =
            guard_dominates_state_writes(insns, cfg, entry_pc, blocks, &guard_blocks);
    }
    result
}

fn classify_guard_block(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    pc: usize,
) -> Option<GuardVerdict> {
    let blk = cfg.blocks.get(&pc)?;
    let slice = &insns[blk.insn_start..blk.insn_end];
    if slice.last().is_none_or(|i| i.opcode.byte != 0x57) {
        return None;
    }
    let is_caller = slice.iter().any(|i| i.opcode.byte == 0x33);
    let is_origin = slice.iter().any(|i| i.opcode.byte == 0x32);
    if !is_caller && !is_origin {
        return None;
    }

    // Locate the comparison driving the JUMPI and any following boolean negation.
    let last_jumpi_idx = slice.len() - 1;
    let cmp_idx = (0..last_jumpi_idx).rev().find(|&idx| {
        matches!(
            slice[idx].opcode.byte,
            0x14 | 0x03 | 0x18 // EQ, SUB, XOR
        )
    })?;
    let cmp_byte = slice[cmp_idx].opcode.byte;
    let negated = slice[cmp_idx + 1..last_jumpi_idx]
        .iter()
        .filter(|i| matches!(i.opcode.byte, 0x15 | 0x19)) // ISZERO, NOT
        .count()
        % 2
        == 1;
    // `condition_true_when_equal` describes the boolean fed to JUMPI:
    // - EQ yields 1 on equality
    // - XOR/SUB yields 0 on equality (nonzero when different)
    // - ISZERO/NOT flips the polarity
    let condition_true_when_equal = (cmp_byte == 0x14) != negated;

    let true_reverts = blk
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .any(|e| leads_to_revert(cfg, e.target_pc));
    let false_reverts = blk
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .any(|e| leads_to_revert(cfg, e.target_pc));

    let valid = if condition_true_when_equal {
        // JUMPI condition true means caller == owner: it must continue, false branch reverts.
        !true_reverts && false_reverts
    } else {
        // JUMPI condition true means caller != owner: it must jump to revert.
        true_reverts && !false_reverts
    };
    let inverted = if condition_true_when_equal {
        true_reverts && !false_reverts
    } else {
        false_reverts && !true_reverts
    };
    if !valid && !inverted {
        return None;
    }
    Some(match (is_caller, valid) {
        (true, true) => GuardVerdict::ValidCaller,
        (true, false) => GuardVerdict::InvertedCaller,
        (false, true) => GuardVerdict::ValidOrigin,
        (false, false) => GuardVerdict::InvertedOrigin,
    })
}

fn is_state_modifying_opcode(byte: u8) -> bool {
    matches!(
        byte,
        0x55 // SSTORE
            | 0x5d // TSTORE
            | 0xf0 // CREATE
            | 0xf1 // CALL
            | 0xf2 // CALLCODE
            | 0xf4 // DELEGATECALL
            | 0xf5 // CREATE2
            | 0xfa // STATICCALL
            | 0xff // SELFDESTRUCT
    )
}

fn guard_dominates_state_writes(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    blocks: &BTreeSet<usize>,
    guard_blocks: &BTreeSet<usize>,
) -> bool {
    if !blocks.contains(&entry_pc) {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back(entry_pc);
    while let Some(pc) = queue.pop_front() {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        if slice
            .iter()
            .any(|i| is_state_modifying_opcode(i.opcode.byte))
        {
            return false;
        }
        if guard_blocks.contains(&pc) {
            // The guard terminates the protected path; body blocks only execute after passing it.
            continue;
        }
        for edge in &blk.edges {
            if blocks.contains(&edge.target_pc) && visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    true
}

fn leads_to_revert(cfg: &ControlFlowGraph, pc: usize) -> bool {
    cfg.blocks.get(&pc).is_some_and(|blk| {
        blk.ends_with_revert
            || (blk.edges.len() == 1
                && blk.edges[0].kind == EdgeKind::Jump
                && cfg
                    .blocks
                    .get(&blk.edges[0].target_pc)
                    .is_some_and(|target| target.ends_with_revert))
    })
}

fn detect_sinks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blocks: &BTreeSet<usize>,
) -> BTreeSet<DangerousSink> {
    let mut sinks = BTreeSet::new();
    for &pc in blocks {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        let mut stack: Vec<Option<[u8; 32]>> = Vec::new();
        for insn in &insns[blk.insn_start..blk.insn_end] {
            let byte = insn.opcode.byte;
            match byte {
                0x5f => stack.push(Some([0u8; 32])),
                0x60..=0x7f => stack.push(insn.imm_as_word32()),
                0x80..=0x8f => {
                    let depth = (byte - 0x80) as usize;
                    let val = if stack.len() > depth {
                        stack[stack.len() - 1 - depth]
                    } else {
                        None
                    };
                    stack.push(val);
                }
                0x90..=0x9f => {
                    let depth = (byte - 0x90 + 1) as usize;
                    if stack.len() > depth {
                        let top = stack.len() - 1;
                        stack.swap(top, top - depth);
                    }
                }
                0x50 => {
                    stack.pop();
                }
                0x55 => {
                    let slot = stack.pop().unwrap_or(None);
                    let _value = stack.pop();
                    if let Some(word) = slot
                        && let Some(sink) = eip1967_sink_for_word(&word)
                    {
                        sinks.insert(sink);
                    }
                }
                0xf4 => {
                    sinks.insert(DangerousSink::Delegatecall);
                    consume_generic_stack(&mut stack, insn);
                }
                0xf0 => {
                    sinks.insert(DangerousSink::Create);
                    consume_generic_stack(&mut stack, insn);
                }
                0xf5 => {
                    sinks.insert(DangerousSink::Create2);
                    consume_generic_stack(&mut stack, insn);
                }
                0xff => {
                    sinks.insert(DangerousSink::Selfdestruct);
                    consume_generic_stack(&mut stack, insn);
                }
                _ => consume_generic_stack(&mut stack, insn),
            }
        }
    }
    sinks
}

fn consume_generic_stack(stack: &mut Vec<Option<[u8; 32]>>, insn: &Instruction) {
    for _ in 0..insn.opcode.inputs {
        stack.pop();
    }
    for _ in 0..insn.opcode.outputs {
        stack.push(None);
    }
}

fn eip1967_sink_for_word(word: &[u8; 32]) -> Option<DangerousSink> {
    eip1967_sink_for_hex(&to_hex(word))
}

fn eip1967_sink_for_slot_hex(slot: &str) -> Option<DangerousSink> {
    let raw = slot.strip_prefix("0x").unwrap_or(slot);
    if raw.is_empty() || raw.len() > 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let normalized = format!("{raw:0>64}").to_ascii_lowercase();
    eip1967_sink_for_hex(&normalized)
}

fn eip1967_sink_for_hex(hex_word: &str) -> Option<DangerousSink> {
    match hex_word {
        "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" => {
            Some(DangerousSink::Eip1967ImplementationWrite)
        }
        "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103" => {
            Some(DangerousSink::Eip1967AdminWrite)
        }
        "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50" => {
            Some(DangerousSink::Eip1967BeaconWrite)
        }
        _ => None,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn diff_events(a1: &ContractAnalysis, a2: &ContractAnalysis) -> EventSurfaceDiff {
    let set1: BTreeSet<String> = a1
        .dispatch
        .events
        .iter()
        .map(|e| e.topic0.clone())
        .collect();
    let set2: BTreeSet<String> = a2
        .dispatch
        .events
        .iter()
        .map(|e| e.topic0.clone())
        .collect();
    EventSurfaceDiff {
        added_topic0: set2.difference(&set1).cloned().collect(),
        removed_topic0: set1.difference(&set2).cloned().collect(),
        retained_topic0: set1.intersection(&set2).cloned().collect(),
    }
}

type StorageKey = (String, bool);

fn storage_map(analysis: &ContractAnalysis) -> BTreeMap<StorageKey, StorageAccessKind> {
    analysis
        .symbolic
        .storage_slots
        .iter()
        .map(|s| ((s.slot.clone(), s.is_mapping), s.access.clone()))
        .collect()
}

fn diff_storage(a1: &ContractAnalysis, a2: &ContractAnalysis) -> StorageSlotDiff {
    let map1 = storage_map(a1);
    let map2 = storage_map(a2);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed_access = Vec::new();

    for (key, access) in &map2 {
        match map1.get(key) {
            None => added.push(StorageSlotView {
                slot: key.0.clone(),
                is_mapping: key.1,
                access: access.clone(),
            }),
            Some(old) if old != access => changed_access.push(StorageAccessChange {
                slot: key.0.clone(),
                is_mapping: key.1,
                access_v1: old.clone(),
                access_v2: access.clone(),
            }),
            Some(_) => {}
        }
    }
    for (key, access) in &map1 {
        if !map2.contains_key(key) {
            removed.push(StorageSlotView {
                slot: key.0.clone(),
                is_mapping: key.1,
                access: access.clone(),
            });
        }
    }

    StorageSlotDiff {
        added,
        removed,
        changed_access,
    }
}

fn diff_metadata(
    a1: &ContractAnalysis,
    a2: &ContractAnalysis,
    executable_equal: bool,
) -> MetadataDiff {
    let m1 = a1.metadata.as_ref();
    let m2 = a2.metadata.as_ref();
    let compiler_v1 = m1.and_then(|m| m.compiler.clone());
    let compiler_v2 = m2.and_then(|m| m.compiler.clone());
    let compiler_version_v1 = m1.and_then(|m| m.compiler_version.clone());
    let compiler_version_v2 = m2.and_then(|m| m.compiler_version.clone());
    let metadata_hash_changed = match (m1, m2) {
        (None, None) => false,
        (Some(x), Some(y)) => {
            x.ipfs_hex != y.ipfs_hex
                || x.swarm_hex != y.swarm_hex
                || x.keys != y.keys
                || x.tail_len != y.tail_len
                || x.compiler != y.compiler
                || x.compiler_version != y.compiler_version
                || x.experimental != y.experimental
        }
        _ => true,
    };
    MetadataDiff {
        executable_equal,
        metadata_hash_changed,
        compiler_changed: compiler_v1 != compiler_v2,
        compiler_version_changed: compiler_version_v1 != compiler_version_v2,
        compiler_v1,
        compiler_v2,
        compiler_version_v1,
        compiler_version_v2,
    }
}

// ---------------------------------------------------------------------------
// Minimal synthetic EVM bytecode assembler used by the offline test suite.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Program {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Program {
    fn new() -> Self {
        Self::default()
    }

    fn emit(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn emit_bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn push1(&mut self, value: u8) {
        self.emit(0x60);
        self.emit(value);
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.emit(0x63);
        self.emit_bytes(&value);
    }

    fn push2_label(&mut self, label: &str) {
        self.emit(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jump(&mut self, label: &str) {
        self.push2_label(label);
        self.emit(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push2_label(label);
        self.emit(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            assert!(
                target <= u16::MAX as usize,
                "program too large for PUSH2 label"
            );
            self.code[pos..pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        self.code
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardStyle {
    None,
    CallerEqIsZero,
    InvertedCaller,
    TxOrigin,
    CallerAfterStore,
}

struct FunctionSpec {
    selector: [u8; 4],
    body: Vec<u8>,
    guard: GuardStyle,
    payable: bool,
}

impl FunctionSpec {
    fn new(selector: [u8; 4], body: Vec<u8>) -> Self {
        Self {
            selector,
            body,
            guard: GuardStyle::None,
            payable: false,
        }
    }

    fn with_access_guard(mut self) -> Self {
        self.guard = GuardStyle::CallerEqIsZero;
        self
    }

    fn with_guard(mut self, guard: GuardStyle) -> Self {
        self.guard = guard;
        self
    }

    fn payable(mut self) -> Self {
        self.payable = true;
        self
    }
}

fn build_contract(functions: Vec<FunctionSpec>) -> Vec<u8> {
    let mut p = Program::new();

    // Preamble: revert if calldatasize < 4, then extract the 4-byte selector.
    p.emit(0x36); // CALLDATASIZE
    p.push1(4);
    p.emit(0x10); // LT
    p.jumpi("revert");
    p.emit(0x5f); // PUSH0
    p.emit(0x35); // CALLDATALOAD
    p.push1(0xe0);
    p.emit(0x1c); // SHR

    for (idx, f) in functions.iter().enumerate() {
        p.emit(0x80); // DUP1
        p.push4(f.selector);
        p.emit(0x14); // EQ
        p.push2_label(&format!("fn_{idx}"));
        p.emit(0x57); // JUMPI
    }
    p.emit(0x50); // POP
    p.jump("revert");

    for (idx, f) in functions.iter().enumerate() {
        p.label(&format!("fn_{idx}"));
        p.emit(0x5b); // JUMPDEST
        if !f.payable {
            p.emit(0x34); // CALLVALUE
            p.emit(0x15); // ISZERO
            p.jumpi(&format!("fn_{idx}_cont"));
            p.jump("revert");
        }
        p.label(&format!("fn_{idx}_cont"));
        p.emit(0x5b); // JUMPDEST
        match f.guard {
            GuardStyle::None => {}
            GuardStyle::CallerEqIsZero => {
                emit_guard(&mut p, 0x33, true);
            }
            GuardStyle::InvertedCaller => {
                emit_guard(&mut p, 0x33, false);
            }
            GuardStyle::TxOrigin => {
                emit_guard(&mut p, 0x32, true);
            }
            GuardStyle::CallerAfterStore => {
                p.push1(1);
                p.push1(0);
                p.emit(0x55); // SSTORE before the guard
                emit_guard(&mut p, 0x33, true);
            }
        }
        p.emit_bytes(&f.body);
    }

    p.label("revert");
    p.emit(0x5b); // JUMPDEST
    p.emit(0x5f);
    p.emit(0x5f);
    p.emit(0xfd); // REVERT
    p.finish()
}

fn emit_guard(p: &mut Program, principal_opcode: u8, negated: bool) {
    p.emit(principal_opcode); // CALLER (0x33) or ORIGIN (0x32)
    p.push1(0x42);
    p.emit(0x14); // EQ
    if negated {
        p.emit(0x15); // ISZERO -> revert when principal != owner
    }
    p.jumpi("revert");
}

fn append_solc_metadata(mut exec: Vec<u8>, ipfs_fill: u8, version: [u8; 3]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[ipfs_fill; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, version[0], version[1], version[2]]);
    let len = cbor.len() as u16;
    exec.extend_from_slice(&cbor);
    exec.extend_from_slice(&len.to_be_bytes());
    exec
}

fn append_vyper_metadata(
    mut exec: Vec<u8>,
    version: [u8; 3],
    immutables: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa1); // map(1)
    cbor.push(0x65); // text(5)
    cbor.extend_from_slice(b"vyper");
    cbor.push(0x83); // array(3)
    cbor.push(version[0]);
    cbor.push(version[1]);
    cbor.push(version[2]);
    let len = cbor.len() as u16;
    exec.extend_from_slice(&cbor);
    exec.extend_from_slice(&len.to_be_bytes());
    if let Some(tail) = immutables {
        exec.extend_from_slice(&tail);
    }
    exec
}

fn pad_unreachable_data_to(mut code: Vec<u8>, target_len: usize) -> Vec<u8> {
    assert!(code.len() + 2 <= target_len);
    let pattern = [
        0xf4, 0xff, 0x7f, 0xf4, 0xff, 0xf0, 0xf5, 0x55, 0x33, 0x32, 0x00, 0xfd, 0xfe, 0x5b, 0x56,
        0x57, 0x14, 0x15, 0x10, 0x11, 0x18, 0x03, 0x20, 0x35, 0x36, 0x34, 0x54, 0x52, 0x51, 0x80,
        0x90, 0xff,
    ];
    let mut remaining = target_len - code.len();
    while remaining >= 35 {
        code.push(0x7f); // unreachable PUSH32 containing 0xf4/0xff bytes
        code.extend_from_slice(&pattern);
        remaining -= 33;
    }
    while remaining > 0 {
        code.push(0x00); // STOP padding; trailing bytes form an invalid CBOR length
        remaining -= 1;
    }
    assert_eq!(code.len(), target_len);
    assert_eq!(&code[code.len() - 2..], &[0x00, 0x00]);
    code
}

fn body_view_sload(slot: u8) -> Vec<u8> {
    vec![
        0x60, slot, // PUSH1 slot
        0x54, // SLOAD
        0x5f, // PUSH0
        0x52, // MSTORE
        0x60, 0x20, // PUSH1 0x20
        0x5f, // PUSH0
        0xf3, // RETURN
    ]
}

fn body_sstore(slot: u8, value: u8) -> Vec<u8> {
    vec![
        0x60, value, // PUSH1 value
        0x60, slot, // PUSH1 slot
        0x55, // SSTORE
        0x00, // STOP
    ]
}

fn body_log(topic: [u8; 32]) -> Vec<u8> {
    let mut out = vec![0x7f];
    out.extend_from_slice(&topic);
    out.extend_from_slice(&[
        0x5f, // PUSH0 (size)
        0x5f, // PUSH0 (offset)
        0xa1, // LOG1
        0x00, // STOP
    ]);
    out
}

const SEL_TOTAL_SUPPLY: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_OWNER: [u8; 4] = [0x8d, 0xa5, 0xcb, 0x5b];
const SEL_MYSTERY_A: [u8; 4] = [0x11, 0x11, 0x11, 0x11];
const SEL_MYSTERY_B: [u8; 4] = [0x22, 0x22, 0x22, 0x22];

fn sel_hex(sel: [u8; 4]) -> String {
    format!("0x{}", to_hex(&sel))
}

// ---------------------------------------------------------------------------
// Offline test suite (>= 14 tests)
// ---------------------------------------------------------------------------

#[test]
fn identical_except_cbor_metadata_hash_is_safe_refactor() {
    let exec = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v1 = append_solc_metadata(exec.clone(), 0x11, [0, 8, 20]);
    let v2 = append_solc_metadata(exec, 0x22, [0, 8, 20]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert_eq!(report.selectors.added, Vec::<String>::new());
    assert_eq!(report.selectors.removed, Vec::<String>::new());
    assert_eq!(report.selectors.retained, vec![sel_hex(SEL_TOTAL_SUPPLY)]);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].similarity, Similarity::Unchanged);
    assert_eq!(report.functions[0].similarity_score_bps, 10_000);
    assert!(report.metadata.executable_equal);
    assert!(report.metadata.metadata_hash_changed);
    assert!(!report.metadata.compiler_version_changed);
}

#[test]
fn clean_append_only_view_getter_is_feature_addition() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_view_sload(1)),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::FeatureAddition);
    assert!(report.regressions.is_empty());
    assert_eq!(report.selectors.added, vec![sel_hex(SEL_BALANCE_OF)]);
    assert_eq!(report.selectors.removed, Vec::<String>::new());
    assert_eq!(report.selectors.retained, vec![sel_hex(SEL_TOTAL_SUPPLY)]);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].similarity, Similarity::Unchanged);
}

#[test]
fn access_control_regression_is_critical() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert!(report.functions[0].guarded_v1);
    assert!(!report.functions[0].guarded_v2);
    assert!(report.functions[0].access_control_regression);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::AccessControlRegression
            && r.selector.as_deref() == Some(sel_hex(SEL_TRANSFER).as_str())
            && r.severity == Severity::Critical
    }));
}

#[test]
fn new_selfdestruct_is_critical() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TRANSFER,
        vec![
            0x60, 0x01, 0x60, 0x00, 0x55, // PUSH1 1 PUSH1 0 SSTORE
            0x60, 0x01, 0xff, // PUSH1 1 SELFDESTRUCT
        ],
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert!(
        report.functions[0]
            .new_sinks
            .contains(&DangerousSink::Selfdestruct)
    );
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::NewSelfdestruct && r.severity == Severity::Critical
    }));
}

#[test]
fn new_delegatecall_is_critical() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_OWNER, body_sstore(0, 1))]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_OWNER,
        vec![
            0x60, 0x01, 0x60, 0x00, 0x55, // PUSH1 1 PUSH1 0 SSTORE
            0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, // six PUSH0 arguments
            0xf4, // DELEGATECALL
            0x00, // STOP
        ],
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert!(
        report.functions[0]
            .new_sinks
            .contains(&DangerousSink::Delegatecall)
    );
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::NewDelegatecall)
    );
}

#[test]
fn mutability_escalation_view_to_nonpayable_is_elevated() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v2_body = vec![
        0x60, 0x00, 0x54, // PUSH1 0 SLOAD
        0x5f, 0x52, // PUSH0 MSTORE
        0x60, 0x01, 0x60, 0x00, 0x55, // PUSH1 1 PUSH1 0 SSTORE
        0x60, 0x20, 0x5f, 0xf3, // PUSH1 0x20 PUSH0 RETURN
    ];
    let v2 = build_contract(vec![FunctionSpec::new(SEL_TOTAL_SUPPLY, v2_body)]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    let f = &report.functions[0];
    assert_eq!(f.mutability_v1, Mutability::View);
    assert_eq!(f.mutability_v2, Mutability::Nonpayable);
    assert!(f.mutability_escalated);
    assert!(matches!(
        f.similarity,
        Similarity::MinorPatch | Similarity::MajorRewrite
    ));
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::MutabilityEscalation && r.severity == Severity::Elevated
    }));
}

#[test]
fn removed_selector_is_elevated() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_OWNER, body_view_sload(1)),
    ]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert_eq!(report.selectors.removed, vec![sel_hex(SEL_OWNER)]);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].similarity, Similarity::Unchanged);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::RemovedSelector
            && r.selector.as_deref() == Some(sel_hex(SEL_OWNER).as_str())
    }));
}

#[test]
fn new_create_sink_is_elevated() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TRANSFER,
        vec![
            0x60, 0x01, 0x60, 0x00, 0x55, // SSTORE
            0x5f, 0x5f, 0x5f, 0xf0, // CREATE
            0x50, 0x00, // POP STOP
        ],
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert!(
        report.functions[0]
            .new_sinks
            .contains(&DangerousSink::Create)
    );
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::NewCreate)
    );
}

#[test]
fn new_create2_and_eip1967_slot_write_are_detected() {
    let impl_slot = [
        0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9,
        0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
        0x2b, 0xbc,
    ];
    assert_eq!(
        impl_slot.len(),
        32,
        "EIP-1967 implementation slot must be 32 bytes"
    );
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let mut v2_body = Vec::new();
    v2_body.extend_from_slice(&[
        0x60, 0x01, 0x60, 0x00, 0x55, // normal SSTORE
    ]);
    v2_body.push(0x60);
    v2_body.push(0x01);
    v2_body.push(0x7f);
    v2_body.extend_from_slice(&impl_slot);
    v2_body.push(0x55); // SSTORE to EIP-1967 implementation slot
    v2_body.extend_from_slice(&[
        0x5f, 0x5f, 0x5f, 0x5f, 0xf5, // CREATE2
        0x50, 0x00, // POP STOP
    ]);
    let v2 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, v2_body)]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    let sinks = &report.functions[0].new_sinks;
    assert!(sinks.contains(&DangerousSink::Create2));
    assert!(sinks.contains(&DangerousSink::Eip1967ImplementationWrite));
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::NewCreate2)
    );
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::NewEip1967SlotWrite)
    );
}

#[test]
fn event_topic_addition_and_removal_are_diffed() {
    let topic_a = [0xaa; 32];
    let topic_b = [0xbb; 32];
    let topic_c = [0xcc; 32];
    let mut body_v1 = body_log(topic_a);
    // Append a second LOG1 with topic_b before final STOP.
    body_v1.pop();
    body_v1.extend_from_slice(&body_log(topic_b));

    let mut body_v2 = body_log(topic_a);
    body_v2.pop();
    body_v2.extend_from_slice(&body_log(topic_c));

    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_v1)]);
    let v2 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_v2)]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    let hex_a = format!("0x{}", to_hex(&topic_a));
    let hex_b = format!("0x{}", to_hex(&topic_b));
    let hex_c = format!("0x{}", to_hex(&topic_c));
    assert_eq!(report.events.retained_topic0, vec![hex_a]);
    assert_eq!(report.events.added_topic0, vec![hex_c]);
    assert_eq!(report.events.removed_topic0, vec![hex_b]);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
}

#[test]
fn storage_slot_addition_and_removal_are_diffed() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        vec![
            0x60, 0x01, 0x60, 0x02, 0x55, // SSTORE slot 0x02
            0x60, 0x04, 0x54, // SLOAD slot 0x04
            0x00, // STOP
        ],
    )]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        vec![
            0x60, 0x01, 0x60, 0x03, 0x55, // SSTORE slot 0x03
            0x60, 0x04, 0x54, // SLOAD slot 0x04
            0x00, // STOP
        ],
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert_eq!(report.storage.added.len(), 1);
    assert_eq!(report.storage.added[0].slot, "0x3");
    assert_eq!(report.storage.removed.len(), 1);
    assert_eq!(report.storage.removed[0].slot, "0x2");
    assert_eq!(report.storage.added[0].access, StorageAccessKind::Write);
    assert!(report.storage.changed_access.is_empty());
}

#[test]
fn storage_access_change_is_diffed() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        vec![0x60, 0x04, 0x54, 0x50, 0x00], // SLOAD slot 0x04, POP, STOP
    )]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        vec![
            0x60, 0x01, 0x60, 0x04, 0x55, // SSTORE slot 0x04
            0x60, 0x04, 0x54, 0x50, 0x00, // SLOAD slot 0x04, POP, STOP
        ],
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert_eq!(report.storage.changed_access.len(), 1);
    let change = &report.storage.changed_access[0];
    assert_eq!(change.slot, "0x4");
    assert_eq!(change.access_v1, StorageAccessKind::Read);
    assert_eq!(change.access_v2, StorageAccessKind::ReadWrite);
}

#[test]
fn empty_contracts_are_safe_refactor() {
    let report = diff_runtime_bytecodes(&[], &[]);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert!(report.selectors.added.is_empty());
    assert!(report.selectors.removed.is_empty());
    assert!(report.selectors.retained.is_empty());
    assert!(report.functions.is_empty());
    assert!(report.metadata.executable_equal);
}

#[test]
fn empty_v1_to_contract_is_feature_addition() {
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let report = diff_runtime_bytecodes(&[], &v2);
    assert_eq!(report.risk_tier, RiskTier::FeatureAddition);
    assert_eq!(report.selectors.added, vec![sel_hex(SEL_TOTAL_SUPPLY)]);
    assert!(report.selectors.removed.is_empty());
    assert!(report.regressions.is_empty());
}

#[test]
fn unrelated_contracts_flag_removed_and_added_selectors() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_MYSTERY_A, body_view_sload(0))]);
    let v2 = build_contract(vec![FunctionSpec::new(SEL_MYSTERY_B, body_sstore(0, 2))]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert_eq!(report.selectors.added, vec![sel_hex(SEL_MYSTERY_B)]);
    assert_eq!(report.selectors.removed, vec![sel_hex(SEL_MYSTERY_A)]);
    assert!(report.selectors.retained.is_empty());
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::RemovedSelector)
    );
    assert!(
        !report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::AccessControlRegression)
    );
}

#[test]
fn normalized_opcode_similarity_distinguishes_minor_patch_and_rewrite() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let minor = build_contract(vec![FunctionSpec::new(
        SEL_TRANSFER,
        vec![
            0x60, 0x01, 0x60, 0x00, 0x55, // SSTORE
            0x60, 0x07, 0x50, // extra PUSH1 POP
            0x00, // STOP
        ],
    )]);
    let rewrite = build_contract(vec![FunctionSpec::new(
        SEL_TRANSFER,
        vec![
            0x60, 0x02, 0x60, 0x03, 0x01, // PUSH1 2 PUSH1 3 ADD
            0x60, 0x04, 0x02, // PUSH1 4 MUL
            0x60, 0x05, 0x18, // PUSH1 5 XOR
            0x60, 0x06, 0x1b, // PUSH1 6 SHL
            0x50, 0x00, // POP STOP
        ],
    )]);

    let minor_report = diff_runtime_bytecodes(&v1, &minor);
    assert_eq!(minor_report.functions[0].similarity, Similarity::MinorPatch);
    assert!(minor_report.functions[0].similarity_score_bps >= 7_000);

    let rewrite_report = diff_runtime_bytecodes(&v1, &rewrite);
    assert_eq!(
        rewrite_report.functions[0].similarity,
        Similarity::MajorRewrite
    );
    assert!(rewrite_report.functions[0].similarity_score_bps < 7_000);
}

#[test]
fn compiler_version_shift_is_reported_but_not_a_regression() {
    let exec = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v1 = append_solc_metadata(exec.clone(), 0x11, [0, 8, 20]);
    let v2 = append_solc_metadata(exec, 0x11, [0, 8, 26]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert_eq!(report.metadata.compiler_v1.as_deref(), Some("solc"));
    assert_eq!(report.metadata.compiler_v2.as_deref(), Some("solc"));
    assert_eq!(
        report.metadata.compiler_version_v1.as_deref(),
        Some("0.8.20")
    );
    assert_eq!(
        report.metadata.compiler_version_v2.as_deref(),
        Some("0.8.26")
    );
    assert!(report.metadata.compiler_version_changed);
    assert!(report.metadata.metadata_hash_changed);
}

fn adversarial_bytecode(seed: u64, len: usize) -> Vec<u8> {
    let interesting: [u8; 31] = [
        0x00, 0x01, 0x10, 0x14, 0x15, 0x20, 0x33, 0x34, 0x35, 0x50, 0x52, 0x54, 0x55, 0x56, 0x57,
        0x5b, 0x5f, 0x60, 0x61, 0x63, 0x7f, 0x80, 0x90, 0xa1, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xfd,
        0xff,
    ];
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let idx = ((state >> 33) as usize) % interesting.len();
        out.push(interesting[idx]);
        if out.len() < len && (state & 7) == 0 {
            out.push((state >> 24) as u8);
        }
    }
    out.truncate(len);
    out
}

#[test]
fn adversarial_24kib_bytecodes_are_bounded_and_panic_free() {
    let a = adversarial_bytecode(0x1234_5678_9abc_def0, 24 * 1024);
    let b = adversarial_bytecode(0x0fed_cba9_8765_4321, 24 * 1024);
    assert_eq!(a.len(), 24 * 1024);
    assert_eq!(b.len(), 24 * 1024);

    let start = Instant::now();
    let report = diff_runtime_bytecodes(&a, &b);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "24 KiB bytecode diff took too long: {elapsed:?}"
    );
    assert_eq!(report.schema_version, 1);
    assert!(report.v1_codehash.starts_with("0x"));
    assert!(report.v2_codehash.starts_with("0x"));

    let repeat = diff_runtime_bytecodes(&a, &b);
    assert_eq!(report, repeat);
}

#[test]
fn report_json_and_markdown_are_deterministic_and_sorted() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_sstore(1, 2)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_sstore(1, 2)),
        FunctionSpec::new([0xff, 0xff, 0xff, 0xff], body_view_sload(3)),
        FunctionSpec::new([0x01, 0x02, 0x03, 0x04], body_view_sload(4)),
    ]);

    let r1 = diff_runtime_bytecodes(&v1, &v2);
    let r2 = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(r1, r2);
    assert_eq!(r1.to_json(), r2.to_json());
    assert_eq!(r1.to_markdown(), r2.to_markdown());

    assert_eq!(
        r1.selectors.added,
        vec!["0x01020304".to_string(), "0xffffffff".to_string()]
    );
    assert_eq!(r1.risk_tier, RiskTier::CriticalRegression);
    assert!(
        r1.regressions.windows(2).all(|w| w[0] <= w[1]),
        "regressions must be deterministically sorted"
    );

    let json = r1.to_json();
    assert!(json.contains("\"risk_tier\": \"CriticalRegression\""));
    assert!(json.contains("AccessControlRegression"));
    let md = r1.to_markdown();
    assert!(md.starts_with("# Upgrade Diff Report"));
    assert!(md.contains("Risk tier: **CriticalRegression**"));
    assert!(md.contains("## Selector Surface"));
    assert!(md.contains("## Retained Functions"));
    assert!(md.contains("## Regressions"));
    assert!(md.contains("## Event Topics"));
    assert!(md.contains("## Storage Slots"));
    assert!(md.contains("## Metadata"));
}

// ---------------------------------------------------------------------------
// Red-team hardening regressions (added during PR #142 audit)
// ---------------------------------------------------------------------------

fn body_delegatecall() -> Vec<u8> {
    vec![
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, // six PUSH0 call arguments
        0xf4, // DELEGATECALL
        0x00, // STOP
    ]
}

fn body_selfdestruct() -> Vec<u8> {
    vec![0x60, 0x01, 0xff] // PUSH1 1 SELFDESTRUCT
}

fn eip1967_impl_slot_bytes() -> [u8; 32] {
    [
        0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9,
        0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
        0x2b, 0xbc,
    ]
}

fn eip1967_impl_slot_hex() -> String {
    format!("0x{}", to_hex(&eip1967_impl_slot_bytes()))
}

#[test]
fn backdoor_sinks_in_brand_new_selectors_are_critical() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_delegatecall()),
        FunctionSpec::new(SEL_TRANSFER, body_selfdestruct()),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert_eq!(report.selectors.retained, vec![sel_hex(SEL_TOTAL_SUPPLY)]);
    assert_eq!(
        report.selectors.added,
        vec![sel_hex(SEL_BALANCE_OF), sel_hex(SEL_TRANSFER)]
    );
    // Retained getter itself stays clean; the backdoors live in the brand-new selectors.
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].new_sinks.is_empty());

    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::NewDelegatecall
            && r.severity == Severity::Critical
            && r.selector.as_deref() == Some(sel_hex(SEL_BALANCE_OF).as_str())
    }));
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::NewSelfdestruct
            && r.severity == Severity::Critical
            && r.selector.as_deref() == Some(sel_hex(SEL_TRANSFER).as_str())
    }));
}

#[test]
fn caller_guard_downgraded_to_tx_origin_is_critical() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_guard(GuardStyle::TxOrigin),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    let f = &report.functions[0];
    assert!(f.guarded_v1);
    assert!(!f.guarded_v2);
    assert!(f.access_control_regression);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::AccessControlRegression
            && r.severity == Severity::Critical
            && r.detail.to_ascii_lowercase().contains("origin")
    }));
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::TxOriginDowngrade
            && r.severity == Severity::Critical
            && r.selector.as_deref() == Some(sel_hex(SEL_TRANSFER).as_str())
    }));
}

#[test]
fn inverted_caller_guard_is_critical() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_guard(GuardStyle::InvertedCaller),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    let f = &report.functions[0];
    assert!(f.guarded_v1);
    assert!(!f.guarded_v2);
    assert!(f.access_control_regression);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::AccessControlRegression
            && r.severity == Severity::Critical
            && r.detail.to_ascii_lowercase().contains("inverted")
    }));
    assert!(
        !report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::TxOriginDowngrade)
    );
}

#[test]
fn adding_only_owner_guard_is_not_a_regression() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::FeatureAddition);
    assert!(report.regressions.is_empty());
    let f = &report.functions[0];
    assert!(!f.guarded_v1);
    assert!(f.guarded_v2);
    assert!(!f.access_control_regression);
    assert!(
        !report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::AccessControlRegression)
    );
}

#[test]
fn guard_moved_after_state_write_is_critical() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, vec![0x00]).with_guard(GuardStyle::CallerAfterStore),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    let f = &report.functions[0];
    assert!(f.guarded_v1);
    assert!(f.guarded_v2);
    assert!(f.access_control_regression);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::AccessControlRegression
            && r.severity == Severity::Critical
            && r.detail
                .to_ascii_lowercase()
                .contains("after a state-modifying")
    }));
}

#[test]
fn nonpayable_to_payable_escalation_is_payability_regression() {
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).payable(),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    let f = &report.functions[0];
    assert_eq!(f.mutability_v1, Mutability::Nonpayable);
    assert_eq!(f.mutability_v2, Mutability::Payable);
    assert!(f.mutability_escalated);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::PayabilityEscalation
            && r.severity == Severity::Elevated
            && r.selector.as_deref() == Some(sel_hex(SEL_TRANSFER).as_str())
    }));
    assert!(
        !report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::MutabilityEscalation)
    );
}

#[test]
fn pure_to_view_is_informational_not_regression() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x00], // pure arithmetic
    )]);
    let v2 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::FeatureAddition);
    assert!(report.regressions.is_empty());
    let f = &report.functions[0];
    assert_eq!(f.mutability_v1, Mutability::Pure);
    assert_eq!(f.mutability_v2, Mutability::View);
    assert!(!f.mutability_escalated);
    assert!(
        !report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::MutabilityEscalation)
    );
}

#[test]
fn data_section_f4_ff_after_stop_never_trigger_false_sinks() {
    let exec = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let mut v1 = exec.clone();
    v1.extend_from_slice(&[0x00, 0xf4, 0xff, 0xf4, 0xff, 0x00, 0x00]);
    let mut v2 = exec;
    v2.extend_from_slice(&[0x00, 0xff, 0xf4, 0xff, 0xf4, 0x00, 0x00]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].similarity, Similarity::Unchanged);
    assert!(!report.regressions.iter().any(|r| matches!(
        r.kind,
        RegressionKind::NewDelegatecall | RegressionKind::NewSelfdestruct
    )));
}

#[test]
fn metadata_f4_ff_bytes_and_patched_immutables_do_not_trigger_sinks() {
    let exec = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v1 = append_solc_metadata(exec.clone(), 0xf4, [0, 8, 20]);
    let v2 = append_solc_metadata(exec, 0xff, [0, 8, 20]);
    let meta_report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(meta_report.risk_tier, RiskTier::SafeRefactor);
    assert!(meta_report.regressions.is_empty());
    assert!(meta_report.metadata.executable_equal);
    assert!(meta_report.metadata.metadata_hash_changed);

    // Constructor-patched immutable PUSH32 payloads containing 0xf4/0xff are immediates.
    let mut imm1 = vec![0x7f];
    imm1.extend_from_slice(&[0xf4; 32]);
    imm1.extend_from_slice(&[0x50, 0x00]); // POP STOP
    let mut imm2 = vec![0x7f];
    imm2.extend_from_slice(&[0xff; 32]);
    imm2.extend_from_slice(&[0x50, 0x00]);
    let imm_v1 = build_contract(vec![FunctionSpec::new(SEL_TOTAL_SUPPLY, imm1)]);
    let imm_v2 = build_contract(vec![FunctionSpec::new(SEL_TOTAL_SUPPLY, imm2)]);
    let imm_report = diff_runtime_bytecodes(&imm_v1, &imm_v2);
    assert_eq!(imm_report.risk_tier, RiskTier::SafeRefactor);
    assert!(imm_report.regressions.is_empty());
    assert_eq!(imm_report.functions[0].similarity, Similarity::Unchanged);
}

#[test]
fn vyper_metadata_and_immutable_tail_variants_are_safe() {
    let exec = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let v1 = append_vyper_metadata(exec.clone(), [0, 3, 10], Some([0x11; 32]));
    let v2 = append_vyper_metadata(exec, [0, 3, 10], Some([0xf4; 32]));

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert_eq!(report.metadata.compiler_v1.as_deref(), Some("vyper"));
    assert_eq!(report.metadata.compiler_v2.as_deref(), Some("vyper"));
    assert_eq!(
        report.metadata.compiler_version_v1.as_deref(),
        Some("0.3.10")
    );
    assert!(report.metadata.executable_equal);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].similarity, Similarity::Unchanged);
}

#[test]
fn reordered_selector_table_and_jump_offsets_are_safe_refactor() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_view_sload(1)),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_BALANCE_OF, body_view_sload(1)),
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::SafeRefactor);
    assert!(report.regressions.is_empty());
    assert_eq!(report.selectors.retained.len(), 2);
    assert!(report.selectors.added.is_empty());
    assert!(report.selectors.removed.is_empty());
    assert!(
        report
            .functions
            .iter()
            .all(|f| f.similarity == Similarity::Unchanged)
    );
}

#[test]
fn eip1967_storage_slot_collision_is_critical() {
    let impl_slot = eip1967_impl_slot_bytes();
    let v1 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1))]);
    let mut v2_body = vec![0x60, 0x01, 0x7f];
    v2_body.extend_from_slice(&impl_slot);
    v2_body.extend_from_slice(&[0x55, 0x00]); // SSTORE to EIP-1967 implementation slot, STOP
    let v2 = build_contract(vec![FunctionSpec::new(SEL_TRANSFER, v2_body)]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert!(
        report
            .storage
            .added
            .iter()
            .any(|slot| slot.slot == eip1967_impl_slot_hex())
    );
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::NewEip1967SlotWrite && r.severity == Severity::Critical
    }));
}

#[test]
fn critical_regression_is_not_downgraded_by_benign_additions() {
    let v1 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)).with_access_guard(),
    ]);
    let v2 = build_contract(vec![
        FunctionSpec::new(SEL_TRANSFER, body_sstore(0, 1)),
        FunctionSpec::new(SEL_TOTAL_SUPPLY, body_view_sload(0)),
        FunctionSpec::new(SEL_BALANCE_OF, body_view_sload(1)),
    ]);

    let report = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report.risk_tier, RiskTier::CriticalRegression);
    assert_eq!(report.selectors.added.len(), 2);
    assert!(report.regressions.iter().any(|r| {
        r.kind == RegressionKind::AccessControlRegression && r.severity == Severity::Critical
    }));
}

#[test]
fn empty_v2_from_contract_is_elevated_and_panic_free() {
    let v1 = build_contract(vec![FunctionSpec::new(
        SEL_TOTAL_SUPPLY,
        body_view_sload(0),
    )]);
    let report = diff_runtime_bytecodes(&v1, &[]);
    assert_eq!(report.risk_tier, RiskTier::ElevatedRisk);
    assert_eq!(report.selectors.removed, vec![sel_hex(SEL_TOTAL_SUPPLY)]);
    assert!(report.selectors.added.is_empty());
    assert!(report.functions.is_empty());
    assert!(
        report
            .regressions
            .iter()
            .any(|r| r.kind == RegressionKind::RemovedSelector)
    );
}

#[test]
fn adversarial_300_selector_24kib_bytecodes_are_bounded_and_deterministic() {
    let make_contract = |patch_first: bool| {
        let functions = (0u32..300)
            .map(|idx| {
                let selector = idx.to_be_bytes();
                let mut body = body_view_sload((idx % 256) as u8);
                if patch_first && idx == 0 {
                    body.extend_from_slice(&[0x60, 0x07, 0x50]); // PUSH1 7 POP
                }
                FunctionSpec::new(selector, body)
            })
            .collect();
        pad_unreachable_data_to(build_contract(functions), 24 * 1024)
    };
    let v1 = make_contract(false);
    let v2 = make_contract(true);
    assert_eq!(v1.len(), 24 * 1024);
    assert_eq!(v2.len(), 24 * 1024);

    let start = Instant::now();
    let report = diff_runtime_bytecodes(&v1, &v2);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "300-selector 24 KiB diff took too long: {elapsed:?}"
    );
    assert_eq!(report.selectors.retained.len(), 300);
    assert!(report.selectors.added.is_empty());
    assert!(report.selectors.removed.is_empty());
    assert_eq!(report.functions.len(), 300);
    assert!(report.regressions.is_empty());

    let repeat = diff_runtime_bytecodes(&v1, &v2);
    assert_eq!(report, repeat);
    assert_eq!(report.to_json(), repeat.to_json());
    assert_eq!(report.to_markdown(), repeat.to_markdown());
}
