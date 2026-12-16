//! Stage-3 research prototype: bytecode-level security analysis for
//! Gnosis Safe multisigs, governance/timelock contracts, and cross-chain bridge receivers.
//!
//! This file is intentionally standalone (integration-test only) so it does not modify the
//! core `evm-re` library while the Stage-1/2 pass pipeline is still evolving.

use evm_re::cfa::CfaResult;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Exact canonical 4-byte selectors (all verified against keccak256 in tests).
// ---------------------------------------------------------------------------

// Gnosis Safe / multisig
const SAFE_EXEC_TRANSACTION: u32 = 0x6a76_1202;
const SAFE_GET_THRESHOLD: u32 = 0xe752_35b8;
const SAFE_IS_OWNER: u32 = 0x2f54_bf6e;
const SAFE_NONCE: u32 = 0xaffe_d0e0;
const SAFE_ENABLE_MODULE: u32 = 0x610b_5925;
const SAFE_EXEC_TRANSACTION_FROM_MODULE: u32 = 0x4687_21a7;

// OpenZeppelin / Compound Governor
const GOV_PROPOSE_DESC: u32 = 0x7d5e_81e2;
const GOV_PROPOSE_SIGNATURES: u32 = 0xda95_691a;
const GOV_CAST_VOTE: u32 = 0x5678_1388;
const GOV_QUEUE: u32 = 0x160c_bed7;
const GOV_EXECUTE: u32 = 0x2656_227d;

// OpenZeppelin TimelockController
const TIMELOCK_SCHEDULE: u32 = 0x01d5_062a;
const TIMELOCK_EXECUTE: u32 = 0x1340_08d3;
const TIMELOCK_GET_MIN_DELAY: u32 = 0xf27a_0c92;
const TIMELOCK_UPDATE_DELAY: u32 = 0x64d6_2353;

// Cross-chain bridge receivers
const LZ_V1_LZ_RECEIVE: u32 = 0x001d_3567;
const LZ_V2_LZ_RECEIVE: u32 = 0x1313_7d65;
const CCIP_RECEIVE: u32 = 0x8557_2ffb;
const WORMHOLE_RECEIVE: u32 = 0x529d_ca32;
const HYPERLANE_HANDLE: u32 = 0x56d5_d475;

const SAFE_SELECTORS: &[u32] = &[
    SAFE_EXEC_TRANSACTION,
    SAFE_GET_THRESHOLD,
    SAFE_IS_OWNER,
    SAFE_NONCE,
    SAFE_ENABLE_MODULE,
    SAFE_EXEC_TRANSACTION_FROM_MODULE,
];

const GOVERNOR_SELECTORS: &[u32] = &[
    GOV_PROPOSE_DESC,
    GOV_PROPOSE_SIGNATURES,
    GOV_CAST_VOTE,
    GOV_QUEUE,
    GOV_EXECUTE,
];

const TIMELOCK_SELECTORS: &[u32] = &[
    TIMELOCK_SCHEDULE,
    TIMELOCK_EXECUTE,
    TIMELOCK_GET_MIN_DELAY,
    TIMELOCK_UPDATE_DELAY,
];

const BRIDGE_RECEIVERS: &[(u32, &str)] = &[
    (LZ_V1_LZ_RECEIVE, "lzReceive-v1"),
    (LZ_V2_LZ_RECEIVE, "lzReceive-v2"),
    (CCIP_RECEIVE, "ccipReceive"),
    (WORMHOLE_RECEIVE, "receiveWormholeMessages"),
    (HYPERLANE_HANDLE, "handle"),
];

// ---------------------------------------------------------------------------
// Deterministic report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Severity {
    #[serde(rename = "Critical")]
    Critical,
    #[serde(rename = "High")]
    High,
    #[serde(rename = "Medium")]
    Medium,
    #[serde(rename = "Info")]
    Info,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Info => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ProtocolKind {
    #[serde(rename = "GnosisSafeMultisig")]
    GnosisSafeMultisig,
    #[serde(rename = "GovernanceTimelock")]
    GovernanceTimelock,
    #[serde(rename = "CrossChainBridgeReceiver")]
    CrossChainBridgeReceiver,
    #[serde(rename = "None")]
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Finding {
    code: String,
    severity: Severity,
    function: String,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SecurityReport {
    protocol: ProtocolKind,
    detected_functions: Vec<String>,
    findings: Vec<Finding>,
}

impl SecurityReport {
    fn new(protocol: ProtocolKind, detected_functions: Vec<String>) -> Self {
        Self {
            protocol,
            detected_functions,
            findings: Vec::new(),
        }
    }

    fn add_finding(
        &mut self,
        code: &str,
        severity: Severity,
        function: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.findings.push(Finding {
            code: code.to_string(),
            severity,
            function: function.into(),
            detail: detail.into(),
        });
    }

    fn finalize(mut self) -> Self {
        self.findings.sort_by(|a, b| {
            a.severity
                .rank()
                .cmp(&b.severity.rank())
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.function.cmp(&b.function))
                .then_with(|| a.detail.cmp(&b.detail))
        });
        self
    }
}

// ---------------------------------------------------------------------------
// Lightweight per-block taint analysis
// ---------------------------------------------------------------------------

const T_CALLER: u16 = 1 << 0;
const T_TIMESTAMP: u16 = 1 << 1;
const T_CALLDATA: u16 = 1 << 2;
const T_SLOAD: u16 = 1 << 3;
const T_CONST: u16 = 1 << 4;
const T_ADDRESS: u16 = 1 << 5;
const T_HASH: u16 = 1 << 6;
const T_MAP_SLOAD: u16 = 1 << 7;

const GK_CALLER: u16 = 1 << 0;
const GK_SELF_CALL: u16 = 1 << 1;
const GK_TIMESTAMP_DELAY: u16 = 1 << 2;
const GK_READY_NONZERO: u16 = 1 << 3;
const GK_TRUSTED_REMOTE: u16 = 1 << 4;

#[derive(Debug, Default, Clone, Copy)]
struct Pred {
    kinds: u16,
    negated: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct Val {
    taint: u16,
    pred: Option<Pred>,
}

#[derive(Debug, Default, Clone, Copy)]
struct BlockGuards {
    caller_guard: bool,
    self_call_guard: bool,
    timestamp_delay_guard: bool,
    ready_nonzero_guard: bool,
    trusted_remote_guard: bool,
}

fn is_plain_calldata(taint: u16) -> bool {
    (taint & T_CALLDATA) != 0 && (taint & T_SLOAD) == 0
}

fn is_plain_const(taint: u16) -> bool {
    (taint & T_CONST) != 0
        && (taint & (T_SLOAD | T_CALLDATA | T_CALLER | T_TIMESTAMP | T_ADDRESS)) == 0
}

fn map_keyed_by_calldata(taint: u16) -> bool {
    (taint & T_MAP_SLOAD) != 0 && (taint & T_CALLDATA) != 0
}

fn ready_sload_pair(a: u16, b: u16) -> bool {
    let ready_side = |sload: u16, other: u16| {
        (sload & T_SLOAD) != 0
            && (sload & (T_CALLER | T_TIMESTAMP)) == 0
            && (other & T_CONST) != 0
            && (other & (T_SLOAD | T_CALLER | T_TIMESTAMP)) == 0
    };
    ready_side(a, b) || ready_side(b, a)
}

fn classify_comparison(a: u16, b: u16) -> u16 {
    let mut kinds = 0u16;

    if ((a & T_CALLER) != 0 && (b & T_ADDRESS) != 0)
        || ((b & T_CALLER) != 0 && (a & T_ADDRESS) != 0)
    {
        kinds |= GK_SELF_CALL;
    }

    let caller_other = T_SLOAD | T_CONST | T_ADDRESS;
    if ((a & T_CALLER) != 0 && (b & caller_other) != 0)
        || ((b & T_CALLER) != 0 && (a & caller_other) != 0)
    {
        kinds |= GK_CALLER;
    }

    if ((a & T_TIMESTAMP) != 0 && (b & T_SLOAD) != 0)
        || ((b & T_TIMESTAMP) != 0 && (a & T_SLOAD) != 0)
    {
        kinds |= GK_TIMESTAMP_DELAY;
    }

    if ready_sload_pair(a, b) {
        kinds |= GK_READY_NONZERO;
    }

    let map_vs_cd = (map_keyed_by_calldata(a) && is_plain_calldata(b))
        || (map_keyed_by_calldata(b) && is_plain_calldata(a));
    let cd_vs_const =
        (is_plain_calldata(a) && is_plain_const(b)) || (is_plain_calldata(b) && is_plain_const(a));
    if map_vs_cd || cd_vs_const {
        kinds |= GK_TRUSTED_REMOTE;
    }

    kinds
}

fn classify_truthiness(taint: u16) -> u16 {
    let mut kinds = 0u16;
    if (taint & T_CALLER) != 0 && (taint & T_SLOAD) != 0 {
        kinds |= GK_CALLER;
    }
    if (taint & T_CALLER) != 0 && (taint & T_ADDRESS) != 0 {
        kinds |= GK_SELF_CALL;
    }
    if (taint & T_SLOAD) != 0 && (taint & (T_CALLER | T_TIMESTAMP)) == 0 {
        kinds |= GK_READY_NONZERO;
    }
    kinds
}

fn block_leads_to_revert(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1 {
        return block_leads_to_revert(cfg, block.edges[0].target_pc, depth - 1);
    }
    false
}

/// Simulate operand taint inside one basic block. A guard only counts when a comparison
/// predicate (or a truthiness check) actually feeds a `JUMPI` whose polarity rejects the bad
/// case and whose rejected edge leads to a revert block. Inverted guards
/// (`EQ(CALLER, endpoint) -> JUMPI(revert)`) and comparisons that are merely discarded or only
/// used in logs are therefore never certified as protected.
fn analyze_block_guards(
    slice: &[Instruction],
    true_target_reverts: bool,
    false_target_reverts: bool,
) -> BlockGuards {
    let mut stack: Vec<Val> = Vec::new();
    let mut raw = BlockGuards::default();
    let mut mem_taint: u16 = 0;

    let pop = |stack: &mut Vec<Val>| stack.pop().unwrap_or_default();

    for insn in slice {
        let op_byte = insn.opcode.byte;
        match op_byte {
            0x5f..=0x7f => stack.push(Val {
                taint: T_CONST,
                pred: None,
            }),
            0x80..=0x8f => {
                let depth = (op_byte - 0x80) as usize;
                let v = if stack.len() > depth {
                    stack[stack.len() - 1 - depth]
                } else {
                    Val::default()
                };
                stack.push(v);
            }
            0x90..=0x9f => {
                let depth = (op_byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x30 => stack.push(Val {
                taint: T_ADDRESS,
                pred: None,
            }),
            0x33 => stack.push(Val {
                taint: T_CALLER,
                pred: None,
            }),
            0x42 => stack.push(Val {
                taint: T_TIMESTAMP,
                pred: None,
            }),
            0x35 => {
                let _ = pop(&mut stack);
                stack.push(Val {
                    taint: T_CALLDATA,
                    pred: None,
                });
            }
            0x36 => stack.push(Val {
                taint: T_CONST,
                pred: None,
            }),
            0x52 => {
                // MSTORE(offset, value): remember what was written to scratch memory so
                // mapping-key hashing can be recognized in either Solidity or Vyper order.
                let _offset = pop(&mut stack);
                let value = pop(&mut stack);
                mem_taint |= value.taint;
            }
            0x51 => {
                let _offset = pop(&mut stack);
                stack.push(Val {
                    taint: mem_taint,
                    pred: None,
                });
            }
            0x20 => {
                // KECCAK256(offset, size): a mapping slot hash combines a calldata/caller key
                // with a constant/storage base slot. Both field orders collapse to the same
                // taint union, which accepts Solidity (key, slot) and Vyper (slot, key).
                let _offset = pop(&mut stack);
                let _size = pop(&mut stack);
                let key = mem_taint & (T_CALLER | T_CALLDATA | T_ADDRESS);
                let slot = mem_taint & (T_CONST | T_SLOAD);
                let taint = if key != 0 && slot != 0 {
                    (mem_taint & (T_CALLER | T_CALLDATA | T_ADDRESS | T_CONST | T_SLOAD)) | T_HASH
                } else {
                    0
                };
                stack.push(Val { taint, pred: None });
            }
            0x54 => {
                let key = pop(&mut stack);
                let mut taint = key.taint | T_SLOAD;
                if (key.taint & T_HASH) != 0 {
                    taint |= T_MAP_SLOAD;
                }
                stack.push(Val { taint, pred: None });
            }
            0x01..=0x07 | 0x0a | 0x0b | 0x16..=0x18 | 0x1a..=0x1d => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Val {
                    taint: a.taint | b.taint,
                    pred: None,
                });
            }
            0x08 | 0x09 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                let c = pop(&mut stack);
                stack.push(Val {
                    taint: a.taint | b.taint | c.taint,
                    pred: None,
                });
            }
            0x10..=0x14 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                let kinds = classify_comparison(a.taint, b.taint);
                stack.push(Val {
                    taint: 0,
                    pred: if kinds != 0 {
                        Some(Pred {
                            kinds,
                            negated: false,
                        })
                    } else {
                        None
                    },
                });
            }
            0x15 => {
                let value = pop(&mut stack);
                let pred = match value.pred {
                    Some(mut pred) => {
                        pred.negated = !pred.negated;
                        Some(pred)
                    }
                    None => {
                        let kinds = classify_truthiness(value.taint);
                        if kinds != 0 {
                            Some(Pred {
                                kinds,
                                negated: true,
                            })
                        } else {
                            None
                        }
                    }
                };
                stack.push(Val {
                    taint: value.taint,
                    pred,
                });
            }
            0x19 => {
                let value = pop(&mut stack);
                stack.push(Val {
                    taint: value.taint,
                    pred: None,
                });
            }
            0x50 => {
                let _ = pop(&mut stack);
            }
            0x57 => {
                let _dest = pop(&mut stack);
                let cond = pop(&mut stack);
                if let Some(pred) = cond.pred {
                    let protected = if true_target_reverts && !false_target_reverts {
                        pred.negated
                    } else if false_target_reverts && !true_target_reverts {
                        !pred.negated
                    } else {
                        false
                    };
                    if protected {
                        if (pred.kinds & GK_CALLER) != 0 {
                            raw.caller_guard = true;
                        }
                        if (pred.kinds & GK_SELF_CALL) != 0 {
                            raw.self_call_guard = true;
                        }
                        if (pred.kinds & GK_TIMESTAMP_DELAY) != 0 {
                            raw.timestamp_delay_guard = true;
                        }
                        if (pred.kinds & GK_READY_NONZERO) != 0 {
                            raw.ready_nonzero_guard = true;
                        }
                        if (pred.kinds & GK_TRUSTED_REMOTE) != 0 {
                            raw.trusted_remote_guard = true;
                        }
                    }
                }
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(&mut stack);
                }
                let new_len = stack.len() + insn.opcode.outputs as usize;
                stack.resize(new_len, Val::default());
            }
        }
    }

    raw
}

#[derive(Debug, Default)]
struct FunctionFacts {
    has_sload: bool,
    has_comparison: bool,
    has_ecrecover_precompile_call: bool,
    has_call: bool,
    has_delegatecall: bool,
    caller_guard: bool,
    self_call_guard: bool,
    timestamp_delay_guard: bool,
    ready_nonzero_guard: bool,
    trusted_remote_guard: bool,
}

fn call_hits_precompile_one(slice: &[Instruction], idx: usize) -> bool {
    let start = idx.saturating_sub(20);
    slice[start..idx]
        .iter()
        .rev()
        .any(|prev| prev.opcode.is_push() && prev.imm_as_u64() == Some(1))
}

fn inspect_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> FunctionFacts {
    let mut facts = FunctionFacts::default();
    if !cfg.blocks.contains_key(&entry_pc) {
        return facts;
    }

    let (cfa_blocks, _unresolved) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2048);
    let mut blocks: BTreeSet<usize> = cfg.reachable_from(entry_pc, 2048);
    blocks.extend(cfa_blocks);

    for block_pc in blocks {
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];

        for (idx, insn) in slice.iter().enumerate() {
            match insn.opcode.byte {
                0x54 => facts.has_sload = true,
                0x10..=0x14 => facts.has_comparison = true,
                0xf1 => {
                    facts.has_call = true;
                    if call_hits_precompile_one(slice, idx) {
                        facts.has_ecrecover_precompile_call = true;
                    }
                }
                0xfa => {
                    if call_hits_precompile_one(slice, idx) {
                        facts.has_ecrecover_precompile_call = true;
                    }
                }
                0xf4 => facts.has_delegatecall = true,
                _ => {}
            }
        }

        let true_target_reverts = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            .map(|e| block_leads_to_revert(cfg, e.target_pc, 4))
            .unwrap_or(false);
        let false_target_reverts = blk
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
            .map(|e| block_leads_to_revert(cfg, e.target_pc, 4))
            .unwrap_or(false);
        let guards = analyze_block_guards(slice, true_target_reverts, false_target_reverts);
        facts.caller_guard |= guards.caller_guard;
        facts.self_call_guard |= guards.self_call_guard;
        facts.timestamp_delay_guard |= guards.timestamp_delay_guard;
        facts.ready_nonzero_guard |= guards.ready_nonzero_guard;
        facts.trusted_remote_guard |= guards.trusted_remote_guard;
    }

    facts
}

fn parse_selector_hex(s: &str) -> Option<u32> {
    let hex = s.strip_prefix("0x")?;
    u32::from_str_radix(hex, 16).ok()
}

// ---------------------------------------------------------------------------
// Protocol analyzers
// ---------------------------------------------------------------------------

fn analyze_safe(
    report: &mut SecurityReport,
    functions: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) {
    if let Some(&entry_pc) = functions.get(&SAFE_EXEC_TRANSACTION) {
        let facts = inspect_function(insns, cfg, entry_pc);
        let threshold_ok =
            facts.has_sload && facts.has_comparison && facts.has_ecrecover_precompile_call;
        if !threshold_ok {
            report.add_finding(
                "MissingThresholdSignatureCheck",
                Severity::Critical,
                "execTransaction",
                "execTransaction lacks threshold SLOAD comparison and/or ecrecover precompile call",
            );
        }
        if facts.has_delegatecall && !threshold_ok {
            report.add_finding(
                "UncheckedDelegatecall",
                Severity::High,
                "execTransaction",
                "DELEGATECALL reachable without verified threshold/ecrecover enforcement",
            );
        }
    }

    if let Some(&entry_pc) = functions.get(&SAFE_EXEC_TRANSACTION_FROM_MODULE) {
        let facts = inspect_function(insns, cfg, entry_pc);
        if !facts.caller_guard {
            report.add_finding(
                "UnprotectedModuleExecution",
                Severity::Critical,
                "execTransactionFromModule",
                "no CALLER authorization check against enabled module/owner state before execution",
            );
        }
        if facts.has_delegatecall && !facts.caller_guard {
            report.add_finding(
                "UncheckedDelegatecall",
                Severity::High,
                "execTransactionFromModule",
                "DELEGATECALL reachable in module execution without a CALLER module guard",
            );
        }
    }

    if let Some(&entry_pc) = functions.get(&SAFE_ENABLE_MODULE) {
        let facts = inspect_function(insns, cfg, entry_pc);
        if !facts.self_call_guard {
            report.add_finding(
                "UnprotectedEnableModule",
                Severity::High,
                "enableModule",
                "enableModule lacks the required authorized self-call guard (CALLER == ADDRESS)",
            );
        }
    }
}

fn analyze_governance(
    report: &mut SecurityReport,
    functions: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) {
    for (selector, name) in [
        (TIMELOCK_SCHEDULE, "schedule"),
        (TIMELOCK_EXECUTE, "execute"),
        (TIMELOCK_UPDATE_DELAY, "updateDelay"),
    ] {
        if let Some(&entry_pc) = functions.get(&selector) {
            let facts = inspect_function(insns, cfg, entry_pc);
            let has_auth_guard = facts.caller_guard || facts.self_call_guard;
            if selector == TIMELOCK_UPDATE_DELAY {
                if !has_auth_guard {
                    report.add_finding(
                        "UnprotectedUpdateDelay",
                        Severity::High,
                        "updateDelay",
                        "updateDelay lacks an authorized self-call (CALLER == ADDRESS) or role guard",
                    );
                }
            } else if !has_auth_guard {
                report.add_finding(
                    "MissingRoleGuard",
                    Severity::High,
                    name,
                    format!("{name} lacks a CALLER role/proposer/executor guard"),
                );
            }
            let delay_ok = facts.timestamp_delay_guard && facts.ready_nonzero_guard;
            if selector == TIMELOCK_EXECUTE && facts.has_call && !delay_ok {
                report.add_finding(
                    "MissingTimelockDelay",
                    Severity::Critical,
                    "execute",
                    "timelock execute performs CALL without both a TIMESTAMP-vs-queued-slot delay guard and a non-zero ready timestamp guard",
                );
            }
        }
    }
}

fn analyze_bridge(
    report: &mut SecurityReport,
    functions: &BTreeMap<u32, usize>,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) {
    for &(selector, name) in BRIDGE_RECEIVERS {
        if let Some(&entry_pc) = functions.get(&selector) {
            let facts = inspect_function(insns, cfg, entry_pc);
            let function = format!("{name} (0x{selector:08x})");
            if !facts.caller_guard {
                report.add_finding(
                    "UnprotectedBridgeReceiver",
                    Severity::Critical,
                    function.clone(),
                    "receiver does not enforce CALLER == endpoint/router",
                );
            }
            if !facts.trusted_remote_guard {
                report.add_finding(
                    "MissingTrustedRemoteCheck",
                    Severity::High,
                    function,
                    "receiver does not compare calldata source chain/sender against trusted remote state",
                );
            }
        }
    }
}

/// Analyze raw EVM runtime bytecode and produce a deterministic security report.
fn analyze_bridge_governance(raw_bytecode: &[u8]) -> SecurityReport {
    if raw_bytecode.is_empty() {
        return SecurityReport::new(ProtocolKind::None, Vec::new());
    }

    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut functions: BTreeMap<u32, usize> = BTreeMap::new();
    for f in &dispatch.functions {
        if let Some(sel) = parse_selector_hex(&f.selector) {
            functions.entry(sel).or_insert(f.entry_pc);
        }
    }

    let mut detected_functions: Vec<String> = functions
        .keys()
        .filter(|sel| {
            SAFE_SELECTORS.contains(sel)
                || GOVERNOR_SELECTORS.contains(sel)
                || TIMELOCK_SELECTORS.contains(sel)
                || BRIDGE_RECEIVERS.iter().any(|(b, _)| b == *sel)
        })
        .map(|sel| format!("0x{sel:08x}"))
        .collect();
    detected_functions.sort();

    let safe_count = SAFE_SELECTORS
        .iter()
        .filter(|sel| functions.contains_key(sel))
        .count();
    let has_bridge = BRIDGE_RECEIVERS
        .iter()
        .any(|(sel, _)| functions.contains_key(sel));
    let has_governance = GOVERNOR_SELECTORS
        .iter()
        .chain(TIMELOCK_SELECTORS.iter())
        .any(|sel| functions.contains_key(sel));

    let protocol = if has_bridge {
        ProtocolKind::CrossChainBridgeReceiver
    } else if safe_count >= 2 {
        ProtocolKind::GnosisSafeMultisig
    } else if has_governance {
        ProtocolKind::GovernanceTimelock
    } else {
        ProtocolKind::None
    };

    let mut report = SecurityReport::new(protocol, detected_functions);
    match protocol {
        ProtocolKind::GnosisSafeMultisig => analyze_safe(&mut report, &functions, &insns, &cfg),
        ProtocolKind::GovernanceTimelock => {
            analyze_governance(&mut report, &functions, &insns, &cfg)
        }
        ProtocolKind::CrossChainBridgeReceiver => {
            analyze_bridge(&mut report, &functions, &insns, &cfg)
        }
        ProtocolKind::None => {}
    }
    report.finalize()
}

// ---------------------------------------------------------------------------
// Test-only assembler helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn emit(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.op(0x60);
        self.op(v);
    }

    fn push4(&mut self, v: u32) {
        self.op(0x63);
        self.emit(&v.to_be_bytes());
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61);
        let at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((at, name.to_string()));
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("undefined test label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[at] = bytes[0];
            self.code[at + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, entries: &[(u32, &str)]) {
    // if calldatasize < 4 -> fallback
    asm.op(0x36);
    asm.push1(4);
    asm.op(0x10);
    asm.jumpi("fallback");
    // selector = calldataload(0) >> 224
    asm.push0();
    asm.op(0x35);
    asm.push1(0xe0);
    asm.op(0x1c);
    for &(selector, label) in entries {
        asm.op(0x80); // DUP1
        asm.push4(selector);
        asm.op(0x14); // EQ
        asm.jumpi(label);
    }
    asm.push_label("fallback");
    asm.op(0x56);
}

fn emit_fallback(asm: &mut Asm) {
    asm.label("fallback");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
}

fn emit_fail_block(asm: &mut Asm, fail_label: &str) {
    asm.label(fail_label);
    asm.push0();
    asm.push0();
    asm.op(0xfd);
}

fn emit_call(asm: &mut Asm) {
    for _ in 0..7 {
        asm.push0();
    }
    asm.op(0xf1);
    asm.op(0x50);
}

fn emit_delegatecall(asm: &mut Asm) {
    for _ in 0..6 {
        asm.push0();
    }
    asm.op(0xf4);
    asm.op(0x50);
}

fn emit_ecrecover_call(asm: &mut Asm) {
    asm.push1(0x20);
    asm.push0();
    asm.push1(0x20);
    asm.push0();
    asm.push1(0x01);
    asm.op(0x61);
    asm.emit(&0xffffu16.to_be_bytes());
    asm.op(0xfa); // STATICCALL to 0x01
    asm.op(0x50);
}

/// `require(modules[msg.sender] != 0)` style mapping guard:
/// SLOAD(keccak256(CALLER, slot)) -> ISZERO -> JUMPI fail.
fn emit_caller_mapping_guard(asm: &mut Asm, slot: u8, fail_label: &str) {
    asm.op(0x33); // CALLER
    asm.push0();
    asm.op(0x52); // MSTORE(0, caller)
    asm.push1(slot);
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, slot)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0, 0x40)
    asm.op(0x54); // SLOAD enabled/role
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Gnosis Safe `authorized` modifier: `require(CALLER == ADDRESS)`.
fn emit_self_call_guard(asm: &mut Asm, fail_label: &str) {
    asm.op(0x33); // CALLER
    asm.op(0x30); // ADDRESS
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Inverted endpoint guard: `EQ(CALLER, endpoint) -> JUMPI(revert)` (no ISZERO).
fn emit_inverted_caller_guard(asm: &mut Asm, endpoint: u8, fail_label: &str) {
    asm.op(0x33); // CALLER
    asm.push1(endpoint);
    asm.op(0x14); // EQ: true when caller IS the endpoint
    asm.jumpi(fail_label); // ...but this jumps to revert on true (inverted)
}

/// Trusted-remote guard: compare storage mapping keyed by a calldata chain-id word against
/// another calldata sender word: `require(SLOAD(mapping[cd]) == cd2)` with Solidity mapping
/// layout `keccak256(key, slot)`.
fn emit_trusted_remote_guard(
    asm: &mut Asm,
    source_chain_offset: u8,
    sender_offset: u8,
    map_slot: u8,
    fail_label: &str,
) {
    asm.push1(source_chain_offset);
    asm.op(0x35); // CALLDATALOAD key
    asm.push0();
    asm.op(0x52); // MSTORE(0, chainId)
    asm.push1(map_slot);
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, map_slot) -- Solidity key||slot order
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256
    asm.op(0x54); // SLOAD trusted remote
    asm.push1(sender_offset);
    asm.op(0x35); // CALLDATALOAD sender
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Vyper HashMap layout trusted-remote guard: `keccak256(slot, key)`.
fn emit_vyper_trusted_remote_guard(
    asm: &mut Asm,
    source_chain_offset: u8,
    sender_offset: u8,
    map_slot: u8,
    fail_label: &str,
) {
    asm.push1(map_slot);
    asm.push0();
    asm.op(0x52); // MSTORE(0, map_slot) -- Vyper slot||key order
    asm.push1(source_chain_offset);
    asm.op(0x35); // CALLDATALOAD key
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, chainId)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256
    asm.op(0x54); // SLOAD trusted remote
    asm.push1(sender_offset);
    asm.op(0x35); // CALLDATALOAD sender
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Unrelated plain storage SLOAD compared to calldata: not a trusted-remote mapping lookup.
fn emit_unrelated_sload_guard(asm: &mut Asm, slot: u8, sender_offset: u8, fail_label: &str) {
    asm.push1(slot);
    asm.op(0x54); // SLOAD unrelated slot
    asm.push1(sender_offset);
    asm.op(0x35); // CALLDATALOAD
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Timelock execute guard: requires BOTH a non-zero queued timestamp (`ready > 1`) and the
/// actual timelock delay (`block.timestamp > ready + delay`), each with ISZERO -> JUMPI revert.
fn emit_timestamp_guard(asm: &mut Asm, slot: u8, fail_label: &str) {
    asm.push1(slot);
    asm.op(0x54); // SLOAD queued timestamp
    asm.push1(0x01);
    asm.op(0x11); // GT: ready > 1 (rejects unscheduled/zero slot)
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);

    asm.push1(slot);
    asm.op(0x54); // SLOAD queued timestamp
    asm.push1(0x01);
    asm.op(0x01); // ADD delay
    asm.op(0x42); // TIMESTAMP
    asm.op(0x11); // GT: timestamp > ready + delay
    asm.op(0x15); // ISZERO
    asm.jumpi(fail_label);
}

/// Delay-only guard (missing the non-zero ready timestamp check).
fn emit_delay_only_guard(asm: &mut Asm, slot: u8, fail_label: &str) {
    asm.push1(slot);
    asm.op(0x54);
    asm.push1(0x01);
    asm.op(0x01);
    asm.op(0x42);
    asm.op(0x11);
    asm.op(0x15);
    asm.jumpi(fail_label);
}

fn build_contract(entries: &[(u32, &str)], bodies: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, entries);
    bodies(&mut asm);
    emit_fallback(&mut asm);
    asm.finish()
}

fn safe_contract(module_guard: bool, enable_guard: bool, threshold_ok: bool) -> Vec<u8> {
    let entries = [
        (SAFE_EXEC_TRANSACTION, "fx_exec"),
        (SAFE_GET_THRESHOLD, "fx_threshold"),
        (SAFE_IS_OWNER, "fx_is_owner"),
        (SAFE_NONCE, "fx_nonce"),
        (SAFE_ENABLE_MODULE, "fx_enable"),
        (SAFE_EXEC_TRANSACTION_FROM_MODULE, "fx_exec_module"),
    ];
    build_contract(&entries, |asm| {
        asm.label("fx_exec");
        if threshold_ok {
            emit_ecrecover_call(asm);
            asm.push1(0x02);
            asm.op(0x54); // SLOAD threshold
            asm.push1(0x00);
            asm.op(0x35); // CALLDATALOAD signatures word
            asm.op(0x10); // LT comparison
            asm.op(0x15); // ISZERO
            asm.jumpi("fx_exec_fail");
            emit_call(asm);
            emit_delegatecall(asm);
            asm.op(0x00);
        } else {
            emit_delegatecall(asm);
            emit_call(asm);
            asm.op(0x00);
        }
        emit_fail_block(asm, "fx_exec_fail");

        asm.label("fx_exec_module");
        if module_guard {
            emit_caller_mapping_guard(asm, 0x03, "fx_exec_module_fail");
        }
        emit_delegatecall(asm);
        emit_call(asm);
        asm.op(0x00);
        emit_fail_block(asm, "fx_exec_module_fail");

        asm.label("fx_enable");
        if enable_guard {
            emit_self_call_guard(asm, "fx_enable_fail");
        }
        asm.op(0x00);
        emit_fail_block(asm, "fx_enable_fail");

        for label in ["fx_threshold", "fx_is_owner", "fx_nonce"] {
            asm.label(label);
            asm.push0();
            asm.op(0x54);
            asm.op(0x00);
        }
    })
}

fn timelock_contract(role_guards: bool, execute_delay_guard: bool) -> Vec<u8> {
    let entries = [
        (TIMELOCK_SCHEDULE, "tl_schedule"),
        (TIMELOCK_EXECUTE, "tl_execute"),
        (TIMELOCK_GET_MIN_DELAY, "tl_get_delay"),
        (TIMELOCK_UPDATE_DELAY, "tl_update_delay"),
    ];
    build_contract(&entries, |asm| {
        asm.label("tl_schedule");
        if role_guards {
            emit_caller_mapping_guard(asm, 0x00, "tl_schedule_fail");
        }
        asm.op(0x00);
        emit_fail_block(asm, "tl_schedule_fail");

        asm.label("tl_execute");
        if role_guards {
            emit_caller_mapping_guard(asm, 0x01, "tl_execute_fail");
        }
        if execute_delay_guard {
            emit_timestamp_guard(asm, 0x02, "tl_execute_fail");
        }
        emit_call(asm);
        asm.op(0x00);
        emit_fail_block(asm, "tl_execute_fail");

        asm.label("tl_update_delay");
        if role_guards {
            emit_caller_mapping_guard(asm, 0x00, "tl_update_delay_fail");
        }
        asm.op(0x00);
        emit_fail_block(asm, "tl_update_delay_fail");

        asm.label("tl_get_delay");
        asm.push1(0x02);
        asm.op(0x54);
        asm.op(0x00);
    })
}

fn governor_contract() -> Vec<u8> {
    let entries = [
        (GOV_PROPOSE_DESC, "gov_propose"),
        (GOV_PROPOSE_SIGNATURES, "gov_propose_sigs"),
        (GOV_CAST_VOTE, "gov_cast_vote"),
        (GOV_QUEUE, "gov_queue"),
        (GOV_EXECUTE, "gov_execute"),
    ];
    build_contract(&entries, |asm| {
        for label in [
            "gov_propose",
            "gov_propose_sigs",
            "gov_cast_vote",
            "gov_queue",
            "gov_execute",
        ] {
            asm.label(label);
            asm.push0();
            asm.op(0x54);
            asm.op(0x00);
        }
    })
}

#[derive(Clone, Copy)]
enum BridgeGuardMode {
    Full,
    VyperTrustedRemote,
    MissingEndpoint,
    MissingTrustedRemote,
    InvertedEndpoint,
    UnrelatedSload,
}

fn bridge_contract(selector: u32, mode: BridgeGuardMode) -> Vec<u8> {
    let entries = [(selector, "receiver")];
    build_contract(&entries, |asm| {
        asm.label("receiver");
        match mode {
            BridgeGuardMode::Full => {
                emit_caller_mapping_guard(asm, 0x00, "receiver_fail");
                emit_trusted_remote_guard(asm, 0x04, 0x24, 0x01, "receiver_fail");
            }
            BridgeGuardMode::VyperTrustedRemote => {
                emit_caller_mapping_guard(asm, 0x00, "receiver_fail");
                emit_vyper_trusted_remote_guard(asm, 0x04, 0x24, 0x01, "receiver_fail");
            }
            BridgeGuardMode::MissingEndpoint => {
                emit_trusted_remote_guard(asm, 0x04, 0x24, 0x01, "receiver_fail");
            }
            BridgeGuardMode::MissingTrustedRemote => {
                emit_caller_mapping_guard(asm, 0x00, "receiver_fail");
            }
            BridgeGuardMode::InvertedEndpoint => {
                emit_inverted_caller_guard(asm, 0x11, "receiver_fail");
                emit_trusted_remote_guard(asm, 0x04, 0x24, 0x01, "receiver_fail");
            }
            BridgeGuardMode::UnrelatedSload => {
                emit_caller_mapping_guard(asm, 0x00, "receiver_fail");
                emit_unrelated_sload_guard(asm, 0x09, 0x04, "receiver_fail");
            }
        }
        emit_call(asm);
        asm.op(0x00);
        emit_fail_block(asm, "receiver_fail");
    })
}

fn erc20_contract() -> Vec<u8> {
    let entries = [
        (0xa905_9cbb, "erc_transfer"),
        (0x1816_0ddd, "erc_total_supply"),
        (0x70a0_8231, "erc_balance_of"),
        (0x095e_a7b3, "erc_approve"),
    ];
    build_contract(&entries, |asm| {
        for label in [
            "erc_transfer",
            "erc_total_supply",
            "erc_balance_of",
            "erc_approve",
        ] {
            asm.label(label);
            asm.push0();
            asm.op(0x54);
            asm.op(0x00);
        }
    })
}

fn selector_of(signature: &str) -> u32 {
    let hash = evm_re::keccak256_hex(signature.as_bytes());
    u32::from_str_radix(&hash[2..10], 16).expect("keccak selector hex")
}

fn find_code<'a>(report: &'a SecurityReport, code: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.code == code).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_exact_keccak256() {
    assert_eq!(
        SAFE_EXEC_TRANSACTION,
        selector_of(
            "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)"
        )
    );
    assert_eq!(SAFE_GET_THRESHOLD, selector_of("getThreshold()"));
    assert_eq!(SAFE_IS_OWNER, selector_of("isOwner(address)"));
    assert_eq!(SAFE_NONCE, selector_of("nonce()"));
    assert_eq!(SAFE_ENABLE_MODULE, selector_of("enableModule(address)"));
    assert_eq!(
        SAFE_EXEC_TRANSACTION_FROM_MODULE,
        selector_of("execTransactionFromModule(address,uint256,bytes,uint8)")
    );

    assert_eq!(
        GOV_PROPOSE_DESC,
        selector_of("propose(address[],uint256[],bytes[],string)")
    );
    assert_eq!(
        GOV_PROPOSE_SIGNATURES,
        selector_of("propose(address[],uint256[],string[],bytes[],string)")
    );
    assert_eq!(GOV_CAST_VOTE, selector_of("castVote(uint256,uint8)"));
    assert_eq!(
        GOV_QUEUE,
        selector_of("queue(address[],uint256[],bytes[],bytes32)")
    );
    assert_eq!(
        GOV_EXECUTE,
        selector_of("execute(address[],uint256[],bytes[],bytes32)")
    );

    assert_eq!(
        TIMELOCK_SCHEDULE,
        selector_of("schedule(address,uint256,bytes,bytes32,bytes32,uint256)")
    );
    assert_eq!(
        TIMELOCK_EXECUTE,
        selector_of("execute(address,uint256,bytes,bytes32,bytes32)")
    );
    assert_eq!(TIMELOCK_GET_MIN_DELAY, selector_of("getMinDelay()"));
    assert_eq!(TIMELOCK_UPDATE_DELAY, selector_of("updateDelay(uint256)"));

    assert_eq!(
        LZ_V1_LZ_RECEIVE,
        selector_of("lzReceive(uint16,bytes,uint64,bytes)")
    );
    assert_eq!(
        LZ_V2_LZ_RECEIVE,
        selector_of("lzReceive((uint32,bytes32,uint64),bytes32,bytes,address,bytes)")
    );
    assert_eq!(
        CCIP_RECEIVE,
        selector_of("ccipReceive((bytes32,uint64,bytes,bytes,(address,uint256)[]))")
    );
    assert_eq!(
        WORMHOLE_RECEIVE,
        selector_of("receiveWormholeMessages(bytes,bytes[],bytes32,uint16,bytes32)")
    );
    assert_eq!(
        HYPERLANE_HANDLE,
        selector_of("handle(uint32,bytes32,bytes)")
    );
}

#[test]
fn gnosis_safe_fully_guarded_is_safe() {
    let report = analyze_bridge_governance(&safe_contract(true, true, true));
    assert_eq!(report.protocol, ProtocolKind::GnosisSafeMultisig);
    assert_eq!(report.findings, Vec::new());
    assert!(
        report
            .detected_functions
            .contains(&"0x6a761202".to_string())
    );
    assert!(
        report
            .detected_functions
            .contains(&"0x468721a7".to_string())
    );
}

#[test]
fn gnosis_safe_unprotected_module_execution_is_critical() {
    let report = analyze_bridge_governance(&safe_contract(false, true, true));
    assert_eq!(report.protocol, ProtocolKind::GnosisSafeMultisig);
    let unprotected = find_code(&report, "UnprotectedModuleExecution");
    assert_eq!(unprotected.len(), 1);
    assert_eq!(unprotected[0].severity, Severity::Critical);
    assert_eq!(unprotected[0].function, "execTransactionFromModule");
    assert!(find_code(&report, "MissingThresholdSignatureCheck").is_empty());
}

#[test]
fn gnosis_safe_missing_threshold_and_delegatecall() {
    let report = analyze_bridge_governance(&safe_contract(true, true, false));
    assert_eq!(report.protocol, ProtocolKind::GnosisSafeMultisig);
    let missing = find_code(&report, "MissingThresholdSignatureCheck");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, Severity::Critical);
    let unchecked = find_code(&report, "UncheckedDelegatecall");
    assert_eq!(unchecked.len(), 1);
    assert_eq!(unchecked[0].severity, Severity::High);
    assert_eq!(unchecked[0].function, "execTransaction");
    assert!(find_code(&report, "UnprotectedModuleExecution").is_empty());
}

#[test]
fn gnosis_safe_unprotected_module_management_flagged() {
    let report = analyze_bridge_governance(&safe_contract(true, false, true));
    let management = find_code(&report, "UnprotectedEnableModule");
    assert_eq!(management.len(), 1);
    assert_eq!(management[0].severity, Severity::High);
    assert_eq!(management[0].function, "enableModule");
    assert!(find_code(&report, "UnprotectedModuleExecution").is_empty());
}

#[test]
fn timelock_guarded_is_safe() {
    let report = analyze_bridge_governance(&timelock_contract(true, true));
    assert_eq!(report.protocol, ProtocolKind::GovernanceTimelock);
    assert_eq!(report.findings, Vec::new());
    assert!(
        report
            .detected_functions
            .contains(&"0x134008d3".to_string())
    );
}

#[test]
fn timelock_missing_delay_is_critical() {
    let report = analyze_bridge_governance(&timelock_contract(true, false));
    assert_eq!(report.protocol, ProtocolKind::GovernanceTimelock);
    let missing = find_code(&report, "MissingTimelockDelay");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, Severity::Critical);
    assert_eq!(missing[0].function, "execute");
    assert!(find_code(&report, "MissingRoleGuard").is_empty());
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn timelock_missing_role_guards_are_high() {
    let report = analyze_bridge_governance(&timelock_contract(false, true));
    let missing_roles = find_code(&report, "MissingRoleGuard");
    assert_eq!(missing_roles.len(), 2);
    for finding in &missing_roles {
        assert_eq!(finding.severity, Severity::High);
    }
    let functions: BTreeSet<&str> = missing_roles.iter().map(|f| f.function.as_str()).collect();
    assert_eq!(functions, BTreeSet::from(["execute", "schedule"]));
    let update_delay = find_code(&report, "UnprotectedUpdateDelay");
    assert_eq!(update_delay.len(), 1);
    assert_eq!(update_delay[0].severity, Severity::High);
    assert_eq!(update_delay[0].function, "updateDelay");
    assert!(find_code(&report, "MissingTimelockDelay").is_empty());
}

#[test]
fn governor_selectors_classified_without_timelock_findings() {
    let report = analyze_bridge_governance(&governor_contract());
    assert_eq!(report.protocol, ProtocolKind::GovernanceTimelock);
    assert_eq!(report.findings, Vec::new());
    for selector in [
        "0x7d5e81e2",
        "0xda95691a",
        "0x56781388",
        "0x160cbed7",
        "0x2656227d",
    ] {
        assert!(
            report.detected_functions.contains(&selector.to_string()),
            "missing governor selector {selector}"
        );
    }
}

#[test]
fn bridge_protocol_selectors_all_detected() {
    for &(selector, _name) in BRIDGE_RECEIVERS {
        let report = analyze_bridge_governance(&bridge_contract(selector, BridgeGuardMode::Full));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        assert!(
            report
                .detected_functions
                .contains(&format!("0x{selector:08x}")),
            "selector 0x{selector:08x} not detected"
        );
        assert_eq!(report.findings, Vec::new());
    }
}

#[test]
fn bridge_receivers_fully_guarded_are_safe() {
    for &(selector, name) in BRIDGE_RECEIVERS {
        let report = analyze_bridge_governance(&bridge_contract(selector, BridgeGuardMode::Full));
        assert_eq!(
            report.protocol,
            ProtocolKind::CrossChainBridgeReceiver,
            "{name}"
        );
        assert_eq!(report.findings, Vec::new(), "{name}");
    }
}

#[test]
fn bridge_receivers_missing_endpoint_are_critical() {
    for &(selector, name) in BRIDGE_RECEIVERS {
        let report =
            analyze_bridge_governance(&bridge_contract(selector, BridgeGuardMode::MissingEndpoint));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        let unprotected = find_code(&report, "UnprotectedBridgeReceiver");
        assert_eq!(unprotected.len(), 1, "{name}");
        assert_eq!(unprotected[0].severity, Severity::Critical, "{name}");
        assert!(find_code(&report, "MissingTrustedRemoteCheck").is_empty());
    }
}

#[test]
fn bridge_receivers_missing_trusted_remote_are_high() {
    for &(selector, name) in BRIDGE_RECEIVERS {
        let report = analyze_bridge_governance(&bridge_contract(
            selector,
            BridgeGuardMode::MissingTrustedRemote,
        ));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        let missing = find_code(&report, "MissingTrustedRemoteCheck");
        assert_eq!(missing.len(), 1, "{name}");
        assert_eq!(missing[0].severity, Severity::High, "{name}");
        assert!(find_code(&report, "UnprotectedBridgeReceiver").is_empty());
    }
}

#[test]
fn plain_erc20_negative_control_has_no_findings() {
    let report = analyze_bridge_governance(&erc20_contract());
    assert_eq!(report.protocol, ProtocolKind::None);
    assert_eq!(report.findings, Vec::new());
    assert!(report.detected_functions.is_empty());
}

#[test]
fn data_section_selector_bytes_do_not_false_positive() {
    let entries = [
        (0xa905_9cbb, "erc_transfer"),
        (0x1816_0ddd, "erc_total_supply"),
    ];
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, &entries);
    asm.label("erc_transfer");
    // Embed selector-looking bytes inside a PUSH32 payload in reachable code.
    asm.op(0x7f);
    let mut payload = [0u8; 32];
    payload[..4].copy_from_slice(&SAFE_EXEC_TRANSACTION.to_be_bytes());
    payload[4..8].copy_from_slice(&LZ_V2_LZ_RECEIVE.to_be_bytes());
    payload[8..12].copy_from_slice(&TIMELOCK_EXECUTE.to_be_bytes());
    payload[12..16].copy_from_slice(&CCIP_RECEIVE.to_be_bytes());
    asm.emit(&payload);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("erc_total_supply");
    asm.push0();
    asm.op(0x54);
    asm.op(0x00);
    emit_fallback(&mut asm);
    // Unreachable data section containing PUSH4 selector bytes for every protocol family.
    for selector in [
        SAFE_EXEC_TRANSACTION,
        SAFE_EXEC_TRANSACTION_FROM_MODULE,
        TIMELOCK_SCHEDULE,
        TIMELOCK_EXECUTE,
        TIMELOCK_UPDATE_DELAY,
        LZ_V1_LZ_RECEIVE,
        LZ_V2_LZ_RECEIVE,
        CCIP_RECEIVE,
        WORMHOLE_RECEIVE,
        HYPERLANE_HANDLE,
    ] {
        asm.op(0x63);
        asm.emit(&selector.to_be_bytes());
        asm.op(0x50);
    }
    asm.op(0xfe);

    let report = analyze_bridge_governance(&asm.finish());
    assert_eq!(report.protocol, ProtocolKind::None);
    assert_eq!(report.findings, Vec::new());
    assert!(report.detected_functions.is_empty());
}

#[test]
fn empty_bytecode_is_none_without_panic() {
    let report = analyze_bridge_governance(&[]);
    assert_eq!(report.protocol, ProtocolKind::None);
    assert!(report.detected_functions.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panics_free() {
    const LEN: usize = 24 * 1024;
    let mut code = Vec::with_capacity(LEN);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while code.len() < LEN {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let raw = (state >> 32) as u8;
        let opcode = match raw % 16 {
            0 => 0x7f, // PUSH32 (truncated near EOF)
            1 => 0x5b, // JUMPDEST
            2 => 0xfe, // INVALID
            3 => 0xf1, // CALL
            4 => 0xf4, // DELEGATECALL
            5 => 0xfa, // STATICCALL
            6 => 0x57, // JUMPI
            7 => 0x56, // JUMP
            _ => raw,
        };
        code.push(opcode);
    }
    code.truncate(LEN);
    assert_eq!(code.len(), LEN);

    let started = std::time::Instant::now();
    let first = analyze_bridge_governance(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 10,
        "24 KiB adversarial analysis exceeded bound: {elapsed:?}"
    );
    let second = analyze_bridge_governance(&code);
    assert_eq!(first, second);
    let json = serde_json::to_string(&first).expect("report serializes");
    assert!(json.contains("\"protocol\""));
}

#[test]
fn json_report_is_deterministic_and_severity_sorted() {
    // A maximally vulnerable Safe: missing threshold, unprotected module, unprotected enable.
    let report = analyze_bridge_governance(&safe_contract(false, false, false));
    let again = analyze_bridge_governance(&safe_contract(false, false, false));
    assert_eq!(report, again);

    let json_one = serde_json::to_string(&report).expect("serialize");
    let json_two = serde_json::to_string(&again).expect("serialize");
    assert_eq!(json_one, json_two);
    let decoded: SecurityReport = serde_json::from_str(&json_one).expect("deserialize");
    assert_eq!(decoded, report);

    assert!(!report.findings.is_empty());
    let mut last_rank = 0u8;
    for finding in &report.findings {
        let rank = finding.severity.rank();
        assert!(rank >= last_rank, "findings are not severity-sorted");
        last_rank = rank;
    }
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert!(json_one.contains("\"GnosisSafeMultisig\""));
    assert!(json_one.contains("\"UnprotectedModuleExecution\""));
    assert!(json_one.contains("\"MissingThresholdSignatureCheck\""));
}

#[test]
fn verified_selector_hashes_match_canonical_constants() {
    assert_eq!(SAFE_EXEC_TRANSACTION, 0x6a76_1202);
    assert_eq!(SAFE_GET_THRESHOLD, 0xe752_35b8);
    assert_eq!(SAFE_IS_OWNER, 0x2f54_bf6e);
    assert_eq!(SAFE_NONCE, 0xaffe_d0e0);
    assert_eq!(SAFE_ENABLE_MODULE, 0x610b_5925);
    assert_eq!(SAFE_EXEC_TRANSACTION_FROM_MODULE, 0x4687_21a7);
    assert_eq!(TIMELOCK_SCHEDULE, 0x01d5_062a);
    assert_eq!(TIMELOCK_EXECUTE, 0x1340_08d3);
    assert_eq!(TIMELOCK_GET_MIN_DELAY, 0xf27a_0c92);
    assert_eq!(TIMELOCK_UPDATE_DELAY, 0x64d6_2353);
    assert_eq!(LZ_V1_LZ_RECEIVE, 0x001d_3567);
    assert_eq!(LZ_V2_LZ_RECEIVE, 0x1313_7d65);
    assert_eq!(CCIP_RECEIVE, 0x8557_2ffb);
    assert_eq!(WORMHOLE_RECEIVE, 0x529d_ca32);
    assert_eq!(HYPERLANE_HANDLE, 0x56d5_d475);
}

#[test]
fn inverted_endpoint_guard_is_not_certified_as_protected() {
    for &(selector, name) in BRIDGE_RECEIVERS {
        let report = analyze_bridge_governance(&bridge_contract(
            selector,
            BridgeGuardMode::InvertedEndpoint,
        ));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        let unprotected = find_code(&report, "UnprotectedBridgeReceiver");
        assert_eq!(unprotected.len(), 1, "{name}");
        assert_eq!(unprotected[0].severity, Severity::Critical, "{name}");
        assert!(
            find_code(&report, "MissingTrustedRemoteCheck").is_empty(),
            "{name}"
        );
    }
}

#[test]
fn safe_enable_module_mapping_guard_is_not_a_self_call() {
    let entries = [
        (SAFE_ENABLE_MODULE, "fx_enable"),
        (SAFE_GET_THRESHOLD, "fx_threshold"),
    ];
    let code = build_contract(&entries, |asm| {
        asm.label("fx_enable");
        emit_caller_mapping_guard(asm, 0x00, "fx_enable_fail");
        asm.op(0x00);
        emit_fail_block(asm, "fx_enable_fail");
        asm.label("fx_threshold");
        asm.push0();
        asm.op(0x54);
        asm.op(0x00);
    });
    let report = analyze_bridge_governance(&code);
    assert_eq!(report.protocol, ProtocolKind::GnosisSafeMultisig);
    let findings = find_code(&report, "UnprotectedEnableModule");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].function, "enableModule");
}

#[test]
fn timelock_update_delay_requires_self_call_or_role_guard() {
    let report = analyze_bridge_governance(&timelock_contract(false, true));
    let findings = find_code(&report, "UnprotectedUpdateDelay");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].function, "updateDelay");

    let entries = [
        (TIMELOCK_UPDATE_DELAY, "tl_update"),
        (TIMELOCK_GET_MIN_DELAY, "tl_get"),
    ];
    let code = build_contract(&entries, |asm| {
        asm.label("tl_update");
        emit_self_call_guard(asm, "tl_update_fail");
        asm.op(0x00);
        emit_fail_block(asm, "tl_update_fail");
        asm.label("tl_get");
        asm.push1(0x02);
        asm.op(0x54);
        asm.op(0x00);
    });
    let report = analyze_bridge_governance(&code);
    assert_eq!(report.protocol, ProtocolKind::GovernanceTimelock);
    assert!(find_code(&report, "UnprotectedUpdateDelay").is_empty());
    assert!(find_code(&report, "MissingRoleGuard").is_empty());
}

#[test]
fn timelock_execute_timestamp_only_in_event_still_missing_delay() {
    let entries = [
        (TIMELOCK_EXECUTE, "tl_execute"),
        (TIMELOCK_GET_MIN_DELAY, "tl_get"),
    ];
    let code = build_contract(&entries, |asm| {
        asm.label("tl_execute");
        emit_caller_mapping_guard(asm, 0x01, "tl_execute_fail");
        // TIMESTAMP compared then discarded, then used in a LOG1 event, then an unrelated
        // conditional revert branch. None of this is a timelock delay guard.
        asm.op(0x42);
        asm.push1(0x01);
        asm.op(0x14);
        asm.op(0x50);
        asm.op(0x42);
        asm.push0();
        asm.push0();
        asm.op(0xa1);
        asm.op(0x34);
        asm.op(0x15);
        asm.jumpi("tl_execute_fail");
        emit_call(asm);
        asm.op(0x00);
        emit_fail_block(asm, "tl_execute_fail");
        asm.label("tl_get");
        asm.push1(0x02);
        asm.op(0x54);
        asm.op(0x00);
    });
    let report = analyze_bridge_governance(&code);
    assert_eq!(report.protocol, ProtocolKind::GovernanceTimelock);
    assert!(find_code(&report, "MissingRoleGuard").is_empty());
    let missing = find_code(&report, "MissingTimelockDelay");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, Severity::Critical);
}

#[test]
fn timelock_execute_delay_without_ready_nonzero_guard_is_flagged() {
    let entries = [
        (TIMELOCK_EXECUTE, "tl_execute"),
        (TIMELOCK_GET_MIN_DELAY, "tl_get"),
    ];
    let code = build_contract(&entries, |asm| {
        asm.label("tl_execute");
        emit_caller_mapping_guard(asm, 0x01, "tl_execute_fail");
        emit_delay_only_guard(asm, 0x02, "tl_execute_fail");
        emit_call(asm);
        asm.op(0x00);
        emit_fail_block(asm, "tl_execute_fail");
        asm.label("tl_get");
        asm.push1(0x02);
        asm.op(0x54);
        asm.op(0x00);
    });
    let report = analyze_bridge_governance(&code);
    let missing = find_code(&report, "MissingTimelockDelay");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, Severity::Critical);
}

#[test]
fn bridge_receiver_unrelated_sload_still_missing_trusted_remote() {
    for &(selector, name) in BRIDGE_RECEIVERS {
        let report =
            analyze_bridge_governance(&bridge_contract(selector, BridgeGuardMode::UnrelatedSload));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        let missing = find_code(&report, "MissingTrustedRemoteCheck");
        assert_eq!(missing.len(), 1, "{name}");
        assert_eq!(missing[0].severity, Severity::High, "{name}");
        assert!(
            find_code(&report, "UnprotectedBridgeReceiver").is_empty(),
            "{name}"
        );
    }
}

#[test]
fn bridge_vyper_trusted_remote_mapping_is_supported() {
    for selector in [
        LZ_V1_LZ_RECEIVE,
        LZ_V2_LZ_RECEIVE,
        CCIP_RECEIVE,
        WORMHOLE_RECEIVE,
        HYPERLANE_HANDLE,
    ] {
        let report = analyze_bridge_governance(&bridge_contract(
            selector,
            BridgeGuardMode::VyperTrustedRemote,
        ));
        assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
        assert_eq!(report.findings, Vec::new(), "0x{selector:08x}");
    }
}

#[test]
fn layerzero_v2_and_hyperlane_trusted_remote_both_mapping_orders() {
    for selector in [LZ_V2_LZ_RECEIVE, HYPERLANE_HANDLE] {
        for mode in [BridgeGuardMode::Full, BridgeGuardMode::VyperTrustedRemote] {
            let report = analyze_bridge_governance(&bridge_contract(selector, mode));
            assert_eq!(report.protocol, ProtocolKind::CrossChainBridgeReceiver);
            assert_eq!(report.findings, Vec::new(), "0x{selector:08x}");
        }
    }
}
