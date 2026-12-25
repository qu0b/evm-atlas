//! Stage-3 research prototype: Permit2 integration, arbitrary-`from` drain, and
//! intent/orderbook settlement security auditor.
//!
//! This file is intentionally self-contained in an integration test so that the
//! research prototype does not touch `crates/evm-re/src/`. It uses only the
//! public `evm_re` disassembly, CFG, dispatch, and hashing APIs.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

/// Canonical Permit2 deployment: 0x000000000022D473030F116dDEE9F6B43aC78BA3.
const PERMIT2_ADDRESS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xd4, 0x73, 0x03, 0x0f, 0x16, 0x1d, 0xde, 0xe9, 0xf6, 0xb4,
    0x3a, 0xc7, 0x8b, 0xa3,
];

/// Verified Permit2 `AllowanceTransfer.transferFrom(address,address,uint160,address)`.
const SEL_TRANSFER_FROM: [u8; 4] = [0x36, 0xc7, 0x85, 0x16];
/// Verified Permit2 `AllowanceTransfer.transferFrom((address,address,uint160,address)[])`.
const SEL_TRANSFER_FROM_BATCH: [u8; 4] = [0x0d, 0x58, 0xb1, 0xdb];
/// Verified Permit2 `SignatureTransfer.permitTransferFrom(...)`.
const SEL_PERMIT_TRANSFER_FROM: [u8; 4] = [0x30, 0xf2, 0x8b, 0x7a];
/// Verified Permit2 `SignatureTransfer.permitWitnessTransferFrom(...)`.
const SEL_PERMIT_WITNESS_TRANSFER_FROM: [u8; 4] = [0x13, 0x7c, 0x29, 0xfe];

/// Seaport `fulfillBasicOrder(...)`.
const SEL_FULFILL_BASIC_ORDER: [u8; 4] = [0xfb, 0x0f, 0x3e, 0xe1];
/// Seaport `fulfillOrder(...)`.
const SEL_FULFILL_ORDER: [u8; 4] = [0xb3, 0xa3, 0x4c, 0x4c];
/// Seaport `fulfillBasicOrder_efficient_6GL6yc(...)` selector.
const SEL_FULFILL_BASIC_ORDER_EFFICIENT: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// `isValidSignature(bytes32,bytes)` (ERC-1271 / EIP-1271).
const SEL_IS_VALID_SIGNATURE: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

/// Common `reactorCallback` selectors observed for UniswapX-style reactors.
const REACTOR_CALLBACK_SELECTORS: [[u8; 4]; 3] = [
    [0x58, 0x5d, 0xa6, 0x28], // reactorCallback(((address,address,...)[],bytes)
    [0x2f, 0x76, 0x93, 0x99], // reactorCallback()
    [0xa9, 0x97, 0x5a, 0x1d], // reactorCallback(uint256)
];

const MAX_FUNCTIONS: usize = 128;
const MAX_STEPS_PER_FUNCTION: usize = 4_096;
const MAX_TOTAL_STEPS: usize = 48_000;
const MAX_STACK: usize = 512;
const MAX_MEM_BYTES: usize = 65_536;
const MAX_COPY_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Critical,
    High,
    Medium,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub function_selector: String,
    pub pc: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permit2CallSite {
    pub function_selector: String,
    pub pc: usize,
    pub selector: String,
    pub kind: String,
    pub from_source: String,
    pub safe: bool,
    #[serde(default)]
    pub privileged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderReplayCheck {
    pub function_selector: String,
    pub has_keccak: bool,
    pub has_sload: bool,
    pub has_sstore: bool,
    pub has_guarded_branch: bool,
    pub has_deadline: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub schema_version: u32,
    pub codehash: String,
    pub bytecode_len: usize,
    pub classification: String,
    pub permit2_calls: Vec<Permit2CallSite>,
    pub order_replay_checks: Vec<OrderReplayCheck>,
    pub findings: Vec<Finding>,
}

/// Run the Stage-3 research security audit on runtime bytecode and return a
/// deterministic structured report.
pub fn analyze_permit2_intent(bytecode: &[u8]) -> SecurityReport {
    let (exec_slice, _metadata) = strip_metadata(bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut functions: Vec<(String, usize)> = dispatch
        .functions
        .iter()
        .map(|f| (f.selector.clone(), f.entry_pc))
        .collect();
    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        functions.push(("fallback".to_string(), 0));
    }
    functions.truncate(MAX_FUNCTIONS);

    let mut budget = MAX_TOTAL_STEPS;
    let mut audits = Vec::new();
    for (selector, entry_pc) in functions {
        if budget == 0 {
            break;
        }
        audits.push(audit_function(
            &insns,
            &cfg,
            &selector,
            entry_pc,
            &mut budget,
        ));
    }

    let mut permit2_calls: Vec<Permit2CallSite> = Vec::new();
    let mut replay_checks: Vec<OrderReplayCheck> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();

    let mut has_seaport_selector = false;
    let mut has_settlement_function = false;
    let mut has_reactor_callback = false;
    let mut has_any_permit2_call = false;

    for audit in &audits {
        let sel_bytes = parse_selector4(&audit.selector);
        let is_seaport = sel_bytes.is_some_and(|s| {
            s == SEL_FULFILL_BASIC_ORDER
                || s == SEL_FULFILL_ORDER
                || s == SEL_FULFILL_BASIC_ORDER_EFFICIENT
        });
        let is_reactor_callback =
            sel_bytes.is_some_and(|s| REACTOR_CALLBACK_SELECTORS.contains(&s));
        let has_signature_check = audit.has_ecrecover || audit.has_is_valid_signature;
        let is_settlement =
            is_seaport || (!is_reactor_callback && audit.has_keccak && has_signature_check);

        has_seaport_selector |= is_seaport;
        has_reactor_callback |= is_reactor_callback;
        has_settlement_function |= is_settlement;

        for call in &audit.calls {
            has_any_permit2_call = true;
            permit2_calls.push(call.clone());
            let is_permit2_transfer_from =
                call.selector == "0x36c78516" || call.selector == "0x0d58b1db";
            if is_permit2_transfer_from && call.from_source == "calldata" && !call.safe {
                if call.privileged {
                    findings.push(Finding {
                        code: "PrivilegedPermit2FromDrain".to_string(),
                        severity: Severity::Medium,
                        function_selector: audit.selector.clone(),
                        pc: Some(call.pc),
                        detail: format!(
                            "privileged function {} forwards calldata-controlled `from` to Permit2 {} at PC {}",
                            audit.selector, call.kind, call.pc
                        ),
                    });
                } else {
                    findings.push(Finding {
                        code: "ArbitraryPermit2FromDrain".to_string(),
                        severity: Severity::Critical,
                        function_selector: audit.selector.clone(),
                        pc: Some(call.pc),
                        detail: format!(
                            "public function {} forwards calldata-controlled `from` to Permit2 {} at PC {}",
                            audit.selector, call.kind, call.pc
                        ),
                    });
                }
            }
        }

        if is_settlement {
            let replay_ok = audit.has_keccak
                && audit.has_sload
                && audit.has_sstore
                && audit.has_replay_branch
                && audit.sload_before_sstore;
            replay_checks.push(OrderReplayCheck {
                function_selector: audit.selector.clone(),
                has_keccak: audit.has_keccak,
                has_sload: audit.has_sload,
                has_sstore: audit.has_sstore,
                has_guarded_branch: audit.has_replay_branch,
                has_deadline: audit.has_deadline_guard,
                passed: replay_ok && audit.has_deadline_guard,
            });
            if !replay_ok {
                findings.push(Finding {
                    code: "MissingOrderReplayGuard".to_string(),
                    severity: Severity::Critical,
                    function_selector: audit.selector.clone(),
                    pc: Some(audit.entry_pc),
                    detail: format!(
                        "order settlement function {} lacks a keccak-keyed SLOAD+SSTORE replay guard",
                        audit.selector
                    ),
                });
            }
            if !audit.has_deadline_guard {
                findings.push(Finding {
                    code: "MissingOrderDeadline".to_string(),
                    severity: Severity::Medium,
                    function_selector: audit.selector.clone(),
                    pc: Some(audit.entry_pc),
                    detail: format!(
                        "order settlement function {} lacks a TIMESTAMP deadline guard",
                        audit.selector
                    ),
                });
            }
        }

        if is_reactor_callback && !audit.has_caller_guard {
            findings.push(Finding {
                code: "MissingReactorCallbackCallerGuard".to_string(),
                severity: Severity::High,
                function_selector: audit.selector.clone(),
                pc: Some(audit.entry_pc),
                detail: format!(
                    "reactorCallback {} does not verify CALLER against the trusted reactor",
                    audit.selector
                ),
            });
        }
    }

    permit2_calls.sort_by(|a, b| {
        a.function_selector
            .cmp(&b.function_selector)
            .then(a.pc.cmp(&b.pc))
            .then(a.selector.cmp(&b.selector))
            .then(a.from_source.cmp(&b.from_source))
            .then(a.privileged.cmp(&b.privileged))
    });
    permit2_calls.dedup();

    replay_checks.sort_by(|a, b| a.function_selector.cmp(&b.function_selector));
    replay_checks.dedup();

    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then(a.code.cmp(&b.code))
            .then(a.function_selector.cmp(&b.function_selector))
            .then(a.pc.cmp(&b.pc))
    });
    findings.dedup_by(|a, b| {
        a.code == b.code && a.function_selector == b.function_selector && a.pc == b.pc
    });

    let classification = if has_seaport_selector {
        "SeaportMarketplace"
    } else if has_settlement_function || has_reactor_callback {
        "IntentSettlement"
    } else if has_any_permit2_call {
        "Permit2Consumer"
    } else {
        "Other"
    };

    SecurityReport {
        schema_version: 1,
        codehash: keccak256_hex(bytecode),
        bytecode_len: bytecode.len(),
        classification: classification.to_string(),
        permit2_calls,
        order_replay_checks: replay_checks,
        findings,
    }
}

/// Deterministic pretty-printed JSON rendering of a security report.
pub fn render_json(report: &SecurityReport) -> String {
    serde_json::to_string_pretty(report)
        .unwrap_or_else(|_| "{\"error\":\"serialization_failed\"}".to_string())
}

fn parse_selector4(s: &str) -> Option<[u8; 4]> {
    let hex_str = s.strip_prefix("0x")?;
    if hex_str.len() != 8 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(arr)
}

#[derive(Default)]
struct FunctionAudit {
    selector: String,
    entry_pc: usize,
    calls: Vec<Permit2CallSite>,
    has_keccak: bool,
    has_sload: bool,
    has_sstore: bool,
    has_replay_branch: bool,
    sload_before_sstore: bool,
    has_deadline_guard: bool,
    has_ecrecover: bool,
    has_is_valid_signature: bool,
    has_caller_guard: bool,
}

fn audit_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    selector: &str,
    entry_pc: usize,
    budget: &mut usize,
) -> FunctionAudit {
    let mut audit = FunctionAudit {
        selector: selector.to_string(),
        entry_pc,
        ..FunctionAudit::default()
    };

    let (mut reachable, _) =
        evm_re::cfa::CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 256);
    let mut visited_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut call_sites: BTreeSet<(usize, String, String, String, bool, bool)> = BTreeSet::new();
    let mut has_ecrecover = false;

    let mut queue: VecDeque<(usize, ExecState)> = VecDeque::new();
    queue.push_back((entry_pc, ExecState::default()));
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut steps = 0usize;

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if steps >= MAX_STEPS_PER_FUNCTION || *budget == 0 {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let visit_count = visits.entry(block_pc).or_insert(0);
        if *visit_count >= 8 {
            continue;
        }
        *visit_count += 1;
        visited_blocks.insert(block_pc);

        let mut halted = false;
        for insn in &insns[block.insn_start..block.insn_end] {
            if steps >= MAX_STEPS_PER_FUNCTION || *budget == 0 {
                halted = true;
                break;
            }
            steps += 1;
            *budget = budget.saturating_sub(1);
            exec_insn(insn, &mut state, &mut has_ecrecover);
            if let Some(call) = &state.last_call
                && call.0 == insn.pc
            {
                call_sites.insert((
                    call.0,
                    call.1.clone(),
                    call.2.clone(),
                    call.3.clone(),
                    call.4,
                    call.5,
                ));
            }
            if state.stack.len() > MAX_STACK {
                halted = true;
                break;
            }
        }
        if halted {
            continue;
        }
        if block.ends_with_revert
            || block.ends_with_return
            || block.ends_with_stop
            || block.edges.is_empty()
        {
            continue;
        }

        let branch_cond = state.last_branch.clone();
        let edge_reverts: Vec<bool> = block
            .edges
            .iter()
            .map(|edge| leads_to_revert(cfg, edge.target_pc, 4, &mut BTreeSet::new()))
            .collect();
        let any_continue_edge = edge_reverts.iter().any(|reverts| !*reverts);

        if let Some(cond) = &branch_cond
            && let AVal::Pred(pred, neg) = cond
        {
            for (idx, edge) in block.edges.iter().enumerate() {
                if !matches!(
                    edge.kind,
                    EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
                ) {
                    continue;
                }
                let edge_is_true = matches!(edge.kind, EdgeKind::ConditionalJumpTrue);
                let pred_holds = edge_is_true != *neg;
                // A safe deadline guard reverts specifically on the expired
                // condition `TIMESTAMP > deadline` (or timestamp >= deadline+1).
                if edge_reverts[idx]
                    && pred_holds
                    && any_continue_edge
                    && matches!(pred, Pred::TimestampGtConst(_))
                {
                    audit.has_deadline_guard = true;
                }
            }
        }

        for (idx, edge) in block.edges.iter().enumerate() {
            if !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            let mut next_state = state.clone();
            if let Some(cond) = &branch_cond
                && matches!(
                    edge.kind,
                    EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
                )
                && !edge_reverts[idx]
                && let AVal::Pred(pred, neg) = cond
            {
                let other_reverts = block.edges.iter().enumerate().any(|(j, other)| {
                    j != idx
                        && matches!(
                            other.kind,
                            EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
                        )
                        && edge_reverts[j]
                });
                if other_reverts {
                    let edge_is_true = matches!(edge.kind, EdgeKind::ConditionalJumpTrue);
                    let pred_holds = edge_is_true != *neg;
                    if pred_holds {
                        match pred {
                            Pred::CallerEqCalldataFrom(off) if *off >= 4 => {
                                next_state.guards.insert(GuardFact::FromCalldata(*off));
                            }
                            Pred::CallerEqConst(word) if word.iter().any(|&b| b != 0) => {
                                next_state.guards.insert(GuardFact::ConstAddress(*word));
                                audit.has_caller_guard = true;
                            }
                            Pred::CallerEqStorage(_) => {
                                next_state.guards.insert(GuardFact::StorageAddress);
                                audit.has_caller_guard = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            queue.push_back((edge.target_pc, next_state));
        }
    }

    for (pc, sel_hex, kind, from_source, safe, privileged) in call_sites {
        audit.calls.push(Permit2CallSite {
            function_selector: selector.to_string(),
            pc,
            selector: sel_hex,
            kind,
            from_source,
            safe,
            privileged,
        });
    }
    audit.calls.sort_by(|a, b| {
        a.pc.cmp(&b.pc)
            .then(a.selector.cmp(&b.selector))
            .then(a.from_source.cmp(&b.from_source))
            .then(a.privileged.cmp(&b.privileged))
    });

    reachable.extend(visited_blocks.iter().copied());

    // Aggregate opcode/guard evidence over blocks reachable from this function entry.
    let mut min_sload_pc: Option<usize> = None;
    let mut max_sstore_pc: Option<usize> = None;
    for pc in &reachable {
        let Some(blk) = cfg.blocks.get(pc) else {
            continue;
        };
        let slice = &insns[blk.insn_start..blk.insn_end];
        let mut has_keccak = false;
        let mut has_sload = false;
        let mut has_sstore = false;
        let mut has_jumpi = false;
        let mut has_valid_sig_selector = false;
        let mut slot_has_sload = false;

        for insn in slice {
            match insn.opcode.byte {
                0x20 => has_keccak = true,
                0x54 => {
                    has_sload = true;
                    slot_has_sload = true;
                    min_sload_pc = Some(min_sload_pc.map_or(insn.pc, |v| v.min(insn.pc)));
                }
                0x55 => {
                    has_sstore = true;
                    max_sstore_pc = Some(max_sstore_pc.map_or(insn.pc, |v| v.max(insn.pc)));
                }
                0x57 => has_jumpi = true,
                0x60..=0x63 => {
                    has_valid_sig_selector |=
                        insn.imm_as_selector4() == Some(SEL_IS_VALID_SIGNATURE);
                }
                _ => {}
            }
        }

        if has_keccak {
            audit.has_keccak = true;
        }
        if has_sload {
            audit.has_sload = true;
        }
        if has_sstore {
            audit.has_sstore = true;
        }
        if has_valid_sig_selector {
            audit.has_is_valid_signature = true;
        }

        let branch_leads_to_revert = has_jumpi
            && blk
                .edges
                .iter()
                .any(|edge| leads_to_revert(cfg, edge.target_pc, 3, &mut BTreeSet::new()));

        if slot_has_sload && branch_leads_to_revert {
            audit.has_replay_branch = true;
        }
    }

    audit.has_ecrecover = has_ecrecover;
    audit.sload_before_sstore = match (min_sload_pc, max_sstore_pc) {
        (Some(read_pc), Some(write_pc)) => read_pc < write_pc,
        _ => false,
    };
    audit
}

/// True when control from `pc` unconditionally reaches a REVERT without
/// passing through another conditional branch. This keeps a later, unrelated
/// guard branch from making every predecessor look like a revert path.
fn leads_to_revert(
    cfg: &ControlFlowGraph,
    pc: usize,
    depth: usize,
    visited: &mut BTreeSet<usize>,
) -> bool {
    if !visited.insert(pc) {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.ends_with_return
        || block.ends_with_stop
        || block.edges.is_empty()
        || depth == 0
        || block.edges.iter().any(|edge| {
            matches!(
                edge.kind,
                EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
            )
        })
    {
        return false;
    }
    block.edges.iter().all(|edge| {
        let mut branch_visited = visited.clone();
        leads_to_revert(cfg, edge.target_pc, depth - 1, &mut branch_visited)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MemByte {
    Const(u8),
    CallerWord(usize),
    CalldataWord { load_offset: u64, byte: usize },
    CalldataSlice(u64),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pred {
    CallerEqCalldataFrom(u64),
    CallerEqConst([u8; 32]),
    CallerEqStorage(Option<u64>),
    TimestampGtConst([u8; 32]),
    TimestampLtConst([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GuardFact {
    FromCalldata(u64),
    ConstAddress([u8; 32]),
    StorageAddress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AVal {
    Unknown,
    Const([u8; 32]),
    Caller,
    Address,
    CalldataLoad(Option<u64>),
    CalldataSize,
    Timestamp,
    Sload(Option<u64>),
    Pred(Pred, bool),
}

impl AVal {
    fn from_u64(v: u64) -> Self {
        let mut word = [0u8; 32];
        word[24..32].copy_from_slice(&v.to_be_bytes());
        AVal::Const(word)
    }

    fn as_word(&self) -> Option<[u8; 32]> {
        match self {
            AVal::Const(word) => Some(*word),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        let word = self.as_word()?;
        if word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&word[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }
}

#[derive(Clone, Debug, Default)]
struct ExecState {
    stack: Vec<AVal>,
    mem: BTreeMap<usize, MemByte>,
    storage_const: BTreeMap<u64, [u8; 32]>,
    guards: BTreeSet<GuardFact>,
    last_call: Option<(usize, String, String, String, bool, bool)>,
    last_branch: Option<AVal>,
}

impl ExecState {
    fn pop(&mut self) -> AVal {
        self.stack.pop().unwrap_or(AVal::Unknown)
    }

    fn push(&mut self, v: AVal) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(v);
        }
    }
}

fn exec_insn(insn: &Instruction, state: &mut ExecState, has_ecrecover: &mut bool) {
    state.last_call = None;
    state.last_branch = None;
    let b = insn.opcode.byte;
    match b {
        0x5f => state.push(AVal::from_u64(0)),
        0x60..=0x7f => {
            if let Some(word) = insn.imm_as_word32() {
                state.push(AVal::Const(word));
            } else {
                state.push(AVal::Unknown);
            }
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let val = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                AVal::Unknown
            };
            state.push(val);
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            let len = state.stack.len();
            if len > depth {
                state.stack.swap(len - 1, len - 1 - depth);
            }
        }
        0x50 => {
            let _ = state.pop();
        }
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18
        | 0x1b | 0x1c => {
            let top = state.pop();
            let next = state.pop();
            state.push(binop(b, &top, &next));
        }
        0x15 | 0x19 => {
            let val = state.pop();
            state.push(unop(b, &val));
        }
        0x30 => state.push(AVal::Address),
        0x33 => state.push(AVal::Caller),
        0x35 => {
            let off = state.pop();
            state.push(AVal::CalldataLoad(off.as_u64()));
        }
        0x36 => state.push(AVal::CalldataSize),
        0x37 => {
            let dest = state.pop().as_usize();
            let src = state.pop().as_u64();
            let size = state.pop().as_usize();
            if let (Some(dest), Some(src), Some(size)) = (dest, src, size)
                && size <= MAX_COPY_BYTES
                && dest.saturating_add(size) <= MAX_MEM_BYTES
            {
                for i in 0..size {
                    state.mem.insert(
                        dest + i,
                        MemByte::CalldataSlice(src.saturating_add(i as u64)),
                    );
                }
            }
        }
        0x51 => {
            let off = state.pop().as_usize();
            let val = off.map_or(AVal::Unknown, |o| load_word(state, o));
            state.push(val);
        }
        0x52 => {
            let off = state.pop().as_usize();
            let val = state.pop();
            if let Some(o) = off {
                store_word(state, o, &val);
            }
        }
        0x53 => {
            let off = state.pop().as_usize();
            let val = state.pop();
            if let Some(o) = off
                && o < MAX_MEM_BYTES
            {
                let byte = match val {
                    AVal::Const(w) => MemByte::Const(w[31]),
                    AVal::Caller => MemByte::CallerWord(31),
                    AVal::CalldataLoad(Some(lo)) => MemByte::CalldataWord {
                        load_offset: lo,
                        byte: 31,
                    },
                    _ => MemByte::Unknown,
                };
                state.mem.insert(o, byte);
            }
        }
        0x20 => {
            let _off = state.pop();
            let _size = state.pop();
            state.push(AVal::Unknown);
        }
        0x42 => state.push(AVal::Timestamp),
        0x54 => {
            let slot = state.pop();
            let slot_u = slot.as_u64();
            let val = slot_u
                .and_then(|s| state.storage_const.get(&s).copied())
                .map_or(AVal::Sload(slot_u), AVal::Const);
            state.push(val);
        }
        0x55 => {
            let slot = state.pop();
            let val = state.pop();
            if let Some(s) = slot.as_u64() {
                match val {
                    AVal::Const(word) => {
                        state.storage_const.insert(s, word);
                    }
                    _ => {
                        state.storage_const.remove(&s);
                    }
                }
            }
        }
        0x56 => {
            let _dest = state.pop();
        }
        0x57 => {
            let _dest = state.pop();
            let cond = state.pop();
            state.last_branch = Some(cond);
        }
        0xf1 => {
            let _gas = state.pop();
            let to = state.pop();
            let _value = state.pop();
            let in_off = state.pop();
            let _in_size = state.pop();
            let _out_off = state.pop();
            let _out_size = state.pop();
            inspect_call(insn, state, &to, &in_off, true, has_ecrecover);
            state.push(AVal::Unknown);
        }
        0xf2 => {
            let _gas = state.pop();
            let _to = state.pop();
            let _value = state.pop();
            let _in_off = state.pop();
            let _in_size = state.pop();
            let _out_off = state.pop();
            let _out_size = state.pop();
            state.push(AVal::Unknown);
        }
        0xfa => {
            let _gas = state.pop();
            let to = state.pop();
            let in_off = state.pop();
            let _in_size = state.pop();
            let _out_off = state.pop();
            let _out_size = state.pop();
            inspect_call(insn, state, &to, &in_off, false, has_ecrecover);
            state.push(AVal::Unknown);
        }
        0xf4 => {
            let _gas = state.pop();
            let _to = state.pop();
            let _in_off = state.pop();
            let _in_size = state.pop();
            let _out_off = state.pop();
            let _out_size = state.pop();
            state.push(AVal::Unknown);
        }
        0xf0 | 0xf5 => {
            for _ in 0..insn.opcode.inputs {
                let _ = state.pop();
            }
            state.push(AVal::Unknown);
        }
        0xfd | 0xf3 => {
            let _a = state.pop();
            let _b = state.pop();
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.push(AVal::Unknown);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FromInfo {
    source: &'static str,
    calldata_offsets: Vec<Option<u64>>,
}

impl FromInfo {
    fn caller() -> Self {
        Self {
            source: "caller",
            calldata_offsets: Vec::new(),
        }
    }

    fn unknown() -> Self {
        Self {
            source: "unknown",
            calldata_offsets: Vec::new(),
        }
    }

    fn not_applicable() -> Self {
        Self {
            source: "not_applicable",
            calldata_offsets: Vec::new(),
        }
    }
}

fn inspect_call(
    insn: &Instruction,
    state: &mut ExecState,
    to: &AVal,
    in_off: &AVal,
    is_call: bool,
    has_ecrecover: &mut bool,
) {
    let mut target_is_permit2 = false;
    match to {
        AVal::Const(word) => {
            let low20: [u8; 20] = word[12..32].try_into().unwrap_or([0u8; 20]);
            if low20[..19].iter().all(|&x| x == 0) && low20[19] == 1 {
                *has_ecrecover = true;
            }
            if low20 == PERMIT2_ADDRESS {
                target_is_permit2 = true;
            }
        }
        // A storage-loaded address (e.g. an immutable/storage Permit2 config
        // slot) cannot be resolved from bytecode alone; de-anonymize it when
        // the callee payload is a known Permit2 selector.
        AVal::Sload(_) => target_is_permit2 = true,
        _ => {}
    }
    if !is_call || !target_is_permit2 {
        return;
    }
    let Some(offset) = in_off.as_usize() else {
        return;
    };
    let Some(sel) = read_mem_selector(state, offset) else {
        return;
    };
    let (kind, from, auto_safe) = match sel {
        SEL_TRANSFER_FROM => {
            let from = classify_mem_source(state, offset.saturating_add(4));
            ("transferFrom", from, false)
        }
        SEL_TRANSFER_FROM_BATCH => {
            let from = classify_batch_from(state, offset);
            ("transferFromBatch", from, false)
        }
        SEL_PERMIT_TRANSFER_FROM => ("permitTransferFrom", FromInfo::not_applicable(), true),
        SEL_PERMIT_WITNESS_TRANSFER_FROM => (
            "permitWitnessTransferFrom",
            FromInfo::not_applicable(),
            true,
        ),
        _ => return,
    };
    let (safe, privileged) = if auto_safe || from.source == "caller" {
        (true, false)
    } else if from.source == "calldata" {
        let verified = !from.calldata_offsets.is_empty()
            && from.calldata_offsets.iter().all(|maybe_offset| {
                maybe_offset.is_some_and(|o| state.guards.contains(&GuardFact::FromCalldata(o)))
            });
        let privileged = !verified
            && state
                .guards
                .iter()
                .any(|g| matches!(g, GuardFact::ConstAddress(_) | GuardFact::StorageAddress));
        (verified, privileged)
    } else {
        (false, false)
    };
    state.last_call = Some((
        insn.pc,
        format!("0x{}", hex::encode(sel)),
        kind.to_string(),
        from.source.to_string(),
        safe,
        privileged,
    ));
}

fn read_mem_byte(state: &ExecState, offset: usize) -> MemByte {
    state.mem.get(&offset).cloned().unwrap_or(MemByte::Const(0))
}

fn read_mem_selector(state: &ExecState, offset: usize) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        match read_mem_byte(state, offset.saturating_add(i)) {
            MemByte::Const(b) => *slot = b,
            _ => return None,
        }
    }
    Some(out)
}

fn classify_mem_source(state: &ExecState, offset: usize) -> FromInfo {
    let mut all_caller = true;
    let mut all_calldata = true;
    let mut calldata_offset: Option<u64> = None;
    let mut all_slice = true;
    let mut slice_start: Option<u64> = None;

    for i in 0..32 {
        match read_mem_byte(state, offset.saturating_add(i)) {
            MemByte::CallerWord(idx) if idx == i => {}
            _ => all_caller = false,
        }
        match read_mem_byte(state, offset.saturating_add(i)) {
            MemByte::CalldataWord { load_offset, byte } if byte == i => match calldata_offset {
                None => calldata_offset = Some(load_offset),
                Some(prev) if prev == load_offset => {}
                Some(_) => all_calldata = false,
            },
            _ => all_calldata = false,
        }
        match read_mem_byte(state, offset.saturating_add(i)) {
            MemByte::CalldataSlice(src) => match slice_start {
                None => slice_start = Some(src),
                Some(start) if src == start.saturating_add(i as u64) => {}
                Some(_) => all_slice = false,
            },
            _ => all_slice = false,
        }
    }

    if all_caller {
        return FromInfo::caller();
    }
    if all_calldata && calldata_offset.is_some_and(|o| o >= 4) {
        return FromInfo {
            source: "calldata",
            calldata_offsets: vec![calldata_offset],
        };
    }
    // Offset 0..32 is the function selector; argument slots start at byte 4.
    if all_slice && slice_start.is_some_and(|start| start >= 4) {
        return FromInfo {
            source: "calldata",
            calldata_offsets: vec![slice_start],
        };
    }
    FromInfo::unknown()
}

/// Classify the `from` fields of Permit2 batch
/// `transferFrom((address,address,uint160,address)[])`.
///
/// ABI layout relative to `base` (where the 4-byte selector lives):
///   base+4   : offset to the dynamic array (normally 0x20)
///   base+4+offset : array length
///   ...      : N static 128-byte transfer structs, `from` first in each.
fn classify_batch_from(state: &ExecState, base: usize) -> FromInfo {
    let args_start = base.saturating_add(4);
    let array_rel = load_word(state, args_start)
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0x20);
    let array_start = args_start.saturating_add(array_rel);
    let len = load_word(state, array_start).as_u64().unwrap_or(1);
    if len == 0 {
        return FromInfo::not_applicable();
    }
    let elem_base = array_start.saturating_add(32);
    let count = usize::try_from(len).unwrap_or(1).min(64);

    let mut all_caller = true;
    let mut calldata_offsets = Vec::new();
    for i in 0..count {
        let elem = elem_base.saturating_add(i.saturating_mul(128));
        let from = classify_mem_source(state, elem);
        if from.source != "caller" {
            all_caller = false;
        }
        if from.source == "calldata" {
            calldata_offsets.extend(from.calldata_offsets);
        }
    }

    if all_caller {
        FromInfo::caller()
    } else if !calldata_offsets.is_empty() {
        FromInfo {
            source: "calldata",
            calldata_offsets,
        }
    } else {
        FromInfo::unknown()
    }
}

fn load_word(state: &ExecState, off: usize) -> AVal {
    let mut word = [0u8; 32];
    let mut all_const = true;
    let mut all_caller = true;
    let mut all_calldata = true;
    let mut calldata_offset: Option<u64> = None;

    for (i, slot) in word.iter_mut().enumerate() {
        match read_mem_byte(state, off.saturating_add(i)) {
            MemByte::Const(b) => {
                *slot = b;
                all_caller = false;
                all_calldata = false;
            }
            MemByte::CallerWord(idx) => {
                all_const = false;
                all_calldata = false;
                if idx != i {
                    all_caller = false;
                }
            }
            MemByte::CalldataWord { load_offset, byte } => {
                all_const = false;
                all_caller = false;
                if byte != i {
                    all_calldata = false;
                }
                match calldata_offset {
                    None => calldata_offset = Some(load_offset),
                    Some(prev) if prev == load_offset => {}
                    Some(_) => all_calldata = false,
                }
            }
            MemByte::CalldataSlice(_) | MemByte::Unknown => {
                all_const = false;
                all_caller = false;
                all_calldata = false;
            }
        }
    }

    if all_const {
        AVal::Const(word)
    } else if all_caller {
        AVal::Caller
    } else if all_calldata {
        AVal::CalldataLoad(calldata_offset)
    } else {
        AVal::Unknown
    }
}

fn store_word(state: &mut ExecState, offset: usize, val: &AVal) {
    if offset.saturating_add(32) > MAX_MEM_BYTES {
        return;
    }
    for i in 0..32 {
        let byte = match val {
            AVal::Unknown => MemByte::Unknown,
            AVal::Const(word) => MemByte::Const(word[i]),
            AVal::Caller => MemByte::CallerWord(i),
            AVal::Address
            | AVal::CalldataSize
            | AVal::Timestamp
            | AVal::Sload(_)
            | AVal::Pred(_, _) => MemByte::Unknown,
            AVal::CalldataLoad(Some(load_offset)) => MemByte::CalldataWord {
                load_offset: *load_offset,
                byte: i,
            },
            AVal::CalldataLoad(None) => MemByte::Unknown,
        };
        state.mem.insert(offset + i, byte);
    }
}

fn binop(op: u8, top: &AVal, next: &AVal) -> AVal {
    if let (Some(a), Some(b)) = (top.as_word(), next.as_word()) {
        let res = match op {
            0x01 => Some(add_word(a, b)),
            0x02 => None,
            0x03 => Some(sub_word(a, b)),
            0x04 => div_word(a, b),
            0x06 => mod_word(a, b),
            0x0a => exp_word(a, b),
            0x10 => Some(cmp_word(a, b, |x, y| x < y)),
            0x11 => Some(cmp_word(a, b, |x, y| x > y)),
            0x14 => Some(cmp_word(a, b, |x, y| x == y)),
            0x16 => Some(and_word(a, b)),
            0x17 => Some(or_word(a, b)),
            0x18 => Some(xor_word(a, b)),
            0x1b => Some(shl_word(a, b)),
            0x1c => Some(shr_word(a, b)),
            _ => None,
        };
        if let Some(word) = res {
            return AVal::Const(word);
        }
    }

    let symbolic = match op {
        0x14 => symbolic_eq(top, next),
        0x10 => symbolic_lt(top, next),
        0x11 => symbolic_gt(top, next),
        _ => None,
    };
    if let Some(pred) = symbolic {
        return AVal::Pred(pred, false);
    }

    match op {
        0x16 => {
            if let Some(mask) = const_word(top).or_else(|| const_word(next)) {
                if mask.iter().all(|&x| x == 0) {
                    return AVal::from_u64(0);
                }
                if matches!(top, AVal::Caller | AVal::CalldataLoad(_) | AVal::Sload(_)) {
                    return top.clone();
                }
                if matches!(next, AVal::Caller | AVal::CalldataLoad(_) | AVal::Sload(_)) {
                    return next.clone();
                }
            }
            AVal::Unknown
        }
        0x17 => {
            if const_word(top).is_some_and(|w| w.iter().all(|&x| x == 0)) {
                return next.clone();
            }
            if const_word(next).is_some_and(|w| w.iter().all(|&x| x == 0)) {
                return top.clone();
            }
            AVal::Unknown
        }
        0x1c => {
            // SHR: top is shift amount, next is value.
            if const_word(top).is_some_and(|w| w.iter().all(|&x| x == 0)) {
                return next.clone();
            }
            if matches!(next, AVal::CalldataLoad(_)) {
                return next.clone();
            }
            AVal::Unknown
        }
        0x01 => {
            if const_word(top).is_some_and(|w| w.iter().all(|&x| x == 0)) {
                return next.clone();
            }
            if const_word(next).is_some_and(|w| w.iter().all(|&x| x == 0)) {
                return top.clone();
            }
            AVal::Unknown
        }
        _ => AVal::Unknown,
    }
}

fn symbolic_eq(top: &AVal, next: &AVal) -> Option<Pred> {
    match (top, next) {
        (AVal::Caller, AVal::CalldataLoad(Some(off)))
        | (AVal::CalldataLoad(Some(off)), AVal::Caller) => Some(Pred::CallerEqCalldataFrom(*off)),
        (AVal::Caller, AVal::Const(word)) | (AVal::Const(word), AVal::Caller) => {
            Some(Pred::CallerEqConst(*word))
        }
        (AVal::Caller, AVal::Sload(slot)) | (AVal::Sload(slot), AVal::Caller) => {
            Some(Pred::CallerEqStorage(*slot))
        }
        _ => None,
    }
}

/// EVM LT: top < next.
fn symbolic_lt(top: &AVal, next: &AVal) -> Option<Pred> {
    match (top, next) {
        (AVal::Timestamp, AVal::Const(c)) => Some(Pred::TimestampLtConst(*c)),
        (AVal::Const(c), AVal::Timestamp) => Some(Pred::TimestampGtConst(*c)),
        _ => None,
    }
}

/// EVM GT: top > next.
fn symbolic_gt(top: &AVal, next: &AVal) -> Option<Pred> {
    match (top, next) {
        (AVal::Timestamp, AVal::Const(c)) => Some(Pred::TimestampGtConst(*c)),
        (AVal::Const(c), AVal::Timestamp) => Some(Pred::TimestampLtConst(*c)),
        _ => None,
    }
}

fn unop(op: u8, val: &AVal) -> AVal {
    if op == 0x15
        && let AVal::Pred(pred, neg) = val
    {
        return AVal::Pred(pred.clone(), !*neg);
    }
    if let Some(word) = val.as_word() {
        match op {
            0x15 => {
                let zero = word.iter().all(|&b| b == 0);
                return AVal::from_u64(u64::from(zero));
            }
            0x19 => {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = !word[i];
                }
                return AVal::Const(out);
            }
            _ => {}
        }
    }
    AVal::Unknown
}

fn const_word(v: &AVal) -> Option<[u8; 32]> {
    v.as_word()
}

fn cmp_word(a: [u8; 32], b: [u8; 32], f: impl Fn([u8; 32], [u8; 32]) -> bool) -> [u8; 32] {
    let mut out = [0u8; 32];
    if f(a, b) {
        out[31] = 1;
    }
    out
}

fn and_word(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn or_word(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn xor_word(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn sub_word(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn add_word(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn div_word(a: [u8; 32], b: [u8; 32]) -> Option<[u8; 32]> {
    if b.iter().all(|&x| x == 0) {
        return Some([0u8; 32]);
    }
    // Only used for small constants in prototype paths.
    let av = a[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    let bv = b[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    if a[..24].iter().any(|&x| x != 0) || b[..24].iter().any(|&x| x != 0) || bv == 0 {
        return None;
    }
    AVal::from_u64(av / bv).as_word()
}

fn mod_word(a: [u8; 32], b: [u8; 32]) -> Option<[u8; 32]> {
    if b.iter().all(|&x| x == 0) {
        return Some([0u8; 32]);
    }
    let av = a[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    let bv = b[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    if a[..24].iter().any(|&x| x != 0) || b[..24].iter().any(|&x| x != 0) || bv == 0 {
        return None;
    }
    AVal::from_u64(av % bv).as_word()
}

fn exp_word(a: [u8; 32], b: [u8; 32]) -> Option<[u8; 32]> {
    let av = a[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    let bv = b[24..32].iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    if a[..24].iter().any(|&x| x != 0) || b[..24].iter().any(|&x| x != 0) || bv > 16 {
        return None;
    }
    AVal::from_u64(av.wrapping_pow(bv as u32)).as_word()
}

fn shl_word(shift: [u8; 32], value: [u8; 32]) -> [u8; 32] {
    let Some(s) = u256_to_usize(&shift) else {
        return [0u8; 32];
    };
    if s >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let byte_shift = s / 8;
    let bit_shift = s % 8;
    for (i, &v) in value.iter().enumerate() {
        if i < byte_shift {
            continue;
        }
        let dst = i - byte_shift;
        if bit_shift == 0 {
            out[dst] |= v;
        } else {
            out[dst] |= v << bit_shift;
            if dst > 0 {
                out[dst - 1] |= v >> (8 - bit_shift);
            }
        }
    }
    out
}

fn shr_word(shift: [u8; 32], value: [u8; 32]) -> [u8; 32] {
    let Some(s) = u256_to_usize(&shift) else {
        return [0u8; 32];
    };
    if s >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let byte_shift = s / 8;
    let bit_shift = s % 8;
    for (i, out_byte) in out.iter_mut().enumerate() {
        if i < byte_shift {
            continue;
        }
        let src = i - byte_shift;
        let v = value[src];
        if bit_shift == 0 {
            *out_byte |= v;
        } else {
            *out_byte |= v >> bit_shift;
            if src > 0 {
                *out_byte |= value[src - 1] << (8 - bit_shift);
            }
        }
    }
    out
}

fn u256_to_usize(word: &[u8; 32]) -> Option<usize> {
    if word[..24].iter().any(|&x| x != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    usize::try_from(u64::from_be_bytes(tail)).ok()
}

fn keccak_selector(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

// ---------------------------------------------------------------------------
// Minimal deterministic bytecode assembler used by the offline test fixtures.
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

    fn emit(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn push(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.emit(0x5f + bytes.len() as u8);
        self.raw(bytes);
    }

    fn push0(&mut self) {
        self.emit(0x5f);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.push(&sel);
    }

    fn push_label(&mut self, name: &str) {
        self.emit(0x61);
        let pos = self.code.len();
        self.code.push(0);
        self.code.push(0);
        self.fixups.push((pos, name.to_string()));
    }

    fn push_address(&mut self, addr: &[u8; 20], width: usize) {
        assert!((15..=32).contains(&width));
        let mut word = [0u8; 32];
        word[12..32].copy_from_slice(addr);
        self.push(&word[32 - width..]);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing asm label {label}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_dispatch(a: &mut Asm, entries: &[([u8; 4], &str)]) {
    // selector = calldataload(0) >> 224
    a.push0();
    a.emit(0x35);
    a.push(&[0xe0]);
    a.emit(0x1c);
    for (sel, label) in entries {
        a.emit(0x80); // DUP1
        a.push4(*sel);
        a.emit(0x14); // EQ
        a.push_label(label);
        a.emit(0x57); // JUMPI
    }
    a.push_label("revert");
    a.emit(0x56); // JUMP
}

fn emit_revert_block(a: &mut Asm) {
    a.label("revert");
    a.emit(0x5b); // JUMPDEST
    a.push0();
    a.push0();
    a.emit(0xfd); // REVERT
}

fn emit_selector_word(a: &mut Asm, sel: &[u8; 4]) {
    a.push(sel);
    a.push(&[0xe0]);
    a.emit(0x1b); // SHL
    a.push0();
    a.emit(0x52); // MSTORE
}

fn emit_permit2_call_tail(a: &mut Asm, permit2_addr: &[u8; 20], width: usize, in_size: u8) {
    a.push0(); // outSize
    a.push0(); // outOffset
    a.push(&[in_size]); // inSize
    a.push0(); // inOffset
    a.push0(); // value
    a.push_address(permit2_addr, width);
    a.emit(0x5a); // GAS
    a.emit(0xf1); // CALL
    a.emit(0x50); // POP success
    a.emit(0x00); // STOP
}

enum FromMode {
    Caller,
    Calldata4,
}

fn build_permit2_contract(
    router_sel: [u8; 4],
    permit_sel: [u8; 4],
    from: FromMode,
    address: &[u8; 20],
    width: usize,
) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    emit_selector_word(&mut a, &permit_sel);

    match from {
        FromMode::Caller => a.emit(0x33),
        FromMode::Calldata4 => {
            a.push(&[0x04]);
            a.emit(0x35); // CALLDATALOAD
        }
    }
    a.push(&[0x04]);
    a.emit(0x52); // mstore(4, from)

    a.emit(0x33);
    a.push(&[0x24]);
    a.emit(0x52); // mstore(0x24, caller)

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52); // mstore(0x44, amount)

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52); // mstore(0x64, token)

    emit_permit2_call_tail(&mut a, address, width, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn emit_order_hash_and_ecrecover(a: &mut Asm) {
    a.push(&[0x20]);
    a.push0();
    a.emit(0x20); // KECCAK256(order data)
    a.emit(0x50); // POP hash

    a.push(&[0x20]); // retSize
    a.push(&[0x20]); // retOffset
    a.push(&[0x80]); // argsSize
    a.push0(); // argsOffset
    a.push0(); // value
    a.push(&[0x01]); // ecrecover precompile
    a.emit(0x5a); // GAS
    a.emit(0xf1); // CALL
    a.emit(0x50); // POP success
}

fn emit_deadline_guard(a: &mut Asm) {
    a.push(&[0x20]); // deadline
    a.emit(0x42); // TIMESTAMP
    a.emit(0x11); // GT
    a.push_label("revert");
    a.emit(0x57); // JUMPI
}

fn emit_replay_guard(a: &mut Asm) {
    a.push(&[0x20]);
    a.push0();
    a.emit(0x20); // order hash
    a.push0();
    a.emit(0x52); // mstore(0, hash)

    a.push(&[0x05]);
    a.push(&[0x20]);
    a.emit(0x52); // mstore(0x20, replay mapping slot)

    a.push(&[0x40]);
    a.push0();
    a.emit(0x20); // keccak256(orderHash, slot)
    a.emit(0x80); // DUP1
    a.emit(0x54); // SLOAD
    a.push_label("revert");
    a.emit(0x57); // JUMPI if already filled
    a.push(&[0x01]);
    a.emit(0x90); // SWAP1
    a.emit(0x55); // SSTORE filled = true
}

fn build_settlement_contract(
    sel: [u8; 4],
    with_replay_guard: bool,
    with_deadline: bool,
) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "settle")]);
    a.label("settle");
    a.emit(0x5b);
    if with_deadline {
        emit_deadline_guard(&mut a);
    }
    emit_order_hash_and_ecrecover(&mut a);
    if with_replay_guard {
        emit_replay_guard(&mut a);
    }
    a.emit(0x00); // STOP
    emit_revert_block(&mut a);
    a.finish()
}

fn build_reactor_callback_contract(sel: [u8; 4], with_guard: bool) -> Vec<u8> {
    let reactor_address = [0x11u8; 20];
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "callback")]);
    a.label("callback");
    a.emit(0x5b);
    if with_guard {
        a.emit(0x33); // CALLER
        a.push_address(&reactor_address, 20);
        a.emit(0x14); // EQ
        a.emit(0x15); // ISZERO
        a.push_label("revert");
        a.emit(0x57); // JUMPI
    }
    a.emit(0x00); // STOP
    emit_revert_block(&mut a);
    a.finish()
}

fn build_plain_erc20() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(
        &mut a,
        &[
            ([0x18, 0x16, 0x0d, 0xdd], "total_supply"),
            ([0x70, 0xa0, 0x82, 0x31], "balance_of"),
            ([0xa9, 0x05, 0x9c, 0xbb], "transfer"),
        ],
    );
    a.label("total_supply");
    a.emit(0x5b);
    a.push0();
    a.emit(0x54); // SLOAD
    a.push0();
    a.emit(0x52); // MSTORE
    a.push(&[0x20]);
    a.push0();
    a.emit(0xf3); // RETURN

    a.label("balance_of");
    a.emit(0x5b);
    a.push(&[0x04]);
    a.emit(0x35); // CALLDATALOAD
    a.emit(0x50); // POP
    a.emit(0x00);

    a.label("transfer");
    a.emit(0x5b);
    a.emit(0x33); // CALLER
    a.emit(0x50);
    a.push(&[0x01]);
    a.push0();
    a.emit(0x55); // SSTORE
    a.emit(0x00);

    emit_revert_block(&mut a);
    a.finish()
}

fn build_data_section_non_fp() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[([0x44, 0x44, 0x44, 0x44], "benign")]);
    a.label("benign");
    a.emit(0x5b);
    a.emit(0x00); // STOP; everything appended after this is unreachable data
    emit_revert_block(&mut a);
    let mut code = a.finish();

    // Unreachable "data section" bytes that would look like a Permit2 call if
    // linearly decoded and treated as reachable code.
    let mut data = Asm::new();
    data.push4(SEL_TRANSFER_FROM);
    data.push(&[0xe0]);
    data.emit(0x1b);
    data.push0();
    data.emit(0x52);
    data.push4([0x01, 0x02, 0x03, 0x04]);
    data.push(&[0x04]);
    data.emit(0x52);
    data.push0();
    data.push0();
    data.push(&[0x24]);
    data.push0();
    data.push0();
    data.push_address(&PERMIT2_ADDRESS, 20);
    data.emit(0x5a);
    data.emit(0xf1);
    data.emit(0x00);
    code.extend_from_slice(&data.finish());
    code
}

fn adversarial_24k_bytecode() -> Vec<u8> {
    let mut out = Vec::with_capacity(24 * 1024);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let hot = [
        0x5b, 0x5f, 0x80, 0x90, 0x57, 0x20, 0x54, 0x55, 0xf1, 0xfa, 0x73, 0x61, 0x35, 0x52, 0x36,
        0x50,
    ];
    while out.len() < 24 * 1024 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let byte = if out.len() % 3 == 0 {
            hot[(state as usize) % hot.len()]
        } else {
            (state >> 32) as u8
        };
        out.push(byte);
        if out.len() == 24 * 1024 {
            break;
        }
    }
    out
}

#[derive(Clone, Copy)]
enum ArgMode {
    Caller,
    Calldata(u8),
}

fn emit_arg(a: &mut Asm, mode: ArgMode) {
    match mode {
        ArgMode::Caller => a.emit(0x33),
        ArgMode::Calldata(off) => {
            a.push(&[off]);
            a.emit(0x35);
        }
    }
}

fn build_permit2_contract_args(
    router_sel: [u8; 4],
    permit_sel: [u8; 4],
    from: ArgMode,
    to: ArgMode,
    address: &[u8; 20],
    width: usize,
) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    emit_selector_word(&mut a, &permit_sel);

    emit_arg(&mut a, from);
    a.push(&[0x04]);
    a.emit(0x52); // mstore(4, from)

    emit_arg(&mut a, to);
    a.push(&[0x24]);
    a.emit(0x52); // mstore(0x24, to)

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52); // mstore(0x44, amount)

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52); // mstore(0x64, token)

    emit_permit2_call_tail(&mut a, address, width, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn emit_caller_eq_calldata_guard(a: &mut Asm, calldata_offset: u8) {
    a.emit(0x33); // CALLER
    a.push(&[calldata_offset]);
    a.emit(0x35); // CALLDATALOAD
    a.emit(0x14); // EQ
    a.emit(0x15); // ISZERO
    a.push_label("revert");
    a.emit(0x57); // JUMPI revert when caller != argument
}

fn build_permit2_caller_guard_contract(router_sel: [u8; 4], guard_offset: u8) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    emit_caller_eq_calldata_guard(&mut a, guard_offset);
    emit_selector_word(&mut a, &SEL_TRANSFER_FROM);

    a.push(&[0x04]);
    a.emit(0x35);
    a.push(&[0x04]);
    a.emit(0x52); // mstore(4, calldata from)

    a.emit(0x33);
    a.push(&[0x24]);
    a.emit(0x52); // mstore(0x24, caller)

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52); // mstore(0x44, amount)

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52); // mstore(0x64, token)

    emit_permit2_call_tail(&mut a, &PERMIT2_ADDRESS, 20, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_permit2_owner_guard_contract(router_sel: [u8; 4]) -> Vec<u8> {
    let owner = [0x44u8; 20];
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    a.emit(0x33); // CALLER
    a.push_address(&owner, 20);
    a.emit(0x14); // EQ
    a.emit(0x15); // ISZERO
    a.push_label("revert");
    a.emit(0x57); // JUMPI revert when caller != owner
    emit_selector_word(&mut a, &SEL_TRANSFER_FROM);

    a.push(&[0x04]);
    a.emit(0x35);
    a.push(&[0x04]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x24]);
    a.emit(0x52);

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52);

    emit_permit2_call_tail(&mut a, &PERMIT2_ADDRESS, 20, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_permit2_storage_owner_guard_contract(router_sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    a.emit(0x33); // CALLER
    a.push(&[0x09]);
    a.emit(0x54); // SLOAD owner
    a.emit(0x14); // EQ
    a.emit(0x15); // ISZERO
    a.push_label("revert");
    a.emit(0x57);
    emit_selector_word(&mut a, &SEL_TRANSFER_FROM);

    a.push(&[0x04]);
    a.emit(0x35);
    a.push(&[0x04]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x24]);
    a.emit(0x52);

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52);

    emit_permit2_call_tail(&mut a, &PERMIT2_ADDRESS, 20, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_batch_permit2_contract(
    router_sel: [u8; 4],
    from: ArgMode,
    address: &[u8; 20],
    width: usize,
) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    emit_selector_word(&mut a, &SEL_TRANSFER_FROM_BATCH);

    a.push(&[0x20]);
    a.push(&[0x04]);
    a.emit(0x52); // mstore(4, array offset 0x20)
    a.push(&[0x01]);
    a.push(&[0x24]);
    a.emit(0x52); // mstore(0x24, array length 1)

    emit_arg(&mut a, from);
    a.push(&[0x44]);
    a.emit(0x52); // element[0].from

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52); // element[0].to

    a.push(&[0x01]);
    a.push(&[0x84]);
    a.emit(0x52); // element[0].amount

    a.emit(0x33);
    a.push(&[0xa4]);
    a.emit(0x52); // element[0].token

    emit_permit2_call_tail(&mut a, address, width, 0xc4);
    emit_revert_block(&mut a);
    a.finish()
}

fn emit_permit2_call_tail_sload(a: &mut Asm, slot: u8, in_size: u8) {
    a.push0(); // outSize
    a.push0(); // outOffset
    a.push(&[in_size]); // inSize
    a.push0(); // inOffset
    a.push0(); // value
    a.push(&[slot]);
    a.emit(0x54); // SLOAD -> Permit2 address from storage
    a.emit(0x5a); // GAS
    a.emit(0xf1); // CALL
    a.emit(0x50); // POP success
    a.emit(0x00); // STOP
}

fn build_sload_permit2_contract(router_sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(router_sel, "entry")]);
    a.label("entry");
    a.emit(0x5b);
    emit_selector_word(&mut a, &SEL_TRANSFER_FROM);

    a.push(&[0x04]);
    a.emit(0x35);
    a.push(&[0x04]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x24]);
    a.emit(0x52);

    a.push(&[0x01]);
    a.push(&[0x44]);
    a.emit(0x52);

    a.emit(0x33);
    a.push(&[0x64]);
    a.emit(0x52);

    emit_permit2_call_tail_sload(&mut a, 0x02, 0x84);
    emit_revert_block(&mut a);
    a.finish()
}

fn emit_inverted_deadline_guard(a: &mut Asm) {
    a.push(&[0x20]); // deadline
    a.emit(0x42); // TIMESTAMP
    a.emit(0x10); // LT: timestamp < deadline
    a.push_label("revert");
    a.emit(0x57); // JUMPI revert when NOT expired (inverted)
}

fn emit_event_timestamp(a: &mut Asm) {
    a.emit(0x42); // TIMESTAMP only used in an event payload
    a.push0();
    a.push0();
    a.emit(0xa1); // LOG1
}

fn emit_replay_check_only(a: &mut Asm) {
    a.push(&[0x20]);
    a.push0();
    a.emit(0x20); // order hash
    a.push0();
    a.emit(0x52);

    a.push(&[0x05]);
    a.push(&[0x20]);
    a.emit(0x52);

    a.push(&[0x40]);
    a.push0();
    a.emit(0x20);
    a.emit(0x80); // DUP1
    a.emit(0x54); // SLOAD
    a.push_label("revert");
    a.emit(0x57); // JUMPI revert if already filled
}

fn emit_replay_write_only(a: &mut Asm) {
    a.push(&[0x20]);
    a.push0();
    a.emit(0x20); // order hash
    a.push0();
    a.emit(0x52);

    a.push(&[0x05]);
    a.push(&[0x20]);
    a.emit(0x52);

    a.push(&[0x40]);
    a.push0();
    a.emit(0x20);
    a.push(&[0x01]);
    a.emit(0x90); // SWAP1
    a.emit(0x55); // SSTORE filled = true without any SLOAD check
}

fn build_settlement_check_only_replay(sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "settle")]);
    a.label("settle");
    a.emit(0x5b);
    emit_deadline_guard(&mut a);
    emit_order_hash_and_ecrecover(&mut a);
    emit_replay_check_only(&mut a);
    a.emit(0x00);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_settlement_write_only_replay(sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "settle")]);
    a.label("settle");
    a.emit(0x5b);
    emit_deadline_guard(&mut a);
    emit_order_hash_and_ecrecover(&mut a);
    emit_replay_write_only(&mut a);
    a.emit(0x00);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_settlement_inverted_deadline(sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "settle")]);
    a.label("settle");
    a.emit(0x5b);
    emit_inverted_deadline_guard(&mut a);
    emit_order_hash_and_ecrecover(&mut a);
    emit_replay_guard(&mut a);
    a.emit(0x00);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_settlement_event_only_timestamp(sel: [u8; 4]) -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "settle")]);
    a.label("settle");
    a.emit(0x5b);
    emit_event_timestamp(&mut a);
    emit_order_hash_and_ecrecover(&mut a);
    emit_replay_guard(&mut a);
    a.emit(0x00);
    emit_revert_block(&mut a);
    a.finish()
}

fn build_reactor_callback_contract_inverted(sel: [u8; 4]) -> Vec<u8> {
    let reactor_address = [0x11u8; 20];
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[(sel, "callback")]);
    a.label("callback");
    a.emit(0x5b);
    a.emit(0x33); // CALLER
    a.push_address(&reactor_address, 20);
    a.emit(0x14); // EQ
    a.push_label("revert");
    a.emit(0x57); // JUMPI revert when CALLER == reactor (inverted!)
    a.emit(0x00); // STOP
    emit_revert_block(&mut a);
    a.finish()
}

fn build_uniswap_router_like() -> Vec<u8> {
    let mut a = Asm::new();
    emit_dispatch(
        &mut a,
        &[
            ([0x38, 0xed, 0x17, 0x39], "swap_exact_tokens"),
            ([0x7a, 0x25, 0x0d, 0x96], "swap_exact_eth"),
        ],
    );
    a.label("swap_exact_tokens");
    a.emit(0x5b);
    a.push(&[0x04]);
    a.emit(0x35);
    a.emit(0x50);
    a.emit(0x00);

    a.label("swap_exact_eth");
    a.emit(0x5b);
    a.emit(0x00);

    emit_revert_block(&mut a);
    a.finish()
}

// ---------------------------------------------------------------------------
// Offline tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_verified_keccak4() {
    assert_eq!(
        keccak_selector("transferFrom(address,address,uint160,address)"),
        SEL_TRANSFER_FROM
    );
    assert_eq!(
        keccak_selector("transferFrom((address,address,uint160,address)[])"),
        SEL_TRANSFER_FROM_BATCH
    );
    assert_eq!(
        keccak_selector(
            "permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)"
        ),
        SEL_PERMIT_TRANSFER_FROM
    );
    assert_eq!(
        keccak_selector(
            "permitWitnessTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes32,string,bytes)"
        ),
        SEL_PERMIT_WITNESS_TRANSFER_FROM
    );
    assert_eq!(
        keccak_selector(
            "fulfillBasicOrder((address,uint256,uint256,address,address,address,uint256,uint256,uint8,uint256,uint256,bytes32,uint256,bytes32,bytes32,uint256,(uint256,address)[],bytes))"
        ),
        SEL_FULFILL_BASIC_ORDER
    );
    assert_eq!(
        keccak_selector(
            "fulfillOrder(((address,address,(uint8,address,uint256,uint256,uint256)[],(uint8,address,uint256,uint256,uint256,address)[],uint8,uint256,uint256,bytes32,uint256,bytes32,uint256),bytes),bytes32)"
        ),
        SEL_FULFILL_ORDER
    );
    assert_eq!(
        keccak_selector(
            "fulfillBasicOrder_efficient_6GL6yc((address,uint256,uint256,address,address,address,uint256,uint256,uint8,uint256,uint256,bytes32,uint256,bytes32,bytes32,uint256,(uint256,address)[],bytes))"
        ),
        SEL_FULFILL_BASIC_ORDER_EFFICIENT
    );
}
#[test]
fn vulnerable_permit2_transfer_from_calldata_from_critical() {
    let code = build_permit2_contract(
        [0x11, 0x11, 0x11, 0x11],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "transferFrom");
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(!report.permit2_calls[0].safe);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].code, "ArbitraryPermit2FromDrain");
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn safe_permit2_transfer_from_caller_from() {
    let code = build_permit2_contract(
        [0x11, 0x11, 0x11, 0x11],
        SEL_TRANSFER_FROM,
        FromMode::Caller,
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "caller");
    assert!(report.permit2_calls[0].safe);
    assert!(report.findings.is_empty());
}

#[test]
fn permit2_transfer_from_push16_encoding_detected() {
    let code = build_permit2_contract(
        [0x12, 0x12, 0x12, 0x12],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &PERMIT2_ADDRESS,
        16,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].code, "ArbitraryPermit2FromDrain");
}

#[test]
fn permit2_transfer_from_push15_encoding_detected() {
    let code = build_permit2_contract(
        [0x13, 0x13, 0x13, 0x13],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &PERMIT2_ADDRESS,
        15,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "transferFrom");
}

#[test]
fn permit2_transfer_from_push32_encoding_detected() {
    let code = build_permit2_contract(
        [0x14, 0x14, 0x14, 0x14],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &PERMIT2_ADDRESS,
        32,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "transferFrom");
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn safe_permit_transfer_from_push20_is_safe() {
    let code = build_permit2_contract(
        [0x21, 0x21, 0x21, 0x21],
        SEL_PERMIT_TRANSFER_FROM,
        FromMode::Caller,
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "permitTransferFrom");
    assert!(report.permit2_calls[0].safe);
    assert!(report.findings.is_empty());
}

#[test]
fn safe_permit_witness_transfer_from_push16_is_safe() {
    let code = build_permit2_contract(
        [0x22, 0x22, 0x22, 0x22],
        SEL_PERMIT_WITNESS_TRANSFER_FROM,
        FromMode::Caller,
        &PERMIT2_ADDRESS,
        16,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "permitWitnessTransferFrom");
    assert!(report.permit2_calls[0].safe);
    assert!(report.findings.is_empty());
}

#[test]
fn non_canonical_permit2_like_address_not_flagged() {
    let mut wrong = PERMIT2_ADDRESS;
    wrong[19] = 0xa4;
    let code = build_permit2_contract(
        [0x23, 0x23, 0x23, 0x23],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &wrong,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Other");
    assert!(report.permit2_calls.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn sound_intent_settlement_is_safe() {
    let code = build_settlement_contract([0x31, 0x31, 0x31, 0x31], true, true);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert_eq!(report.order_replay_checks.len(), 1);
    assert!(report.order_replay_checks[0].has_keccak);
    assert!(report.order_replay_checks[0].has_sload);
    assert!(report.order_replay_checks[0].has_sstore);
    assert!(report.order_replay_checks[0].has_guarded_branch);
    assert!(report.order_replay_checks[0].has_deadline);
    assert!(report.order_replay_checks[0].passed);
    assert!(report.findings.is_empty());
}

#[test]
fn vulnerable_settlement_missing_replay_guard_critical() {
    let code = build_settlement_contract([0x32, 0x32, 0x32, 0x32], false, true);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(!report.order_replay_checks[0].passed);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "MissingOrderReplayGuard")
        .expect("missing replay guard finding");
    assert_eq!(finding.severity, Severity::Critical);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "MissingOrderDeadline")
    );
}

#[test]
fn vulnerable_settlement_missing_deadline_medium() {
    let code = build_settlement_contract([0x33, 0x33, 0x33, 0x33], true, false);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(!report.order_replay_checks[0].passed);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "MissingOrderDeadline")
        .expect("missing deadline finding");
    assert_eq!(finding.severity, Severity::Medium);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "MissingOrderReplayGuard")
    );
}

#[test]
fn vulnerable_settlement_missing_both_ranks_critical_first() {
    let code = build_settlement_contract([0x34, 0x34, 0x34, 0x34], false, false);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.findings.len(), 2);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].code, "MissingOrderReplayGuard");
    assert_eq!(report.findings[1].severity, Severity::Medium);
    assert_eq!(report.findings[1].code, "MissingOrderDeadline");
}

#[test]
fn seaport_fulfill_order_classified_and_safe() {
    let code = build_settlement_contract(SEL_FULFILL_ORDER, true, true);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "SeaportMarketplace");
    assert_eq!(report.order_replay_checks.len(), 1);
    assert!(report.findings.is_empty());
}

#[test]
fn seaport_fulfill_basic_order_classified_and_safe() {
    let code = build_settlement_contract(SEL_FULFILL_BASIC_ORDER, true, true);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "SeaportMarketplace");
    assert!(report.findings.is_empty());
}

#[test]
fn reactor_callback_caller_guard_safe() {
    let code = build_reactor_callback_contract(REACTOR_CALLBACK_SELECTORS[0], true);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(report.findings.is_empty());
}

#[test]
fn reactor_callback_missing_caller_guard_flagged() {
    let code = build_reactor_callback_contract(REACTOR_CALLBACK_SELECTORS[1], false);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "MissingReactorCallbackCallerGuard")
        .expect("missing reactor callback guard finding");
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn intent_settlement_is_valid_signature_selector_detected() {
    let mut a = Asm::new();
    emit_dispatch(&mut a, &[([0x35, 0x35, 0x35, 0x35], "settle")]);
    a.label("settle");
    a.emit(0x5b);
    a.push(&[0x20]);
    a.push0();
    a.emit(0x20); // KECCAK256 order hash
    a.emit(0x50);
    a.push4(SEL_IS_VALID_SIGNATURE);
    a.emit(0x50); // POP selector marker
    a.emit(0x00);
    emit_revert_block(&mut a);
    let code = a.finish();

    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderReplayGuard")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderDeadline")
    );
}

#[test]
fn plain_erc20_negative_control_other_zero_findings() {
    let code = build_plain_erc20();
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Other");
    assert!(report.permit2_calls.is_empty());
    assert!(report.order_replay_checks.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn data_section_permit2_bytes_not_false_positive() {
    let code = build_data_section_non_fp();
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Other");
    assert!(report.permit2_calls.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_handled() {
    let report = analyze_permit2_intent(&[]);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.classification, "Other");
    assert!(report.permit2_calls.is_empty());
    assert!(report.order_replay_checks.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24k_bytecode_bounded() {
    let code = adversarial_24k_bytecode();
    assert_eq!(code.len(), 24 * 1024);
    let started = Instant::now();
    let report = analyze_permit2_intent(&code);
    let elapsed = started.elapsed();
    assert_eq!(report.bytecode_len, code.len());
    assert!(
        elapsed < Duration::from_secs(10),
        "24 KiB adversarial analysis took too long: {elapsed:?}"
    );
}

#[test]
fn deterministic_json_report() {
    let code = build_permit2_contract(
        [0x11, 0x11, 0x11, 0x11],
        SEL_TRANSFER_FROM,
        FromMode::Calldata4,
        &PERMIT2_ADDRESS,
        20,
    );
    let first = render_json(&analyze_permit2_intent(&code));
    let second = render_json(&analyze_permit2_intent(&code));
    assert_eq!(first, second);
    assert!(first.contains("\"classification\": \"Permit2Consumer\""));
    assert!(first.contains("\"code\": \"ArbitraryPermit2FromDrain\""));
}

#[test]
fn safe_permit2_transfer_from_caller_from_calldata_to() {
    // `from == CALLER` with a calldata-controlled `to` must not be treated as
    // a drain: the first ABI argument at argsOffset + 4 is `from`.
    let code = build_permit2_contract_args(
        [0x41, 0x41, 0x41, 0x41],
        SEL_TRANSFER_FROM,
        ArgMode::Caller,
        ArgMode::Calldata(0x24),
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "caller");
    assert!(report.permit2_calls[0].safe);
    assert!(report.findings.is_empty());
}

#[test]
fn safe_permit2_transfer_from_calldata_guarded_eq_caller() {
    let code = build_permit2_caller_guard_contract([0x42, 0x42, 0x42, 0x42], 4);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(report.permit2_calls[0].safe);
    assert!(!report.permit2_calls[0].privileged);
    assert!(report.findings.is_empty());
}

#[test]
fn critical_permit2_guard_checks_to_instead_of_from() {
    // A guard that verifies CALLER == calldata `to` (offset 0x24) does NOT
    // authenticate the calldata `from` at offset 4.
    let code = build_permit2_caller_guard_contract([0x43, 0x43, 0x43, 0x43], 0x24);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(!report.permit2_calls[0].safe);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "ArbitraryPermit2FromDrain")
        .expect("from-vs-to guard confusion must be critical");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn privileged_permit2_transfer_from_owner_guard_medium() {
    let code = build_permit2_owner_guard_contract([0x44, 0x44, 0x44, 0x44]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(!report.permit2_calls[0].safe);
    assert!(report.permit2_calls[0].privileged);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "PrivilegedPermit2FromDrain")
        .expect("privileged drain finding");
    assert_eq!(finding.severity, Severity::Medium);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "ArbitraryPermit2FromDrain" && f.severity != Severity::Critical)
    );
}

#[test]
fn critical_batch_permit2_transfer_from_calldata_from() {
    let code = build_batch_permit2_contract(
        [0x45, 0x45, 0x45, 0x45],
        ArgMode::Calldata(4),
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Permit2Consumer");
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].selector, "0x0d58b1db");
    assert_eq!(report.permit2_calls[0].kind, "transferFromBatch");
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(!report.permit2_calls[0].safe);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "ArbitraryPermit2FromDrain")
        .expect("batch arbitrary-from drain finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn safe_batch_permit2_transfer_from_caller() {
    let code = build_batch_permit2_contract(
        [0x46, 0x46, 0x46, 0x46],
        ArgMode::Caller,
        &PERMIT2_ADDRESS,
        20,
    );
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].kind, "transferFromBatch");
    assert_eq!(report.permit2_calls[0].from_source, "caller");
    assert!(report.permit2_calls[0].safe);
    assert!(report.findings.is_empty());
}

#[test]
fn sload_loaded_permit2_transfer_from_detected() {
    let code = build_sload_permit2_contract([0x47, 0x47, 0x47, 0x47]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].selector, "0x36c78516");
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "ArbitraryPermit2FromDrain")
        .expect("SLOAD-loaded Permit2 drain finding");
    assert_eq!(finding.severity, Severity::Critical);
}

#[test]
fn check_only_replay_without_sstore_still_missing_replay_guard() {
    let code = build_settlement_check_only_replay([0x51, 0x51, 0x51, 0x51]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert_eq!(report.order_replay_checks.len(), 1);
    assert!(report.order_replay_checks[0].has_sload);
    assert!(!report.order_replay_checks[0].has_sstore);
    assert!(!report.order_replay_checks[0].passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderReplayGuard" && f.severity == Severity::Critical)
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "MissingOrderDeadline")
    );
}

#[test]
fn write_only_replay_without_sload_still_missing_replay_guard() {
    let code = build_settlement_write_only_replay([0x52, 0x52, 0x52, 0x52]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert_eq!(report.order_replay_checks.len(), 1);
    assert!(!report.order_replay_checks[0].has_sload);
    assert!(report.order_replay_checks[0].has_sstore);
    assert!(!report.order_replay_checks[0].passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderReplayGuard" && f.severity == Severity::Critical)
    );
}

#[test]
fn inverted_deadline_guard_still_missing_order_deadline() {
    let code = build_settlement_inverted_deadline([0x53, 0x53, 0x53, 0x53]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(!report.order_replay_checks[0].has_deadline);
    assert!(!report.order_replay_checks[0].passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderDeadline" && f.severity == Severity::Medium)
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "MissingOrderReplayGuard")
    );
}

#[test]
fn event_only_timestamp_still_missing_order_deadline() {
    let code = build_settlement_event_only_timestamp([0x54, 0x54, 0x54, 0x54]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    assert!(!report.order_replay_checks[0].has_deadline);
    assert!(!report.order_replay_checks[0].passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "MissingOrderDeadline" && f.severity == Severity::Medium)
    );
}

#[test]
fn inverted_reactor_callback_caller_guard_flagged() {
    let code = build_reactor_callback_contract_inverted(REACTOR_CALLBACK_SELECTORS[2]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "IntentSettlement");
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "MissingReactorCallbackCallerGuard")
        .expect("inverted callback caller guard must be flagged");
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn privileged_permit2_storage_owner_guard_medium() {
    let code = build_permit2_storage_owner_guard_contract([0x48, 0x48, 0x48, 0x48]);
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.permit2_calls.len(), 1);
    assert_eq!(report.permit2_calls[0].from_source, "calldata");
    assert!(report.permit2_calls[0].privileged);
    let finding = report
        .findings
        .iter()
        .find(|f| f.code == "PrivilegedPermit2FromDrain")
        .expect("storage owner privileged drain finding");
    assert_eq!(finding.severity, Severity::Medium);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code != "ArbitraryPermit2FromDrain" && f.severity != Severity::Critical)
    );
}

#[test]
fn uniswap_router_like_negative_control() {
    let code = build_uniswap_router_like();
    let report = analyze_permit2_intent(&code);
    assert_eq!(report.classification, "Other");
    assert!(report.permit2_calls.is_empty());
    assert!(report.order_replay_checks.is_empty());
    assert!(report.findings.is_empty());
}
