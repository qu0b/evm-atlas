//! Stage-3 research prototype: signature replay, EIP-712 domain binding,
//! nonce / used-digest protection, EIP-2 low-`s`, deadline, and zero-address audit.
//!
//! This module lives entirely in an integration test so it stays conflict-free with
//! `crates/evm-re/src/**` changes while prototyping bytecode-only signature security analysis.

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const SCHEMA_VERSION: u32 = 1;
const PERMIT_SELECTOR: &str = "0xd505accf";
const DELEGATE_BY_SIG_SELECTOR: &str = "0xc3cda520";

/// `secp256k1n / 2` (EIP-2 low-`s` upper bound).
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

const MAX_TOTAL_BLOCK_STEPS: usize = 80_000;
const MAX_BLOCK_VISITS: usize = 6;
const MAX_TRACKED_STACK: usize = 256;
const MAX_TRACKED_MEM: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingCode {
    MissingNonceReplayProtection,
    MissingChainIdReplayProtection,
    MissingVerifyingContractBinding,
    UncheckedSignatureMalleability,
    MissingSignatureDeadline,
    UncheckedEcrecoverZeroAddress,
}

impl FindingCode {
    fn severity(self) -> Severity {
        match self {
            FindingCode::MissingNonceReplayProtection
            | FindingCode::UncheckedEcrecoverZeroAddress => Severity::Critical,
            FindingCode::MissingChainIdReplayProtection
            | FindingCode::MissingVerifyingContractBinding => Severity::High,
            FindingCode::UncheckedSignatureMalleability | FindingCode::MissingSignatureDeadline => {
                Severity::Medium
            }
        }
    }

    fn message(self) -> &'static str {
        match self {
            FindingCode::MissingNonceReplayProtection => {
                "ecrecover authorization has no checked-and-mutated nonce or used-digest storage map"
            }
            FindingCode::MissingChainIdReplayProtection => {
                "signed digest is not bound to block.chainid"
            }
            FindingCode::MissingVerifyingContractBinding => {
                "signed digest is not bound to address(this) verifying contract"
            }
            FindingCode::UncheckedSignatureMalleability => {
                "ecrecover path lacks the EIP-2 half-order low-s bound"
            }
            FindingCode::MissingSignatureDeadline => {
                "ecrecover path has no block.timestamp expiration deadline check"
            }
            FindingCode::UncheckedEcrecoverZeroAddress => {
                "recovered signer is not checked against address(0)"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureProtections {
    pub nonce_checked: bool,
    pub chainid_bound: bool,
    pub address_bound: bool,
    pub eip2_low_s: bool,
    pub deadline_checked: bool,
    pub zero_addr_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcrecoverSiteReport {
    pub selector: String,
    pub selector_kind: String,
    pub pc: usize,
    pub call_opcode: String,
    pub protections: SignatureProtections,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureFinding {
    pub code: FindingCode,
    pub severity: Severity,
    pub selector: String,
    pub selector_kind: String,
    pub pc: usize,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureSecurityReport {
    pub schema_version: u32,
    pub bytecode_len: usize,
    pub ecrecover_site_count: usize,
    pub sites: Vec<EcrecoverSiteReport>,
    pub findings: Vec<SignatureFinding>,
    pub severity_counts: SeverityCounts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    Unknown,
    MappingSlot,
    SLoad(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
}

impl Expr {
    fn const_u64(&self) -> Option<u64> {
        let Expr::Const(word) = self else {
            return None;
        };
        if word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(tail))
    }

    fn is_one(&self) -> bool {
        self.const_u64() == Some(1)
    }

    fn is_mapping_slot(&self) -> bool {
        match self {
            Expr::MappingSlot => true,
            Expr::Add(lhs, rhs) => lhs.is_mapping_slot() || rhs.is_mapping_slot(),
            _ => false,
        }
    }

    fn is_increment_write(&self) -> bool {
        match self {
            Expr::Add(lhs, rhs) => {
                lhs.is_one()
                    || rhs.is_one()
                    || matches!(lhs.as_ref(), Expr::SLoad(_))
                    || matches!(rhs.as_ref(), Expr::SLoad(_))
            }
            _ => false,
        }
    }
}

fn add_words(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(lhs[i]) + u16::from(rhs[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

#[derive(Default, Clone)]
struct SymState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn push_expr(stack: &mut Vec<Expr>, value: Expr) {
    if stack.len() >= MAX_TRACKED_STACK {
        stack.remove(0);
    }
    stack.push(value);
}

#[derive(Default)]
struct Facts {
    mapping_sload_pcs: BTreeSet<usize>,
    mapping_increment_write: bool,
    mapping_mark_write: bool,
    ecrecover_sites: BTreeMap<usize, &'static str>,
}

fn step_instruction(state: &mut SymState, insn: &Instruction, facts: &mut Facts) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f => push_expr(&mut state.stack, Expr::Const([0u8; 32])),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
            push_expr(&mut state.stack, Expr::Const(word));
        }
        0x50 => {
            let _ = state.stack.pop();
        }
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x80);
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Unknown
            };
            push_expr(&mut state.stack, value);
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x90 + 1);
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x01 => {
            let a = pop_expr(&mut state.stack);
            let b = pop_expr(&mut state.stack);
            let value = match (&a, &b) {
                (Expr::Const(x), Expr::Const(y)) => Expr::Const(add_words(x, y)),
                _ => Expr::Add(Box::new(a), Box::new(b)),
            };
            push_expr(&mut state.stack, value);
        }
        0x52 => {
            // MSTORE(offset, value)
            let offset = pop_expr(&mut state.stack);
            let value = pop_expr(&mut state.stack);
            if let Some(off) = offset.const_u64() {
                if off <= 0x4000 {
                    if state.mem.len() >= MAX_TRACKED_MEM {
                        state.mem.clear();
                    }
                    state.mem.insert(off, value);
                }
            } else {
                state.mem.clear();
            }
        }
        0x51 => {
            // MLOAD(offset)
            let offset = pop_expr(&mut state.stack);
            let value = offset
                .const_u64()
                .and_then(|off| state.mem.get(&off).cloned())
                .unwrap_or(Expr::Unknown);
            push_expr(&mut state.stack, value);
        }
        0x20 => {
            // KECCAK256(offset, size): Solidity mapping slots hash `key || base_slot`.
            let offset = pop_expr(&mut state.stack);
            let size = pop_expr(&mut state.stack);
            let is_mapping = offset.const_u64() == Some(0)
                && size.const_u64() == Some(0x40)
                && state
                    .mem
                    .get(&0x20)
                    .is_some_and(|v| matches!(v, Expr::Const(_)));
            let value = if is_mapping {
                Expr::MappingSlot
            } else {
                Expr::Unknown
            };
            push_expr(&mut state.stack, value);
        }
        0x54 => {
            // SLOAD(slot)
            let slot = pop_expr(&mut state.stack);
            if slot.is_mapping_slot() {
                facts.mapping_sload_pcs.insert(insn.pc);
            }
            push_expr(&mut state.stack, Expr::SLoad(Box::new(slot)));
        }
        0x55 => {
            // SSTORE(slot, value)
            let slot = pop_expr(&mut state.stack);
            let value = pop_expr(&mut state.stack);
            if slot.is_mapping_slot() {
                if value.is_one() {
                    facts.mapping_mark_write = true;
                }
                if value.is_increment_write() {
                    facts.mapping_increment_write = true;
                }
            }
        }
        0xf1 | 0xfa => {
            let address = if state.stack.len() >= 2 {
                state.stack[state.stack.len() - 2].clone()
            } else {
                Expr::Unknown
            };
            if address.const_u64() == Some(1) {
                let kind = if byte == 0xfa { "STATICCALL" } else { "CALL" };
                facts.ecrecover_sites.insert(insn.pc, kind);
            }
            for _ in 0..insn.opcode.inputs {
                let _ = state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                push_expr(&mut state.stack, Expr::Unknown);
            }
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                push_expr(&mut state.stack, Expr::Unknown);
            }
        }
    }
}

#[derive(Default)]
struct FeatureFlags {
    chainid: bool,
    address: bool,
}

fn scan_features(flags: &mut FeatureFlags, insn: &Instruction) {
    match insn.opcode.byte {
        0x46 => flags.chainid = true,
        0x30 => flags.address = true,
        _ => {}
    }
}

fn is_comparison(byte: u8) -> bool {
    matches!(byte, 0x10..=0x14)
}

fn has_half_n_low_s_check(ordered: &[&Instruction]) -> bool {
    for (idx, insn) in ordered.iter().enumerate() {
        if insn.opcode.byte != 0x7f || insn.immediate.as_slice() != HALF_N {
            continue;
        }
        let end = (idx + 9).min(ordered.len());
        let window = &ordered[idx + 1..end];
        let has_cmp = window.iter().any(|i| is_comparison(i.opcode.byte));
        let has_branch = window.iter().any(|i| i.opcode.byte == 0x57);
        if has_cmp && has_branch {
            return true;
        }
    }
    false
}

fn has_timestamp_deadline_check(ordered: &[&Instruction]) -> bool {
    for (idx, insn) in ordered.iter().enumerate() {
        if insn.opcode.byte != 0x42 {
            continue;
        }
        let end = (idx + 9).min(ordered.len());
        let window = &ordered[idx + 1..end];
        let has_cmp = window.iter().any(|i| is_comparison(i.opcode.byte));
        let has_branch = window.iter().any(|i| i.opcode.byte == 0x57);
        if has_cmp && has_branch {
            return true;
        }
    }
    false
}

fn has_mapping_read_check(ordered: &[&Instruction], sload_pcs: &BTreeSet<usize>) -> bool {
    if sload_pcs.is_empty() {
        return false;
    }
    for (idx, insn) in ordered.iter().enumerate() {
        if !sload_pcs.contains(&insn.pc) {
            continue;
        }
        let end = (idx + 10).min(ordered.len());
        let window = &ordered[idx + 1..end];
        let has_check = window
            .iter()
            .any(|i| i.opcode.byte == 0x15 || is_comparison(i.opcode.byte));
        let has_branch = window.iter().any(|i| i.opcode.byte == 0x57);
        if has_check && has_branch {
            return true;
        }
    }
    false
}

fn has_zero_address_check(
    ordered: &[&Instruction],
    call_pc: usize,
    next_call_pc: Option<usize>,
) -> bool {
    let mut saw_result_load = false;
    for (idx, insn) in ordered.iter().enumerate() {
        if insn.pc <= call_pc {
            continue;
        }
        if next_call_pc.is_some_and(|next| insn.pc >= next) {
            break;
        }
        let byte = insn.opcode.byte;
        if matches!(byte, 0x51 | 0x3e) {
            saw_result_load = true;
        }
        if !saw_result_load {
            continue;
        }
        if byte == 0x15 {
            let end = (idx + 8).min(ordered.len());
            if ordered[idx + 1..end].iter().any(|i| i.opcode.byte == 0x57) {
                return true;
            }
        }
        if byte == 0x14 && idx > 0 {
            let prev = ordered[idx - 1];
            if prev.opcode.is_push() && prev.imm_as_u64() == Some(0) {
                let end = (idx + 8).min(ordered.len());
                if ordered[idx + 1..end].iter().any(|i| i.opcode.byte == 0x57) {
                    return true;
                }
            }
        }
    }
    false
}

fn selector_kind(selector: &str) -> &'static str {
    match selector {
        PERMIT_SELECTOR => "permit",
        DELEGATE_BY_SIG_SELECTOR => "delegateBySig",
        "fallback" => "fallback",
        _ => "custom",
    }
}

struct SiteAnalysis {
    pc: usize,
    call_opcode: &'static str,
    protections: SignatureProtections,
}

fn analyze_function_entry(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    resolved_dynamic: &BTreeMap<usize, BTreeSet<usize>>,
    entry_pc: usize,
    budget: &mut usize,
) -> Vec<SiteAnalysis> {
    if !cfg.blocks.contains_key(&entry_pc) {
        return Vec::new();
    }
    let (reachable_set, _) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048);
    let mut queue: VecDeque<(usize, SymState)> = VecDeque::new();
    queue.push_back((entry_pc, SymState::default()));
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut visited_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut facts = Facts::default();

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let count = visits.entry(block_pc).or_insert(0);
        if *count >= MAX_BLOCK_VISITS {
            continue;
        }
        *count += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        visited_blocks.insert(block_pc);
        for insn in &insns[block.insn_start..block.insn_end] {
            step_instruction(&mut state, insn, &mut facts);
        }

        let mut successors: BTreeSet<usize> =
            block.edges.iter().map(|edge| edge.target_pc).collect();
        if let Some(resolved) = resolved_dynamic.get(&block_pc) {
            successors.extend(resolved.iter().copied());
        }
        for target in successors {
            if !cfg.blocks.contains_key(&target) {
                continue;
            }
            if !reachable_set.is_empty() && !reachable_set.contains(&target) {
                continue;
            }
            queue.push_back((target, state.clone()));
        }
    }

    let mut ordered: Vec<&Instruction> = Vec::new();
    let mut flags = FeatureFlags::default();
    for block_pc in &visited_blocks {
        let Some(block) = cfg.blocks.get(block_pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            scan_features(&mut flags, insn);
            ordered.push(insn);
        }
    }
    ordered.sort_by_key(|insn| insn.pc);

    let nonce_read_checked = has_mapping_read_check(&ordered, &facts.mapping_sload_pcs);
    let nonce_checked =
        nonce_read_checked && (facts.mapping_increment_write || facts.mapping_mark_write);
    let eip2_low_s = has_half_n_low_s_check(&ordered);
    let deadline_checked = has_timestamp_deadline_check(&ordered);

    let site_pcs: Vec<usize> = facts.ecrecover_sites.keys().copied().collect();
    let mut analyses = Vec::new();
    for (idx, &pc) in site_pcs.iter().enumerate() {
        let next_call_pc = site_pcs.get(idx + 1).copied();
        let zero_addr_checked = has_zero_address_check(&ordered, pc, next_call_pc);
        let call_opcode = facts
            .ecrecover_sites
            .get(&pc)
            .copied()
            .unwrap_or("STATICCALL");
        analyses.push(SiteAnalysis {
            pc,
            call_opcode,
            protections: SignatureProtections {
                nonce_checked,
                chainid_bound: flags.chainid,
                address_bound: flags.address,
                eip2_low_s,
                deadline_checked,
                zero_addr_checked,
            },
        });
    }
    analyses
}

fn finding_codes(protections: &SignatureProtections) -> Vec<FindingCode> {
    let mut missing = Vec::new();
    if !protections.nonce_checked {
        missing.push(FindingCode::MissingNonceReplayProtection);
    }
    if !protections.chainid_bound {
        missing.push(FindingCode::MissingChainIdReplayProtection);
    }
    if !protections.address_bound {
        missing.push(FindingCode::MissingVerifyingContractBinding);
    }
    if !protections.eip2_low_s {
        missing.push(FindingCode::UncheckedSignatureMalleability);
    }
    if !protections.deadline_checked {
        missing.push(FindingCode::MissingSignatureDeadline);
    }
    if !protections.zero_addr_checked {
        missing.push(FindingCode::UncheckedEcrecoverZeroAddress);
    }
    missing
}

/// Analyze EVM runtime bytecode and produce a deterministic signature-security report.
pub fn analyze_signature_security(raw_bytecode: &[u8]) -> SignatureSecurityReport {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let entry_pcs: Vec<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
    let cfa = run_rc_cfa(&insns, &cfg, &entry_pcs);

    let mut functions: Vec<(String, usize)> = dispatch
        .functions
        .iter()
        .map(|func| (func.selector.clone(), func.entry_pc))
        .collect();
    if functions.is_empty() && cfg.blocks.contains_key(&0) {
        functions.push(("fallback".to_string(), 0));
    }

    let mut budget = MAX_TOTAL_BLOCK_STEPS;
    let mut sites: Vec<EcrecoverSiteReport> = Vec::new();
    let mut findings: Vec<SignatureFinding> = Vec::new();

    for (selector, entry_pc) in functions {
        if budget == 0 {
            break;
        }
        let kind = selector_kind(&selector);
        let analyses = analyze_function_entry(
            &insns,
            &cfg,
            &cfa.resolved_dynamic_edges,
            entry_pc,
            &mut budget,
        );
        for analysis in analyses {
            for code in finding_codes(&analysis.protections) {
                findings.push(SignatureFinding {
                    code,
                    severity: code.severity(),
                    selector: selector.clone(),
                    selector_kind: kind.to_string(),
                    pc: analysis.pc,
                    message: code.message().to_string(),
                });
            }
            sites.push(EcrecoverSiteReport {
                selector: selector.clone(),
                selector_kind: kind.to_string(),
                pc: analysis.pc,
                call_opcode: analysis.call_opcode.to_string(),
                protections: analysis.protections,
            });
        }
    }

    sites.sort_by(|a, b| {
        (&a.selector, a.pc, &a.call_opcode).cmp(&(&b.selector, b.pc, &b.call_opcode))
    });
    findings.sort_by(|a, b| {
        (
            a.severity.rank(),
            &a.selector,
            a.pc,
            a.code,
            &a.selector_kind,
        )
            .cmp(&(
                b.severity.rank(),
                &b.selector,
                b.pc,
                b.code,
                &b.selector_kind,
            ))
    });

    let mut severity_counts = SeverityCounts::default();
    for finding in &findings {
        match finding.severity {
            Severity::Critical => severity_counts.critical += 1,
            Severity::High => severity_counts.high += 1,
            Severity::Medium => severity_counts.medium += 1,
        }
    }

    SignatureSecurityReport {
        schema_version: SCHEMA_VERSION,
        bytecode_len: raw_bytecode.len(),
        ecrecover_site_count: sites.len(),
        sites,
        findings,
        severity_counts,
    }
}

// ---------------------------------------------------------------------------
// Minimal deterministic EVM assembler for offline fixtures.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_u8(&mut self, value: u8) {
        if value == 0 {
            self.op(0x5f);
        } else {
            self.op(0x60);
            self.op(value);
        }
    }

    fn push_u32(&mut self, value: u32) {
        self.op(0x63);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u256(&mut self, word: &[u8; 32]) {
        self.op(0x7f);
        self.code.extend_from_slice(word);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, label: &str) {
        self.labels.insert(label.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            let bytes = u16::try_from(target)
                .expect("fixture label fits u16")
                .to_be_bytes();
            self.code[pos..pos + 2].copy_from_slice(&bytes);
        }
        self.code
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NonceMode {
    None,
    Increment,
    UsedDigest,
}

#[derive(Clone, Copy)]
struct BodyConfig {
    nonce: NonceMode,
    chainid: bool,
    address_binding: bool,
    eip2_low_s: bool,
    deadline: bool,
    zero_addr_check: bool,
    use_call: bool,
}

impl BodyConfig {
    fn hardened() -> Self {
        Self {
            nonce: NonceMode::Increment,
            chainid: true,
            address_binding: true,
            eip2_low_s: true,
            deadline: true,
            zero_addr_check: true,
            use_call: false,
        }
    }
}

fn emit_mapping_slot(asm: &mut Asm, digest_key: bool) {
    if digest_key {
        asm.push_u8(0x04);
        asm.op(0x35);
    } else {
        asm.op(0x33);
    }
    asm.push_u8(0x00);
    asm.op(0x52); // MSTORE(0, key)
    asm.push_u8(0x02);
    asm.push_u8(0x20);
    asm.op(0x52); // MSTORE(0x20, base_slot)
    asm.push_u8(0x40);
    asm.push_u8(0x00);
    asm.op(0x20); // KECCAK256(key || base_slot)
}

fn emit_revert_block(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(0xfd);
}

fn emit_audited_body(asm: &mut Asm, prefix: &str, cfg: BodyConfig) {
    let fail_eip2 = format!("{prefix}_fail_eip2");
    let fail_deadline = format!("{prefix}_fail_deadline");
    let fail_nonce = format!("{prefix}_fail_nonce");
    let fail_zero = format!("{prefix}_fail_zero");
    asm.label(&format!("{prefix}_body"));

    if cfg.chainid {
        asm.op(0x46);
        asm.push_u8(0x00);
        asm.op(0x52); // dom[0] = CHAINID
    }
    if cfg.address_binding {
        asm.op(0x30);
        asm.push_u8(0x20);
        asm.op(0x52); // dom[1] = ADDRESS
    }
    asm.push_u8(0x40);
    asm.push_u8(0x00);
    asm.op(0x20); // domain separator keccak256
    asm.op(0x50); // POP

    if cfg.eip2_low_s {
        asm.push_u256(&HALF_N);
        asm.push_u8(0x04);
        asm.op(0x35); // s candidate from calldata
        asm.op(0x11); // GT
        asm.push_label(&fail_eip2);
        asm.op(0x57);
    }
    if cfg.deadline {
        asm.op(0x42); // TIMESTAMP
        asm.push_u8(0x24);
        asm.op(0x35); // deadline candidate
        asm.op(0x11); // GT
        asm.push_label(&fail_deadline);
        asm.op(0x57);
    }
    match cfg.nonce {
        NonceMode::None => {}
        NonceMode::Increment => {
            emit_mapping_slot(asm, false);
            asm.op(0x80);
            asm.op(0x54); // SLOAD(nonce)
            asm.op(0x80);
            asm.op(0x15); // ISZERO guard
            asm.push_label(&fail_nonce);
            asm.op(0x57);
            asm.push_u8(0x01);
            asm.op(0x01); // ADD(old, 1)
            asm.op(0x90);
            asm.op(0x55); // SSTORE(nonce, old + 1)
        }
        NonceMode::UsedDigest => {
            emit_mapping_slot(asm, true);
            asm.op(0x80);
            asm.op(0x54); // SLOAD(usedHashes[digest])
            asm.op(0x15);
            asm.push_label(&fail_nonce);
            asm.op(0x57);
            asm.push_u8(0x01);
            asm.op(0x90);
            asm.op(0x55); // SSTORE(usedHashes[digest], 1)
        }
    }

    asm.push_u8(0x20); // retSize
    asm.push_u8(0x40); // retOffset
    asm.push_u8(0x80); // argsSize
    asm.push_u8(0x00); // argsOffset
    if cfg.use_call {
        asm.push_u8(0x00); // value
    }
    asm.push_u8(0x01); // ecrecover precompile address
    asm.op(0x5a); // GAS
    asm.op(if cfg.use_call { 0xf1 } else { 0xfa }); // CALL / STATICCALL
    asm.op(0x50); // POP call success flag

    if cfg.zero_addr_check {
        asm.push_u8(0x40);
        asm.op(0x51); // MLOAD(retOffset) -> recovered signer
        asm.op(0x80);
        asm.op(0x15); // ISZERO(signer)
        asm.push_label(&fail_zero);
        asm.op(0x57);
        asm.op(0x50); // POP signer
    }
    asm.op(0x00); // STOP

    if cfg.eip2_low_s {
        emit_revert_block(asm, &fail_eip2);
    }
    if cfg.deadline {
        emit_revert_block(asm, &fail_deadline);
    }
    if cfg.nonce != NonceMode::None {
        emit_revert_block(asm, &fail_nonce);
    }
    if cfg.zero_addr_check {
        emit_revert_block(asm, &fail_zero);
    }
}

fn emit_dispatcher(asm: &mut Asm, specs: &[(&str, [u8; 4], BodyConfig)]) {
    asm.op(0x36); // CALLDATASIZE
    asm.push_u8(0x04);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57);
    asm.push_u8(0x00);
    asm.op(0x35); // CALLDATALOAD(0)
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR 224
    for (idx, (_, selector, _)) in specs.iter().enumerate() {
        asm.op(0x80); // DUP1
        asm.push_u32(u32::from_be_bytes(*selector));
        asm.op(0x14); // EQ
        asm.push_label(&format!("fn{idx}_body"));
        asm.op(0x57);
    }
    asm.label("revert");
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.op(0xfd);
}

fn build_contract(specs: &[(&str, [u8; 4], BodyConfig)]) -> Vec<u8> {
    let mut asm = Asm::default();
    emit_dispatcher(&mut asm, specs);
    for (idx, (_, _, cfg)) in specs.iter().enumerate() {
        emit_audited_body(&mut asm, &format!("fn{idx}"), *cfg);
    }
    asm.finish()
}

fn build_single_contract(selector: [u8; 4], cfg: BodyConfig) -> Vec<u8> {
    build_contract(&[("voucher", selector, cfg)])
}

fn build_plain_erc20() -> Vec<u8> {
    let mut asm = Asm::default();
    asm.op(0x36);
    asm.push_u8(0x04);
    asm.op(0x10);
    asm.push_label("revert");
    asm.op(0x57);
    asm.push_u8(0x00);
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c);
    asm.op(0x80);
    asm.push_u32(0x1816_0ddd);
    asm.op(0x14);
    asm.push_label("total_supply");
    asm.op(0x57);
    asm.op(0x80);
    asm.push_u32(0xa905_9cbb);
    asm.op(0x14);
    asm.push_label("transfer");
    asm.op(0x57);
    asm.label("revert");
    asm.push_u8(0x00);
    asm.push_u8(0x00);
    asm.op(0xfd);
    asm.label("total_supply");
    asm.push_u8(0x00);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    asm.label("transfer");
    asm.push_u8(0x01);
    asm.push_u8(0x00);
    asm.op(0x55);
    asm.op(0x00);
    asm.finish()
}

fn adversarial_24k() -> Vec<u8> {
    let mut code = Vec::with_capacity(24 * 1024);
    // Tight self-loop at PC 0, then dense pseudo-random bytes to stress disassembly/CFG.
    code.extend_from_slice(&[0x5b, 0x5f, 0x50, 0x60, 0x00, 0x56]);
    let mut state: u32 = 0x1234_5678;
    while code.len() < 24 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        code.push((state >> 24) as u8);
    }
    code.truncate(24 * 1024);
    code
}

fn only_site(report: &SignatureSecurityReport) -> &EcrecoverSiteReport {
    assert_eq!(report.sites.len(), 1, "expected exactly one ecrecover site");
    &report.sites[0]
}

// ---------------------------------------------------------------------------
// Offline research test suite.
// ---------------------------------------------------------------------------

#[test]
fn hardened_eip2612_permit_has_zero_findings() {
    let selector = [0xd5, 0x05, 0xac, 0xcf];
    let code = build_single_contract(selector, BodyConfig::hardened());
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 1);
    assert!(report.findings.is_empty());
    assert_eq!(report.severity_counts, SeverityCounts::default());
    let site = only_site(&report);
    assert_eq!(site.selector, PERMIT_SELECTOR);
    assert_eq!(site.selector_kind, "permit");
    assert_eq!(site.call_opcode, "STATICCALL");
    assert_eq!(
        site.protections,
        SignatureProtections {
            nonce_checked: true,
            chainid_bound: true,
            address_bound: true,
            eip2_low_s: true,
            deadline_checked: true,
            zero_addr_checked: true,
        }
    );
}

#[test]
fn vulnerable_voucher_claim_missing_nonce_replay_protection() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::None;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x78], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].selector_kind, "custom");
    let site = only_site(&report);
    assert!(!site.protections.nonce_checked);
    assert!(site.protections.chainid_bound);
    assert!(site.protections.address_bound);
}

#[test]
fn missing_chain_id_replay_protection_is_high() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x79], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingChainIdReplayProtection
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(!only_site(&report).protections.chainid_bound);
}

#[test]
fn missing_verifying_contract_binding_is_high() {
    let mut cfg = BodyConfig::hardened();
    cfg.address_binding = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7a], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingVerifyingContractBinding
    );
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(!only_site(&report).protections.address_bound);
}

#[test]
fn malleable_ecrecover_without_eip2_low_s_is_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.eip2_low_s = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7b], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedSignatureMalleability
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
    assert!(!only_site(&report).protections.eip2_low_s);
}

#[test]
fn missing_timestamp_deadline_is_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.deadline = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7c], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingSignatureDeadline
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
    assert!(!only_site(&report).protections.deadline_checked);
}

#[test]
fn missing_zero_address_check_is_critical() {
    let mut cfg = BodyConfig::hardened();
    cfg.zero_addr_check = false;
    let code = build_single_contract([0x12, 0x34, 0x56, 0x7d], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].code,
        FindingCode::UncheckedEcrecoverZeroAddress
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert!(!only_site(&report).protections.zero_addr_checked);
}

#[test]
fn used_digest_mapping_mark_is_recognized_as_replay_defense() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::UsedDigest;
    let code = build_single_contract([0xaa, 0xbb, 0xcc, 0xdd], cfg);
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let site = only_site(&report);
    assert!(site.protections.nonce_checked);
    assert_eq!(site.selector_kind, "custom");
}

#[test]
fn delegate_by_sig_is_detected_and_hardened() {
    let selector = [0xc3, 0xcd, 0xa5, 0x20];
    let code = build_single_contract(selector, BodyConfig::hardened());
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty());
    let site = only_site(&report);
    assert_eq!(site.selector, DELEGATE_BY_SIG_SELECTOR);
    assert_eq!(site.selector_kind, "delegateBySig");
    assert!(site.protections.nonce_checked);
}

#[test]
fn plain_erc20_has_zero_ecrecover_sites_and_findings() {
    let code = build_plain_erc20();
    let report = analyze_signature_security(&code);
    assert_eq!(report.ecrecover_site_count, 0);
    assert!(report.sites.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn unreachable_data_section_opcodes_are_not_false_positives() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    cfg.address_binding = false;
    cfg.eip2_low_s = false;
    cfg.deadline = false;
    let mut code = build_single_contract([0xde, 0xad, 0xbe, 0xef], cfg);
    // Unreachable embedded data containing CHAINID (0x46), ADDRESS (0x30),
    // TIMESTAMP (0x42), HALF_N, SLOAD/SSTORE, comparison and branch opcodes.
    code.extend_from_slice(&[0x46, 0x30, 0x42, 0x20, 0x54, 0x55, 0x7f]);
    code.extend_from_slice(&HALF_N);
    code.extend_from_slice(&[0x11, 0x5f, 0x5f, 0x57, 0xfa, 0x00]);

    let report = analyze_signature_security(&code);
    let site = only_site(&report);
    assert!(!site.protections.chainid_bound);
    assert!(!site.protections.address_bound);
    assert!(!site.protections.eip2_low_s);
    assert!(!site.protections.deadline_checked);
    // Nonce increment and zero-address checks are reachable in executable code.
    assert!(site.protections.nonce_checked);
    assert!(site.protections.zero_addr_checked);

    let codes: Vec<FindingCode> = report.findings.iter().map(|f| f.code).collect();
    assert_eq!(codes.len(), 4);
    assert!(codes.contains(&FindingCode::MissingChainIdReplayProtection));
    assert!(codes.contains(&FindingCode::MissingVerifyingContractBinding));
    assert!(codes.contains(&FindingCode::UncheckedSignatureMalleability));
    assert!(codes.contains(&FindingCode::MissingSignatureDeadline));
}

#[test]
fn empty_bytecode_is_safe() {
    let report = analyze_signature_security(&[]);
    assert_eq!(report.schema_version, SCHEMA_VERSION);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.ecrecover_site_count, 0);
    assert!(report.sites.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panic_free() {
    let code = adversarial_24k();
    assert_eq!(code.len(), 24 * 1024);
    let started = Instant::now();
    let report = analyze_signature_security(&code);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.bytecode_len, 24 * 1024);
    assert!(report.findings.is_empty());
}

#[test]
fn signature_report_json_is_deterministic() {
    let mut cfg = BodyConfig::hardened();
    cfg.chainid = false;
    let code = build_single_contract([0xca, 0xfe, 0xba, 0xbe], cfg);
    let first = analyze_signature_security(&code);
    let second = analyze_signature_security(&code);
    assert_eq!(first, second);
    let first_json = serde_json::to_string_pretty(&first).expect("serialize report");
    let second_json = serde_json::to_string_pretty(&second).expect("serialize report");
    assert_eq!(first_json, second_json);
    assert!(first_json.contains("\"ecrecover_site_count\": 1"));
    assert!(first_json.contains("MissingChainIdReplayProtection"));
}

#[test]
fn call_opcode_ecrecover_site_is_detected() {
    let mut cfg = BodyConfig::hardened();
    cfg.use_call = true;
    let code = build_single_contract([0x0b, 0xad, 0xf0, 0x0d], cfg);
    let report = analyze_signature_security(&code);
    assert!(report.findings.is_empty());
    let site = only_site(&report);
    assert_eq!(site.call_opcode, "CALL");
    assert!(site.protections.nonce_checked);
}

#[test]
fn findings_are_severity_ranked_critical_high_medium() {
    let mut cfg = BodyConfig::hardened();
    cfg.nonce = NonceMode::None;
    cfg.chainid = false;
    cfg.deadline = false;
    let code = build_single_contract([0xfa, 0xce, 0xb0, 0x0c], cfg);
    let report = analyze_signature_security(&code);
    assert_eq!(report.findings.len(), 3);
    assert_eq!(report.severity_counts.critical, 1);
    assert_eq!(report.severity_counts.high, 1);
    assert_eq!(report.severity_counts.medium, 1);

    let ranks: Vec<u8> = report
        .findings
        .iter()
        .map(|finding| finding.severity.rank())
        .collect();
    assert_eq!(ranks, vec![0, 1, 2]);
    assert_eq!(
        report.findings[0].code,
        FindingCode::MissingNonceReplayProtection
    );
    assert_eq!(
        report.findings[1].code,
        FindingCode::MissingChainIdReplayProtection
    );
    assert_eq!(
        report.findings[2].code,
        FindingCode::MissingSignatureDeadline
    );
}
