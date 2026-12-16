//! Stage-3 EVM hardfork compatibility, EIP-6780 `SELFDESTRUCT`, deprecated-opcode
//! and L2-portability research analyzer.
//!
//! This file is intentionally self-contained: it performs reachable-only
//! disassembly/dataflow over runtime or initcode bytecode and produces a
//! deterministic JSON report without calling the full `evm-re` pipeline.

use evm_re::metadata::strip_metadata;
use evm_re::opcode::decode_opcode;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const SCHEMA_VERSION: u32 = 1;
const MAX_STACK_DEPTH: usize = 1024;
const SMALL_GAS_LITERAL_MAX: u64 = 100_000;
const TIMELOCK_WINDOW: usize = 8;

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum CodeKind {
    Runtime,
    Initcode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum HazardKind {
    Eip6780SelfdestructPostCancunBreak,
    HardcodedGasStipendOrEip1884Break,
    L2DivergentOpcodeOrEnvAssumption,
    EofV1IncompatibilityReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Hardfork {
    Frontier,
    Homestead,
    TangerineWhistle,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
    Pectra,
    Osaka,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Target {
    EthereumMainnetCancun,
    EthereumMainnetPectra,
    PreShanghaiEvm,
    OptimismBedrock,
    ArbitrumNitro,
    EofV1Strict,
}

const ALL_TARGETS: [Target; 6] = [
    Target::EthereumMainnetCancun,
    Target::EthereumMainnetPectra,
    Target::PreShanghaiEvm,
    Target::OptimismBedrock,
    Target::ArbitrumNitro,
    Target::EofV1Strict,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Finding {
    detector: HazardKind,
    severity: Severity,
    pc: usize,
    opcode: String,
    reason: String,
    occurrences: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct TargetCompatibility {
    target: Target,
    compatible: bool,
    blocking_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CompatibilityReport {
    schema_version: u32,
    code_kind: CodeKind,
    raw_len: usize,
    executable_len: usize,
    instruction_count: usize,
    reachable_instruction_count: usize,
    dynamic_jump_site_count: usize,
    metadata_present: bool,
    metadata_keys: Vec<String>,
    min_hardfork: Hardfork,
    eof_v1_incompatibilities: Vec<String>,
    compatibility: Vec<TargetCompatibility>,
    findings: Vec<Finding>,
}

impl CompatibilityReport {
    fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    fn findings_for(&self, detector: HazardKind) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|finding| finding.detector == detector)
            .collect()
    }

    fn has_detector(&self, detector: HazardKind) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.detector == detector)
    }

    fn target(&self, target: Target) -> Option<&TargetCompatibility> {
        self.compatibility
            .iter()
            .find(|entry| entry.target == target)
    }

    fn is_compatible(&self, target: Target) -> bool {
        self.target(target)
            .map(|entry| entry.compatible)
            .unwrap_or(false)
    }

    fn has_hazard_finding(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| matches!(finding.severity, Severity::Critical | Severity::High))
    }
}

// ---------------------------------------------------------------------------
// Disassembly and symbolic stack values
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Insn {
    pc: usize,
    next_pc: usize,
    byte: u8,
    name: &'static str,
    inputs: u8,
    outputs: u8,
    immediate: Vec<u8>,
}

impl Insn {
    fn immediate_u64(&self) -> Option<u64> {
        if self.byte == 0x5f {
            return Some(0);
        }
        let first_nz = self
            .immediate
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(self.immediate.len());
        let significant = &self.immediate[first_nz..];
        if significant.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[8 - significant.len()..].copy_from_slice(significant);
        Some(u64::from_be_bytes(buf))
    }

    fn is_unknown(&self) -> bool {
        self.name == "UNKNOWN"
    }
}

fn disassemble_reachable_source(code: &[u8]) -> Vec<Insn> {
    let mut insns = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let byte = code[pc];
        let info = decode_opcode(byte);
        let imm_len = info.immediate_len as usize;
        let imm_start = pc + 1;
        let imm_end = (imm_start + imm_len).min(code.len());
        let mut immediate = code[imm_start..imm_end].to_vec();
        if immediate.len() < imm_len {
            immediate.resize(imm_len, 0);
        }
        let next_pc = pc + 1 + imm_len;
        insns.push(Insn {
            pc,
            next_pc,
            byte,
            name: info.name,
            inputs: info.inputs,
            outputs: info.outputs,
            immediate,
        });
        pc = next_pc;
    }
    insns
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SymVal {
    Unknown,
    Const(u64),
    Gas,
    GasMinusConst(u64),
    GasTimes63,
    GasEip150,
    IsZero,
    MulIsZeroConst(u64),
}

fn join_val(a: &SymVal, b: &SymVal) -> SymVal {
    if a == b { a.clone() } else { SymVal::Unknown }
}

fn pop_val(stack: &mut Vec<SymVal>) -> SymVal {
    stack.pop().unwrap_or(SymVal::Unknown)
}

fn pop_n(stack: &mut Vec<SymVal>, n: usize) -> Vec<SymVal> {
    (0..n).map(|_| pop_val(stack)).collect()
}

fn push_val(stack: &mut Vec<SymVal>, value: SymVal) -> bool {
    if stack.len() >= MAX_STACK_DEPTH {
        false
    } else {
        stack.push(value);
        true
    }
}

fn fold_const_binary(a: &SymVal, b: &SymVal, op: impl FnOnce(u64, u64) -> Option<u64>) -> SymVal {
    match (a, b) {
        (SymVal::Const(x), SymVal::Const(y)) => {
            op(*x, *y).map(SymVal::Const).unwrap_or(SymVal::Unknown)
        }
        _ => SymVal::Unknown,
    }
}

fn eval_binary(byte: u8, top: &SymVal, second: &SymVal) -> SymVal {
    match byte {
        0x01 => fold_const_binary(top, second, |a, b| a.checked_add(b)),
        0x02 => {
            if let (SymVal::Gas, SymVal::Const(63)) | (SymVal::Const(63), SymVal::Gas) =
                (top, second)
            {
                return SymVal::GasTimes63;
            }
            if let (SymVal::IsZero, SymVal::Const(k)) | (SymVal::Const(k), SymVal::IsZero) =
                (top, second)
            {
                return SymVal::MulIsZeroConst(*k);
            }
            fold_const_binary(top, second, |a, b| a.checked_mul(b))
        }
        0x03 => {
            // EVM SUB computes top - second; only GAS - k is a reserve expression.
            if let (SymVal::Gas, SymVal::Const(k)) = (top, second) {
                return SymVal::GasMinusConst(*k);
            }
            fold_const_binary(top, second, |a, b| a.checked_sub(b))
        }
        0x04 => {
            // EVM DIV computes top / second; only (GAS * 63) / 64 is EIP-150.
            if let (SymVal::GasTimes63, SymVal::Const(64)) = (top, second) {
                return SymVal::GasEip150;
            }
            match (top, second) {
                (_, SymVal::Const(0)) => SymVal::Const(0),
                _ => fold_const_binary(top, second, |a, b| a.checked_div(b)),
            }
        }
        0x05 => fold_const_binary(top, second, |a, b| {
            let a = a as i64;
            let b = b as i64;
            if b == 0 {
                Some(0)
            } else {
                u64::try_from(a.checked_div(b)?).ok()
            }
        }),
        0x06 => fold_const_binary(
            top,
            second,
            |a, b| {
                if b == 0 { Some(0) } else { Some(a % b) }
            },
        ),
        0x07 => fold_const_binary(top, second, |a, b| {
            let a = a as i64;
            let b = b as i64;
            if b == 0 {
                Some(0)
            } else {
                u64::try_from(a.checked_rem(b)?).ok()
            }
        }),
        0x08 => SymVal::Unknown,
        0x09 => SymVal::Unknown,
        0x0a => SymVal::Unknown,
        0x0b => SymVal::Unknown,
        0x10 => fold_const_binary(top, second, |a, b| Some(u64::from(a < b))),
        0x11 => fold_const_binary(top, second, |a, b| Some(u64::from(a > b))),
        0x12 => fold_const_binary(top, second, |a, b| Some(u64::from((a as i64) < (b as i64)))),
        0x13 => fold_const_binary(top, second, |a, b| Some(u64::from((a as i64) > (b as i64)))),
        0x14 => fold_const_binary(top, second, |a, b| Some(u64::from(a == b))),
        0x15 => match top {
            SymVal::Const(0) => SymVal::Const(1),
            SymVal::Const(_) => SymVal::Const(0),
            _ => SymVal::IsZero,
        },
        0x16 => fold_const_binary(top, second, |a, b| Some(a & b)),
        0x17 => fold_const_binary(top, second, |a, b| Some(a | b)),
        0x18 => fold_const_binary(top, second, |a, b| Some(a ^ b)),
        0x19 => match top {
            SymVal::Const(a) => SymVal::Const(!a),
            _ => SymVal::Unknown,
        },
        0x1b..=0x1d => SymVal::Unknown,
        _ => SymVal::Unknown,
    }
}

fn eval_unary(byte: u8, top: &SymVal) -> SymVal {
    match byte {
        0x15 => eval_binary(0x15, top, &SymVal::Unknown),
        0x19 => eval_binary(0x19, top, &SymVal::Unknown),
        0x5a => SymVal::Gas,
        _ => SymVal::Unknown,
    }
}

fn merge_stack(existing: &mut Vec<SymVal>, incoming: &[SymVal]) -> bool {
    let max_len = existing.len().max(incoming.len());
    let pad_existing = max_len - existing.len();
    let pad_incoming = max_len - incoming.len();
    let old = existing.clone();
    let mut merged = Vec::with_capacity(max_len);
    for pos in 0..max_len {
        let a = if pos < pad_existing {
            &SymVal::Unknown
        } else {
            &old[pos - pad_existing]
        };
        let b = if pos < pad_incoming {
            &SymVal::Unknown
        } else {
            &incoming[pos - pad_incoming]
        };
        merged.push(join_val(a, b));
    }
    if merged != old {
        *existing = merged;
        true
    } else {
        false
    }
}

struct DataflowResult {
    states: Vec<Option<Vec<SymVal>>>,
    dynamic_jump_sites: BTreeSet<usize>,
}

fn run_dataflow(insns: &[Insn], code_len: usize) -> DataflowResult {
    let mut states: Vec<Option<Vec<SymVal>>> = vec![None; insns.len()];
    let mut in_queue = vec![false; insns.len()];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut dynamic_jump_sites = BTreeSet::new();

    let mut pc_to_idx: Vec<Option<usize>> = vec![None; code_len + 1];
    for (idx, insn) in insns.iter().enumerate() {
        if insn.pc <= code_len {
            pc_to_idx[insn.pc] = Some(idx);
        }
    }
    let jumpdests: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(_, insn)| insn.byte == 0x5b)
        .map(|(idx, _)| idx)
        .collect();

    if !insns.is_empty() {
        states[0] = Some(Vec::new());
        in_queue[0] = true;
        queue.push_back(0);
    }

    while let Some(idx) = queue.pop_front() {
        in_queue[idx] = false;
        let Some(mut stack) = states[idx].clone() else {
            continue;
        };
        let insn = &insns[idx];
        let mut successors: Vec<(usize, Vec<SymVal>)> = Vec::new();
        let mut fallthrough = true;
        let mut overflow = false;

        match insn.byte {
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                fallthrough = false;
            }
            0x56 => {
                fallthrough = false;
                let dest = pop_val(&mut stack);
                match dest {
                    SymVal::Const(pc_val) => {
                        if let Ok(pc_usize) = usize::try_from(pc_val)
                            && let Some(Some(target)) = pc_to_idx.get(pc_usize)
                            && insns[*target].byte == 0x5b
                        {
                            successors.push((*target, stack.clone()));
                        }
                    }
                    _ => {
                        dynamic_jump_sites.insert(insn.pc);
                        for &jd in &jumpdests {
                            successors.push((jd, Vec::new()));
                        }
                    }
                }
            }
            0x57 => {
                let dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                let take_target = !matches!(cond, SymVal::Const(0));
                let take_fallthrough = !matches!(cond, SymVal::Const(v) if v != 0);
                fallthrough = take_fallthrough;
                if take_target {
                    match dest {
                        SymVal::Const(pc_val) => {
                            if let Ok(pc_usize) = usize::try_from(pc_val)
                                && let Some(Some(target)) = pc_to_idx.get(pc_usize)
                                && insns[*target].byte == 0x5b
                            {
                                successors.push((*target, stack.clone()));
                            }
                        }
                        _ => {
                            dynamic_jump_sites.insert(insn.pc);
                            for &jd in &jumpdests {
                                successors.push((jd, Vec::new()));
                            }
                        }
                    }
                }
            }
            0x5f => {
                if !push_val(&mut stack, SymVal::Const(0)) {
                    overflow = true;
                }
            }
            0x60..=0x7f => {
                let value = insn
                    .immediate_u64()
                    .map(SymVal::Const)
                    .unwrap_or(SymVal::Unknown);
                if !push_val(&mut stack, value) {
                    overflow = true;
                }
            }
            0x80..=0x8f => {
                let depth = (insn.byte - 0x80 + 1) as usize;
                let value = if stack.len() >= depth {
                    stack[stack.len() - depth].clone()
                } else {
                    SymVal::Unknown
                };
                if !push_val(&mut stack, value) {
                    overflow = true;
                }
            }
            0x90..=0x9f => {
                let depth = (insn.byte - 0x90 + 1) as usize;
                if stack.len() <= depth {
                    stack.resize(depth + 1, SymVal::Unknown);
                }
                let last = stack.len() - 1;
                stack.swap(last, last - depth);
            }
            _ if insn.is_unknown() => {
                fallthrough = false;
            }
            _ => {
                let args = pop_n(&mut stack, insn.inputs as usize);
                if insn.byte == 0x50 {
                    // POP
                } else if insn.outputs == 1 {
                    let value = if insn.inputs == 0 {
                        eval_unary(insn.byte, &SymVal::Unknown)
                    } else if insn.inputs == 1 {
                        eval_unary(insn.byte, args.first().unwrap_or(&SymVal::Unknown))
                    } else {
                        eval_binary(
                            insn.byte,
                            args.first().unwrap_or(&SymVal::Unknown),
                            args.get(1).unwrap_or(&SymVal::Unknown),
                        )
                    };
                    if !push_val(&mut stack, value) {
                        overflow = true;
                    }
                } else if insn.outputs > 1 {
                    for _ in 0..insn.outputs {
                        if !push_val(&mut stack, SymVal::Unknown) {
                            overflow = true;
                            break;
                        }
                    }
                }
            }
        }

        if overflow {
            continue;
        }
        if fallthrough && let Some(Some(next_idx)) = pc_to_idx.get(insn.next_pc) {
            successors.push((*next_idx, stack));
        }
        for (succ_idx, succ_stack) in successors {
            if let Some(existing) = &mut states[succ_idx] {
                if merge_stack(existing, &succ_stack) && !in_queue[succ_idx] {
                    in_queue[succ_idx] = true;
                    queue.push_back(succ_idx);
                }
            } else {
                states[succ_idx] = Some(succ_stack);
                if !in_queue[succ_idx] {
                    in_queue[succ_idx] = true;
                    queue.push_back(succ_idx);
                }
            }
        }
    }

    DataflowResult {
        states,
        dynamic_jump_sites,
    }
}

// ---------------------------------------------------------------------------
// Hardfork, L2, EOF and target profiles
// ---------------------------------------------------------------------------

fn max_hardfork(a: Hardfork, b: Hardfork) -> Hardfork {
    if a >= b { a } else { b }
}

fn opcode_min_hardfork(byte: u8) -> Hardfork {
    match byte {
        0xf4 => Hardfork::Homestead,
        0x3d | 0x3e | 0xfa | 0xfd => Hardfork::Byzantium,
        0x1b | 0x1c | 0x1d | 0x3f | 0xf5 => Hardfork::Constantinople,
        0x46 | 0x47 => Hardfork::Istanbul,
        0x48 => Hardfork::London,
        0x5f => Hardfork::Shanghai,
        0x49 | 0x4a | 0x5c | 0x5d | 0x5e => Hardfork::Cancun,
        0x1e => Hardfork::Osaka,
        _ => Hardfork::Frontier,
    }
}

fn l2_opcode_reason(byte: u8) -> Option<&'static str> {
    match byte {
        0x44 => Some("PREVRANDAO semantics are sequencer-controlled on L2"),
        0x32 => Some("ORIGIN assumptions break under EIP-7702/ERC-4337/AA"),
        0x49 => Some("BLOBHASH is unavailable or zero on many L2s"),
        0x4a => Some("BLOBBASEFEE is unavailable or zero on many L2s"),
        0xf2 => Some("CALLCODE is deprecated and unsupported on some L2s"),
        0x58 => Some("PC is position-dependent and banned in EOFv1"),
        0x5f => Some("PUSH0 requires Shanghai and breaks pre-Shanghai targets"),
        0x5c => Some("TLOAD is Cancun-only and unavailable on older L2s"),
        0x5d => Some("TSTORE is Cancun-only and unavailable on older L2s"),
        0x5e => Some("MCOPY is Cancun-only and unavailable on older L2s"),
        0x1e => Some("CLZ is Osaka-only and unavailable on current L2s"),
        0x39 => Some("CODECOPY dynamic code introspection is non-portable"),
        0x3c => Some("EXTCODECOPY dynamic code introspection is non-portable"),
        _ => None,
    }
}

fn eof_v1_reason(byte: u8) -> Option<&'static str> {
    match byte {
        0x56 | 0x57 => Some("legacy dynamic JUMP/JUMPI"),
        0x58 => Some("PC"),
        0xff => Some("SELFDESTRUCT"),
        0xf2 => Some("CALLCODE"),
        0x39 => Some("CODECOPY"),
        0x3b => Some("EXTCODESIZE"),
        0x3c => Some("EXTCODECOPY"),
        0x3f => Some("EXTCODEHASH"),
        0x5a => Some("GAS"),
        _ => None,
    }
}

fn is_arith_or_compare(byte: u8) -> bool {
    matches!(
        byte,
        0x01..=0x0b | 0x10..=0x14
    )
}

fn is_l2_target(target: Target) -> bool {
    matches!(target, Target::OptimismBedrock | Target::ArbitrumNitro)
}

fn target_max_hardfork(target: Target) -> Hardfork {
    match target {
        Target::EthereumMainnetCancun => Hardfork::Cancun,
        Target::EthereumMainnetPectra => Hardfork::Pectra,
        Target::PreShanghaiEvm => Hardfork::Paris,
        Target::OptimismBedrock => Hardfork::London,
        Target::ArbitrumNitro => Hardfork::Shanghai,
        Target::EofV1Strict => Hardfork::Osaka,
    }
}

fn is_pectra_bls_precompile(address: u64) -> bool {
    (0x0b..=0x11).contains(&address)
}

fn precompile_min_hardfork(address: u64) -> Option<Hardfork> {
    match address {
        0x05..=0x08 => Some(Hardfork::Byzantium),
        0x09 => Some(Hardfork::Istanbul),
        0x0a => Some(Hardfork::Cancun),
        0x0b..=0x11 => Some(Hardfork::Pectra),
        _ => None,
    }
}

fn detect_number_timelock(insns: &[Insn], states: &[Option<Vec<SymVal>>]) -> bool {
    let reachable_indices: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(idx, _)| states[*idx].is_some())
        .map(|(idx, _)| idx)
        .collect();
    for (pos, &idx) in reachable_indices.iter().enumerate() {
        let byte = insns[idx].byte;
        if byte != 0x43 && byte != 0x41 {
            continue;
        }
        let end = (pos + 1 + TIMELOCK_WINDOW).min(reachable_indices.len());
        for &next_idx in &reachable_indices[pos + 1..end] {
            let next_byte = insns[next_idx].byte;
            if is_arith_or_compare(next_byte) {
                return true;
            }
            if matches!(next_byte, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff) {
                break;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Findings collector and analysis
// ---------------------------------------------------------------------------

struct FindingCollector {
    entries: BTreeMap<(HazardKind, String, String), (Severity, usize, usize)>,
}

impl FindingCollector {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn add(
        &mut self,
        detector: HazardKind,
        severity: Severity,
        pc: usize,
        opcode: &str,
        reason: String,
    ) {
        let key = (detector, opcode.to_string(), reason);
        self.entries
            .entry(key)
            .and_modify(|(_, first_pc, count)| {
                if pc < *first_pc {
                    *first_pc = pc;
                }
                *count += 1;
            })
            .or_insert((severity, pc, 1));
    }

    fn into_findings(self) -> Vec<Finding> {
        let mut findings: Vec<Finding> = self
            .entries
            .into_iter()
            .map(
                |((detector, opcode, reason), (severity, pc, occurrences))| Finding {
                    detector,
                    severity,
                    pc,
                    opcode,
                    reason,
                    occurrences,
                },
            )
            .collect();
        findings.sort_by(|a, b| {
            (a.severity, a.detector, a.pc, &a.opcode, &a.reason)
                .cmp(&(b.severity, b.detector, b.pc, &b.opcode, &b.reason))
        });
        findings
    }
}

fn analyze_runtime(bytecode: &[u8]) -> CompatibilityReport {
    analyze_with_kind(bytecode, CodeKind::Runtime)
}

fn analyze_initcode(bytecode: &[u8]) -> CompatibilityReport {
    analyze_with_kind(bytecode, CodeKind::Initcode)
}

fn analyze_with_kind(raw_bytecode: &[u8], kind: CodeKind) -> CompatibilityReport {
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble_reachable_source(exec_slice);
    let dataflow = run_dataflow(&insns, exec_slice.len());
    let states = &dataflow.states;

    let mut collector = FindingCollector::new();
    let mut min_hardfork = Hardfork::Frontier;
    let mut eof_features: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut has_runtime_selfdestruct = false;
    let mut reachable_instruction_count = 0usize;
    let mut l2_findings_seen = BTreeSet::new();

    let reachable_indices: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(idx, _)| states[*idx].is_some())
        .map(|(idx, _)| idx)
        .collect();
    let timelock_number = detect_number_timelock(&insns, states);

    for &idx in &reachable_indices {
        let insn = &insns[idx];
        let stack = states[idx].as_deref().unwrap_or(&[]);
        reachable_instruction_count += 1;
        min_hardfork = max_hardfork(min_hardfork, opcode_min_hardfork(insn.byte));

        // EIP-6780: reachable runtime SELFDESTRUCT is a Critical break post-Cancun.
        if insn.byte == 0xff && kind == CodeKind::Runtime {
            has_runtime_selfdestruct = true;
            collector.add(
                HazardKind::Eip6780SelfdestructPostCancunBreak,
                Severity::Critical,
                insn.pc,
                insn.name,
                "reachable runtime SELFDESTRUCT no longer erases code/storage after EIP-6780 (Cancun)".to_string(),
            );
        }

        // EOFv1-strict feature collection.
        if let Some(reason) = eof_v1_reason(insn.byte) {
            let feature = format!("{} (0x{:02x}): {}", insn.name, insn.byte, reason);
            eof_features
                .entry(feature)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((insn.pc, 1));
        }

        // L2 divergent opcode assumptions.
        if let Some(reason) = l2_opcode_reason(insn.byte) {
            let key = format!("{}:{}", insn.name, reason);
            if l2_findings_seen.insert(key) {
                collector.add(
                    HazardKind::L2DivergentOpcodeOrEnvAssumption,
                    Severity::High,
                    insn.pc,
                    insn.name,
                    reason.to_string(),
                );
            }
        }

        // Call-like analysis: hardcoded gas, precompile targets.
        let is_call_like = matches!(insn.byte, 0xf1 | 0xf2 | 0xf4 | 0xfa);
        if is_call_like {
            // EVM call argument order (top of stack first):
            // gas, target, [value], argsOffset, argsSize, retOffset, retSize.
            let gas_arg = stack.last().cloned().unwrap_or(SymVal::Unknown);
            let addr_arg = if stack.len() >= 2 {
                stack[stack.len() - 2].clone()
            } else {
                SymVal::Unknown
            };
            let value_is_provably_zero =
                stack.len() >= 3 && matches!(stack[stack.len() - 3], SymVal::Const(0));
            let has_nonzero_value =
                matches!(insn.byte, 0xf1 | 0xf2) && stack.len() >= 3 && !value_is_provably_zero;

            if let SymVal::Const(address) = addr_arg {
                if let Some(fork) = precompile_min_hardfork(address) {
                    min_hardfork = max_hardfork(min_hardfork, fork);
                }
                if is_pectra_bls_precompile(address) {
                    let key = format!("Pectra precompile 0x{address:02x}");
                    if l2_findings_seen.insert(key) {
                        collector.add(
                            HazardKind::L2DivergentOpcodeOrEnvAssumption,
                            Severity::High,
                            insn.pc,
                            insn.name,
                            format!(
                                "call to Pectra BLS12-381 precompile address 0x{address:02x} is unavailable pre-Pectra/L2"
                            ),
                        );
                    }
                }
            }

            match gas_arg {
                SymVal::Const(value) if value > 0 && value <= SMALL_GAS_LITERAL_MAX => {
                    collector.add(
                        HazardKind::HardcodedGasStipendOrEip1884Break,
                        Severity::High,
                        insn.pc,
                        insn.name,
                        format!(
                            "hardcoded gas literal {value} is brittle across EIP-1884/EIP-2929/L2 schedules"
                        ),
                    );
                }
                SymVal::Const(0) if has_nonzero_value => {
                    collector.add(
                        HazardKind::HardcodedGasStipendOrEip1884Break,
                        Severity::High,
                        insn.pc,
                        insn.name,
                        "gas=0 with nonzero value relies on the implicit 2300 stipend and breaks under EIP-1884/EIP-2929".to_string(),
                    );
                }
                SymVal::MulIsZeroConst(k) if k > 0 && k <= SMALL_GAS_LITERAL_MAX => {
                    collector.add(
                        HazardKind::HardcodedGasStipendOrEip1884Break,
                        Severity::High,
                        insn.pc,
                        insn.name,
                        format!(
                            "value-conditional hardcoded gas idiom {k} embeds the 2300 stipend and is non-portable"
                        ),
                    );
                }
                _ => {}
            }
        }
    }

    if timelock_number {
        let first_pc = reachable_indices
            .iter()
            .map(|&idx| &insns[idx])
            .find(|insn| insn.byte == 0x43 || insn.byte == 0x41)
            .map(|insn| insn.pc)
            .unwrap_or(0);
        collector.add(
            HazardKind::L2DivergentOpcodeOrEnvAssumption,
            Severity::High,
            first_pc,
            "NUMBER/COINBASE",
            "NUMBER/COINBASE arithmetic violates L2 block-time and sequencer assumptions"
                .to_string(),
        );
    }

    // EofV1 report entries.
    let mut eof_v1_incompatibilities = Vec::new();
    for (feature, (first_pc, occurrences)) in eof_features {
        let opcode_name = feature.split(' ').next().unwrap_or("EOF").to_string();
        collector.add(
            HazardKind::EofV1IncompatibilityReport,
            Severity::Medium,
            first_pc,
            &opcode_name,
            format!("EOFv1-strict incompatibility: {feature}"),
        );
        let suffix = if occurrences > 1 {
            format!(" x{occurrences}")
        } else {
            String::new()
        };
        eof_v1_incompatibilities.push(format!("{feature}{suffix}"));
    }

    // Target compatibility matrix.
    let mut compatibility = Vec::with_capacity(ALL_TARGETS.len());
    for target in ALL_TARGETS {
        let max_fork = target_max_hardfork(target);
        let mut reasons: BTreeSet<String> = BTreeSet::new();
        if min_hardfork > max_fork {
            reasons.insert(format!(
                "minimum hardfork {min_hardfork:?} exceeds target maximum {max_fork:?}"
            ));
        }
        if matches!(
            target,
            Target::EthereumMainnetCancun | Target::EthereumMainnetPectra
        ) && has_runtime_selfdestruct
        {
            reasons
                .insert("EIP-6780 changes SELFDESTRUCT to balance-only after Cancun".to_string());
        }
        if is_l2_target(target) {
            for &idx in &reachable_indices {
                let insn = &insns[idx];
                // PUSH0 is covered by the target's minimum-hardfork gate.
                if insn.byte == 0x5f {
                    continue;
                }
                if let Some(reason) = l2_opcode_reason(insn.byte) {
                    reasons.insert(format!(
                        "L2 portability: {} (0x{:02x}): {reason}",
                        insn.name, insn.byte
                    ));
                }
            }
            if timelock_number {
                reasons.insert(
                    "L2 portability: NUMBER/COINBASE timelock arithmetic diverges on L2"
                        .to_string(),
                );
            }
        }
        if target == Target::EofV1Strict {
            for &idx in &reachable_indices {
                let insn = &insns[idx];
                if let Some(reason) = eof_v1_reason(insn.byte) {
                    reasons.insert(format!(
                        "EOFv1-strict forbids {} (0x{:02x}): {reason}",
                        insn.name, insn.byte
                    ));
                }
            }
        }
        let blocking_reasons: Vec<String> = reasons.into_iter().collect();
        compatibility.push(TargetCompatibility {
            target,
            compatible: blocking_reasons.is_empty(),
            blocking_reasons,
        });
    }

    let metadata_keys = metadata
        .as_ref()
        .map(|meta| meta.keys.clone())
        .unwrap_or_default();

    CompatibilityReport {
        schema_version: SCHEMA_VERSION,
        code_kind: kind,
        raw_len: raw_bytecode.len(),
        executable_len: exec_slice.len(),
        instruction_count: insns.len(),
        reachable_instruction_count,
        dynamic_jump_site_count: dataflow.dynamic_jump_sites.len(),
        metadata_present: metadata.is_some(),
        metadata_keys,
        min_hardfork,
        eof_v1_incompatibilities,
        compatibility,
        findings: collector.into_findings(),
    }
}

// ---------------------------------------------------------------------------
// Bytecode assembly helpers
// ---------------------------------------------------------------------------

fn push_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.is_empty() {
        out.push(0x5f);
        return out;
    }
    let len = bytes.len().min(32);
    out.push(0x5f + len as u8);
    out.extend_from_slice(&bytes[..len]);
    out
}

fn push_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x60, 0x00];
    }
    let raw = value.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(8);
    push_bytes(&raw[first..])
}

fn call_sequence(call_opcode: u8, gas_bytes: &[u8], address: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let args: &[&[u8]] = if matches!(call_opcode, 0xf1 | 0xf2) {
        &[
            &[0x60, 0x00],
            &[0x60, 0x00],
            &[0x60, 0x00],
            &[0x60, 0x00],
            &[0x60, 0x00],
        ]
    } else {
        &[&[0x60, 0x00], &[0x60, 0x00], &[0x60, 0x00], &[0x60, 0x00]]
    };
    for part in args {
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&push_u64(address));
    out.extend_from_slice(gas_bytes);
    out.push(call_opcode);
    out
}

fn analyze_and_json(bytecode: &[u8]) -> (CompatibilityReport, serde_json::Value) {
    let report = analyze_runtime(bytecode);
    let json = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("report must be valid JSON");
    (report, parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_reachable_selfdestruct_is_critical_eip6780() {
        let code = [0x60, 0x01, 0xff];
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::Eip6780SelfdestructPostCancunBreak);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].pc, 2);
        assert_eq!(findings[0].opcode, "SELFDESTRUCT");
    }

    #[test]
    fn initcode_selfdestruct_is_not_eip6780_runtime_break() {
        let code = [0x60, 0x01, 0xff];
        let report = analyze_initcode(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.code_kind, CodeKind::Initcode);
    }

    #[test]
    fn unreachable_selfdestruct_after_stop_is_ignored() {
        let code = [0x00, 0x60, 0x01, 0xff];
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.reachable_instruction_count, 1);
        assert!(!report.has_hazard_finding());
    }

    #[test]
    fn selfdestruct_inside_push_immediate_is_not_spoofed() {
        let mut code = vec![0x61, 0xff, 0xff];
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.reachable_instruction_count, 2);
    }

    #[test]
    fn selfdestruct_in_cbor_auxdata_is_stripped_and_not_spoofed() {
        let mut cbor = Vec::new();
        cbor.push(0xa2);
        cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
        cbor.extend_from_slice(&[0x58, 0x22]);
        cbor.extend_from_slice(&[0xff; 34]);
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
        let len = cbor.len() as u16;
        let mut code = vec![0x00];
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&len.to_be_bytes());
        let report = analyze_runtime(&code);
        assert!(report.metadata_present);
        assert!(report.executable_len < report.raw_len);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
    }

    #[test]
    fn dead_branch_with_zero_condition_does_not_reach_selfdestruct() {
        let mut code = Vec::new();
        code.extend_from_slice(&push_u64(0)); // condition 0
        code.extend_from_slice(&push_u64(0x08)); // target JUMPI dest top
        code.push(0x57);
        code.resize(8, 0x5b);
        code.push(0x00);
        code.push(0x5b);
        code.push(0xff);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
    }

    #[test]
    fn selfdestruct_makes_cancun_and_pectra_targets_incompatible() {
        let code = [0x60, 0x01, 0xff];
        let report = analyze_runtime(&code);
        assert!(!report.is_compatible(Target::EthereumMainnetCancun));
        assert!(!report.is_compatible(Target::EthereumMainnetPectra));
        assert!(!report.is_compatible(Target::EofV1Strict));
        assert!(report.is_compatible(Target::PreShanghaiEvm));
    }

    #[test]
    fn hardcoded_2300_call_gas_is_high_hazard() {
        let mut code = call_sequence(0xf1, &push_u64(2300), 0x01);
        code.push(0x00);
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::HardcodedGasStipendOrEip1884Break);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].reason.contains("2300"));
    }

    #[test]
    fn hardcoded_5000_and_10000_staticcall_gas_are_caught() {
        for value in [5000u64, 10_000u64] {
            let mut code = call_sequence(0xfa, &push_u64(value), 0x02);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert!(report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
        }
    }

    #[test]
    fn hardcoded_10000_delegatecall_gas_is_caught() {
        let mut code = call_sequence(0xf4, &push_u64(10_000), 0x03);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn gas_forwarding_is_clean_for_hardcoded_gas_detector() {
        let mut code = call_sequence(0xf1, &[0x5a], 0x01);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn eip150_63_of_64_gas_is_clean() {
        // True EVM stack order for (GAS * 63) / 64: push 64, push 63, GAS, MUL, DIV.
        let mut gas = Vec::new();
        gas.extend_from_slice(&push_u64(64));
        gas.extend_from_slice(&push_u64(63));
        gas.push(0x5a);
        gas.push(0x02); // MUL -> [64, GAS*63]
        gas.push(0x04); // DIV -> (GAS*63)/64
        let mut code = call_sequence(0xf1, &gas, 0x01);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn gas_minus_small_reserve_is_clean() {
        for reserve in [1u64, 100, 5_000] {
            let mut gas = Vec::new();
            gas.extend_from_slice(&push_u64(reserve));
            gas.push(0x5a);
            gas.push(0x03); // SUB -> GAS - reserve
            let mut code = call_sequence(0xf1, &gas, 0x01);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert!(
                !report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break),
                "reserve {reserve} should be clean"
            );
        }
    }

    #[test]
    fn solidity_mul_iszero_2300_transfer_idiom_is_flagged() {
        let mut gas = Vec::new();
        gas.push(0x34); // CALLVALUE
        gas.push(0x15); // ISZERO
        gas.extend_from_slice(&push_u64(2300));
        gas.push(0x02); // MUL
        let mut code = call_sequence(0xf1, &gas, 0x01);
        code.push(0x00);
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::HardcodedGasStipendOrEip1884Break);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].reason.contains("2300"));
    }

    #[test]
    fn call_gas_inside_push_immediate_is_not_spoofed() {
        let mut code = Vec::new();
        code.extend_from_slice(&push_bytes(&[0xf1, 0x08])); // immediate bytes only
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn l2_detects_prevrandao() {
        let code = [0x44, 0x00];
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption);
        assert!(findings.iter().any(|f| f.opcode == "PREVRANDAO"));
    }

    #[test]
    fn l2_detects_origin() {
        let code = [0x32, 0x00];
        let report = analyze_runtime(&code);
        assert!(
            report
                .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                .iter()
                .any(|f| f.opcode == "ORIGIN")
        );
    }

    #[test]
    fn l2_detects_blobhash_and_blobbasefee() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (vec![0x5f, 0x49, 0x00], "BLOBHASH"),
            (vec![0x4a, 0x00], "BLOBBASEFEE"),
        ];
        for (code, name) in cases {
            let report = analyze_runtime(&code);
            assert!(
                report
                    .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                    .iter()
                    .any(|f| f.opcode == name)
            );
        }
    }

    #[test]
    fn l2_detects_callcode_pc_push0_tload_tstore_mcopy_clz() {
        for (byte, name) in [
            (0xf2u8, "CALLCODE"),
            (0x58, "PC"),
            (0x5f, "PUSH0"),
            (0x5c, "TLOAD"),
            (0x5d, "TSTORE"),
            (0x5e, "MCOPY"),
            (0x1e, "CLZ"),
        ] {
            let code = [byte, 0x00];
            let report = analyze_runtime(&code);
            assert!(
                report
                    .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                    .iter()
                    .any(|f| f.opcode == name),
                "expected L2 finding for {name}"
            );
        }
    }

    #[test]
    fn l2_detects_number_timelock_arithmetic() {
        let mut code = Vec::new();
        code.push(0x43); // NUMBER
        code.extend_from_slice(&push_u64(10));
        code.push(0x01); // ADD
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(
            report
                .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                .iter()
                .any(|f| f.opcode == "NUMBER/COINBASE")
        );
    }

    #[test]
    fn l2_detects_codecopy_and_extcodecopy() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x39, 0x00],
                "CODECOPY",
            ),
            (
                vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x3c, 0x00],
                "EXTCODECOPY",
            ),
        ];
        for (code, name) in cases {
            let report = analyze_runtime(&code);
            assert!(
                report
                    .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                    .iter()
                    .any(|f| f.opcode == name)
            );
        }
    }

    #[test]
    fn push_immediate_spoofing_of_l2_opcodes_is_ignored() {
        let mut code = Vec::new();
        // PUSH32 immediate contains bytes 0x5f, 0x44, 0x32, 0xf2, 0x49, 0x5c etc.
        code.extend_from_slice(&push_bytes(&[
            0x5f, 0x44, 0x32, 0xf2, 0x49, 0x4a, 0x5c, 0x5d, 0x5e, 0x58, 0x1e, 0x39, 0x3c, 0xff, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_hazard_finding());
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
    }

    #[test]
    fn unreachable_dead_block_l2_opcodes_are_ignored() {
        let mut code = vec![0x00];
        code.extend_from_slice(&[0x5f, 0x44, 0x32, 0xf2, 0x5c, 0x1e, 0xff]);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
    }

    #[test]
    fn eof_report_flags_gas_jump_pc_selfdestruct_callcode_extcode() {
        let mut code = Vec::new();
        code.push(0x5a); // GAS
        code.push(0x58); // PC
        code.push(0x3b); // EXTCODESIZE
        code.extend_from_slice(&push_u64(0x01));
        code.push(0x3f); // EXTCODEHASH
        code.extend_from_slice(&push_u64(0x00));
        code.push(0x56); // JUMP -> invalid but reachable terminator
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::EofV1IncompatibilityReport);
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.severity == Severity::Medium));
        let names: BTreeSet<&str> = findings.iter().map(|f| f.opcode.as_str()).collect();
        assert!(names.contains("GAS"));
        assert!(names.contains("PC"));
        assert!(names.contains("EXTCODESIZE"));
        assert!(names.contains("EXTCODEHASH"));
        assert!(names.contains("JUMP"));
        assert!(!report.is_compatible(Target::EofV1Strict));
    }

    #[test]
    fn eof_report_flags_callcode_and_selfdestruct_and_extcodecopy() {
        let code = vec![0xf2, 0x3c, 0xff]; // CALLCODE, EXTCODECOPY, SELFDESTRUCT
        let report = analyze_runtime(&code);
        let names: BTreeSet<String> = report
            .findings_for(HazardKind::EofV1IncompatibilityReport)
            .iter()
            .map(|f| f.opcode.clone())
            .collect();
        assert!(names.contains("CALLCODE"));
        assert!(names.contains("EXTCODECOPY"));
        assert!(names.contains("SELFDESTRUCT"));
    }

    #[test]
    fn minimum_hardfork_frontier_for_basic_bytecode() {
        let code = [0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
    }

    #[test]
    fn minimum_hardfork_byzantium_for_revert_staticcall() {
        let report = analyze_runtime(&[0xfd, 0x00]);
        assert_eq!(report.min_hardfork, Hardfork::Byzantium);
        let mut gas_clean = Vec::new();
        gas_clean.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
        gas_clean.push(0x60);
        gas_clean.push(0x01);
        gas_clean.push(0x5a);
        gas_clean.push(0xfa);
        gas_clean.push(0x00);
        let report2 = analyze_runtime(&gas_clean);
        assert_eq!(report2.min_hardfork, Hardfork::Byzantium);
    }

    #[test]
    fn minimum_hardfork_constantinople_for_shl_create2_extcodehash() {
        assert_eq!(
            analyze_runtime(&[0x1b, 0x00]).min_hardfork,
            Hardfork::Constantinople
        );
        assert_eq!(
            analyze_runtime(&[0x3f, 0x00]).min_hardfork,
            Hardfork::Constantinople
        );
        assert_eq!(
            analyze_runtime(&[0xf5, 0x00]).min_hardfork,
            Hardfork::Constantinople
        );
    }

    #[test]
    fn minimum_hardfork_istanbul_for_chainid_selfbalance() {
        assert_eq!(
            analyze_runtime(&[0x46, 0x00]).min_hardfork,
            Hardfork::Istanbul
        );
        assert_eq!(
            analyze_runtime(&[0x47, 0x00]).min_hardfork,
            Hardfork::Istanbul
        );
    }

    #[test]
    fn minimum_hardfork_london_for_basefee() {
        assert_eq!(
            analyze_runtime(&[0x48, 0x00]).min_hardfork,
            Hardfork::London
        );
    }

    #[test]
    fn minimum_hardfork_shanghai_for_push0() {
        assert_eq!(
            analyze_runtime(&[0x5f, 0x00]).min_hardfork,
            Hardfork::Shanghai
        );
    }

    #[test]
    fn minimum_hardfork_cancun_for_blob_and_transient_ops() {
        let cases: Vec<Vec<u8>> = vec![
            vec![0x5f, 0x49, 0x00],
            vec![0x4a, 0x00],
            vec![0x60, 0x00, 0x5c, 0x00],
            vec![0x60, 0x00, 0x60, 0x00, 0x5d, 0x00],
            vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x5e, 0x00],
        ];
        for code in cases {
            assert_eq!(analyze_runtime(&code).min_hardfork, Hardfork::Cancun);
        }
    }

    #[test]
    fn minimum_hardfork_osaka_for_clz() {
        assert_eq!(analyze_runtime(&[0x1e, 0x00]).min_hardfork, Hardfork::Osaka);
    }

    #[test]
    fn minimum_hardfork_pectra_for_bls12_precompile_call() {
        for address in 0x0bu64..=0x11u64 {
            let mut code = call_sequence(0xfa, &[0x5a], address);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert_eq!(
                report.min_hardfork,
                Hardfork::Pectra,
                "address {address:#x}"
            );
        }
    }

    #[test]
    fn pectra_bls_call_blocks_cancun_target_and_flags_l2() {
        let mut code = call_sequence(0xfa, &[0x5a], 0x0b);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.is_compatible(Target::EthereumMainnetCancun));
        assert!(report.is_compatible(Target::EthereumMainnetPectra));
        assert!(
            report
                .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                .iter()
                .any(|f| f.reason.contains("BLS12-381"))
        );
    }

    #[test]
    fn pre_shanghai_target_blocks_push0_and_pectra_target_blocks_clz() {
        let push0_report = analyze_runtime(&[0x5f, 0x00]);
        assert!(!push0_report.is_compatible(Target::PreShanghaiEvm));
        assert!(push0_report.is_compatible(Target::EthereumMainnetCancun));
        assert!(push0_report.is_compatible(Target::ArbitrumNitro));

        let clz_report = analyze_runtime(&[0x1e, 0x00]);
        assert!(!clz_report.is_compatible(Target::EthereumMainnetCancun));
        assert!(!clz_report.is_compatible(Target::EthereumMainnetPectra));
        assert!(!clz_report.is_compatible(Target::OptimismBedrock));
    }

    #[test]
    fn all_six_targets_present_in_fixed_order() {
        let report = analyze_runtime(&[0x00]);
        let targets: Vec<Target> = report.compatibility.iter().map(|c| c.target).collect();
        assert_eq!(targets, ALL_TARGETS.to_vec());
        assert_eq!(report.compatibility.len(), 6);
    }

    #[test]
    fn l2_targets_block_divergent_env_contract() {
        let code = [0x32, 0x44, 0x00];
        let report = analyze_runtime(&code);
        assert!(!report.is_compatible(Target::OptimismBedrock));
        assert!(!report.is_compatible(Target::ArbitrumNitro));
        let reasons = &report
            .target(Target::OptimismBedrock)
            .expect("target present")
            .blocking_reasons;
        assert!(reasons.iter().any(|r| r.contains("ORIGIN")));
        assert!(reasons.iter().any(|r| r.contains("PREVRANDAO")));
    }

    #[test]
    fn l2_targets_block_number_timelock_contract() {
        let mut code = Vec::new();
        code.push(0x43);
        code.extend_from_slice(&push_u64(100));
        code.push(0x10); // LT
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.is_compatible(Target::OptimismBedrock));
        assert!(!report.is_compatible(Target::ArbitrumNitro));
        assert!(
            report
                .target(Target::ArbitrumNitro)
                .expect("target present")
                .blocking_reasons
                .iter()
                .any(|r| r.contains("NUMBER/COINBASE"))
        );
    }

    #[test]
    fn clean_istanbul_erc20_control_has_no_hazard_findings() {
        let mut code = Vec::new();
        // Selector extraction (SHR is Constantinople, so add CHAINID for Istanbul).
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
        code.push(0x50);
        code.push(0x46); // CHAINID (Istanbul)
        code.push(0x50);
        code.extend_from_slice(&push_u64(0x00));
        code.push(0x54); // SLOAD
        code.push(0x50);
        code.extend_from_slice(&push_u64(0x00));
        code.extend_from_slice(&push_u64(0x00));
        code.extend_from_slice(&push_u64(0x00));
        code.push(0xa1); // LOG1
        code.extend_from_slice(&call_sequence(0xf1, &[0x5a], 0x04));
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::Istanbul);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
        assert!(!report.has_hazard_finding());
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
        assert!(report.is_compatible(Target::EthereumMainnetPectra));
        assert!(!report.is_compatible(Target::EofV1Strict)); // GAS blocks EOFv1
    }

    #[test]
    fn clean_london_erc20_control_has_no_hazard_findings() {
        let mut code = Vec::new();
        code.push(0x48); // BASEFEE
        code.push(0x50);
        code.extend_from_slice(&push_u64(0x00));
        code.push(0x54);
        code.push(0x50);
        code.extend_from_slice(&call_sequence(0xfa, &[0x5a], 0x04));
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::London);
        assert!(!report.has_hazard_finding());
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
        assert!(report.is_compatible(Target::OptimismBedrock));
    }

    #[test]
    fn clean_portable_shanghai_style_erc20_control_has_no_hazard_findings() {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);
        code.extend_from_slice(&push_bytes(&[0x70, 0xa0, 0x82, 0x31]));
        code.push(0x14);
        code.push(0x00); // STOP branch
        code.extend_from_slice(&push_u64(0x00));
        code.push(0x54);
        code.push(0x50);
        code.extend_from_slice(&push_u64(0x00));
        code.extend_from_slice(&push_u64(0x00));
        code.extend_from_slice(&push_u64(0x00));
        code.push(0xa1);
        code.extend_from_slice(&call_sequence(0xf1, &[0x5a], 0x04));
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_hazard_finding());
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
    }

    #[test]
    fn report_json_is_deterministic_and_well_formed() {
        let code = [0x60, 0x00, 0x5f, 0x50, 0xff];
        let first = analyze_runtime(&code);
        let second = analyze_runtime(&code);
        assert_eq!(first, second);
        let json_a = first.to_json();
        let json_b = second.to_json();
        assert_eq!(json_a, json_b);
        let value: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["min_hardfork"], "Shanghai");
        assert_eq!(value["compatibility"].as_array().map(Vec::len), Some(6));
        assert!(value["findings"].as_array().map(Vec::len).unwrap_or(0) >= 2);
    }

    #[test]
    fn report_json_escapes_metadata_keys_with_quotes_and_control_chars() {
        let mut cbor = Vec::new();
        cbor.push(0xa2);
        // weird key with quote, newline, backslash
        let weird = b"k\"\n\\";
        cbor.push(0x60 | weird.len() as u8);
        cbor.extend_from_slice(weird);
        cbor.push(0x01);
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
        let len = cbor.len() as u16;
        let mut code = vec![0x00];
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&len.to_be_bytes());
        let (report, parsed) = analyze_and_json(&code);
        assert!(report.metadata_present);
        let serialized = report.to_json();
        assert!(serialized.contains("\\\""));
        assert!(serialized.contains("\\n"));
        assert!(parsed["metadata_keys"].is_array());
    }

    #[test]
    fn dynamic_jump_reaches_candidate_jumpdests_conservatively() {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x60, 0x00, 0x35]); // unknown dest
        code.push(0x56); // dynamic JUMP
        let jd_pc = code.len();
        code.push(0x5b);
        code.push(0x5f); // PUSH0 reachable via dynamic jump
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(report.dynamic_jump_site_count >= 1);
        assert!(
            report
                .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                .iter()
                .any(|f| f.opcode == "PUSH0")
        );
        assert!(jd_pc > 0);
    }

    #[test]
    fn static_jump_does_not_mark_unrelated_dead_block_reachable() {
        let mut code = Vec::new();
        code.extend_from_slice(&push_u64(0x08));
        code.push(0x56); // JUMP to pc 8
        code.push(0x00); // dead filler pc 3..7
        code.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(code.len(), 8);
        code.push(0x5b); // pc 8
        code.push(0x00);
        code.extend_from_slice(&[0x60, 0x00, 0xff]); // dead after STOP
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
    }

    #[test]
    fn adversarial_24kib_bytecode_analyzes_under_one_second() {
        let mut code = Vec::new();
        // Mix PUSH immediates, dead data after STOP, and CBOR tail near 24 KiB.
        let target_len = 24 * 1024;
        while code.len() + 32 < target_len - 64 {
            code.extend_from_slice(&[0x61, 0xff, 0xff]); // PUSH2 ff ff (contains 0xff bytes)
            code.push(0x00); // STOP
            code.resize(code.len() + 24, 0xfe); // dead invalid bytes
        }
        let mut cbor = Vec::new();
        cbor.push(0xa1);
        cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
        cbor.extend_from_slice(&[0x58, 0x22]);
        cbor.extend_from_slice(&[0xff; 34]);
        let cbor_len = cbor.len() as u16;
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&cbor_len.to_be_bytes());
        assert!(code.len() >= 20 * 1024 && code.len() <= 26 * 1024);
        let start = std::time::Instant::now();
        let report = analyze_runtime(&code);
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs_f64() < 1.0, "took {elapsed:?}");
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
    }

    #[test]
    fn hardfork_tier_ordering_covers_frontier_through_osaka() {
        let tiers = [
            Hardfork::Frontier,
            Hardfork::Homestead,
            Hardfork::TangerineWhistle,
            Hardfork::SpuriousDragon,
            Hardfork::Byzantium,
            Hardfork::Constantinople,
            Hardfork::Petersburg,
            Hardfork::Istanbul,
            Hardfork::Berlin,
            Hardfork::London,
            Hardfork::Paris,
            Hardfork::Shanghai,
            Hardfork::Cancun,
            Hardfork::Pectra,
            Hardfork::Osaka,
        ];
        for pair in tiers.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(
            serde_json::to_string(&Hardfork::Frontier).ok().as_deref(),
            Some("\"Frontier\"")
        );
        assert_eq!(
            serde_json::to_string(&Hardfork::Pectra).ok().as_deref(),
            Some("\"Pectra\"")
        );
    }

    #[test]
    fn adversarial_many_push_values_do_not_explode_stack_or_time() {
        let mut code = Vec::new();
        for _ in 0..2000 {
            code.extend_from_slice(&push_u64(0xdead_beef));
        }
        code.push(0x00);
        let start = std::time::Instant::now();
        let report = analyze_runtime(&code);
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs_f64() < 1.0, "took {elapsed:?}");
        assert!(report.reachable_instruction_count <= MAX_STACK_DEPTH + 1);
    }

    // -----------------------------------------------------------------------
    // Red-team regressions: stack order, precompile anti-spoofing, hardfork
    // classification, EIP-6780 initcode/runtime and EOFv1 edge cases.
    // -----------------------------------------------------------------------

    fn call_with_value(call_opcode: u8, gas_bytes: &[u8], address: u64, value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        // CALL/CALLCODE args below target/gas: retSize, retOffset, argsSize, argsOffset, value.
        for _ in 0..4 {
            out.extend_from_slice(&push_u64(0));
        }
        out.extend_from_slice(&push_u64(value));
        out.extend_from_slice(&push_u64(address));
        out.extend_from_slice(gas_bytes);
        out.push(call_opcode);
        out
    }

    #[test]
    fn callcode_2300_gas_and_zero_gas_nonzero_value_stipend_are_caught() {
        let mut code = call_with_value(0xf2, &push_u64(2300), 0x01, 0);
        code.push(0x00);
        let report = analyze_runtime(&code);
        let findings = report.findings_for(HazardKind::HardcodedGasStipendOrEip1884Break);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].reason.contains("2300"));

        for opcode in [0xf1u8, 0xf2u8] {
            // gas=0 with nonzero value relies on the implicit 2300 stipend.
            let mut code = call_with_value(opcode, &[0x60, 0x00], 0x01, 1);
            code.push(0x00);
            let report = analyze_runtime(&code);
            let findings = report.findings_for(HazardKind::HardcodedGasStipendOrEip1884Break);
            assert_eq!(findings.len(), 1, "opcode {opcode:#x}");
            assert!(findings[0].reason.contains("2300 stipend"));

            // gas=0 with value=0 has no stipend and is clean.
            let mut code = call_with_value(opcode, &[0x60, 0x00], 0x01, 0);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert!(
                !report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break),
                "opcode {opcode:#x}"
            );
        }

        // gas=0 with CALLVALUE-derived value can be nonzero and trigger the stipend.
        let mut code = Vec::new();
        for _ in 0..4 {
            code.extend_from_slice(&push_u64(0));
        }
        code.push(0x34); // CALLVALUE
        code.extend_from_slice(&push_u64(0x01));
        code.extend_from_slice(&[0x60, 0x00]);
        code.push(0xf1);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn gas_literal_in_value_slot_is_not_misclassified_as_call_gas() {
        let mut code = call_with_value(0xf1, &[0x5a], 0x01, 2300);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
    }

    #[test]
    fn call_target_not_spoofed_by_non_target_constant() {
        let mut code = Vec::new();
        for _ in 0..4 {
            code.extend_from_slice(&push_u64(0));
        }
        code.extend_from_slice(&push_u64(0x0b)); // value slot, not target
        code.extend_from_slice(&push_u64(0x01)); // target
        code.push(0x5a);
        code.push(0xf1);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
        assert!(!report.has_detector(HazardKind::HardcodedGasStipendOrEip1884Break));
    }

    #[test]
    fn precompile_calls_bump_hardfork_by_family_across_call_kinds() {
        let cases = [
            (0x05u64, 0xf1u8, Hardfork::Byzantium),
            (0x06, 0xf4, Hardfork::Byzantium),
            (0x07, 0xfa, Hardfork::Byzantium),
            (0x08, 0xf2, Hardfork::Byzantium),
            (0x09, 0xf1, Hardfork::Istanbul),
            (0x0a, 0xfa, Hardfork::Cancun),
            (0x0b, 0xf2, Hardfork::Pectra),
            (0x11, 0xf4, Hardfork::Pectra),
        ];
        for (address, opcode, expected) in cases {
            let mut code = call_sequence(opcode, &[0x5a], address);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert_eq!(
                report.min_hardfork, expected,
                "address {address:#x} opcode {opcode:#x}"
            );
        }
    }

    #[test]
    fn precompile_bare_push_and_arithmetic_constants_do_not_bump_hardfork() {
        for value in [0x05u64, 0x08, 0x09, 0x0a, 0x0b, 0x11] {
            let mut code = push_u64(value);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert_eq!(
                report.min_hardfork,
                Hardfork::Frontier,
                "bare push {value:#x}"
            );
            assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
        }

        let mut arithmetic = Vec::new();
        arithmetic.extend_from_slice(&push_u64(0x0a));
        arithmetic.extend_from_slice(&push_u64(1));
        arithmetic.push(0x01); // ADD -> 0x0b, never a call target
        arithmetic.push(0x00);
        let report = analyze_runtime(&arithmetic);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
    }

    #[test]
    fn precompile_address_inside_push_immediate_does_not_bump_hardfork() {
        let mut code = push_bytes(&[0x0b; 32]);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
    }

    #[test]
    fn selfdestruct_push32_all_ff_is_not_flagged() {
        let mut code = push_bytes(&[0xff; 32]);
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
    }

    #[test]
    fn dead_block_after_revert_and_invalid_does_not_bump_hardfork() {
        let report = analyze_runtime(&[0xfd, 0x1e, 0x5f, 0xff]);
        assert_eq!(report.min_hardfork, Hardfork::Byzantium);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
    }

    #[test]
    fn dead_block_after_stop_with_pectra_precompile_call_does_not_bump() {
        let mut code = vec![0x00];
        code.extend_from_slice(&call_sequence(0xfa, &[0x5a], 0x0b));
        code.push(0x00);
        let report = analyze_runtime(&code);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(!report.has_detector(HazardKind::L2DivergentOpcodeOrEnvAssumption));
    }

    #[test]
    fn initcode_selfdestruct_does_not_block_cancun_target() {
        let code = [0x60, 0x01, 0xff];
        let report = analyze_initcode(&code);
        assert!(!report.has_detector(HazardKind::Eip6780SelfdestructPostCancunBreak));
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
        assert!(report.is_compatible(Target::EthereumMainnetPectra));
        assert!(!report.is_compatible(Target::EofV1Strict));
    }

    #[test]
    fn prevrandao_does_not_raise_min_hardfork_but_flags_l2() {
        let report = analyze_runtime(&[0x44, 0x00]);
        assert_eq!(report.min_hardfork, Hardfork::Frontier);
        assert!(
            report
                .findings_for(HazardKind::L2DivergentOpcodeOrEnvAssumption)
                .iter()
                .any(|f| f.opcode == "PREVRANDAO")
        );
        assert!(report.is_compatible(Target::EthereumMainnetCancun));
        assert!(report.is_compatible(Target::PreShanghaiEvm));
        assert!(!report.is_compatible(Target::OptimismBedrock));
        assert!(!report.is_compatible(Target::ArbitrumNitro));
    }

    #[test]
    fn pre_shanghai_target_rejects_post_paris_and_accepts_london_istanbul() {
        let london = analyze_runtime(&[0x48, 0x00]);
        assert_eq!(london.min_hardfork, Hardfork::London);
        assert!(london.is_compatible(Target::PreShanghaiEvm));

        let istanbul = analyze_runtime(&[0x46, 0x00]);
        assert_eq!(istanbul.min_hardfork, Hardfork::Istanbul);
        assert!(istanbul.is_compatible(Target::PreShanghaiEvm));

        let push0 = analyze_runtime(&[0x5f, 0x00]);
        assert!(!push0.is_compatible(Target::PreShanghaiEvm));

        let mcopy = analyze_runtime(&[0x5f, 0x5f, 0x5f, 0x5e, 0x00]);
        assert_eq!(mcopy.min_hardfork, Hardfork::Cancun);
        assert!(!mcopy.is_compatible(Target::PreShanghaiEvm));

        let mut bls_code = call_sequence(0xfa, &[0x5a], 0x0b);
        bls_code.push(0x00);
        let bls = analyze_runtime(&bls_code);
        assert_eq!(bls.min_hardfork, Hardfork::Pectra);
        assert!(!bls.is_compatible(Target::PreShanghaiEvm));

        let clz = analyze_runtime(&[0x1e, 0x00]);
        assert_eq!(clz.min_hardfork, Hardfork::Osaka);
        assert!(!clz.is_compatible(Target::PreShanghaiEvm));
    }

    #[test]
    fn mainnet_cancun_rejects_pectra_bls_and_osaka_clz() {
        for address in 0x0b..=0x11u64 {
            let mut code = call_sequence(0xf4, &[0x5a], address);
            code.push(0x00);
            let report = analyze_runtime(&code);
            assert_eq!(report.min_hardfork, Hardfork::Pectra);
            assert!(
                !report.is_compatible(Target::EthereumMainnetCancun),
                "address {address:#x}"
            );
            assert!(report.is_compatible(Target::EthereumMainnetPectra));
        }

        let clz = analyze_runtime(&[0x1e, 0x00]);
        assert!(!clz.is_compatible(Target::EthereumMainnetCancun));
        assert!(!clz.is_compatible(Target::EthereumMainnetPectra));

        let mcopy = analyze_runtime(&[0x5f, 0x5f, 0x5f, 0x5e, 0x00]);
        assert_eq!(mcopy.min_hardfork, Hardfork::Cancun);
        assert!(mcopy.is_compatible(Target::EthereumMainnetCancun));
    }

    #[test]
    fn eof_v1_strict_flags_codecopy_and_jumpi_and_dynamic_jump() {
        let codecopy = analyze_runtime(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x39, 0x00]);
        assert!(
            codecopy
                .findings_for(HazardKind::EofV1IncompatibilityReport)
                .iter()
                .any(|f| f.opcode == "CODECOPY")
        );
        assert!(!codecopy.is_compatible(Target::EofV1Strict));

        let dynamic_jump = analyze_runtime(&[0x36, 0x56]);
        assert!(dynamic_jump.dynamic_jump_site_count >= 1);
        assert!(
            dynamic_jump
                .findings_for(HazardKind::EofV1IncompatibilityReport)
                .iter()
                .any(|f| f.opcode == "JUMP")
        );
        assert!(!dynamic_jump.is_compatible(Target::EofV1Strict));

        let dynamic_jumpi = analyze_runtime(&[0x36, 0x36, 0x57, 0x00]);
        assert!(dynamic_jumpi.dynamic_jump_site_count >= 1);
        assert!(
            dynamic_jumpi
                .findings_for(HazardKind::EofV1IncompatibilityReport)
                .iter()
                .any(|f| f.opcode == "JUMPI")
        );
        assert!(!dynamic_jumpi.is_compatible(Target::EofV1Strict));
    }

    #[test]
    fn gas_expression_eval_is_order_sensitive() {
        assert_eq!(
            eval_binary(0x04, &SymVal::GasTimes63, &SymVal::Const(64)),
            SymVal::GasEip150
        );
        assert_ne!(
            eval_binary(0x04, &SymVal::Const(64), &SymVal::GasTimes63),
            SymVal::GasEip150
        );
        assert_eq!(
            eval_binary(0x03, &SymVal::Gas, &SymVal::Const(100)),
            SymVal::GasMinusConst(100)
        );
        assert_ne!(
            eval_binary(0x03, &SymVal::Const(100), &SymVal::Gas),
            SymVal::GasMinusConst(100)
        );
    }

    #[test]
    fn adversarial_24kib_dynamic_jump_latency() {
        let mut code = vec![0x36, 0x56]; // CALLDATASIZE (unknown), dynamic JUMP
        while code.len() < 24 * 1024 {
            code.push(0x5b); // JUMPDEST
        }
        let start = std::time::Instant::now();
        let report = analyze_runtime(&code);
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs_f64() < 1.0, "took {elapsed:?}");
        assert!(report.dynamic_jump_site_count >= 1);
        assert!(report.reachable_instruction_count > 20_000);
    }
}
