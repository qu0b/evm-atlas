//! Stage-3 research prototype: metadata-free compiler, optimizer, and minimum
//! EVM-hardfork fingerprinter for runtime bytecode.
//!
//! This module is intentionally self-contained in `tests/` so it can be
//! evaluated alongside the Wave-1 implementation PRs without touching
//! `crates/evm-re/src/`.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::{ContractMetadata, strip_metadata};
use evm_re::opcode::decode_opcode;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// EVM hardforks in chronological order. `Ord` therefore encodes the minimum
/// required fork ordering used by `detect_min_fork`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum EvmFork {
    Homestead,
    Byzantium,
    Constantinople,
    Istanbul,
    London,
    Shanghai,
    Cancun,
    Pectra,
    EofV1,
}

/// Compiler families covered by the metadata-free structural classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum CompilerFamily {
    SolidityPre08,
    Solidity08Legacy,
    Solidity08ViaIr,
    Vyper,
    HuffOrRawAsm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum OptimizerProfile {
    Optimized,
    Unoptimized,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ForkWitness {
    fork: EvmFork,
    pc: usize,
    opcode: String,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct FingerprintReport {
    min_fork: EvmFork,
    fork_witnesses: Vec<ForkWitness>,
    compiler_family: CompilerFamily,
    metadata_present: bool,
    optimizer_profile: OptimizerProfile,
    confidence: f64,
    evidence: Vec<String>,
}

/// Decoded executable view reused by fork, compiler, and optimizer analyses.
struct CodeView {
    exec: Vec<u8>,
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    reachable_blocks: BTreeSet<usize>,
    reachable_indices: Vec<usize>,
}

impl CodeView {
    fn new(raw: &[u8]) -> (Self, Option<ContractMetadata>) {
        let (exec_slice, metadata) = strip_metadata(raw);
        let exec = exec_slice.to_vec();
        let insns = disassemble(&exec);
        let cfg = ControlFlowGraph::build(&insns);
        let reachable_blocks = if insns.is_empty() {
            BTreeSet::new()
        } else {
            cfg.reachable_from(0, 100_000)
        };
        let mut reachable_indices = Vec::new();
        for &start_pc in &reachable_blocks {
            if let Some(block) = cfg.blocks.get(&start_pc) {
                for idx in block.insn_start..block.insn_end {
                    reachable_indices.push(idx);
                }
            }
        }
        reachable_indices.sort_unstable();
        reachable_indices.dedup();
        (
            Self {
                exec,
                insns,
                cfg,
                reachable_blocks,
                reachable_indices,
            },
            metadata,
        )
    }

    fn reachable_insns(&self) -> impl Iterator<Item = &Instruction> {
        self.reachable_indices
            .iter()
            .filter_map(|&idx| self.insns.get(idx))
    }
}

/// Compute the deterministic fingerprint report for raw runtime bytecode.
fn fingerprint(raw: &[u8]) -> FingerprintReport {
    let (view, metadata) = CodeView::new(raw);
    let witnesses = detect_fork_witnesses(raw, &view);
    let min_fork = witnesses
        .iter()
        .map(|w| w.fork)
        .max()
        .unwrap_or(EvmFork::Homestead);

    let signals = CompilerSignals::from_view(&view, &metadata);
    let (compiler_family, confidence, mut evidence) =
        classify_compiler(&signals, metadata.as_ref());
    let (optimizer_profile, optimizer_evidence) = classify_optimizer(&view, &signals);

    evidence.extend(optimizer_evidence);
    for w in &witnesses {
        evidence.push(format!(
            "fork_{}_pc_{}_{}",
            fork_tag(w.fork),
            w.pc,
            w.opcode.to_ascii_lowercase()
        ));
    }
    evidence.sort();
    evidence.dedup();

    FingerprintReport {
        min_fork,
        fork_witnesses: witnesses,
        compiler_family,
        metadata_present: metadata.is_some(),
        optimizer_profile,
        confidence: round_confidence(confidence),
        evidence,
    }
}

fn round_confidence(value: f64) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    ((value.clamp(0.0, 1.0)) * 1000.0).round() / 1000.0
}

fn fork_tag(fork: EvmFork) -> &'static str {
    match fork {
        EvmFork::Homestead => "homestead",
        EvmFork::Byzantium => "byzantium",
        EvmFork::Constantinople => "constantinople",
        EvmFork::Istanbul => "istanbul",
        EvmFork::London => "london",
        EvmFork::Shanghai => "shanghai",
        EvmFork::Cancun => "cancun",
        EvmFork::Pectra => "pectra",
        EvmFork::EofV1 => "eof_v1",
    }
}

fn opcode_fork(byte: u8) -> Option<EvmFork> {
    match byte {
        // Byzantium: REVERT, STATICCALL, RETURNDATASIZE, RETURNDATACOPY.
        // (Precompiles 0x05..=0x08 are handled by `precompile_fork`.)
        0xfd | 0xfa | 0x3d | 0x3e => Some(EvmFork::Byzantium),
        // Constantinople: SHL, SHR, SAR, CREATE2, EXTCODEHASH
        0x1b | 0x1c | 0x1d | 0xf5 | 0x3f => Some(EvmFork::Constantinople),
        // Istanbul: CHAINID, SELFBALANCE (blake2f 0x09 via `precompile_fork`)
        0x46 | 0x47 => Some(EvmFork::Istanbul),
        // London: BASEFEE
        0x48 => Some(EvmFork::London),
        // Shanghai: PUSH0
        0x5f => Some(EvmFork::Shanghai),
        // Cancun: TLOAD, TSTORE, MCOPY, BLOBHASH, BLOBBASEFEE
        // (KZG point-evaluation precompile 0x0a via `precompile_fork`)
        0x5c | 0x5d | 0x5e | 0x49 | 0x4a => Some(EvmFork::Cancun),
        // Note: 0x44 (PREVRANDAO) was DIFFICULTY before the Merge, so it is
        // intentionally not a minimum-fork witness (stays Homestead).
        _ => None,
    }
}

/// Map a constant CALL-family target address to the fork that introduced that
/// precompile. Low addresses 0x01..=0x04 existed since Frontier/Homestead.
fn precompile_fork(address: u64) -> Option<EvmFork> {
    match address {
        // Byzantium: modexp (0x05), alt_bn128 add/mul/pairing (0x06..=0x08)
        0x05..=0x08 => Some(EvmFork::Byzantium),
        // Istanbul: blake2f (EIP-152)
        0x09 => Some(EvmFork::Istanbul),
        // Cancun: KZG point-evaluation (EIP-4844)
        0x0a => Some(EvmFork::Cancun),
        // Pectra: BLS12-381 precompiles (EIP-2537)
        0x0b..=0x11 => Some(EvmFork::Pectra),
        _ => None,
    }
}

fn precompile_label(address: u64) -> &'static str {
    match address {
        0x05..=0x08 => "byzantium precompile",
        0x09 => "blake2f precompile",
        0x0a => "kzg point-evaluation precompile",
        0x0b..=0x11 => "BLS12-381 precompile",
        _ => "precompile",
    }
}

/// Track constants on the per-block abstract stack and attribute a precompile
/// witness only when the CALL-family address operand is a constant in range.
/// This avoids false positives from arithmetic on `PUSH1 0x0b` etc.
fn detect_precompile_call_witnesses(view: &CodeView, witnesses: &mut Vec<ForkWitness>) {
    for &pc in &view.reachable_blocks {
        let Some(block) = view.cfg.blocks.get(&pc) else {
            continue;
        };
        let mut stack: Vec<AbsVal> = Vec::new();
        for idx in block.insn_start..block.insn_end {
            let Some(insn) = view.insns.get(idx) else {
                continue;
            };
            let byte = insn.opcode.byte;
            if byte == 0x5f {
                stack.push(AbsVal::Const(0));
                continue;
            }
            if insn.opcode.is_push() {
                stack.push(match insn.imm_as_u64() {
                    Some(v) => AbsVal::Const(v),
                    None => AbsVal::Unknown,
                });
                continue;
            }
            if insn.opcode.is_dup() {
                let depth = usize::from(byte - 0x7f);
                let val = if stack.len() >= depth {
                    stack[stack.len() - depth]
                } else {
                    AbsVal::Unknown
                };
                stack.push(val);
                continue;
            }
            if insn.opcode.is_swap() {
                let depth = usize::from(byte - 0x8f);
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
                continue;
            }
            if matches!(byte, 0xf1 | 0xf2 | 0xf4 | 0xfa) {
                // CALL/CALLCODE/DELEGATECALL/STATICCALL all take gas as top of
                // stack and the target address immediately below it. For tiny
                // malformed snippets with underflowed stacks, fall back to a
                // single pushed constant so `PUSH1 addr CALL` is still caught.
                // Only the entry block has a provably empty initial stack, so
                // restrict the underflow fallback to pc 0 to avoid treating a
                // lone pushed gas constant as the target in jumped-to blocks.
                let address_val = if stack.len() >= 2 {
                    stack[stack.len() - 2]
                } else if stack.len() == 1 && block.start_pc == 0 {
                    stack[0]
                } else {
                    AbsVal::Unknown
                };
                if let AbsVal::Const(address) = address_val
                    && let Some(fork) = precompile_fork(address)
                {
                    witnesses.push(ForkWitness {
                        fork,
                        pc: insn.pc,
                        opcode: insn.opcode.name.to_string(),
                        detail: format!(
                            "{} 0x{address:02x} call via {}",
                            precompile_label(address),
                            insn.opcode.name
                        ),
                    });
                }
            }
            let info = decode_opcode(byte);
            for _ in 0..info.inputs {
                pop_abs(&mut stack);
            }
            for _ in 0..info.outputs {
                stack.push(AbsVal::Unknown);
            }
        }
    }
}

/// Detect minimum-fork witnesses solely from reachable instructions in the
/// metadata-stripped executable slice. PUSH immediates are never decoded as
/// opcodes and unreachable post-code data is excluded by CFG reachability.
fn detect_fork_witnesses(raw: &[u8], view: &CodeView) -> Vec<ForkWitness> {
    let mut witnesses = Vec::new();

    if raw.starts_with(&[0xef, 0x00, 0x01]) {
        witnesses.push(ForkWitness {
            fork: EvmFork::EofV1,
            pc: 0,
            opcode: "0xef".to_string(),
            detail: "EOF container magic 0xef0001".to_string(),
        });
    } else if raw.len() == 23 && raw.starts_with(&[0xef, 0x01, 0x00]) {
        // EIP-7702 delegation designator is exactly 23 bytes:
        // 0xef0100 followed by a 20-byte delegate address.
        witnesses.push(ForkWitness {
            fork: EvmFork::Pectra,
            pc: 0,
            opcode: "0xef".to_string(),
            detail: "EIP-7702 delegation designator 0xef0100 (23 bytes)".to_string(),
        });
    }

    for &idx in &view.reachable_indices {
        let Some(insn) = view.insns.get(idx) else {
            continue;
        };
        let byte = insn.opcode.byte;
        if let Some(fork) = opcode_fork(byte) {
            witnesses.push(ForkWitness {
                fork,
                pc: insn.pc,
                opcode: insn.opcode.name.to_string(),
                detail: format!("opcode 0x{byte:02x} requires {}", fork_tag(fork)),
            });
        }
    }

    // Constant CALL-family targets in precompile ranges imply the fork that
    // introduced that precompile (Byzantium 0x05..=0x08, Istanbul 0x09,
    // Cancun 0x0a, Pectra BLS12-381 0x0b..=0x11). Stack simulation ensures
    // arithmetic over a pushed constant is not mistaken for a precompile call.
    detect_precompile_call_witnesses(view, &mut witnesses);

    // Keep one deterministic representative witness per (fork, opcode, detail)
    // feature so adversarial bytecode cannot produce unbounded report growth.
    witnesses.sort_by(|a, b| {
        a.fork
            .cmp(&b.fork)
            .then(a.pc.cmp(&b.pc))
            .then(a.opcode.cmp(&b.opcode))
            .then(a.detail.cmp(&b.detail))
    });
    let mut seen = BTreeSet::new();
    witnesses.retain(|w| seen.insert((w.fork, w.opcode.clone(), w.detail.clone())));
    witnesses
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbsVal {
    Const(u64),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackEvent {
    Mstore {
        offset: Option<u64>,
        value: Option<u64>,
    },
    Keccak,
}

fn simulate_block_events(
    insns: &[Instruction],
    insn_start: usize,
    insn_end: usize,
) -> Vec<StackEvent> {
    let mut stack: Vec<AbsVal> = Vec::new();
    let mut events = Vec::new();
    for insn in &insns[insn_start..insn_end] {
        let byte = insn.opcode.byte;
        if byte == 0x5f {
            stack.push(AbsVal::Const(0));
            continue;
        }
        if insn.opcode.is_push() {
            stack.push(match insn.imm_as_u64() {
                Some(v) => AbsVal::Const(v),
                None => AbsVal::Unknown,
            });
            continue;
        }
        if insn.opcode.is_dup() {
            let depth = usize::from(byte - 0x7f);
            let val = if stack.len() >= depth {
                stack[stack.len() - depth]
            } else {
                AbsVal::Unknown
            };
            stack.push(val);
            continue;
        }
        if insn.opcode.is_swap() {
            let depth = usize::from(byte - 0x8f);
            if stack.len() > depth {
                let top = stack.len() - 1;
                stack.swap(top, top - depth);
            }
            continue;
        }
        if byte == 0x52 {
            let offset = pop_abs(&mut stack);
            let value = pop_abs(&mut stack);
            events.push(StackEvent::Mstore {
                offset: match offset {
                    AbsVal::Const(v) => Some(v),
                    AbsVal::Unknown => None,
                },
                value: match value {
                    AbsVal::Const(v) => Some(v),
                    AbsVal::Unknown => None,
                },
            });
            continue;
        }
        if byte == 0x20 {
            pop_abs(&mut stack);
            pop_abs(&mut stack);
            events.push(StackEvent::Keccak);
            continue;
        }
        let info = decode_opcode(byte);
        for _ in 0..info.inputs {
            pop_abs(&mut stack);
        }
        for _ in 0..info.outputs {
            stack.push(AbsVal::Unknown);
        }
    }
    events
}

fn pop_abs(stack: &mut Vec<AbsVal>) -> AbsVal {
    stack.pop().unwrap_or(AbsVal::Unknown)
}

struct CompilerSignals {
    allocator_0x40: bool,
    panic_selector: bool,
    shr_224_selector: bool,
    div_224_selector: bool,
    invalid_without_panic: bool,
    binary_pivot: bool,
    shl_224_revert: bool,
    mcopy: bool,
    shared_callvalue_helper: bool,
    shr_160_clamp: bool,
    reversed_mapping_keccak: bool,
    eip1167_clone: bool,
    minimal_compact: bool,
    has_keccak: bool,
    has_sload: bool,
    reachable_insn_count: usize,
}

impl CompilerSignals {
    fn from_view(view: &CodeView, _metadata: &Option<ContractMetadata>) -> Self {
        let reachable = &view.reachable_indices;
        let insns = &view.insns;
        let n = reachable.len();

        // Solidity's free-memory pointer lives at 0x40. Post-0.4.22 emits
        // PUSH1 0x80 PUSH1 0x40 MSTORE; pre-0.4.22 emitted PUSH1 0x60 ...;
        // PUSH0-based prologues may emit PUSH0 DUP1 PUSH1 0x40 MSTORE.
        let allocator_0x40 = reachable.windows(3).any(|w| {
            (is_push_imm(&insns[w[0]], 0x80) || is_push_imm(&insns[w[0]], 0x60))
                && is_push_imm(&insns[w[1]], 0x40)
                && insns[w[2]].opcode.byte == 0x52
        }) || reachable.windows(4).any(|w| {
            insns[w[0]].opcode.byte == 0x5f
                && insns[w[1]].opcode.byte == 0x80
                && is_push_imm(&insns[w[2]], 0x40)
                && insns[w[3]].opcode.byte == 0x52
        });

        let panic_selector = view
            .reachable_insns()
            .any(|i| i.immediate.as_slice() == [0x4e, 0x48, 0x7b, 0x71]);

        let mut shr_224_selector = false;
        let mut div_224_selector = false;
        let mut binary_pivot_count = 0usize;
        let mut shl_224_revert = false;
        let mut shr_160_clamp = false;

        for pos in 0..n {
            let insn = &insns[reachable[pos]];
            match insn.opcode.byte {
                0x1c => {
                    // SHR with constant 224 or 160 in the immediately preceding slot.
                    if pos > 0 {
                        let prev = &insns[reachable[pos - 1]];
                        if is_push_imm(prev, 0xe0) {
                            let saw_calldataload = (pos.saturating_sub(4)..pos)
                                .any(|p| insns[reachable[p]].opcode.byte == 0x35);
                            if saw_calldataload {
                                shr_224_selector = true;
                            }
                        }
                        if is_push_imm(prev, 0xa0) {
                            shr_160_clamp = true;
                        }
                    }
                    if pos + 1 < n && is_push_imm(&insns[reachable[pos + 1]], 0xa0) {
                        shr_160_clamp = true;
                    }
                }
                0x1b => {
                    // SHL by 224 is the via-ir scratch-space error/revert encoding.
                    let near_224 = (pos.saturating_sub(2)..=pos)
                        .chain(pos + 1..=(pos + 2).min(n.saturating_sub(1)))
                        .any(|p| p < n && is_push_imm(&insns[reachable[p]], 0xe0));
                    if near_224 {
                        shl_224_revert = true;
                    }
                }
                0x04 => {
                    let near_divisor = (pos.saturating_sub(2)..pos)
                        .any(|p| immediate_is_2_pow_224(&insns[reachable[p]]));
                    if near_divisor {
                        div_224_selector = true;
                    }
                }
                0x10 | 0x11 => {
                    let start = pos.saturating_sub(4);
                    let before = &reachable[start..pos];
                    let after_end = (pos + 1 + 3).min(n);
                    let after = &reachable[(pos + 1).min(n)..after_end];
                    let has_callsizedata = before.iter().any(|&p| insns[p].opcode.byte == 0x36);
                    let has_selector_push = before.iter().any(|&p| {
                        let pi = &insns[p];
                        pi.opcode.is_push() && !pi.immediate.is_empty() && pi.immediate.len() <= 4
                    });
                    let has_jumpi = after.iter().any(|&p| insns[p].opcode.byte == 0x57);
                    if has_selector_push && has_jumpi && !has_callsizedata {
                        binary_pivot_count += 1;
                    }
                }
                _ => {}
            }
        }

        let invalid_without_panic =
            !panic_selector && view.reachable_insns().any(|i| i.opcode.byte == 0xfe);
        let binary_pivot = binary_pivot_count > 0;
        let mcopy = view.reachable_insns().any(|i| i.opcode.byte == 0x5e);
        let has_keccak = view.reachable_insns().any(|i| i.opcode.byte == 0x20);
        let has_sload = view.reachable_insns().any(|i| i.opcode.byte == 0x54);

        let incoming = incoming_counts(view);
        let shared_callvalue_helper = view.reachable_blocks.iter().any(|&pc| {
            let Some(block) = view.cfg.blocks.get(&pc) else {
                return false;
            };
            let has_callvalue = view.insns[block.insn_start..block.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x34);
            has_callvalue && incoming.get(&pc).copied().unwrap_or(0) >= 2
        });

        let reversed_mapping_keccak = detect_reversed_mapping_keccak(view);
        let eip1167_clone = view
            .exec
            .starts_with(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
        let reachable_insn_count = n;
        let minimal_compact = reachable_insn_count <= 48
            && !allocator_0x40
            && !panic_selector
            && !has_keccak
            && !has_sload;

        Self {
            allocator_0x40,
            panic_selector,
            shr_224_selector,
            div_224_selector,
            invalid_without_panic,
            binary_pivot,
            shl_224_revert,
            mcopy,
            shared_callvalue_helper,
            shr_160_clamp,
            reversed_mapping_keccak,
            eip1167_clone,
            minimal_compact,
            has_keccak,
            has_sload,
            reachable_insn_count,
        }
    }
}

fn is_push_imm(insn: &Instruction, value: u64) -> bool {
    insn.opcode.is_push() && insn.imm_as_u64() == Some(value)
}

fn immediate_is_2_pow_224(insn: &Instruction) -> bool {
    if !insn.opcode.is_push() || insn.opcode.byte == 0x5f {
        return false;
    }
    let Some(start) = insn.immediate.iter().position(|&b| b != 0) else {
        return false;
    };
    let sig = &insn.immediate[start..];
    sig.len() == 29 && sig[0] == 0x01 && sig[1..].iter().all(|&b| b == 0)
}

fn incoming_counts(view: &CodeView) -> BTreeMap<usize, usize> {
    let mut counts = BTreeMap::new();
    for &pc in &view.reachable_blocks {
        let Some(block) = view.cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &block.edges {
            if view.reachable_blocks.contains(&edge.target_pc) {
                *counts.entry(edge.target_pc).or_insert(0) += 1;
            }
        }
    }
    counts
}

fn detect_reversed_mapping_keccak(view: &CodeView) -> bool {
    for &pc in &view.reachable_blocks {
        let Some(block) = view.cfg.blocks.get(&pc) else {
            continue;
        };
        let events = simulate_block_events(&view.insns, block.insn_start, block.insn_end);
        for (idx, event) in events.iter().enumerate() {
            if *event != StackEvent::Keccak {
                continue;
            }
            let start = idx.saturating_sub(10);
            let mut slot_at_zero = false;
            let mut key_at_32 = false;
            for prev in &events[start..idx] {
                if let StackEvent::Mstore {
                    offset: Some(0),
                    value: Some(_),
                } = prev
                {
                    slot_at_zero = true;
                }
                if let StackEvent::Mstore {
                    offset: Some(0x20),
                    value: None,
                } = prev
                {
                    key_at_32 = true;
                }
            }
            if slot_at_zero && key_at_32 {
                return true;
            }
        }
    }
    false
}

fn classify_compiler(
    signals: &CompilerSignals,
    metadata: Option<&ContractMetadata>,
) -> (CompilerFamily, f64, Vec<String>) {
    let mut scores = [0.0_f64; 5];
    let mut evidence = Vec::new();

    let pre = 0usize;
    let legacy = 1usize;
    let via = 2usize;
    let vyper = 3usize;
    let huff = 4usize;

    if signals.allocator_0x40 {
        evidence.push("solidity_free_memory_pointer_0x40_0x80".to_string());
        scores[pre] += 2.0;
        scores[legacy] += 2.0;
        scores[via] += 1.5;
        scores[vyper] -= 2.5;
        scores[huff] -= 1.0;
    } else {
        evidence.push("no_solidity_free_memory_allocator".to_string());
        scores[pre] -= 1.0;
        scores[legacy] -= 1.0;
        scores[via] -= 1.0;
        scores[vyper] += 1.2;
        scores[huff] += 1.2;
    }

    if signals.panic_selector {
        evidence.push("panic_selector_0x4e487b71".to_string());
        scores[legacy] += 1.8;
        scores[via] += 0.8;
        scores[pre] -= 2.5;
        scores[vyper] -= 1.5;
        scores[huff] -= 1.5;
    }
    if signals.shr_224_selector {
        evidence.push("selector_extract_shr_224".to_string());
        scores[legacy] += 1.2;
        scores[via] += 0.3;
        scores[pre] -= 0.8;
        scores[vyper] += 0.4;
    }
    if signals.div_224_selector {
        evidence.push("selector_extract_div_224".to_string());
        scores[pre] += 2.0;
        scores[legacy] -= 1.5;
        scores[via] -= 1.5;
    }
    if signals.invalid_without_panic {
        evidence.push("invalid_without_panic_0xfe".to_string());
        scores[pre] += 1.2;
    }
    if signals.binary_pivot {
        evidence.push("viair_binary_pivot_comparison".to_string());
        scores[via] += 1.5;
    }
    if signals.shl_224_revert {
        evidence.push("viair_shl_224_scratch_revert".to_string());
        scores[via] += 1.3;
    }
    if signals.mcopy {
        evidence.push("mcopy_0x5e_present".to_string());
        scores[via] += 1.0;
    }
    if signals.shared_callvalue_helper {
        evidence.push("viair_shared_callvalue_helper".to_string());
        scores[via] += 1.5;
    }
    if signals.shr_160_clamp {
        evidence.push("vyper_shr_160_address_clamp".to_string());
        scores[vyper] += 2.2;
    }
    if signals.reversed_mapping_keccak {
        evidence.push("vyper_reversed_mapping_keccak".to_string());
        scores[vyper] += 2.0;
    }
    if signals.eip1167_clone {
        evidence.push("eip1167_minimal_proxy".to_string());
        scores[huff] += 3.0;
    }
    if signals.minimal_compact {
        evidence.push("compact_minimal_or_raw_asm".to_string());
        let bonus = if signals.reachable_insn_count <= 24 {
            1.5
        } else {
            0.8
        };
        scores[huff] += bonus;
    }
    if !signals.allocator_0x40
        && !signals.panic_selector
        && !signals.has_keccak
        && !signals.has_sload
    {
        evidence.push("no_solidity_boilerplate".to_string());
        scores[huff] += 0.7;
    }

    if let Some(meta) = metadata {
        evidence.push("cbor_metadata_present".to_string());
        if let Some(compiler) = meta.compiler.as_deref() {
            evidence.push(format!("cbor_compiler_{compiler}"));
        }
        if let Some(version) = meta.compiler_version.as_deref() {
            evidence.push(format!("cbor_version_{}", version.replace('.', "_")));
        }
        if meta.experimental {
            evidence.push("cbor_experimental_true".to_string());
        }
        match meta.compiler.as_deref() {
            Some("vyper") => {
                scores[vyper] += 3.0;
                evidence.push("cbor_boost_vyper".to_string());
            }
            Some("solc") => {
                match version_is_at_least_08(meta.compiler_version.as_deref()) {
                    Some(true) => {
                        scores[legacy] += 1.5;
                        scores[via] += 1.5;
                        evidence.push("cbor_boost_solidity08".to_string());
                    }
                    Some(false) => {
                        scores[pre] += 2.0;
                        evidence.push("cbor_boost_solidity_pre08".to_string());
                    }
                    None => {
                        scores[pre] += 1.0;
                        scores[legacy] += 1.0;
                        scores[via] += 1.0;
                        evidence.push("cbor_boost_solidity_generic".to_string());
                    }
                }
                if meta.experimental {
                    scores[via] += 1.0;
                    evidence.push("cbor_experimental_boost_viair".to_string());
                }
            }
            _ => {}
        }
    }

    let families = [
        CompilerFamily::SolidityPre08,
        CompilerFamily::Solidity08Legacy,
        CompilerFamily::Solidity08ViaIr,
        CompilerFamily::Vyper,
        CompilerFamily::HuffOrRawAsm,
    ];

    let mut top_idx = 0usize;
    for i in 1..scores.len() {
        if scores[i] > scores[top_idx] {
            top_idx = i;
        }
    }
    let mut second = f64::NEG_INFINITY;
    for (i, &s) in scores.iter().enumerate() {
        if i != top_idx && s > second {
            second = s;
        }
    }
    let top_score = scores[top_idx];
    let margin = (top_score - second).max(0.0);

    let mut confidence =
        (0.22 + 0.12 * margin.min(4.0) + 0.04 * top_score.clamp(0.0, 5.0)).clamp(0.0, 1.0);

    if let Some(meta) = metadata
        && let Some(compiler) = meta.compiler.as_deref()
    {
        let top_family = families[top_idx];
        let mut consistent = false;
        match compiler {
            "vyper" => consistent = top_family == CompilerFamily::Vyper,
            "solc" => {
                consistent = matches!(
                    top_family,
                    CompilerFamily::SolidityPre08
                        | CompilerFamily::Solidity08Legacy
                        | CompilerFamily::Solidity08ViaIr
                );
                if let Some(is_08) = version_is_at_least_08(meta.compiler_version.as_deref()) {
                    if is_08 && top_family == CompilerFamily::SolidityPre08 {
                        consistent = false;
                    }
                    if !is_08 && top_family != CompilerFamily::SolidityPre08 {
                        consistent = false;
                    }
                }
            }
            _ => {}
        }
        if consistent {
            confidence = (confidence + 0.12).clamp(0.0, 1.0);
            evidence.push("cbor_structural_crosscheck_match".to_string());
        } else {
            evidence.push("cbor_structural_crosscheck_mismatch".to_string());
        }
    }

    (families[top_idx], round_confidence(confidence), evidence)
}

fn version_is_at_least_08(version: Option<&str>) -> Option<bool> {
    let version = version?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some(major > 0 || minor >= 8)
}

fn classify_optimizer(
    view: &CodeView,
    signals: &CompilerSignals,
) -> (OptimizerProfile, Vec<String>) {
    if signals.reachable_insn_count < 4 {
        return (
            OptimizerProfile::Unknown,
            vec!["optimizer_insufficient_code".to_string()],
        );
    }

    let reachable = &view.reachable_indices;
    let insns = &view.insns;
    let mut dead_push_pop = 0usize;
    let mut redundant_swap_back = 0usize;
    let mut push1_zero = 0usize;
    let mut push0 = 0usize;
    let mut jumpi_count = 0usize;

    for &idx in reachable {
        let insn = &insns[idx];
        if insn.opcode.byte == 0x60 && insn.immediate.as_slice() == [0x00] {
            push1_zero += 1;
        }
        if insn.opcode.byte == 0x5f {
            push0 += 1;
        }
        if insn.opcode.byte == 0x57 {
            jumpi_count += 1;
        }
    }

    for w in reachable.windows(2) {
        let prev = &insns[w[0]];
        let next = &insns[w[1]];
        if prev.pc + prev.byte_len() != next.pc {
            continue;
        }
        if prev.opcode.is_push() && next.opcode.byte == 0x50 {
            dead_push_pop += 1;
        }
        if prev.opcode.byte == 0x90 && next.opcode.byte == 0x90 {
            redundant_swap_back += 1;
        }
    }

    let incoming = incoming_counts(view);
    let mut revert_blocks = 0usize;
    let mut shared_revert_blocks = 0usize;
    for &pc in &view.reachable_blocks {
        let Some(block) = view.cfg.blocks.get(&pc) else {
            continue;
        };
        if block.ends_with_revert {
            revert_blocks += 1;
            if incoming.get(&pc).copied().unwrap_or(0) >= 2 {
                shared_revert_blocks += 1;
            }
        }
    }

    let mut score = 0.0_f64;
    let mut evidence = Vec::new();

    if dead_push_pop > 0 {
        evidence.push("optimizer_dead_push_pop".to_string());
        score -= 1.5 * (dead_push_pop.min(2) as f64);
    } else {
        score += 0.3;
    }
    if redundant_swap_back > 0 {
        evidence.push("optimizer_redundant_swap_back".to_string());
        score -= 1.5 * (redundant_swap_back.min(2) as f64);
    }
    if push0 > 0 && push1_zero == 0 {
        evidence.push("optimizer_push0_compact_encoding".to_string());
        score += 0.8;
    } else if push1_zero > 0 {
        evidence.push("optimizer_push1_zero_padding".to_string());
        score -= 0.4 * (push1_zero.min(2) as f64);
    }
    if shared_revert_blocks > 0 {
        evidence.push("optimizer_shared_revert_helper".to_string());
        score += 1.2 + 0.3 * ((shared_revert_blocks - 1).min(2) as f64);
    }
    if signals.shared_callvalue_helper {
        evidence.push("optimizer_shared_callvalue_helper".to_string());
        score += 1.2;
    }
    if revert_blocks >= 2 && shared_revert_blocks == 0 {
        evidence.push("optimizer_duplicate_reverts".to_string());
        score -= 1.2;
    }
    if jumpi_count >= 2 && shared_revert_blocks > 0 {
        score += 0.3;
    }

    let profile = if score >= 1.0 {
        OptimizerProfile::Optimized
    } else if score <= -1.0 {
        OptimizerProfile::Unoptimized
    } else {
        OptimizerProfile::Unknown
    };
    (profile, evidence)
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push4(&mut self, value: u32) {
        self.op(0x63);
        self.raw(&value.to_be_bytes());
    }

    fn push2_label(&mut self, label: &str) {
        self.op(0x61);
        let pos = self.bytes.len();
        self.raw(&[0x00, 0x00]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.bytes.len();
        assert!(self.labels.insert(name.to_string(), pc).is_none());
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self.labels.get(label).expect("label must be defined");
            let value = u16::try_from(target).expect("test bytecode label fits u16");
            self.bytes[*pos] = (value >> 8) as u8;
            self.bytes[*pos + 1] = (value & 0xff) as u8;
        }
        self.bytes
    }
}

fn solc_metadata_tail(version: [u8; 3], ipfs_byte: u8) -> Vec<u8> {
    let mut cbor = vec![0xa2];
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[ipfs_byte; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, version[0], version[1], version[2]]);
    let len = u16::try_from(cbor.len()).expect("metadata tail fits u16");
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn vyper_metadata_tail(version: [u8; 3]) -> Vec<u8> {
    let mut cbor = vec![0xa1, 0x65, b'v', b'y', b'p', b'e', b'r', 0x83];
    for part in version {
        cbor.push(part);
    }
    let len = u16::try_from(cbor.len()).expect("metadata tail fits u16");
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn with_tail(code: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut out = code.to_vec();
    out.extend_from_slice(tail);
    out
}

fn solidity_pre08_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x80);
    a.push1(0x40);
    a.op(0x52); // MSTORE(0x40, 0x80)
    a.push1(0x00);
    a.op(0x35); // CALLDATALOAD
    a.op(0x7c); // PUSH29
    a.raw(&[0x01]);
    a.raw(&[0x00; 28]);
    a.op(0x04); // DIV by 2^224 selector extraction
    a.op(0xfe); // INVALID without Panic selector
    a.finish()
}

fn solidity_08_legacy_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x80);
    a.push1(0x40);
    a.op(0x52);
    a.push1(0x00);
    a.op(0x35); // CALLDATALOAD
    a.push1(0xe0);
    a.op(0x1c); // SHR 224
    a.push4(0x4e48_7b71); // Panic(uint256)
    a.op(0x00);
    a.finish()
}

fn solidity_08_push0_stripped_code(allocator: &[u8]) -> Vec<u8> {
    let mut a = Asm::new();
    a.raw(allocator);
    a.op(0x5f);
    a.op(0x35); // PUSH0 CALLDATALOAD
    a.push1(0xe0);
    a.op(0x1c); // SHR 224 selector extraction
    a.push4(0x4e48_7b71); // Panic(uint256)
    a.op(0x00);
    a.finish()
}

fn solidity_pre08_0x60_allocator_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x60);
    a.push1(0x40);
    a.op(0x52); // legacy MSTORE(0x40, 0x60) free-memory pointer
    a.push1(0x00);
    a.op(0x35); // CALLDATALOAD
    a.op(0x7c); // PUSH29
    a.raw(&[0x01]);
    a.raw(&[0x00; 28]);
    a.op(0x04); // DIV by 2^224 selector extraction
    a.op(0xfe); // INVALID without Panic selector
    a.finish()
}

fn vyper_04_push0_tload_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x5f);
    a.op(0x35); // PUSH0 CALLDATALOAD
    a.push1(0xe0);
    a.op(0x1c); // singular selector extraction, no 0x40 allocator
    a.op(0x33); // CALLER
    a.push1(0xa0);
    a.op(0x1c); // SHR(160) address clamp
    // Reversed mapping layout: keccak256(slot at 0x00, key at 0x20).
    a.push1(0x01);
    a.op(0x5f);
    a.op(0x52); // MSTORE(0x00, slot=1) using PUSH0 for the offset
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD key (unknown)
    a.push1(0x20);
    a.op(0x52); // MSTORE(0x20, key)
    a.push1(0x40);
    a.op(0x5f);
    a.op(0x20); // KECCAK256
    a.op(0x5f);
    a.op(0x5c); // PUSH0; TLOAD (Cancun transient storage)
    a.op(0x00);
    a.finish()
}

fn solidity_08_via_ir_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x80);
    a.push1(0x40);
    a.op(0x52);
    a.push1(0x00);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80); // DUP1 selector
    a.push4(0x1111_1111);
    a.op(0x11); // GT binary-search pivot
    a.push2_label("func1");
    a.op(0x57); // JUMPI
    a.push4(0x4e48_7b71);
    a.push1(0xe0);
    a.op(0x1b); // SHL(224) scratch error encoding
    a.push1(0x00);
    a.push1(0x00);
    a.op(0x5e); // MCOPY
    a.push2_label("guard");
    a.op(0x56);
    a.label("func1");
    a.push2_label("guard");
    a.op(0x56);
    a.label("guard");
    a.op(0x34); // CALLVALUE shared helper
    a.op(0x15); // ISZERO
    a.push2_label("ok");
    a.op(0x57);
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd);
    a.label("ok");
    a.op(0x00);
    a.finish()
}

fn vyper_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x00);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c); // selector extraction, no 0x40 allocator
    a.op(0x33); // CALLER
    a.push1(0xa0);
    a.op(0x1c); // SHR(160) address clamp
    // Reversed mapping layout: keccak256(slot at 0x00, key at 0x20).
    a.push1(0x01);
    a.push1(0x00);
    a.op(0x52); // MSTORE(0x00, slot=1)
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD key (unknown)
    a.push1(0x20);
    a.op(0x52); // MSTORE(0x20, key)
    a.push1(0x40);
    a.push1(0x00);
    a.op(0x20); // KECCAK256
    a.op(0x00);
    a.finish()
}

fn huff_or_raw_asm_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x00);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4(0x1234_5678);
    a.op(0x14); // EQ
    a.push2_label("body");
    a.op(0x57);
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd);
    a.label("body");
    a.push1(0x2a);
    a.push1(0x00);
    a.op(0x52);
    a.push1(0x20);
    a.push1(0x00);
    a.op(0xf3);
    a.finish()
}

fn eip1167_clone_code() -> Vec<u8> {
    let mut bytes = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    bytes.extend_from_slice(&[0x11; 20]);
    bytes.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    bytes
}

fn optimized_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x80);
    a.push1(0x40);
    a.op(0x52);
    a.push1(0x00);
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push4(0x4e48_7b71);
    a.op(0x14);
    a.push2_label("shared_guard");
    a.op(0x57);
    a.op(0x80);
    a.push4(0x1111_1111);
    a.op(0x14);
    a.push2_label("shared_guard");
    a.op(0x57);
    a.label("shared_guard");
    a.op(0x34);
    a.op(0x15);
    a.push2_label("ok");
    a.op(0x57);
    a.push2_label("shared_revert");
    a.op(0x56);
    a.label("ok");
    a.push2_label("fallback_check");
    a.op(0x56);
    a.label("fallback_check");
    a.op(0x36);
    a.op(0x15);
    a.push2_label("shared_revert");
    a.op(0x57);
    a.op(0x00);
    a.label("shared_revert");
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd);
    a.finish()
}

fn unoptimized_code() -> Vec<u8> {
    let mut a = Asm::new();
    a.push1(0x80);
    a.push1(0x40);
    a.op(0x52);
    a.push1(0x00);
    a.op(0x50); // dead PUSH1 0x00; POP
    a.push1(0x00);
    a.op(0x50); // dead PUSH1 0x00; POP
    a.op(0x90);
    a.op(0x90); // redundant SWAP1; SWAP1
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd); // duplicate revert #1
    a.op(0x00);
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd); // duplicate revert #2 (unreachable after STOP, ignored)
    a.finish()
}

// ---------------------------------------------------------------------------
// Tests: minimum EVM hardfork detection
// ---------------------------------------------------------------------------

#[test]
fn empty_and_single_stop_are_homestead() {
    let empty = fingerprint(&[]);
    assert_eq!(empty.min_fork, EvmFork::Homestead);
    assert!(empty.fork_witnesses.is_empty());
    assert_eq!(empty.optimizer_profile, OptimizerProfile::Unknown);

    let stop = fingerprint(&[0x00]);
    assert_eq!(stop.min_fork, EvmFork::Homestead);
    assert!(stop.fork_witnesses.is_empty());
}

#[test]
fn fork_byzantium_opcodes_with_witness_pcs() {
    let cases: &[(&[u8], usize, &str)] = &[
        (&[0x60, 0x00, 0x60, 0x00, 0xfd], 4, "REVERT"),
        (&[0xfa, 0x00], 0, "STATICCALL"),
        (&[0x3d, 0x00], 0, "RETURNDATASIZE"),
        (&[0x3e, 0x00], 0, "RETURNDATACOPY"),
    ];
    for (code, pc, name) in cases {
        let report = fingerprint(code);
        assert_eq!(report.min_fork, EvmFork::Byzantium, "code {code:02x?}");
        let witness = report
            .fork_witnesses
            .iter()
            .find(|w| w.fork == EvmFork::Byzantium && w.opcode == *name)
            .expect("byzantium witness");
        assert_eq!(witness.pc, *pc);
    }
}

#[test]
fn fork_constantinople_opcodes_with_witness_pcs() {
    for (byte, name) in [
        (0x1b_u8, "SHL"),
        (0x1c, "SHR"),
        (0x1d, "SAR"),
        (0xf5, "CREATE2"),
        (0x3f, "EXTCODEHASH"),
    ] {
        let report = fingerprint(&[byte, 0x00]);
        assert_eq!(report.min_fork, EvmFork::Constantinople, "{name}");
        assert_eq!(report.fork_witnesses.len(), 1);
        assert_eq!(report.fork_witnesses[0].pc, 0);
        assert_eq!(report.fork_witnesses[0].opcode, name);
    }
}

#[test]
fn fork_istanbul_opcodes_with_witness_pcs() {
    for (byte, name) in [(0x46_u8, "CHAINID"), (0x47, "SELFBALANCE")] {
        let report = fingerprint(&[byte, 0x00]);
        assert_eq!(report.min_fork, EvmFork::Istanbul, "{name}");
        assert_eq!(report.fork_witnesses[0].pc, 0);
        assert_eq!(report.fork_witnesses[0].opcode, name);
    }
}

#[test]
fn fork_london_basefee_with_witness_pc() {
    let report = fingerprint(&[0x48, 0x00]);
    assert_eq!(report.min_fork, EvmFork::London);
    assert_eq!(report.fork_witnesses[0].pc, 0);
    assert_eq!(report.fork_witnesses[0].opcode, "BASEFEE");
}

#[test]
fn fork_shanghai_push0_with_witness_pc() {
    let report = fingerprint(&[0x5f, 0x00]);
    assert_eq!(report.min_fork, EvmFork::Shanghai);
    assert_eq!(report.fork_witnesses[0].pc, 0);
    assert_eq!(report.fork_witnesses[0].opcode, "PUSH0");
}

#[test]
fn fork_cancun_opcodes_with_witness_pcs() {
    for (byte, name) in [
        (0x5c_u8, "TLOAD"),
        (0x5d, "TSTORE"),
        (0x5e, "MCOPY"),
        (0x49, "BLOBHASH"),
        (0x4a, "BLOBBASEFEE"),
    ] {
        let report = fingerprint(&[byte, 0x00]);
        assert_eq!(report.min_fork, EvmFork::Cancun, "{name}");
        assert_eq!(report.fork_witnesses.len(), 1);
        assert_eq!(report.fork_witnesses[0].pc, 0);
        assert_eq!(report.fork_witnesses[0].opcode, name);
    }
}

#[test]
fn fork_pectra_eip7702_and_bls_precompiles() {
    let mut delegation = vec![0xef, 0x01, 0x00];
    delegation.extend_from_slice(&[0x22; 20]);
    let report = fingerprint(&delegation);
    assert_eq!(report.min_fork, EvmFork::Pectra);
    assert_eq!(report.fork_witnesses[0].pc, 0);
    assert!(report.fork_witnesses[0].detail.contains("EIP-7702"));

    for address in 0x0b_u8..=0x11 {
        let report = fingerprint(&[0x60, address, 0xf1, 0x00]);
        assert_eq!(report.min_fork, EvmFork::Pectra, "addr 0x{address:02x}");
        let witness = report
            .fork_witnesses
            .iter()
            .find(|w| w.fork == EvmFork::Pectra)
            .expect("pectra witness");
        assert_eq!(witness.pc, 2);
        assert_eq!(witness.opcode, "CALL");
        assert!(witness.detail.contains(&format!("0x{address:02x}")));
    }

    let staticcall = fingerprint(&[0x60, 0x11, 0xfa, 0x00]);
    assert_eq!(staticcall.min_fork, EvmFork::Pectra);
    assert!(
        staticcall
            .fork_witnesses
            .iter()
            .any(|w| w.opcode == "STATICCALL")
    );

    for non_precompile in [0x00_u8, 0x01, 0x04, 0x12, 0xff] {
        let report = fingerprint(&[0x60, non_precompile, 0xf1, 0x00]);
        assert_eq!(report.min_fork, EvmFork::Homestead);
        assert!(report.fork_witnesses.is_empty());
    }
}

#[test]
fn fork_eof_v1_magic() {
    let report = fingerprint(&[0xef, 0x00, 0x01, 0x01, 0x04, 0x00]);
    assert_eq!(report.min_fork, EvmFork::EofV1);
    let witness = report
        .fork_witnesses
        .iter()
        .find(|w| w.fork == EvmFork::EofV1)
        .expect("eof witness");
    assert_eq!(witness.pc, 0);
    assert!(witness.detail.contains("0xef0001"));
}

#[test]
fn fork_max_selection_and_witness_accounting() {
    // All opcodes are linear and reachable, spanning Constantinople..Cancun.
    let code = [0x5f, 0x1b, 0x46, 0x48, 0x5c, 0x5e, 0x49, 0x00];
    let report = fingerprint(&code);
    assert_eq!(report.min_fork, EvmFork::Cancun);
    assert!(
        report
            .fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::Shanghai && w.pc == 0)
    );
    assert!(
        report
            .fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::Constantinople && w.pc == 1)
    );
    assert!(
        report
            .fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::Istanbul && w.pc == 2)
    );
    assert!(
        report
            .fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::London && w.pc == 3)
    );
    assert!(
        report
            .fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::Cancun && w.opcode == "TLOAD")
    );
    // Witness ordering is deterministic by fork then PC.
    let sorted = {
        let mut copy = report.fork_witnesses.clone();
        copy.sort_by(|a, b| a.fork.cmp(&b.fork).then(a.pc.cmp(&b.pc)));
        copy
    };
    assert_eq!(sorted, report.fork_witnesses);
}

#[test]
fn push_immediates_never_inflate_fork() {
    // PUSH32 immediate packed with bytes that are fork opcodes.
    let mut code = vec![0x7f];
    let payload = [
        0x5f, 0x5c, 0x5d, 0x5e, 0x48, 0x49, 0x4a, 0xfd, 0xfa, 0x3d, 0x3e, 0x1b, 0x1c, 0x1d, 0x46,
        0x47, 0x0b, 0x0c, 0x10, 0x11, 0xef, 0x01, 0x00, 0x5f, 0x5c, 0x5d, 0x5e, 0x48, 0x49, 0x4a,
        0xfd, 0xfa,
    ];
    assert_eq!(payload.len(), 32);
    code.extend_from_slice(&payload);
    code.push(0x00);
    let report = fingerprint(&code);
    assert_eq!(report.min_fork, EvmFork::Homestead);
    assert!(report.fork_witnesses.is_empty());

    for immediate_code in [
        vec![0x60, 0x5f, 0x00],
        vec![0x61, 0x5c, 0x5e, 0x00],
        vec![0x60, 0x48, 0x00],
        vec![0x62, 0xef, 0x01, 0x00, 0x00],
        vec![0x60, 0x0b, 0x00],
        vec![0x60, 0x0b, 0x60, 0x00, 0x00],
    ] {
        let report = fingerprint(&immediate_code);
        assert_eq!(
            report.min_fork,
            EvmFork::Homestead,
            "code {immediate_code:02x?}"
        );
        assert!(report.fork_witnesses.is_empty());
    }
}

#[test]
fn post_code_data_and_cbor_never_inflate_fork() {
    // Unreachable bytes after STOP.
    let mut stop_data = vec![0x00, 0x5f, 0x5c, 0x5d, 0x5e, 0x48, 0x49, 0x4a, 0xfd, 0xfa];
    let report = fingerprint(&stop_data);
    assert_eq!(report.min_fork, EvmFork::Homestead);
    assert!(report.fork_witnesses.is_empty());

    // Unreachable bytes after RETURN.
    stop_data.clear();
    stop_data.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    stop_data.extend_from_slice(&[0x5f, 0x5c, 0x5d, 0x5e, 0x48, 0x49, 0x4a, 0xfd, 0xfa]);
    let report = fingerprint(&stop_data);
    assert_eq!(report.min_fork, EvmFork::Homestead);
    assert!(report.fork_witnesses.is_empty());

    // Recognised CBOR tail filled with fork-opcode bytes is stripped before scanning.
    let mut executable = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let tail = solc_metadata_tail([0, 8, 20], 0x5f);
    executable.extend_from_slice(&tail);
    let report = fingerprint(&executable);
    assert!(report.metadata_present);
    assert_eq!(report.min_fork, EvmFork::Homestead);
    assert!(report.fork_witnesses.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: metadata-free compiler family classification
// ---------------------------------------------------------------------------

#[test]
fn classify_solidity_pre08_without_metadata() {
    let code = solidity_pre08_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::SolidityPre08);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "selector_extract_div_224")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "invalid_without_panic_0xfe")
    );
    assert!((0.0..=1.0).contains(&report.confidence));
    assert!(report.confidence > 0.5);
}

#[test]
fn classify_solidity_08_legacy_without_metadata() {
    let code = solidity_08_legacy_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::Solidity08Legacy);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "panic_selector_0x4e487b71")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "selector_extract_shr_224")
    );
    assert!((0.0..=1.0).contains(&report.confidence));
}

#[test]
fn classify_solidity_08_via_ir_without_metadata() {
    let code = solidity_08_via_ir_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::Solidity08ViaIr);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "viair_binary_pivot_comparison")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "viair_shared_callvalue_helper")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "viair_shl_224_scratch_revert")
    );
    assert!(report.evidence.iter().any(|e| e == "mcopy_0x5e_present"));
    assert!((0.0..=1.0).contains(&report.confidence));
}

#[test]
fn classify_vyper_without_metadata() {
    let code = vyper_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::Vyper);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "vyper_shr_160_address_clamp")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "vyper_reversed_mapping_keccak")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "no_solidity_free_memory_allocator")
    );
    assert!((0.0..=1.0).contains(&report.confidence));
}

#[test]
fn classify_huff_and_raw_asm_without_metadata() {
    let code = huff_or_raw_asm_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::HuffOrRawAsm);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "no_solidity_boilerplate")
    );
    assert!((0.0..=1.0).contains(&report.confidence));

    let clone = eip1167_clone_code();
    assert!(evm_re::metadata::parse_metadata(&clone).is_none());
    let clone_report = fingerprint(&clone);
    assert_eq!(clone_report.compiler_family, CompilerFamily::HuffOrRawAsm);
    assert!(
        clone_report
            .evidence
            .iter()
            .any(|e| e == "eip1167_minimal_proxy")
    );
}

#[test]
fn cbor_metadata_boost_and_crosscheck() {
    let stripped = solidity_08_legacy_code();
    let base = fingerprint(&stripped);
    assert!(!base.metadata_present);
    assert!(matches!(
        base.compiler_family,
        CompilerFamily::Solidity08Legacy | CompilerFamily::Solidity08ViaIr
    ));

    let with_meta = with_tail(&stripped, &solc_metadata_tail([0, 8, 20], 0x5f));
    let boosted = fingerprint(&with_meta);
    assert!(boosted.metadata_present);
    assert_eq!(boosted.compiler_family, base.compiler_family);
    assert!(boosted.confidence > base.confidence);
    assert!(boosted.confidence <= 1.0);
    assert!(
        boosted
            .evidence
            .iter()
            .any(|e| e == "cbor_metadata_present")
    );
    assert!(
        boosted
            .evidence
            .iter()
            .any(|e| e == "cbor_boost_solidity08")
    );
    assert!(
        boosted
            .evidence
            .iter()
            .any(|e| e == "cbor_structural_crosscheck_match")
    );
    assert_eq!(boosted.min_fork, base.min_fork);

    // Pre-0.8 CBOR version cross-checks the pre-0.8 family.
    let pre = solidity_pre08_code();
    let pre_base = fingerprint(&pre);
    let pre_meta = with_tail(&pre, &solc_metadata_tail([0, 7, 6], 0x11));
    let pre_boosted = fingerprint(&pre_meta);
    assert!(pre_boosted.metadata_present);
    assert_eq!(pre_boosted.compiler_family, CompilerFamily::SolidityPre08);
    assert!(pre_boosted.confidence > pre_base.confidence);
    assert!(
        pre_boosted
            .evidence
            .iter()
            .any(|e| e == "cbor_boost_solidity_pre08")
    );
}

#[test]
fn cbor_vyper_metadata_boost() {
    let code = vyper_code();
    let base = fingerprint(&code);
    let with_meta = with_tail(&code, &vyper_metadata_tail([0, 3, 10]));
    let boosted = fingerprint(&with_meta);
    assert!(boosted.metadata_present);
    assert_eq!(boosted.compiler_family, CompilerFamily::Vyper);
    assert!(boosted.confidence > base.confidence);
    assert!(boosted.confidence <= 1.0);
    assert!(boosted.evidence.iter().any(|e| e == "cbor_boost_vyper"));
    assert!(boosted.evidence.iter().any(|e| e == "cbor_version_0_3_10"));
    assert!(
        boosted
            .evidence
            .iter()
            .any(|e| e == "cbor_structural_crosscheck_match")
    );
}

// ---------------------------------------------------------------------------
// Tests: optimizer heuristic, edge cases, determinism
// ---------------------------------------------------------------------------

#[test]
fn optimizer_detects_optimized_vs_unoptimized() {
    let optimized = fingerprint(&optimized_code());
    assert_eq!(optimized.optimizer_profile, OptimizerProfile::Optimized);
    assert!(
        optimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_shared_revert_helper")
    );
    assert!(
        optimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_shared_callvalue_helper")
    );

    let unoptimized = fingerprint(&unoptimized_code());
    assert_eq!(unoptimized.optimizer_profile, OptimizerProfile::Unoptimized);
    assert!(
        unoptimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_dead_push_pop")
    );
    assert!(
        unoptimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_redundant_swap_back")
    );
    assert!(
        unoptimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_push1_zero_padding")
    );
    assert!(
        !unoptimized
            .evidence
            .iter()
            .any(|e| e == "optimizer_push0_compact_encoding")
    );
}

#[test]
fn adversarial_24k_bytecode_is_bounded_and_panics_free() {
    let mut code = vec![0x60, 0x00, 0x50, 0x90, 0x90];
    let mut state = 0x1234_5678_u32;
    while code.len() < 24 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let byte = (state >> 24) as u8;
        if byte == 0x7f {
            // Inject a long PUSH32 whose immediate contains fork opcodes.
            code.push(0x7f);
            for i in 0..32 {
                code.push(match i % 8 {
                    0 => 0x5f,
                    1 => 0x5c,
                    2 => 0x5d,
                    3 => 0x5e,
                    4 => 0x48,
                    5 => 0x49,
                    6 => 0x4a,
                    _ => 0xfd,
                });
            }
        } else {
            code.push(byte);
        }
    }
    code.truncate(24 * 1024);
    // Truncate the final byte mid-PUSH if it lands on one.
    let first = fingerprint(&code);
    let second = fingerprint(&code);
    let json_a = serde_json::to_string(&first).expect("serialize");
    let json_b = serde_json::to_string(&second).expect("serialize");
    assert_eq!(json_a, json_b);
    assert!((0.0..=1.0).contains(&first.confidence));
    assert!(first.fork_witnesses.len() < 128);
    assert!(first.evidence.len() < 512);
}

#[test]
fn fingerprint_report_json_is_deterministic() {
    let code = solidity_08_via_ir_code();
    let a = fingerprint(&code);
    let b = fingerprint(&code);
    assert_eq!(a, b);
    let json_a = serde_json::to_string(&a).expect("serialize");
    let json_b = serde_json::to_string(&b).expect("serialize");
    assert_eq!(json_a, json_b);
    for field in [
        "\"min_fork\"",
        "\"fork_witnesses\"",
        "\"compiler_family\"",
        "\"metadata_present\"",
        "\"optimizer_profile\"",
        "\"confidence\"",
        "\"evidence\"",
    ] {
        assert!(json_a.contains(field), "missing field {field}");
    }
    let parsed: serde_json::Value = serde_json::from_str(&json_a).expect("valid json");
    assert!(parsed["min_fork"].is_string());
    assert!(parsed["fork_witnesses"].is_array());
    assert!(parsed["confidence"].is_number());
}

// ---------------------------------------------------------------------------
// Tests: red-team audit regressions
// ---------------------------------------------------------------------------

#[test]
fn fork_precompile_calls_and_arithmetic_non_inflation() {
    // Precompile call boundaries by fork: Byzantium 0x05..=0x08,
    // Istanbul 0x09, Cancun 0x0a (KZG), Pectra 0x0b..=0x11 (BLS12-381).
    let cases: &[(u8, EvmFork)] = &[
        (0x05, EvmFork::Byzantium),
        (0x06, EvmFork::Byzantium),
        (0x07, EvmFork::Byzantium),
        (0x08, EvmFork::Byzantium),
        (0x09, EvmFork::Istanbul),
        (0x0a, EvmFork::Cancun),
        (0x0b, EvmFork::Pectra),
        (0x0c, EvmFork::Pectra),
        (0x0d, EvmFork::Pectra),
        (0x0e, EvmFork::Pectra),
        (0x0f, EvmFork::Pectra),
        (0x10, EvmFork::Pectra),
        (0x11, EvmFork::Pectra),
    ];
    for &(address, expected) in cases {
        let report = fingerprint(&[0x60, address, 0xfa, 0x00]);
        assert_eq!(report.min_fork, expected, "STATICCALL 0x{address:02x}");
        let witness = report
            .fork_witnesses
            .iter()
            .find(|w| w.fork == expected && w.opcode == "STATICCALL")
            .expect("precompile witness");
        assert_eq!(witness.pc, 2);
        assert!(witness.detail.contains(&format!("0x{address:02x}")));
    }

    // STATICCALL(0x0a) specifically witnesses KZG Cancun.
    let kzg = fingerprint(&[0x60, 0x0a, 0xfa, 0x00]);
    assert_eq!(kzg.min_fork, EvmFork::Cancun);
    assert!(
        kzg.fork_witnesses
            .iter()
            .any(|w| w.fork == EvmFork::Cancun && w.opcode == "STATICCALL")
    );

    // A fully-formed 7-argument BLS call where 0x0b is the address operand.
    let full_call = [
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x0b, 0x60, 0x00, 0xf1,
        0x00,
    ];
    assert_eq!(fingerprint(&full_call).min_fork, EvmFork::Pectra);

    // Arithmetic over a constant precompile-shaped value must not inflate fork.
    // CALL is Homestead; STATICCALL itself is Byzantium, so use that as its
    // non-precompile baseline (never Istanbul/Cancun/Pectra).
    let arithmetic_cases: &[(&[u8], EvmFork)] = &[
        (
            &[0x60, 0x0b, 0x60, 0x02, 0x01, 0xf1, 0x00],
            EvmFork::Homestead,
        ), // 0x0b+2 CALL
        (
            &[0x60, 0x0b, 0x60, 0x02, 0x03, 0xfa, 0x00],
            EvmFork::Byzantium,
        ), // 0x0b-2 STATICCALL
        (
            &[0x60, 0x0b, 0x60, 0x02, 0x02, 0xf1, 0x00],
            EvmFork::Homestead,
        ), // 0x0b*2 CALL
        (&[0x60, 0x0b, 0x15, 0xfa, 0x00], EvmFork::Byzantium), // ISZERO STATICCALL
        (&[0x60, 0x0b, 0x50, 0xf1, 0x00], EvmFork::Homestead), // POP 0x0b CALL
        (
            &[0x60, 0x0a, 0x60, 0x02, 0x01, 0xf1, 0x00],
            EvmFork::Homestead,
        ), // 0x0a+2 CALL
        (
            &[0x60, 0x09, 0x60, 0x02, 0x01, 0xfa, 0x00],
            EvmFork::Byzantium,
        ), // 0x09+2 STATICCALL
        (
            &[0x60, 0x05, 0x60, 0x02, 0x01, 0xf1, 0x00],
            EvmFork::Homestead,
        ), // 0x05+2 CALL
    ];
    for &(code, expected) in arithmetic_cases {
        let report = fingerprint(code);
        assert_eq!(report.min_fork, expected, "arith code {code:02x?}");
        assert!(
            report
                .fork_witnesses
                .iter()
                .all(|w| w.detail.contains("opcode 0x")),
            "unexpected precompile witness for code {code:02x?}: {:?}",
            report.fork_witnesses
        );
    }
}

#[test]
fn solidity_08_push0_dispatcher_without_metadata() {
    let prologues: &[&[u8]] = &[
        &[0x5f, 0x80, 0x60, 0x40, 0x52], // PUSH0 DUP1 PUSH1 0x40 MSTORE
        &[0x60, 0x80, 0x60, 0x40, 0x52], // PUSH1 0x80 PUSH1 0x40 MSTORE
    ];
    for prologue in prologues {
        let code = solidity_08_push0_stripped_code(prologue);
        assert!(evm_re::metadata::parse_metadata(&code).is_none());
        let report = fingerprint(&code);
        assert!(!report.metadata_present, "code {code:02x?}");
        assert!(
            matches!(
                report.compiler_family,
                CompilerFamily::Solidity08Legacy | CompilerFamily::Solidity08ViaIr
            ),
            "family {:?} for code {code:02x?}",
            report.compiler_family
        );
        assert!(
            report
                .evidence
                .iter()
                .any(|e| e == "selector_extract_shr_224")
        );
        assert!(
            report
                .evidence
                .iter()
                .any(|e| e == "panic_selector_0x4e487b71")
        );
        assert!(
            report
                .evidence
                .iter()
                .any(|e| e == "solidity_free_memory_pointer_0x40_0x80")
        );
    }
}

#[test]
fn solidity_pre08_legacy_mstore_0x40_0x60_without_metadata() {
    let code = solidity_pre08_0x60_allocator_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.compiler_family, CompilerFamily::SolidityPre08);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "solidity_free_memory_pointer_0x40_0x80")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "selector_extract_div_224")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "invalid_without_panic_0xfe")
    );
    assert!(
        !report
            .evidence
            .iter()
            .any(|e| e == "no_solidity_free_memory_allocator")
    );
}

#[test]
fn vyper_04_push0_tload_is_not_misclassified_as_solidity() {
    let code = vyper_04_push0_tload_code();
    assert!(evm_re::metadata::parse_metadata(&code).is_none());
    let report = fingerprint(&code);
    assert!(!report.metadata_present);
    assert_eq!(report.min_fork, EvmFork::Cancun);
    assert_eq!(report.compiler_family, CompilerFamily::Vyper);
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "vyper_shr_160_address_clamp")
    );
    assert!(
        report
            .evidence
            .iter()
            .any(|e| e == "vyper_reversed_mapping_keccak")
    );
    assert!(
        !report
            .evidence
            .iter()
            .any(|e| e == "solidity_free_memory_pointer_0x40_0x80")
    );
    assert!(
        !report
            .evidence
            .iter()
            .any(|e| e == "panic_selector_0x4e487b71")
    );
}

#[test]
fn malformed_eip7702_designator_lengths_and_bare_ef_are_safe() {
    // Exact 23-byte EIP-7702 designator is Pectra.
    let mut valid = vec![0xef, 0x01, 0x00];
    valid.extend_from_slice(&[0x22; 20]);
    assert_eq!(valid.len(), 23);
    let report = fingerprint(&valid);
    assert_eq!(report.min_fork, EvmFork::Pectra);
    assert!(
        report
            .fork_witnesses
            .iter()
            .all(|w| w.fork == EvmFork::Pectra)
    );

    // 22-byte (truncated) and 24-byte (overlong) 0xef0100 are NOT EIP-7702.
    let mut short = vec![0xef, 0x01, 0x00];
    short.extend_from_slice(&[0x22; 19]);
    assert_eq!(short.len(), 22);
    let mut long = valid.clone();
    long.push(0x5f); // trailing PUSH0 byte after the designator must stay unreachable
    assert_eq!(long.len(), 24);

    for malformed in [
        vec![0xef],
        vec![0xef, 0x00],
        vec![0xef, 0x01],
        short,
        long,
        vec![0xef, 0x01, 0x00],
    ] {
        let report = fingerprint(&malformed);
        assert_ne!(report.min_fork, EvmFork::Pectra, "code {malformed:02x?}");
        assert_ne!(report.min_fork, EvmFork::EofV1, "code {malformed:02x?}");
        assert_eq!(report.min_fork, EvmFork::Homestead, "code {malformed:02x?}");
        assert!(report.fork_witnesses.is_empty(), "code {malformed:02x?}");
        assert!(report.confidence.is_finite());
        assert!((0.0..=1.0).contains(&report.confidence));
    }

    // EOF magic 0xef0001 remains distinct from EIP-7702 0xef0100.
    let eof = fingerprint(&[0xef, 0x00, 0x01]);
    assert_eq!(eof.min_fork, EvmFork::EofV1);
    assert!(
        !eof.fork_witnesses
            .iter()
            .any(|w| w.detail.contains("EIP-7702"))
    );
}

#[test]
fn prevrandao_and_hidden_fork_bytes_do_not_inflate_min_fork() {
    // 0x44 was DIFFICULTY pre-Merge; it must not force a post-Merge minimum.
    let prevrandao = fingerprint(&[0x44, 0x00]);
    assert_eq!(prevrandao.min_fork, EvmFork::Homestead);
    assert!(prevrandao.fork_witnesses.is_empty());

    // Hardfork opcodes hidden in PUSH32 immediate or post-STOP data.
    let mut code = vec![0x7f];
    code.extend_from_slice(&[0x5f; 32]);
    code.push(0x00);
    assert_eq!(fingerprint(&code).min_fork, EvmFork::Homestead);

    let mut data_section = vec![0x60, 0x00, 0x50, 0x00]; // PUSH1 0x00; POP; STOP
    data_section.extend_from_slice(&[0x5f, 0x5c, 0x5d, 0x5e, 0x48, 0x49, 0x4a]);
    let report = fingerprint(&data_section);
    assert_eq!(report.min_fork, EvmFork::Homestead);
    assert!(report.fork_witnesses.is_empty());
}

#[test]
fn confidence_bounds_and_deterministic_tie_breaking() {
    let samples = [
        Vec::new(),
        vec![0xef],
        solidity_pre08_code(),
        solidity_08_legacy_code(),
        solidity_08_via_ir_code(),
        vyper_code(),
        vyper_04_push0_tload_code(),
        huff_or_raw_asm_code(),
        eip1167_clone_code(),
        optimized_code(),
        unoptimized_code(),
    ];
    for code in &samples {
        let first = fingerprint(code);
        let second = fingerprint(code);
        assert_eq!(first, second);
        assert!(first.confidence.is_finite());
        assert!((0.0..=1.0).contains(&first.confidence));
        assert_eq!(
            serde_json::to_string(&first).expect("serialize"),
            serde_json::to_string(&second).expect("serialize")
        );
    }

    // Allocator-only prologue creates an exact score tie between Pre08 and
    // 08Legacy; fixed family order makes the lowest index win deterministically.
    let tie_code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let tie = fingerprint(&tie_code);
    assert_eq!(tie.compiler_family, CompilerFamily::SolidityPre08);
    assert_eq!(tie, fingerprint(&tie_code));
    assert!(tie.confidence.is_finite());
    assert!((0.0..=1.0).contains(&tie.confidence));
}
