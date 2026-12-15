//! Stage-3 research prototype for Vyper 0.2.x / 0.3.x / 0.4.x bytecode idioms.
//!
//! Everything here lives in the integration-test crate so the prototype is completely
//! self-contained and conflict-free with `crates/evm-re/src/` workstreams. The recognizers
//! reuse the public disassembler, CFG, metadata parser, and dispatcher analysis APIs from
//! `evm_re`.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::{ContractMetadata, parse_metadata, strip_metadata};
use evm_re::selector::analyze_dispatch_and_events;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------
// 256-bit word helpers
// ---------------------------------------------------------------------------

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&b| b == 0)
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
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

fn word_bitand(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_bitor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_bitxor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_shr(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = (bits % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src >= 32 {
            break;
        }
        let mut byte = value[src] >> bit_shift;
        if bit_shift > 0 && src + 1 < 32 {
            byte |= value[src + 1] << (8 - bit_shift);
        }
        *slot = byte;
    }
    out
}

fn word_shl(value: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = (bits % 8) as u32;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate().rev() {
        if i < byte_shift {
            break;
        }
        let src = i - byte_shift;
        let mut byte = value[src] << bit_shift;
        if bit_shift > 0 && src > 0 {
            byte |= value[src - 1] >> (8 - bit_shift);
        }
        *slot = byte;
    }
    out
}

fn max_word_for_bits(bits: u16) -> Option<[u8; 32]> {
    if bits == 0 || bits > 256 {
        return None;
    }
    let mut word = [0u8; 32];
    let full_bytes = bits as usize / 8;
    let rem_bits = (bits % 8) as u8;
    word[32 - full_bytes..].fill(0xff);
    if rem_bits > 0 {
        word[31 - full_bytes] = ((1u16 << rem_bits) - 1) as u8;
    }
    Some(word)
}

fn all_ones_mask_bits(word: &[u8; 32]) -> Option<u16> {
    (8..=248)
        .step_by(8)
        .find(|&bits| max_word_for_bits(bits).as_ref() == Some(word))
}

// ---------------------------------------------------------------------------
// Expression / per-block symbolic simulation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum MappingLayout {
    /// Vyper: `keccak256(abi.encode(slot, key))` (slot word first, key second).
    VyperSlotKey,
    /// Solidity: `keccak256(abi.encode(key, slot))` (key word first, slot second).
    SolidityKeySlot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    CallDataLoad(Box<Expr>),
    CallDataSize,
    Caller,
    CallValue,
    Origin,
    Address,
    SLoad(Box<Expr>),
    TLoad(Box<Expr>),
    MLoad(Box<Expr>),
    Mapping {
        base_slot: u64,
        layout: MappingLayout,
        key: Box<Expr>,
    },
    Keccak {
        offset: Box<Expr>,
        size: Box<Expr>,
    },
    Bin {
        op: &'static str,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unary {
        op: &'static str,
        arg: Box<Expr>,
    },
    StackInput(usize),
    Unknown(&'static str),
}

impl Expr {
    fn const_u64(value: u64) -> Self {
        Expr::Const(word_from_u64(value))
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Expr::Const(word) => word_as_u64(word),
            _ => None,
        }
    }

    fn bin(op: &'static str, lhs: Expr, rhs: Expr) -> Self {
        if let (Expr::Const(a), Expr::Const(b)) = (&lhs, &rhs) {
            let folded = match op {
                "ADD" => Some(word_add(a, b)),
                "SUB" => Some(word_sub(a, b)),
                "AND" => Some(word_bitand(a, b)),
                "OR" => Some(word_bitor(a, b)),
                "XOR" => Some(word_bitxor(a, b)),
                "SHR" => word_as_u64(a).map(|shift| word_shr(b, shift)),
                "SHL" => word_as_u64(a).map(|shift| word_shl(b, shift)),
                "MUL" => match (word_as_u64(a), word_as_u64(b)) {
                    (Some(x), Some(y)) => Some(word_from_u64(x.wrapping_mul(y))),
                    _ => None,
                },
                _ => None,
            };
            if let Some(word) = folded {
                return Expr::Const(word);
            }
        }
        Expr::Bin {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    fn unary(op: &'static str, arg: Expr) -> Self {
        if op == "ISZERO"
            && let Expr::Const(word) = &arg
        {
            return Expr::const_u64(u64::from(word_is_zero(word)));
        }
        Expr::Unary {
            op,
            arg: Box::new(arg),
        }
    }
}

#[derive(Debug, Clone)]
struct LoadSite {
    slot: Expr,
}

#[derive(Debug, Clone)]
struct StoreSite {
    pc: usize,
    slot: Expr,
    value: Expr,
}

#[derive(Debug, Clone)]
struct GuardSite {
    pc: usize,
    cond: Expr,
    has_revert_branch: bool,
}

#[derive(Debug, Clone)]
struct KeccakSite {
    pc: usize,
    mapping: Option<(u64, MappingLayout, Expr)>,
}

#[derive(Debug, Clone)]
struct CodeCopySite {
    pc: usize,
    dest: Option<u64>,
    code_offset: Option<u64>,
    size: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct BlockEffects {
    block_pc: usize,
    sloads: Vec<LoadSite>,
    tloads: Vec<LoadSite>,
    sstores: Vec<StoreSite>,
    tstores: Vec<StoreSite>,
    keccaks: Vec<KeccakSite>,
    codecopies: Vec<CodeCopySite>,
    guards: Vec<GuardSite>,
}

fn simulate_block(
    insns: &[Instruction],
    blk: &BasicBlock,
    block_has_revert_edge: bool,
) -> BlockEffects {
    let mut effects = BlockEffects {
        block_pc: blk.start_pc,
        ..BlockEffects::default()
    };
    let mut stack: Vec<Expr> = Vec::with_capacity(32);
    let mut mem: BTreeMap<u64, Expr> = BTreeMap::new();
    let mut next_input = 0usize;

    let pop = |stack: &mut Vec<Expr>, next_input: &mut usize| -> Expr {
        if let Some(value) = stack.pop() {
            value
        } else {
            let id = *next_input;
            *next_input += 1;
            Expr::StackInput(id)
        }
    };

    for insn in &insns[blk.insn_start..blk.insn_end] {
        let byte = insn.opcode.byte;
        let name = insn.opcode.name;
        match byte {
            0x5f..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                stack.push(Expr::Const(word));
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let value = stack[stack.len() - 1 - depth].clone();
                    stack.push(value);
                } else {
                    let id = next_input;
                    next_input += 1;
                    stack.push(Expr::StackInput(id));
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
                let _ = pop(&mut stack, &mut next_input);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14
            | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
                let first = pop(&mut stack, &mut next_input);
                let second = pop(&mut stack, &mut next_input);
                stack.push(Expr::bin(name, first, second));
            }
            0x15 | 0x19 => {
                let arg = pop(&mut stack, &mut next_input);
                stack.push(Expr::unary(name, arg));
            }
            0x30 => stack.push(Expr::Address),
            0x32 => stack.push(Expr::Origin),
            0x33 => stack.push(Expr::Caller),
            0x34 => stack.push(Expr::CallValue),
            0x35 => {
                let offset = pop(&mut stack, &mut next_input);
                stack.push(Expr::CallDataLoad(Box::new(offset)));
            }
            0x36 => stack.push(Expr::CallDataSize),
            0x20 => {
                let offset = pop(&mut stack, &mut next_input);
                let size = pop(&mut stack, &mut next_input);
                let off_u64 = offset.as_u64();
                let size_u64 = size.as_u64();
                let mem0 = mem.get(&0x00).cloned();
                let mem20 = mem.get(&0x20).cloned();
                let mut mapping = None;
                if off_u64 == Some(0) && size_u64 == Some(0x40) {
                    mapping = classify_mapping_memory(mem0.as_ref(), mem20.as_ref());
                }
                effects.keccaks.push(KeccakSite {
                    pc: insn.pc,
                    mapping: mapping.clone(),
                });
                if let Some((base_slot, layout, key)) = mapping {
                    stack.push(Expr::Mapping {
                        base_slot,
                        layout,
                        key: Box::new(key),
                    });
                } else {
                    stack.push(Expr::Keccak {
                        offset: Box::new(offset),
                        size: Box::new(size),
                    });
                }
            }
            0x39 => {
                let dest = pop(&mut stack, &mut next_input);
                let offset = pop(&mut stack, &mut next_input);
                let size = pop(&mut stack, &mut next_input);
                effects.codecopies.push(CodeCopySite {
                    pc: insn.pc,
                    dest: dest.as_u64(),
                    code_offset: offset.as_u64(),
                    size: size.as_u64(),
                });
            }
            0x51 => {
                let offset = pop(&mut stack, &mut next_input);
                if let Some(off) = offset.as_u64()
                    && let Some(value) = mem.get(&off)
                {
                    stack.push(value.clone());
                } else {
                    stack.push(Expr::MLoad(Box::new(offset)));
                }
            }
            0x52 => {
                let offset = pop(&mut stack, &mut next_input);
                let value = pop(&mut stack, &mut next_input);
                if let Some(off) = offset.as_u64() {
                    mem.insert(off, value);
                }
            }
            0x53 => {
                let _offset = pop(&mut stack, &mut next_input);
                let _value = pop(&mut stack, &mut next_input);
            }
            0x54 => {
                let slot = pop(&mut stack, &mut next_input);
                effects.sloads.push(LoadSite { slot: slot.clone() });
                stack.push(Expr::SLoad(Box::new(slot)));
            }
            0x55 => {
                let slot = pop(&mut stack, &mut next_input);
                let value = pop(&mut stack, &mut next_input);
                effects.sstores.push(StoreSite {
                    pc: insn.pc,
                    slot,
                    value,
                });
            }
            0x5c => {
                let slot = pop(&mut stack, &mut next_input);
                effects.tloads.push(LoadSite { slot: slot.clone() });
                stack.push(Expr::TLoad(Box::new(slot)));
            }
            0x5d => {
                let slot = pop(&mut stack, &mut next_input);
                let value = pop(&mut stack, &mut next_input);
                effects.tstores.push(StoreSite {
                    pc: insn.pc,
                    slot,
                    value,
                });
            }
            0x57 => {
                let _dest = pop(&mut stack, &mut next_input);
                let cond = pop(&mut stack, &mut next_input);
                effects.guards.push(GuardSite {
                    pc: insn.pc,
                    cond,
                    has_revert_branch: block_has_revert_edge,
                });
            }
            0x56 => {
                let _dest = pop(&mut stack, &mut next_input);
            }
            0x5e => {
                let _dest = pop(&mut stack, &mut next_input);
                let _src = pop(&mut stack, &mut next_input);
                let _size = pop(&mut stack, &mut next_input);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop(&mut stack, &mut next_input);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Expr::Unknown(name));
                }
            }
        }
    }

    effects
}

fn classify_mapping_memory(
    mem0: Option<&Expr>,
    mem20: Option<&Expr>,
) -> Option<(u64, MappingLayout, Expr)> {
    let word0 = mem0?;
    let word20 = mem20?;
    let slot0 = word0.as_u64();
    let slot20 = word20.as_u64();
    match (slot0, slot20) {
        (Some(slot), None) => Some((slot, MappingLayout::VyperSlotKey, word20.clone())),
        (None, Some(slot)) => Some((slot, MappingLayout::SolidityKeySlot, word0.clone())),
        _ => None,
    }
}

fn is_revert_block(cfg: &ControlFlowGraph, pc: usize) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1 && block.edges[0].kind == EdgeKind::Jump {
        return cfg
            .blocks
            .get(&block.edges[0].target_pc)
            .is_some_and(|target| target.ends_with_revert);
    }
    false
}

fn block_has_revert_edge(cfg: &ControlFlowGraph, blk: &BasicBlock) -> bool {
    blk.edges.iter().any(|edge| {
        matches!(
            edge.kind,
            EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
        ) && is_revert_block(cfg, edge.target_pc)
    })
}

fn collect_effects(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<BlockEffects> {
    cfg.blocks
        .values()
        .map(|blk| {
            let has_revert = block_has_revert_edge(cfg, blk);
            simulate_block(insns, blk, has_revert)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Expression traversal helpers
// ---------------------------------------------------------------------------

fn expr_loads(expr: &Expr, out: &mut Vec<(LockMechanism, u64)>) {
    match expr {
        Expr::SLoad(slot) => {
            if let Some(value) = slot.as_u64() {
                out.push((LockMechanism::Storage, value));
            }
            expr_loads(slot, out);
        }
        Expr::TLoad(slot) => {
            if let Some(value) = slot.as_u64() {
                out.push((LockMechanism::Transient, value));
            }
            expr_loads(slot, out);
        }
        Expr::CallDataLoad(inner) | Expr::MLoad(inner) | Expr::Unary { arg: inner, .. } => {
            expr_loads(inner, out);
        }
        Expr::Mapping { key, .. } => expr_loads(key, out),
        Expr::Keccak { offset, size } => {
            expr_loads(offset, out);
            expr_loads(size, out);
        }
        Expr::Bin { lhs, rhs, .. } => {
            expr_loads(lhs, out);
            expr_loads(rhs, out);
        }
        Expr::Const(_)
        | Expr::CallDataSize
        | Expr::Caller
        | Expr::CallValue
        | Expr::Origin
        | Expr::Address
        | Expr::StackInput(_)
        | Expr::Unknown(_) => {}
    }
}

fn flatten_add(expr: &Expr) -> (Option<u64>, bool) {
    fn walk(expr: &Expr, sum: &mut Option<u64>, dynamic: &mut bool) {
        match expr {
            Expr::Const(word) => {
                if let Some(value) = word_as_u64(word) {
                    *sum = Some(sum.unwrap_or(0).wrapping_add(value));
                } else {
                    *dynamic = true;
                }
            }
            Expr::Bin {
                op: "ADD",
                lhs,
                rhs,
            } => {
                walk(lhs, sum, dynamic);
                walk(rhs, sum, dynamic);
            }
            Expr::Bin {
                op: "SUB",
                lhs,
                rhs,
            } => {
                walk(lhs, sum, dynamic);
                if let Expr::Const(word) = rhs.as_ref()
                    && let Some(value) = word_as_u64(word)
                {
                    *sum = Some(sum.unwrap_or(0).wrapping_sub(value));
                } else {
                    *dynamic = true;
                }
            }
            _ => *dynamic = true,
        }
    }
    let mut sum = None;
    let mut dynamic = false;
    walk(expr, &mut sum, &mut dynamic);
    (sum, dynamic)
}

// ---------------------------------------------------------------------------
// Vyper fingerprint & post-CBOR immutables
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum VyperEra {
    Vyper02,
    Vyper03,
    Vyper04Cancun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct VyperFingerprint {
    era: VyperEra,
    compiler_version: Option<String>,
    evidence: Vec<String>,
}

fn has_const_true_jump(insns: &[Instruction]) -> bool {
    for window in insns.windows(4) {
        if window[0].opcode.is_push()
            && window[0].imm_as_u64() == Some(0)
            && window[1].opcode.byte == 0x15
            && window[2].opcode.is_push()
            && window[3].opcode.byte == 0x57
        {
            return true;
        }
    }
    false
}

fn sha3_256_selector_scratch_mload(insns: &[Instruction]) -> bool {
    // Vyper stores the extracted selector in scratch memory 0x00 and reloads it with MLOAD.
    for window in insns.windows(3) {
        if window[0].opcode.is_push()
            && window[0].imm_as_u64() == Some(0)
            && window[1].opcode.byte == 0x51
            && window[2].opcode.byte == 0x14
        {
            return true;
        }
    }
    false
}

fn fingerprint_from_parts(
    insns: &[Instruction],
    meta: Option<&ContractMetadata>,
) -> Option<VyperFingerprint> {
    let mut evidence = BTreeSet::new();
    let has_tstore = insns.iter().any(|i| matches!(i.opcode.byte, 0x5c | 0x5d));
    let has_mcopy = insns.iter().any(|i| i.opcode.byte == 0x5e);
    let has_push0 = insns.iter().any(|i| i.opcode.byte == 0x5f);
    let const_true_jump = has_const_true_jump(insns);
    let scratch_selector = sha3_256_selector_scratch_mload(insns);

    if has_tstore {
        evidence.insert("tload_tstore".to_string());
    }
    if has_mcopy {
        evidence.insert("mcopy".to_string());
    }
    if has_push0 {
        evidence.insert("push0".to_string());
    }
    if const_true_jump {
        evidence.insert("const_true_jump".to_string());
    }
    if scratch_selector {
        evidence.insert("selector_scratch_mload".to_string());
    }

    let meta_is_vyper = meta.and_then(|m| m.compiler.as_deref()) == Some("vyper");
    if meta_is_vyper {
        evidence.insert("vyper_metadata".to_string());
    }
    let compiler_version = meta.and_then(|m| m.compiler_version.clone());
    if let Some(version) = &compiler_version {
        evidence.insert(format!("compiler_version:{version}"));
    }

    let opcode_vyper_marker = const_true_jump || scratch_selector;
    if !meta_is_vyper && !opcode_vyper_marker && !has_tstore && !has_mcopy {
        return None;
    }

    let era = if let Some(version) = &compiler_version {
        let mut parts = version.split('.');
        let major = parts.next().and_then(|p| p.parse::<u32>().ok());
        let minor = parts.next().and_then(|p| p.parse::<u32>().ok());
        match (major, minor) {
            (Some(0), Some(2)) => VyperEra::Vyper02,
            (Some(0), Some(3)) => VyperEra::Vyper03,
            (Some(0), Some(m)) if m >= 4 => VyperEra::Vyper04Cancun,
            _ => default_era(&has_tstore, &has_mcopy, &const_true_jump),
        }
    } else {
        default_era(&has_tstore, &has_mcopy, &const_true_jump)
    };

    Some(VyperFingerprint {
        era,
        compiler_version,
        evidence: evidence.into_iter().collect(),
    })
}

fn default_era(has_tstore: &bool, has_mcopy: &bool, const_true_jump: &bool) -> VyperEra {
    if *has_tstore || *has_mcopy {
        VyperEra::Vyper04Cancun
    } else if *const_true_jump {
        VyperEra::Vyper02
    } else {
        VyperEra::Vyper03
    }
}

fn analyze_vyper_fingerprint(raw: &[u8]) -> Option<VyperFingerprint> {
    let (exec, meta) = strip_metadata(raw);
    let insns = disassemble(exec);
    fingerprint_from_parts(&insns, meta.as_ref())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ImmutableCodeCopy {
    pc: usize,
    dest: Option<u64>,
    code_offset: u64,
    size: u64,
    immutable_index: Option<usize>,
    value_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ImmutableExtraction {
    exec_len: usize,
    immutable_start: usize,
    immutable_len: usize,
    immutable_words: Vec<String>,
    codecopy_slices: Vec<ImmutableCodeCopy>,
}

fn locate_cbor_end(raw: &[u8], meta: &ContractMetadata) -> Option<usize> {
    // metadata::parse_metadata supports post-CBOR immutables in 32-byte steps; recover the
    // exact end-of-CBOR offset from the stored metadata offset.
    let max_back = raw.len().saturating_sub(meta.offset + 4);
    let mut back = 0usize;
    while back <= max_back {
        let end = raw.len() - back;
        if end >= 4 {
            let cbor_len = u16::from_be_bytes([raw[end - 2], raw[end - 1]]) as usize;
            if (4..=1024).contains(&cbor_len)
                && end >= cbor_len + 2
                && end - 2 - cbor_len == meta.offset
            {
                return Some(end);
            }
        }
        back += 32;
    }
    None
}

fn extract_post_cbor_immutables(raw: &[u8]) -> Option<ImmutableExtraction> {
    let meta = parse_metadata(raw)?;
    if meta.compiler.as_deref() != Some("vyper") {
        return None;
    }
    let cbor_end = locate_cbor_end(raw, &meta)?;
    let immutable_len = raw.len().checked_sub(cbor_end)?;
    if immutable_len % 32 != 0 {
        return None;
    }
    let immutable_start = cbor_end;
    let immutable_words = raw[immutable_start..]
        .chunks_exact(32)
        .map(|chunk| format!("0x{}", hex::encode(chunk)))
        .collect();
    let exec = &raw[..meta.offset];
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let effects = collect_effects(&insns, &cfg);
    let mut codecopy_slices = Vec::new();
    for block in effects {
        for site in block.codecopies {
            let (Some(offset), Some(size)) = (site.code_offset, site.size) else {
                continue;
            };
            let end = offset.checked_add(size)?;
            if offset >= immutable_start as u64 && end <= raw.len() as u64 && size > 0 {
                let index = if (offset - immutable_start as u64).is_multiple_of(32) {
                    Some(((offset - immutable_start as u64) / 32) as usize)
                } else {
                    None
                };
                let value_bytes = &raw[offset as usize..end as usize];
                codecopy_slices.push(ImmutableCodeCopy {
                    pc: site.pc,
                    dest: site.dest,
                    code_offset: offset,
                    size,
                    immutable_index: index,
                    value_hex: format!("0x{}", hex::encode(value_bytes)),
                });
            }
        }
    }
    codecopy_slices.sort_by_key(|s| (s.pc, s.code_offset));
    Some(ImmutableExtraction {
        exec_len: meta.offset,
        immutable_start,
        immutable_len,
        immutable_words,
        codecopy_slices,
    })
}

// ---------------------------------------------------------------------------
// Storage layout: DynArray linear slots + mapping order discriminator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DynArrayInfo {
    length_slot: u64,
    element_base_slot: u64,
    max_len: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct MappingInfo {
    base_slot: u64,
    layout: MappingLayout,
    hash_pcs: Vec<usize>,
    accessed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct StorageLayout {
    static_slots: Vec<u64>,
    dyn_arrays: Vec<DynArrayInfo>,
    mappings: Vec<MappingInfo>,
}

fn expr_mappings(expr: &Expr, out: &mut Vec<(u64, MappingLayout)>) {
    match expr {
        Expr::Mapping {
            base_slot, layout, ..
        } => out.push((*base_slot, *layout)),
        Expr::Bin { lhs, rhs, .. } => {
            expr_mappings(lhs, out);
            expr_mappings(rhs, out);
        }
        Expr::CallDataLoad(inner) | Expr::MLoad(inner) | Expr::Unary { arg: inner, .. } => {
            expr_mappings(inner, out);
        }
        Expr::SLoad(inner) | Expr::TLoad(inner) => expr_mappings(inner, out),
        Expr::Keccak { offset, size } => {
            expr_mappings(offset, out);
            expr_mappings(size, out);
        }
        _ => {}
    }
}

fn analyze_storage_layout(insns: &[Instruction], cfg: &ControlFlowGraph) -> StorageLayout {
    let effects = collect_effects(insns, cfg);
    let mut static_slots = BTreeSet::new();
    let mut dynamic_linear_slots = BTreeSet::new();
    let mut mappings: BTreeMap<(u64, MappingLayout), (BTreeSet<usize>, bool)> = BTreeMap::new();

    for block in &effects {
        for keccak in &block.keccaks {
            if let Some((slot, layout, _)) = &keccak.mapping {
                mappings
                    .entry((*slot, *layout))
                    .or_default()
                    .0
                    .insert(keccak.pc);
            }
        }
        let slot_exprs = block
            .sloads
            .iter()
            .map(|site| &site.slot)
            .chain(block.sstores.iter().map(|site| &site.slot));
        for slot_expr in slot_exprs {
            if let Some(slot) = slot_expr.as_u64() {
                static_slots.insert(slot);
            } else {
                let (sum, dynamic) = flatten_add(slot_expr);
                if dynamic && let Some(const_sum) = sum {
                    dynamic_linear_slots.insert(const_sum);
                }
            }
            let mut found = Vec::new();
            expr_mappings(slot_expr, &mut found);
            for key in found {
                mappings.entry(key).or_default().1 = true;
            }
        }
    }

    let mut dyn_arrays = Vec::new();
    for element_base_slot in dynamic_linear_slots {
        if element_base_slot == 0 {
            continue;
        }
        let length_slot = element_base_slot - 1;
        if static_slots.contains(&length_slot) {
            dyn_arrays.push(DynArrayInfo {
                length_slot,
                element_base_slot,
                max_len: None,
            });
        }
    }
    dyn_arrays.sort_by_key(|d| (d.length_slot, d.element_base_slot));

    let mut layout = StorageLayout {
        static_slots: static_slots.into_iter().collect(),
        dyn_arrays,
        mappings: mappings
            .into_iter()
            .map(|((base_slot, layout), (pcs, accessed))| MappingInfo {
                base_slot,
                layout,
                hash_pcs: pcs.into_iter().collect(),
                accessed,
            })
            .collect(),
    };

    let bounds = detect_bounds_checks(insns, cfg, &layout);
    for array in &mut layout.dyn_arrays {
        array.max_len = bounds.iter().find_map(|check| match &check.kind {
            BoundsKind::DynArrayMaxLength { max_len, base_slot }
                if *base_slot == Some(array.length_slot) =>
            {
                Some(*max_len)
            }
            _ => None,
        });
    }
    layout
}

// ---------------------------------------------------------------------------
// Bounds / clamp guard recognizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum BoundsKind {
    Address160Clamp,
    UintClamp {
        bits: u16,
    },
    DynArrayMaxLength {
        max_len: u64,
        base_slot: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BoundsCheck {
    pc: usize,
    kind: BoundsKind,
}

fn loads_in_expr(expr: &Expr) -> Vec<(LockMechanism, u64)> {
    let mut out = Vec::new();
    expr_loads(expr, &mut out);
    out
}

fn classify_guard_condition(
    cond: &Expr,
    dyn_slots: &BTreeSet<u64>,
    out: &mut BTreeSet<BoundsKind>,
) {
    match cond {
        Expr::Const(_)
        | Expr::CallDataLoad(_)
        | Expr::CallDataSize
        | Expr::Caller
        | Expr::CallValue
        | Expr::Origin
        | Expr::Address
        | Expr::SLoad(_)
        | Expr::TLoad(_)
        | Expr::MLoad(_)
        | Expr::Mapping { .. }
        | Expr::Keccak { .. }
        | Expr::StackInput(_)
        | Expr::Unknown(_) => {}
        Expr::Unary { arg, .. } => classify_guard_condition(arg, dyn_slots, out),
        Expr::Bin { op, lhs, rhs } => {
            if *op == "SHR"
                && let Expr::Const(shift_word) = lhs.as_ref()
                && let Some(shift) = word_as_u64(shift_word)
            {
                if shift == 160 {
                    out.insert(BoundsKind::Address160Clamp);
                } else if (8..256).contains(&shift) && shift.is_multiple_of(8) {
                    out.insert(BoundsKind::UintClamp { bits: shift as u16 });
                }
            }
            if matches!(*op, "GT" | "LT" | "EQ" | "SGT" | "SLT") {
                classify_comparison(op, lhs, rhs, dyn_slots, out);
            }
            classify_guard_condition(lhs, dyn_slots, out);
            classify_guard_condition(rhs, dyn_slots, out);
        }
    }
}

fn classify_comparison(
    op: &'static str,
    lhs: &Expr,
    rhs: &Expr,
    dyn_slots: &BTreeSet<u64>,
    out: &mut BTreeSet<BoundsKind>,
) {
    let relational = matches!(op, "GT" | "LT" | "SGT" | "SLT");
    let pairs = [(lhs, rhs), (rhs, lhs)];
    for (maybe_load_side, maybe_const_side) in pairs {
        let Expr::Const(const_word) = maybe_const_side else {
            continue;
        };
        let loads = loads_in_expr(maybe_load_side);
        let storage_load_slot = loads.iter().find_map(|(mechanism, slot)| {
            if *mechanism == LockMechanism::Storage {
                Some(*slot)
            } else {
                None
            }
        });
        let known_dyn_slot = storage_load_slot.filter(|slot| dyn_slots.contains(slot));
        if let Some(small) = word_as_u64(const_word) {
            if let Some(slot) = known_dyn_slot {
                out.insert(BoundsKind::DynArrayMaxLength {
                    max_len: small,
                    base_slot: Some(slot),
                });
                continue;
            }
            if relational
                && let Some(slot) = storage_load_slot
                && all_ones_mask_bits(const_word).is_none()
            {
                out.insert(BoundsKind::DynArrayMaxLength {
                    max_len: small,
                    base_slot: Some(slot),
                });
                continue;
            }
        }
        if let Some(bits) = all_ones_mask_bits(const_word) {
            if bits == 160 {
                out.insert(BoundsKind::Address160Clamp);
            } else if (8..=128).contains(&bits) || bits < 256 {
                out.insert(BoundsKind::UintClamp { bits });
            }
        }
    }
}

fn detect_bounds_checks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    layout: &StorageLayout,
) -> Vec<BoundsCheck> {
    let dyn_slots: BTreeSet<u64> = layout
        .dyn_arrays
        .iter()
        .map(|array| array.length_slot)
        .collect();
    let effects = collect_effects(insns, cfg);
    let mut seen = BTreeSet::new();
    let mut checks = Vec::new();
    for block in effects {
        for guard in block.guards {
            if !guard.has_revert_branch {
                continue;
            }
            let mut kinds = BTreeSet::new();
            classify_guard_condition(&guard.cond, &dyn_slots, &mut kinds);
            for kind in kinds {
                if seen.insert((guard.pc, kind.clone())) {
                    checks.push(BoundsCheck { pc: guard.pc, kind });
                }
            }
        }
    }
    checks.sort_by(|a, b| (a.pc, &a.kind).cmp(&(b.pc, &b.kind)));
    checks
}

// ---------------------------------------------------------------------------
// Reentrancy-lock recognizer (legacy storage + Cancun transient)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum LockMechanism {
    Storage,
    Transient,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LockFinding {
    slot: u64,
    mechanism: LockMechanism,
    protected_selectors: Vec<String>,
    unlock_balanced: bool,
    guard_pcs: Vec<usize>,
    acquire_pcs: Vec<usize>,
    unlock_pcs: Vec<usize>,
}

fn reachable_blocks(cfg: &ControlFlowGraph, entry_pc: usize) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cfg.blocks.contains_key(&entry_pc) {
        visited.insert(entry_pc);
        queue.push_back(entry_pc);
    }
    while let Some(pc) = queue.pop_front() {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    visited
}

fn is_lock_unlocked_value(value: u64) -> bool {
    value == 0 || value == 2
}

fn is_lock_locked_value(value: u64) -> bool {
    value == 1 || value == 3
}

fn detect_locks_raw(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<LockFinding> {
    let effects = collect_effects(insns, cfg);
    let mut guard_candidates: Vec<(u64, LockMechanism, usize, usize)> = Vec::new();
    let mut acquire_sites: Vec<(u64, LockMechanism, usize, u64)> = Vec::new();
    let mut unlock_sites: Vec<(u64, LockMechanism, usize, u64)> = Vec::new();

    for block in &effects {
        for guard in &block.guards {
            if !guard.has_revert_branch {
                continue;
            }
            let mut loads = Vec::new();
            expr_loads(&guard.cond, &mut loads);
            for (mechanism, slot) in loads {
                guard_candidates.push((slot, mechanism, guard.pc, block.block_pc));
            }
        }
        for store in &block.sstores {
            let Some(slot) = store.slot.as_u64() else {
                continue;
            };
            let Some(value) = store.value.as_u64() else {
                continue;
            };
            if is_lock_locked_value(value) {
                acquire_sites.push((slot, LockMechanism::Storage, store.pc, value));
            } else if is_lock_unlocked_value(value) {
                unlock_sites.push((slot, LockMechanism::Storage, store.pc, value));
            }
        }
        for store in &block.tstores {
            let Some(slot) = store.slot.as_u64() else {
                continue;
            };
            let Some(value) = store.value.as_u64() else {
                continue;
            };
            if value != 0 {
                acquire_sites.push((slot, LockMechanism::Transient, store.pc, value));
            } else {
                unlock_sites.push((slot, LockMechanism::Transient, store.pc, value));
            }
        }
    }

    let mut keys: BTreeSet<(u64, LockMechanism)> = BTreeSet::new();
    for (slot, mechanism, _, _) in &guard_candidates {
        keys.insert((*slot, *mechanism));
    }

    let dispatch = analyze_dispatch_and_events(insns, cfg);
    let mut findings = Vec::new();

    for (slot, mechanism) in keys {
        let acquires: Vec<usize> = acquire_sites
            .iter()
            .filter(|(s, m, _, _)| *s == slot && *m == mechanism)
            .map(|(_, _, pc, _)| *pc)
            .collect();
        let unlocks: Vec<usize> = unlock_sites
            .iter()
            .filter(|(s, m, _, _)| *s == slot && *m == mechanism)
            .map(|(_, _, pc, _)| *pc)
            .collect();
        if acquires.is_empty() {
            continue;
        }
        let mut matched_guards = Vec::new();
        let mut matched_acquires = Vec::new();
        for (g_slot, g_mech, g_pc, _) in &guard_candidates {
            if *g_slot == slot && *g_mech == mechanism {
                // Pair this guard with the first acquisition store after it.
                if let Some(acq_pc) = acquires.iter().copied().find(|pc| *pc > *g_pc) {
                    matched_guards.push(*g_pc);
                    matched_acquires.push(acq_pc);
                }
            }
        }
        if matched_guards.is_empty() {
            continue;
        }
        matched_guards.sort_unstable();
        matched_guards.dedup();
        matched_acquires.sort_unstable();
        matched_acquires.dedup();

        // Every acquisition must be followed by a distinct unlock epilogue store.
        let mut used_unlocks = BTreeSet::new();
        let mut balanced = true;
        for acq_pc in &matched_acquires {
            if let Some(unlock_pc) = unlocks
                .iter()
                .copied()
                .find(|pc| *pc > *acq_pc && !used_unlocks.contains(pc))
            {
                used_unlocks.insert(unlock_pc);
            } else {
                balanced = false;
            }
        }

        let mut protected = BTreeSet::new();
        let guard_block_pcs: BTreeSet<usize> = effects
            .iter()
            .filter(|block| block.guards.iter().any(|g| matched_guards.contains(&g.pc)))
            .map(|block| block.block_pc)
            .collect();
        for function in &dispatch.functions {
            let reachable = reachable_blocks(cfg, function.entry_pc);
            if guard_block_pcs.iter().any(|pc| reachable.contains(pc)) {
                protected.insert(function.selector.clone());
            }
        }

        findings.push(LockFinding {
            slot,
            mechanism,
            protected_selectors: protected.into_iter().collect(),
            unlock_balanced: balanced,
            guard_pcs: matched_guards,
            acquire_pcs: matched_acquires,
            unlock_pcs: unlocks,
        });
    }

    findings.sort_by_key(|f| (f.mechanism, f.slot));
    findings
}

fn analyze_vyper_locks(raw: &[u8]) -> Vec<LockFinding> {
    let (exec, meta) = strip_metadata(raw);
    let insns = disassemble(exec);
    if fingerprint_from_parts(&insns, meta.as_ref()).is_none() {
        return Vec::new();
    }
    let cfg = ControlFlowGraph::build(&insns);
    detect_locks_raw(&insns, &cfg)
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

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.code.push(0x60);
            self.code.push(0x00);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let significant = &bytes[first..];
        self.code.push(0x5f + significant.len() as u8);
        self.code.extend_from_slice(significant);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let trimmed_start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        if trimmed_start == bytes.len() {
            self.push_u64(0);
            return;
        }
        let significant = &bytes[trimmed_start..];
        self.code.push(0x5f + significant.len() as u8);
        self.code.extend_from_slice(significant);
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&selector);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn patch_push2(&mut self, pos: usize, value: u16) {
        self.code[pos..pos + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups.clone() {
            if let Some(&target) = self.labels.get(&label) {
                assert!(
                    target <= u16::MAX as usize,
                    "label target out of PUSH2 range"
                );
                self.patch_push2(pos, target as u16);
            }
        }
        self.code
    }
}

fn cbor_uint(value: u32) -> Vec<u8> {
    if value <= 23 {
        vec![value as u8]
    } else if value <= 0xff {
        vec![0x18, value as u8]
    } else {
        vec![0x19, (value >> 8) as u8, (value & 0xff) as u8]
    }
}

fn vyper_metadata_map(version: (u32, u32, u32)) -> Vec<u8> {
    let mut cbor = vec![0xa1, 0x65];
    cbor.extend_from_slice(b"vyper");
    cbor.push(0x83);
    cbor.extend_from_slice(&cbor_uint(version.0));
    cbor.extend_from_slice(&cbor_uint(version.1));
    cbor.extend_from_slice(&cbor_uint(version.2));
    cbor
}

fn vyper_metadata_array(version: (u32, u32, u32)) -> Vec<u8> {
    let mut cbor = vec![0x83];
    cbor.extend_from_slice(&cbor_uint(version.0));
    cbor.extend_from_slice(&cbor_uint(version.1));
    cbor.extend_from_slice(&cbor_uint(version.2));
    cbor
}

fn solc_metadata() -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64];
    cbor.extend_from_slice(b"ipfs");
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[0x22; 34]);
    cbor.push(0x64);
    cbor.extend_from_slice(b"solc");
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    cbor
}

fn append_metadata(code: &mut Vec<u8>, cbor: &[u8]) {
    code.extend_from_slice(cbor);
    code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
}

fn append_vyper_metadata(code: &mut Vec<u8>, version: (u32, u32, u32), array_form: bool) {
    let cbor = if array_form {
        vyper_metadata_array(version)
    } else {
        vyper_metadata_map(version)
    };
    append_metadata(code, &cbor);
}

// ---------------------------------------------------------------------------
// Synthetic Vyper / Solidity contract builders
// ---------------------------------------------------------------------------

/// Build a dispatcher with a linear selector table. Each selector maps to its body label.
fn emit_dispatcher(asm: &mut Asm, selectors: &[([u8; 4], &str)], vyper_scratch: bool) {
    asm.op(0x36); // CALLDATASIZE
    asm.push_u64(0x04);
    asm.op(0x10); // LT
    asm.push_label("revert");
    asm.op(0x57); // JUMPI

    if vyper_scratch {
        asm.push_u64(0x00);
        asm.op(0x35); // CALLDATALOAD
        asm.push_u64(0xe0);
        asm.op(0x1c); // SHR
        asm.push_u64(0x00);
        asm.op(0x52); // MSTORE(0, selector)
    } else {
        asm.push0();
        asm.op(0x35); // CALLDATALOAD
        asm.push_u64(0xe0);
        asm.op(0x1c); // SHR
    }

    for (selector, body) in selectors {
        if vyper_scratch {
            asm.push_u64(0x00);
            asm.op(0x51); // MLOAD(0)
        } else {
            asm.op(0x80); // DUP1
        }
        asm.push_selector(*selector);
        asm.op(0x14); // EQ
        asm.push_label(body);
        asm.op(0x57); // JUMPI
        if vyper_scratch {
            asm.push_u64(0x00);
            asm.op(0x51); // MLOAD(0)
        }
    }
    asm.push_label("revert");
    asm.op(0x56); // JUMP
}

fn emit_revert_block(asm: &mut Asm) {
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0x00);
    asm.push_u64(0x00);
    asm.op(0xfd);
}

/// Vyper 0.3.x storage lock contract with two functions; every protected function has a
/// `SLOAD(slot) != 2 -> revert; SSTORE(slot, 3) ... SSTORE(slot, 2)` prologue/epilogue.
fn vyper_storage_lock_contract() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [
        ([0x12, 0x34, 0x56, 0x78], "body1"),
        ([0x87, 0x65, 0x43, 0x21], "body2"),
    ];
    emit_dispatcher(&mut asm, &selectors, true);
    emit_revert_block(&mut asm);

    for body in ["body1", "body2"] {
        asm.label(body);
        asm.op(0x5b);
        // assert sload(slot 0) == 2
        asm.push_u64(0x00);
        asm.op(0x54); // SLOAD
        asm.push_u64(0x02);
        asm.op(0x14); // EQ
        asm.op(0x15); // ISZERO
        asm.push_label("revert");
        asm.op(0x57); // JUMPI
        // lock: sstore(0, 3)
        asm.push_u64(0x03);
        asm.push_u64(0x00);
        asm.op(0x55); // SSTORE
        asm.op(0x5b);
        asm.op(0x00); // STOP (stand-in for body)
        // unlock epilogue: sstore(0, 2)
        asm.push_u64(0x02);
        asm.push_u64(0x00);
        asm.op(0x55); // SSTORE
        asm.op(0x00);
    }
    let mut code = asm.finish();
    append_vyper_metadata(&mut code, (0, 3, 10), false);
    code
}

/// Vyper 0.4.x Cancun transient lock contract using TLOAD/TSTORE.
fn vyper_transient_lock_contract(balanced: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [([0xde, 0xad, 0xbe, 0xef], "body1")];
    emit_dispatcher(&mut asm, &selectors, true);
    emit_revert_block(&mut asm);

    asm.label("body1");
    asm.op(0x5b);
    // assert tload(slot 1) == 0
    asm.push_u64(0x01);
    asm.op(0x5c); // TLOAD
    asm.op(0x15); // ISZERO
    asm.op(0x15); // ISZERO (nonzero -> revert)
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    asm.push_u64(0x01); // value
    asm.push_u64(0x01); // slot
    asm.op(0x5d); // TSTORE(slot 1, 1)
    asm.op(0x5b);
    asm.op(0x00);
    if balanced {
        asm.push_u64(0x00); // value
        asm.push_u64(0x01); // slot
        asm.op(0x5d); // TSTORE(slot 1, 0)
    }
    asm.op(0x00);
    let mut code = asm.finish();
    append_vyper_metadata(&mut code, (0, 4, 0), false);
    code
}

/// Solidity-style contract with a classic storage reentrancy guard and solc metadata.
fn solidity_storage_guard_contract() -> Vec<u8> {
    let mut asm = Asm::new();
    let selectors = [([0x2e, 0x1a, 0x7d, 0x4b], "body1")];
    emit_dispatcher(&mut asm, &selectors, false);
    emit_revert_block(&mut asm);

    asm.label("body1");
    asm.op(0x5b);
    asm.push_u64(0x00);
    asm.op(0x54); // SLOAD(0)
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    asm.push_u64(0x01);
    asm.push_u64(0x00);
    asm.op(0x55); // SSTORE(0, 1)
    asm.op(0x5b);
    asm.op(0x00);
    asm.push_u64(0x00);
    asm.push_u64(0x00);
    asm.op(0x55); // SSTORE(0, 0)
    asm.op(0x00);
    let mut code = asm.finish();
    append_metadata(&mut code, &solc_metadata());
    code
}

fn wrap_body_with_vyper_metadata(mut code: Vec<u8>, version: (u32, u32, u32)) -> Vec<u8> {
    append_vyper_metadata(&mut code, version, false);
    code
}

fn analyze_exec_and_layout(code: &[u8]) -> (ControlFlowGraph, StorageLayout) {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let layout = analyze_storage_layout(&insns, &cfg);
    (cfg, layout)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn vyper_03_storage_lock_is_detected_with_protected_selectors() {
    let code = vyper_storage_lock_contract();
    let locks = analyze_vyper_locks(&code);
    assert_eq!(locks.len(), 1, "expected one storage lock finding");
    let lock = &locks[0];
    assert_eq!(lock.slot, 0);
    assert_eq!(lock.mechanism, LockMechanism::Storage);
    assert!(lock.unlock_balanced);
    assert_eq!(lock.guard_pcs.len(), 2);
    assert_eq!(lock.acquire_pcs.len(), 2);
    assert_eq!(
        lock.protected_selectors,
        vec!["0x12345678".to_string(), "0x87654321".to_string()]
    );
}

#[test]
fn vyper_04_transient_lock_is_detected() {
    let code = vyper_transient_lock_contract(true);
    let locks = analyze_vyper_locks(&code);
    assert_eq!(locks.len(), 1, "expected one transient lock finding");
    let lock = &locks[0];
    assert_eq!(lock.slot, 1);
    assert_eq!(lock.mechanism, LockMechanism::Transient);
    assert!(lock.unlock_balanced);
    assert_eq!(lock.protected_selectors, vec!["0xdeadbeef".to_string()]);
}

#[test]
fn vyper_transient_lock_missing_unlock_is_flagged_unbalanced() {
    let code = vyper_transient_lock_contract(false);
    let locks = analyze_vyper_locks(&code);
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].mechanism, LockMechanism::Transient);
    assert!(
        !locks[0].unlock_balanced,
        "missing TSTORE(slot, 0) epilogue must be flagged"
    );
    assert!(locks[0].unlock_pcs.is_empty());
}

#[test]
fn solidity_reentrancy_guard_is_not_misclassified_as_vyper_lock() {
    let code = solidity_storage_guard_contract();
    let locks = analyze_vyper_locks(&code);
    assert!(
        locks.is_empty(),
        "Solidity reentrancy guard must not be classified as a Vyper lock"
    );
    assert!(
        analyze_vyper_fingerprint(&code).is_none(),
        "Solidity metadata must not produce a Vyper fingerprint"
    );
}

#[test]
fn vyper_dynarray_linear_slot_layout_is_recognized() {
    let mut asm = Asm::new();
    // length check: sload(2) > 10 -> revert
    asm.push_u64(10);
    asm.push_u64(2);
    asm.op(0x54); // SLOAD(2) -> length
    asm.op(0x11); // GT
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    // element access: sload(2 + 1 + i)
    asm.push_u64(0x04);
    asm.op(0x35); // CALLDATALOAD(4) -> index
    asm.push_u64(0x01);
    asm.op(0x01); // ADD
    asm.push_u64(0x02);
    asm.op(0x01); // ADD -> index + 3
    asm.op(0x54); // SLOAD
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
    let code = wrap_body_with_vyper_metadata(asm.finish(), (0, 3, 10));

    let (_, layout) = analyze_exec_and_layout(&code);
    assert!(
        layout.static_slots.contains(&2),
        "length slot must be static"
    );
    let array = layout
        .dyn_arrays
        .iter()
        .find(|a| a.length_slot == 2)
        .expect("DynArray at slot 2 should be recognized");
    assert_eq!(array.length_slot, 2);
    assert_eq!(array.element_base_slot, 3, "elements start at s + 1");
    assert_eq!(
        array.max_len,
        Some(10),
        "max-length guard should bind to slot 2"
    );
}

#[test]
fn solidity_dynamic_array_is_not_misclassified_as_vyper_dynarray() {
    let mut asm = Asm::new();
    // length at slot 2
    asm.push_u64(2);
    asm.op(0x54); // SLOAD(2)
    asm.op(0x50); // POP
    // element at keccak256(slot 2) + index
    asm.push_u64(2);
    asm.push_u64(0);
    asm.op(0x52); // MSTORE(0, 2)
    asm.push_u64(0x20);
    asm.push_u64(0);
    asm.op(0x20); // KECCAK256(0, 0x20)
    asm.push_u64(0x04);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.op(0x01); // ADD
    asm.op(0x54); // SLOAD
    asm.op(0x00);
    let mut code = asm.finish();
    append_metadata(&mut code, &solc_metadata());

    let (_, layout) = analyze_exec_and_layout(&code);
    assert!(layout.static_slots.contains(&2));
    assert!(
        layout.dyn_arrays.is_empty(),
        "Solidity keccak256(slot)+i must not look like a Vyper DynArray"
    );
}

#[test]
fn mapping_layout_discriminator_separates_vyper_and_solidity_word_order() {
    // Vyper: keccak256(abi.encode(slot, key)) -> mem[0]=slot, mem[0x20]=key
    let mut vyper = Asm::new();
    vyper.push_u64(2);
    vyper.push_u64(0);
    vyper.op(0x52); // MSTORE(0, slot)
    vyper.op(0x33); // CALLER (key)
    vyper.push_u64(0x20);
    vyper.op(0x52); // MSTORE(0x20, key)
    vyper.push_u64(0x40);
    vyper.push_u64(0);
    vyper.op(0x20); // KECCAK256(0, 0x40)
    vyper.op(0x54); // SLOAD
    vyper.op(0x00);
    let vyper_code = wrap_body_with_vyper_metadata(vyper.finish(), (0, 3, 10));

    // Solidity: keccak256(abi.encode(key, slot)) -> mem[0]=key, mem[0x20]=slot
    let mut solidity = Asm::new();
    solidity.op(0x33); // CALLER (key)
    solidity.push_u64(0);
    solidity.op(0x52); // MSTORE(0, key)
    solidity.push_u64(2);
    solidity.push_u64(0x20);
    solidity.op(0x52); // MSTORE(0x20, slot)
    solidity.push_u64(0x40);
    solidity.push_u64(0);
    solidity.op(0x20); // KECCAK256(0, 0x40)
    solidity.op(0x54); // SLOAD
    solidity.op(0x00);
    let mut solidity_code = solidity.finish();
    append_metadata(&mut solidity_code, &solc_metadata());

    let (_, vyper_layout) = analyze_exec_and_layout(&vyper_code);
    let vyper_mapping = vyper_layout
        .mappings
        .iter()
        .find(|m| m.base_slot == 2)
        .expect("Vyper mapping at slot 2");
    assert_eq!(vyper_mapping.layout, MappingLayout::VyperSlotKey);
    assert!(vyper_mapping.accessed);

    let (_, solidity_layout) = analyze_exec_and_layout(&solidity_code);
    let solidity_mapping = solidity_layout
        .mappings
        .iter()
        .find(|m| m.base_slot == 2)
        .expect("Solidity mapping at slot 2");
    assert_eq!(solidity_mapping.layout, MappingLayout::SolidityKeySlot);
    assert!(solidity_mapping.accessed);
    assert_ne!(vyper_mapping.layout, solidity_mapping.layout);
}

#[test]
fn bounds_recognizer_detects_address_160_bit_clamp() {
    let mut asm = Asm::new();
    asm.push_u64(0x04);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.push_u64(160);
    asm.op(0x1c); // SHR(160, x) -> nonzero means x >= 2^160
    asm.push_label("revert");
    asm.op(0x57); // JUMPI
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
    let code = wrap_body_with_vyper_metadata(asm.finish(), (0, 3, 10));

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let layout = analyze_storage_layout(&insns, &cfg);
    let checks = detect_bounds_checks(&insns, &cfg, &layout);
    assert!(
        checks.iter().any(|c| c.kind == BoundsKind::Address160Clamp),
        "expected address 160-bit clamp guard, got {checks:?}"
    );
}

#[test]
fn bounds_recognizer_detects_uint128_max_clamp() {
    let max_u128 = max_word_for_bits(128).expect("128-bit max exists");
    let mut asm = Asm::new();
    asm.push_bytes(&max_u128[16..]); // PUSH16 0xffff...
    asm.push_u64(0x04);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.op(0x11); // GT(x, max_u128)
    asm.push_label("revert");
    asm.op(0x57);
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
    let code = wrap_body_with_vyper_metadata(asm.finish(), (0, 3, 10));

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let layout = analyze_storage_layout(&insns, &cfg);
    let checks = detect_bounds_checks(&insns, &cfg, &layout);
    assert!(
        checks
            .iter()
            .any(|c| c.kind == BoundsKind::UintClamp { bits: 128 }),
        "expected uint128 clamp guard, got {checks:?}"
    );
}

#[test]
fn bounds_recognizer_detects_dynarray_max_length_guard() {
    let mut asm = Asm::new();
    asm.push_u64(10);
    asm.push_u64(2);
    asm.op(0x54); // SLOAD(2) -> length
    asm.op(0x11); // GT(length, 10)
    asm.push_label("revert");
    asm.op(0x57);
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
    let code = wrap_body_with_vyper_metadata(asm.finish(), (0, 3, 10));

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let layout = analyze_storage_layout(&insns, &cfg);
    let checks = detect_bounds_checks(&insns, &cfg, &layout);
    assert!(
        checks.iter().any(|c| matches!(
            c.kind,
            BoundsKind::DynArrayMaxLength {
                max_len: 10,
                base_slot: Some(2)
            }
        )),
        "expected DynArray max-length guard, got {checks:?}"
    );
}

#[test]
fn bounds_recognizer_ignores_business_logic_assert() {
    let mut asm = Asm::new();
    // assert sload(0x03) == 1 (business-logic guard, no clamp shape)
    asm.push_u64(0x03);
    asm.op(0x54);
    asm.push_u64(1);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57);
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xfd);
    let code = wrap_body_with_vyper_metadata(asm.finish(), (0, 3, 10));

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let layout = analyze_storage_layout(&insns, &cfg);
    let checks = detect_bounds_checks(&insns, &cfg, &layout);
    assert!(
        checks.is_empty(),
        "business-logic assert must not be classified as bounds check: {checks:?}"
    );
}

#[test]
fn post_cbor_immutable_codecopy_offsets_are_extracted() {
    let mut asm = Asm::new();
    asm.push_u64(0x20); // size
    asm.code.push(0x61); // PUSH2 immutable code offset placeholder
    let offset_pos = asm.code.len();
    asm.code.extend_from_slice(&[0, 0]);
    asm.push_u64(0x00); // dest
    asm.op(0x39); // CODECOPY
    asm.push_u64(0x00);
    asm.op(0x51); // MLOAD(0)
    asm.op(0x00); // STOP
    let mut code = asm.finish();

    let metadata = vyper_metadata_map((0, 4, 0));
    let exec_len = code.len();
    let immutable_start = exec_len + metadata.len() + 2;
    let first_value = [0x11u8; 32];
    let second_value = [0x22u8; 32];
    // Reference the second immutable word (index 1).
    let absolute_offset = (immutable_start + 32) as u16;
    code[offset_pos..offset_pos + 2].copy_from_slice(&absolute_offset.to_be_bytes());
    append_metadata(&mut code, &metadata);
    code.extend_from_slice(&first_value);
    code.extend_from_slice(&second_value);

    let extracted = extract_post_cbor_immutables(&code).expect("vyper immutables should extract");
    assert_eq!(extracted.exec_len, exec_len);
    assert_eq!(extracted.immutable_start, immutable_start);
    assert_eq!(extracted.immutable_len, 64);
    assert_eq!(extracted.immutable_words.len(), 2);
    assert_eq!(
        extracted.immutable_words[0],
        format!("0x{}", hex::encode(first_value))
    );
    assert_eq!(extracted.codecopy_slices.len(), 1);
    let slice = &extracted.codecopy_slices[0];
    assert_eq!(slice.code_offset, (immutable_start + 32) as u64);
    assert_eq!(slice.size, 0x20);
    assert_eq!(slice.dest, Some(0));
    assert_eq!(slice.immutable_index, Some(1));
    assert_eq!(slice.value_hex, format!("0x{}", hex::encode(second_value)));
}

#[test]
fn vyper_era_fingerprinter_classifies_metadata_eras() {
    let mut code_02 = vec![0x60, 0x00, 0x15, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x00];
    append_vyper_metadata(&mut code_02, (0, 2, 4), true);
    let fp_02 = analyze_vyper_fingerprint(&code_02).expect("0.2.x fingerprint");
    assert_eq!(fp_02.era, VyperEra::Vyper02);
    assert_eq!(fp_02.compiler_version.as_deref(), Some("0.2.4"));

    let mut code_03 = vec![0x5b, 0x00];
    append_vyper_metadata(&mut code_03, (0, 3, 10), false);
    let fp_03 = analyze_vyper_fingerprint(&code_03).expect("0.3.x fingerprint");
    assert_eq!(fp_03.era, VyperEra::Vyper03);
    assert_eq!(fp_03.compiler_version.as_deref(), Some("0.3.10"));

    let mut code_04 = vec![0x5f, 0x60, 0x01, 0x5c, 0x60, 0x01, 0x5d, 0x00];
    append_vyper_metadata(&mut code_04, (0, 4, 0), false);
    let fp_04 = analyze_vyper_fingerprint(&code_04).expect("0.4.x fingerprint");
    assert_eq!(fp_04.era, VyperEra::Vyper04Cancun);
    assert_eq!(fp_04.compiler_version.as_deref(), Some("0.4.0"));
    assert!(fp_04.evidence.iter().any(|e| e == "tload_tstore"));
}

#[test]
fn fingerprinter_supports_opcode_fallback_and_rejects_solidity() {
    // Vyper 0.2-style constant-true skip jump, no metadata.
    let code_02 = [0x60, 0x00, 0x15, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x00];
    let fp = analyze_vyper_fingerprint(&code_02).expect("opcode fingerprint");
    assert_eq!(fp.era, VyperEra::Vyper02);
    assert!(fp.compiler_version.is_none());

    // Cancun transient ops without metadata classify as 0.4.x+Cancun.
    let code_04 = [0x60, 0x01, 0x5c, 0x60, 0x01, 0x5d, 0x00];
    let fp_04 = analyze_vyper_fingerprint(&code_04).expect("transient fingerprint");
    assert_eq!(fp_04.era, VyperEra::Vyper04Cancun);

    // Solidity metadata with no Vyper opcode idiom returns None.
    let mut sol = vec![0x5b, 0x00];
    append_metadata(&mut sol, &solc_metadata());
    assert!(analyze_vyper_fingerprint(&sol).is_none());
}

#[test]
fn empty_and_adversarial_bytecodes_never_panic() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x5b],
        vec![0x7f],                               // truncated PUSH32
        vec![0x60],                               // truncated PUSH1
        vec![0x61, 0xff, 0xff],                   // jumpdest out of range
        vec![0xff; 128],                          // INVALID / selfdestruct bytes
        vec![0x5c, 0x5d, 0x5c, 0x5d],             // transient ops on empty stack
        vec![0xa1, 0x64, 0x54, 0x54, 0xff, 0xff], // bogus CBOR length
        (0..=255u8).collect(),                    // full opcode sweep
    ];
    for raw in &cases {
        let _ = analyze_vyper_locks(raw);
        let _ = analyze_vyper_fingerprint(raw);
        let _ = extract_post_cbor_immutables(raw);
        let (exec, _) = strip_metadata(raw);
        let insns = disassemble(exec);
        let cfg = ControlFlowGraph::build(&insns);
        let layout = analyze_storage_layout(&insns, &cfg);
        let _ = detect_bounds_checks(&insns, &cfg, &layout);
    }
}

#[test]
fn analyses_are_deterministic_across_repeated_runs() {
    let mut raw = vyper_storage_lock_contract();
    // Add a DynArray + mapping + max-length guard before metadata would require rebuilding;
    // instead run each recognizer repeatedly on the full lock fixture and a combined fragment.
    let first_locks = analyze_vyper_locks(&raw);
    let second_locks = analyze_vyper_locks(&raw);
    assert_eq!(first_locks, second_locks);
    let first_json = serde_json::to_string(&first_locks).expect("serialize locks");
    let second_json = serde_json::to_string(&second_locks).expect("serialize locks");
    assert_eq!(first_json, second_json);

    let fp_first = analyze_vyper_fingerprint(&raw);
    let fp_second = analyze_vyper_fingerprint(&raw);
    assert_eq!(fp_first, fp_second);
    assert_eq!(
        serde_json::to_string(&fp_first).expect("serialize fp"),
        serde_json::to_string(&fp_second).expect("serialize fp")
    );

    let (exec, _) = strip_metadata(&raw);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let layout_first = analyze_storage_layout(&insns, &cfg);
    let layout_second = analyze_storage_layout(&insns, &cfg);
    assert_eq!(layout_first, layout_second);
    let bounds_first = detect_bounds_checks(&insns, &cfg, &layout_first);
    let bounds_second = detect_bounds_checks(&insns, &cfg, &layout_second);
    assert_eq!(bounds_first, bounds_second);
    assert_eq!(
        serde_json::to_string(&layout_first).expect("serialize layout"),
        serde_json::to_string(&layout_second).expect("serialize layout")
    );

    // Ensure removing metadata from a valid Vyper buffer does not disturb determinism.
    raw.truncate(exec.len());
    assert_eq!(analyze_vyper_locks(&raw), analyze_vyper_locks(&raw));
}
