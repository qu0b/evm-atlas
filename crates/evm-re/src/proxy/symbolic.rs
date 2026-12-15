//! Lightweight per-block symbolic stack analysis for proxy-specific patterns.
//!
//! This intentionally tracks only the pieces needed for proxy classification:
//! - `DELEGATECALL` target expressions of the form `Mask160(SLOAD(slot))`
//! - selector-extraction (`CALLDATALOAD(0) >> 224`) and selector-table lookups
//!   feeding a `DELEGATECALL` (EIP-2535 diamond fallback)
//! - static slot constants referenced by `PUSH` or `SLOAD`

use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet};

/// Diamond Loupe selectors (`facets()`, `facetAddresses()`, `facetAddress(bytes4)`,
/// `facetFunctionSelectors(address)`).
const DIAMOND_LOUPE_SELECTORS: [[u8; 4]; 4] = [
    [0x7a, 0x0e, 0xd6, 0x27],
    [0x52, 0xef, 0x6b, 0x2c],
    [0xcd, 0xff, 0xac, 0xc6],
    [0xad, 0xfc, 0xa1, 0x5e],
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const([u8; 32]),
    CallDataLoad(Box<Expr>),
    SLoad(Box<Expr>),
    MLoad(Box<Expr>),
    Mask160(Box<Expr>),
    Selector,
    /// `keccak256(offset, size)` plus a snapshot of known memory words in that range.
    Keccak(Box<Expr>, Box<Expr>, Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Unknown,
}

/// Proxy-relevant evidence collected in a single pass over decoded instructions.
#[derive(Debug, Default)]
pub(crate) struct Evidence {
    pub has_delegatecall: bool,
    pub has_forwarding_pattern: bool,
    pub has_diamond_facets_selector: bool,
    pub has_diamond_selector_table: bool,
    /// Lowercase 64-char hex words pushed as constants anywhere in the bytecode.
    pub literal_words: BTreeSet<String>,
    /// Lowercase 64-char hex storage slots loaded by `SLOAD(constant)` (or derived
    /// from a symbolic `Mask160(SLOAD(constant))` delegatecall target).
    pub sload_slots: BTreeSet<String>,
    /// True if any `DELEGATECALL` target is backed by `SLOAD` (optionally masked).
    pub storage_backed_delegatecall: bool,
}

impl Evidence {
    pub(crate) fn has_slot(&self, slot_hex: &str) -> bool {
        self.literal_words.contains(slot_hex) || self.sload_slots.contains(slot_hex)
    }

    pub(crate) fn analyze(insns: &[Instruction]) -> Self {
        let mut ev = Self::default();

        for (idx, insn) in insns.iter().enumerate() {
            let b = insn.opcode.byte;
            if b == 0xf4 {
                ev.has_delegatecall = true;
                // Classic forwarding loop: CALLDATACOPY before DELEGATECALL and
                // RETURNDATACOPY after it.
                let before = &insns[idx.saturating_sub(24)..idx];
                let after = &insns[(idx + 1)..(idx + 24).min(insns.len())];
                if before.iter().any(|i| i.opcode.byte == 0x37)
                    && after.iter().any(|i| i.opcode.byte == 0x3e)
                {
                    ev.has_forwarding_pattern = true;
                }
            }
            if let Some(selector) = insn_selector4(insn)
                && DIAMOND_LOUPE_SELECTORS.contains(&selector)
            {
                ev.has_diamond_facets_selector = true;
            }
            if insn.opcode.is_push()
                && let Some(word) = insn.imm_as_word32()
            {
                ev.literal_words.insert(hex::encode(word));
            }
        }

        let cfg = ControlFlowGraph::build(insns);
        for block in cfg.blocks.values() {
            let block_insns = &insns[block.insn_start..block.insn_end];
            ev.analyze_block(block_insns);
        }

        ev
    }

    fn analyze_block(&mut self, insns: &[Instruction]) {
        let mut stack: Vec<Expr> = Vec::with_capacity(32);
        let mut mem: BTreeMap<u64, Expr> = BTreeMap::new();

        for insn in insns {
            let b = insn.opcode.byte;
            match b {
                // PUSH0..PUSH32
                0x5f => stack.push(Expr::Const([0u8; 32])),
                0x60..=0x7f => {
                    stack.push(Expr::Const(insn.imm_as_word32().unwrap_or([0u8; 32])));
                }
                // DUP1..DUP16
                0x80..=0x8f => {
                    let depth = (b - 0x80) as usize;
                    if stack.len() > depth {
                        let v = stack[stack.len() - 1 - depth].clone();
                        stack.push(v);
                    } else {
                        stack.push(Expr::Unknown);
                    }
                }
                // SWAP1..SWAP16
                0x90..=0x9f => {
                    let depth = (b - 0x90) as usize + 1;
                    let len = stack.len();
                    if len > depth {
                        stack.swap(len - 1, len - 1 - depth);
                    }
                }
                0x50 => {
                    let _ = pop(&mut stack);
                }
                0x35 => {
                    let off = pop(&mut stack);
                    stack.push(Expr::CallDataLoad(Box::new(off)));
                }
                0x51 => {
                    let off = pop(&mut stack);
                    let loaded = const_u64(&off).and_then(|o| mem.get(&o).cloned());
                    stack.push(loaded.unwrap_or_else(|| Expr::MLoad(Box::new(off))));
                }
                0x52 => {
                    let off = pop(&mut stack);
                    let val = pop(&mut stack);
                    if let Some(o) = const_u64(&off) {
                        mem.insert(o, val);
                    }
                }
                0x54 => {
                    let slot = pop(&mut stack);
                    if let Some(word) = const_word(&slot) {
                        self.sload_slots.insert(hex::encode(word));
                    }
                    stack.push(Expr::SLoad(Box::new(slot)));
                }
                0x55 => {
                    let _slot = pop(&mut stack);
                    let _val = pop(&mut stack);
                }
                0x20 => {
                    let off = pop(&mut stack);
                    let size = pop(&mut stack);
                    let data = memory_slice_expr(&mem, &off, &size);
                    stack.push(Expr::Keccak(Box::new(off), Box::new(size), Box::new(data)));
                }
                // AND
                0x16 => {
                    let a = pop(&mut stack);
                    let c = pop(&mut stack);
                    let pushed = match (const_word(&a), const_word(&c)) {
                        (Some(wa), _) if is_mask160(wa) => Expr::Mask160(Box::new(c)),
                        (_, Some(wc)) if is_mask160(wc) => Expr::Mask160(Box::new(a)),
                        (Some(wa), Some(wc)) => Expr::Const(and_words(wa, wc)),
                        _ => Expr::Bin("and", Box::new(a), Box::new(c)),
                    };
                    stack.push(pushed);
                }
                // SHR
                0x1c => {
                    let shift = pop(&mut stack);
                    let value = pop(&mut stack);
                    if const_u64(&shift) == Some(224) && is_selector_source(&value) {
                        stack.push(Expr::Selector);
                    } else {
                        stack.push(Expr::Bin("shr", Box::new(value), Box::new(shift)));
                    }
                }
                // DIV
                0x04 => {
                    let dividend = pop(&mut stack);
                    let divisor = pop(&mut stack);
                    let is_selector = (const_word(&divisor).is_some_and(is_pow2_224)
                        && is_selector_source(&dividend))
                        || (const_word(&dividend).is_some_and(is_pow2_224)
                            && is_selector_source(&divisor));
                    if is_selector {
                        stack.push(Expr::Selector);
                    } else {
                        stack.push(Expr::Bin("div", Box::new(dividend), Box::new(divisor)));
                    }
                }
                // DELEGATECALL
                0xf4 => {
                    if stack.len() >= 2 {
                        let target = stack[stack.len() - 2].clone();
                        self.record_delegatecall_target(&target);
                    }
                    for _ in 0..6 {
                        let _ = pop(&mut stack);
                    }
                    stack.push(Expr::Unknown);
                }
                // Unary ops (ISZERO, NOT)
                0x15 | 0x19 => {
                    let a = pop(&mut stack);
                    stack.push(Expr::Bin(
                        insn.opcode.name,
                        Box::new(a),
                        Box::new(Expr::Unknown),
                    ));
                }
                // Binary ops
                0x01 | 0x02 | 0x03 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0b | 0x10 | 0x11
                | 0x12 | 0x13 | 0x14 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1d | 0x1e => {
                    let a = pop(&mut stack);
                    let c = pop(&mut stack);
                    stack.push(Expr::Bin(insn.opcode.name, Box::new(a), Box::new(c)));
                }
                _ => {
                    let inputs = insn.opcode.inputs as usize;
                    let outputs = insn.opcode.outputs as usize;
                    for _ in 0..inputs {
                        let _ = pop(&mut stack);
                    }
                    for _ in 0..outputs {
                        stack.push(Expr::Unknown);
                    }
                }
            }
        }
    }

    fn record_delegatecall_target(&mut self, target: &Expr) {
        if let Some(slot_expr) = as_storage_load(target) {
            self.storage_backed_delegatecall = true;
            if let Some(word) = const_word(slot_expr) {
                self.sload_slots.insert(hex::encode(word));
            }
            if depends_on_selector(slot_expr) {
                self.has_diamond_selector_table = true;
            }
        }
        if let Some(offset_expr) = as_memory_load(target)
            && depends_on_selector(offset_expr)
        {
            self.has_diamond_selector_table = true;
        }
        if depends_on_selector(target) && (contains_sload(target) || contains_mload(target)) {
            self.has_diamond_selector_table = true;
        }
    }
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn const_word(expr: &Expr) -> Option<&[u8; 32]> {
    match expr {
        Expr::Const(w) => Some(w),
        _ => None,
    }
}

fn const_u64(expr: &Expr) -> Option<u64> {
    let w = const_word(expr)?;
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(buf))
}

fn is_mask160(word: &[u8; 32]) -> bool {
    word[..12].iter().all(|&b| b == 0) && word[12..].iter().all(|&b| b == 0xff)
}

fn is_pow2_224(word: &[u8; 32]) -> bool {
    word[..3].iter().all(|&b| b == 0) && word[3] == 1 && word[4..].iter().all(|&b| b == 0)
}

fn and_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn insn_selector4(insn: &Instruction) -> Option<[u8; 4]> {
    if insn.opcode.byte == 0x63 {
        insn.imm_as_selector4()
    } else {
        None
    }
}

fn is_selector_source(expr: &Expr) -> bool {
    match expr {
        Expr::CallDataLoad(off) => const_u64(off) == Some(0),
        Expr::Selector => true,
        Expr::Mask160(inner) | Expr::SLoad(inner) | Expr::MLoad(inner) => is_selector_source(inner),
        Expr::Keccak(a, b, data) => {
            is_selector_source(a) || is_selector_source(b) || is_selector_source(data)
        }
        Expr::Bin(_, a, b) => is_selector_source(a) || is_selector_source(b),
        Expr::Const(_) | Expr::Unknown => false,
    }
}

fn depends_on_selector(expr: &Expr) -> bool {
    match expr {
        Expr::Selector => true,
        Expr::CallDataLoad(off) => const_u64(off) == Some(0) || depends_on_selector(off),
        Expr::SLoad(inner) | Expr::MLoad(inner) | Expr::Mask160(inner) => {
            depends_on_selector(inner)
        }
        Expr::Keccak(a, b, data) => {
            depends_on_selector(a) || depends_on_selector(b) || depends_on_selector(data)
        }
        Expr::Bin(_, a, b) => depends_on_selector(a) || depends_on_selector(b),
        Expr::Const(_) | Expr::Unknown => false,
    }
}

fn contains_sload(expr: &Expr) -> bool {
    match expr {
        Expr::SLoad(_) => true,
        Expr::MLoad(inner) | Expr::Mask160(inner) | Expr::CallDataLoad(inner) => {
            contains_sload(inner)
        }
        Expr::Keccak(a, b, data) => contains_sload(a) || contains_sload(b) || contains_sload(data),
        Expr::Bin(_, a, b) => contains_sload(a) || contains_sload(b),
        Expr::Const(_) | Expr::Selector | Expr::Unknown => false,
    }
}

fn contains_mload(expr: &Expr) -> bool {
    match expr {
        Expr::MLoad(_) => true,
        Expr::SLoad(inner) | Expr::Mask160(inner) | Expr::CallDataLoad(inner) => {
            contains_mload(inner)
        }
        Expr::Keccak(a, b, data) => contains_mload(a) || contains_mload(b) || contains_mload(data),
        Expr::Bin(_, a, b) => contains_mload(a) || contains_mload(b),
        Expr::Const(_) | Expr::Selector | Expr::Unknown => false,
    }
}

/// Combine known memory words overlapping `[offset, offset + size)` into one expression.
fn memory_slice_expr(mem: &BTreeMap<u64, Expr>, off: &Expr, size: &Expr) -> Expr {
    let (Some(start), Some(len)) = (const_u64(off), const_u64(size)) else {
        return Expr::Unknown;
    };
    if len == 0 || len > 4096 {
        return Expr::Unknown;
    }
    let Some(end) = start.checked_add(len) else {
        return Expr::Unknown;
    };
    let mut out = Expr::Unknown;
    for (_, value) in mem.range(start..end) {
        out = match out {
            Expr::Unknown => value.clone(),
            prev => Expr::Bin("mem", Box::new(prev), Box::new(value.clone())),
        };
    }
    out
}

fn as_storage_load(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::SLoad(slot) => Some(slot),
        Expr::Mask160(inner) => as_storage_load(inner),
        _ => None,
    }
}

fn as_memory_load(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::MLoad(offset) => Some(offset),
        Expr::Mask160(inner) => as_memory_load(inner),
        _ => None,
    }
}
