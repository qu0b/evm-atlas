//! Stage-3 research prototype for modern Solidity/Yul `--via-ir` and Cancun bytecode idioms.
//!
//! Standalone, self-contained test module: it reuses `evm-re`'s public disassembler, CFG,
//! metadata and dispatcher APIs without modifying library source files.

use std::collections::{BTreeMap, BTreeSet};

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;

// ---------------------------------------------------------------------------
// Test assembler with symbolic labels
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Assembler {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    pending: Vec<(usize, String)>,
}

impl Assembler {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    /// Emit an exact-width PUSH for `bytes` (PUSH0 for empty, PUSH1..PUSH32 otherwise).
    fn push_raw(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.op(0x5f);
            return;
        }
        assert!(bytes.len() <= 32, "PUSH width must be <= 32");
        self.op(0x5f + bytes.len() as u8);
        self.raw(bytes);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let be = value.to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_raw(&be[start..]);
    }

    fn push_word32(&mut self, bytes: &[u8; 32]) {
        self.op(0x7f);
        self.raw(bytes);
    }

    fn push_label(&mut self, name: &str) {
        self.op(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.pending.push((pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn jumpdest(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.pending {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("unknown label: {name}"));
            assert!(target <= u16::MAX as usize, "label target exceeds PUSH2");
            self.code[pos..pos + 2].copy_from_slice(&(target as u16).to_be_bytes());
        }
        self.code
    }
}

// ---------------------------------------------------------------------------
// Minimal 256-bit word utilities
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Word([u8; 32]);

impl Word {
    fn zero() -> Self {
        Word([0u8; 32])
    }

    fn from_u64(value: u64) -> Self {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&value.to_be_bytes());
        Word(out)
    }

    fn from_be_padded(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        let take = bytes.len().min(32);
        let src = &bytes[bytes.len() - take..];
        out[32 - take..].copy_from_slice(src);
        Word(out)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.0[24..]);
        Some(u64::from_be_bytes(buf))
    }

    fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    fn top4(&self) -> [u8; 4] {
        [self.0[0], self.0[1], self.0[2], self.0[3]]
    }

    fn low28_zero(&self) -> bool {
        self.0[4..].iter().all(|&b| b == 0)
    }

    fn nonzero_byte_count(&self) -> usize {
        self.0.iter().filter(|&&b| b != 0).count()
    }

    fn to_hex(self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    fn compact_hex(self) -> String {
        let Some(first) = self.0.iter().position(|&b| b != 0) else {
            return "0x0".to_string();
        };
        let encoded = hex::encode(&self.0[first..]);
        format!("0x{}", encoded.trim_start_matches('0'))
    }

    fn shl(&self, bits: usize) -> Self {
        if bits >= 256 {
            return Word::zero();
        }
        let mut out = [0u8; 32];
        let byte_shift = bits / 8;
        let bit_shift = bits % 8;
        for (i, out_byte) in out.iter_mut().enumerate() {
            let j = i + byte_shift;
            if j < 32 {
                let mut v = self.0[j] << bit_shift;
                if bit_shift != 0 && j + 1 < 32 {
                    v |= self.0[j + 1] >> (8 - bit_shift);
                }
                *out_byte = v;
            }
        }
        Word(out)
    }

    fn shr(&self, bits: usize) -> Self {
        if bits >= 256 {
            return Word::zero();
        }
        let mut out = [0u8; 32];
        let byte_shift = bits / 8;
        let bit_shift = bits % 8;
        for (i, out_byte) in out.iter_mut().enumerate() {
            if i >= byte_shift {
                let j = i - byte_shift;
                let mut v = self.0[j] >> bit_shift;
                if bit_shift != 0 && j > 0 {
                    v |= self.0[j - 1] << (8 - bit_shift);
                }
                *out_byte = v;
            }
        }
        Word(out)
    }

    fn and(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a & b;
        }
        Word(out)
    }

    fn or(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a | b;
        }
        Word(out)
    }

    fn xor(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (slot, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = a ^ b;
        }
        Word(out)
    }

    fn add(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for (i, slot) in out.iter_mut().enumerate().rev() {
            let sum = self.0[i] as u16 + other.0[i] as u16 + carry;
            *slot = sum as u8;
            carry = sum >> 8;
        }
        Word(out)
    }

    fn sub(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for (i, slot) in out.iter_mut().enumerate().rev() {
            let mut diff = self.0[i] as i16 - other.0[i] as i16 - borrow;
            if diff < 0 {
                diff += 256;
                borrow = 1;
            } else {
                borrow = 0;
            }
            *slot = diff as u8;
        }
        Word(out)
    }
}

// ---------------------------------------------------------------------------
// Per-block symbolic stack/memory simulator shared by all analyzers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectorEncoding {
    Shl224,
    Push32,
    /// Written as a right-aligned 4-byte selector at `ptr - 28` so it lands at `ptr`.
    Offset28,
    Other,
}

/// Upper bound on rendered symbolic expression length. Prevents exponential string growth
/// from adversarial DUP/arithmetic chains in large contracts.
const MAX_EXPR_LEN: usize = 512;

fn bound_expr_text(mut text: String) -> String {
    if text.len() > MAX_EXPR_LEN {
        let mut end = MAX_EXPR_LEN;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SymVal {
    Const(Word),
    SelectorWord {
        word: Word,
        encoding: SelectorEncoding,
    },
    Expr(String),
}

impl SymVal {
    fn expr(text: impl Into<String>) -> Self {
        SymVal::Expr(bound_expr_text(text.into()))
    }

    fn as_const(&self) -> Option<Word> {
        match self {
            SymVal::Const(w) => Some(*w),
            SymVal::SelectorWord { word, .. } => Some(*word),
            SymVal::Expr(_) => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        self.as_const().and_then(|w| w.to_u64())
    }

    fn render(&self) -> String {
        match self {
            SymVal::Const(w) => w.compact_hex(),
            SymVal::SelectorWord { word, .. } => word.compact_hex(),
            SymVal::Expr(s) => s.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MemSnapshot {
    words: BTreeMap<u64, SymVal>,
    bytes: BTreeMap<u64, SymVal>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimEvent {
    Revert {
        pc: usize,
        offset: SymVal,
        size: SymVal,
        mem: Box<MemSnapshot>,
    },
    Keccak {
        pc: usize,
        offset: SymVal,
        size: SymVal,
        mem: Box<MemSnapshot>,
    },
    TLoad {
        pc: usize,
        slot: SymVal,
    },
    TStore {
        pc: usize,
        slot: SymVal,
        value: SymVal,
    },
    MCopy {
        pc: usize,
        dst: SymVal,
        src: SymVal,
        len: SymVal,
    },
    BlobHash {
        pc: usize,
        index: SymVal,
    },
    BlobBaseFee {
        pc: usize,
    },
    Call {
        pc: usize,
        kind: &'static str,
        args: Vec<SymVal>,
    },
    Jumpi {
        pc: usize,
        condition: SymVal,
        target: SymVal,
    },
}

struct BlockSim {
    stack: Vec<SymVal>,
    mem: MemSnapshot,
    next_input: usize,
    events: Vec<SimEvent>,
}

impl BlockSim {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: MemSnapshot::default(),
            next_input: 0,
            events: Vec::new(),
        }
    }

    fn pop(&mut self) -> SymVal {
        match self.stack.pop() {
            Some(v) => v,
            None => {
                let id = self.next_input;
                self.next_input += 1;
                SymVal::expr(format!("arg{id}"))
            }
        }
    }

    fn push_const_u64(&mut self, value: u64) {
        self.stack.push(SymVal::Const(Word::from_u64(value)));
    }

    fn step(&mut self, insn: &Instruction) {
        let byte = insn.opcode.byte;
        match byte {
            // PUSH0
            0x5f => self.stack.push(SymVal::Const(Word::zero())),
            // PUSH1..PUSH31
            0x60..=0x7e => {
                let word = Word::from_be_padded(&insn.immediate);
                self.stack.push(SymVal::Const(word));
            }
            // PUSH32: retain provenance when it looks like a right-padded selector word.
            0x7f => {
                let word = Word::from_be_padded(&insn.immediate);
                if word.top4() != [0, 0, 0, 0] && word.low28_zero() {
                    self.stack.push(SymVal::SelectorWord {
                        word,
                        encoding: SelectorEncoding::Push32,
                    });
                } else {
                    self.stack.push(SymVal::Const(word));
                }
            }
            // DUP1..DUP16
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if self.stack.len() > depth {
                    let idx = self.stack.len() - 1 - depth;
                    let v = self.stack[idx].clone();
                    self.stack.push(v);
                } else {
                    let id = self.next_input;
                    self.next_input += 1;
                    self.stack.push(SymVal::expr(format!("arg{id}")));
                }
            }
            // SWAP1..SWAP16
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if self.stack.len() > depth {
                    let top = self.stack.len() - 1;
                    self.stack.swap(top, top - depth);
                }
            }
            // POP
            0x50 => {
                let _ = self.pop();
            }
            // Arithmetic and bitwise ops (top-of-stack is the first operand).
            0x01 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(x.add(&y)),
                    _ => SymVal::expr(format!("add({}, {})", a.render(), b.render())),
                });
            }
            0x02 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_u64(), b.as_u64()) {
                    (Some(x), Some(y)) => SymVal::Const(Word::from_u64(x.wrapping_mul(y))),
                    _ => SymVal::expr(format!("mul({}, {})", a.render(), b.render())),
                });
            }
            0x03 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(x.sub(&y)),
                    _ => SymVal::expr(format!("sub({}, {})", a.render(), b.render())),
                });
            }
            0x04 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_u64(), b.as_u64()) {
                    (Some(x), Some(y)) if y != 0 => SymVal::Const(Word::from_u64(x / y)),
                    _ => SymVal::expr(format!("div({}, {})", a.render(), b.render())),
                });
            }
            0x06 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_u64(), b.as_u64()) {
                    (Some(x), Some(y)) if y != 0 => SymVal::Const(Word::from_u64(x % y)),
                    _ => SymVal::expr(format!("mod({}, {})", a.render(), b.render())),
                });
            }
            0x10 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(Word::from_u64(u64::from(x < y))),
                    _ => SymVal::expr(format!("lt({}, {})", a.render(), b.render())),
                });
            }
            0x11 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(Word::from_u64(u64::from(x > y))),
                    _ => SymVal::expr(format!("gt({}, {})", a.render(), b.render())),
                });
            }
            0x14 => {
                let a = self.pop();
                let b = self.pop();
                if a == b {
                    self.push_const_u64(1);
                } else {
                    self.stack.push(match (a.as_const(), b.as_const()) {
                        (Some(x), Some(y)) => SymVal::Const(Word::from_u64(u64::from(x == y))),
                        _ => SymVal::expr(format!("eq({}, {})", a.render(), b.render())),
                    });
                }
            }
            0x15 => {
                let a = self.pop();
                self.stack.push(match a.as_const() {
                    Some(w) => SymVal::Const(Word::from_u64(u64::from(w.is_zero()))),
                    None => SymVal::expr(format!("iszero({})", a.render())),
                });
            }
            0x16 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(x.and(&y)),
                    _ => SymVal::expr(format!("and({}, {})", a.render(), b.render())),
                });
            }
            0x17 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(x.or(&y)),
                    _ => SymVal::expr(format!("or({}, {})", a.render(), b.render())),
                });
            }
            0x18 => {
                let a = self.pop();
                let b = self.pop();
                self.stack.push(match (a.as_const(), b.as_const()) {
                    (Some(x), Some(y)) => SymVal::Const(x.xor(&y)),
                    _ => SymVal::expr(format!("xor({}, {})", a.render(), b.render())),
                });
            }
            0x19 => {
                let a = self.pop();
                let b = a.as_const().map(|w| w.xor(&Word([0xff; 32])));
                self.stack.push(match b {
                    Some(w) => SymVal::Const(w),
                    None => SymVal::expr(format!("not({})", a.render())),
                });
            }
            0x1b => {
                // SHL: top is shift, second is value.
                let shift = self.pop();
                let value = self.pop();
                let result = match (shift.as_u64(), value.as_const()) {
                    (Some(s), Some(v)) => {
                        let bits = usize::try_from(s).unwrap_or(usize::MAX);
                        let shifted = v.shl(bits);
                        if s == 224 && shifted.top4() != [0, 0, 0, 0] {
                            SymVal::SelectorWord {
                                word: shifted,
                                encoding: SelectorEncoding::Shl224,
                            }
                        } else {
                            SymVal::Const(shifted)
                        }
                    }
                    _ => SymVal::expr(format!("shl({}, {})", shift.render(), value.render())),
                };
                self.stack.push(result);
            }
            0x1c => {
                let shift = self.pop();
                let value = self.pop();
                let result = match (shift.as_u64(), value.as_const()) {
                    (Some(s), Some(v)) => {
                        let bits = usize::try_from(s).unwrap_or(usize::MAX);
                        SymVal::Const(v.shr(bits))
                    }
                    _ => SymVal::expr(format!("shr({}, {})", shift.render(), value.render())),
                };
                self.stack.push(result);
            }
            // Environment
            0x30 => self.stack.push(SymVal::expr("address")),
            0x32 => self.stack.push(SymVal::expr("origin")),
            0x33 => self.stack.push(SymVal::expr("caller")),
            0x34 => self.stack.push(SymVal::expr("callvalue")),
            0x35 => {
                let off = self.pop();
                let expr = match off.as_u64() {
                    Some(v) => format!("calldata[{}]", Word::from_u64(v).compact_hex()),
                    None => format!("calldata[{}]", off.render()),
                };
                self.stack.push(SymVal::expr(expr));
            }
            0x36 => self.stack.push(SymVal::expr("calldatasize")),
            0x42 => self.stack.push(SymVal::expr("timestamp")),
            0x43 => self.stack.push(SymVal::expr("blocknumber")),
            0x46 => self.stack.push(SymVal::expr("chainid")),
            // Keccak
            0x20 => {
                let offset = self.pop();
                let size = self.pop();
                let expr = keccak_expr(&offset, &size, &self.mem);
                let mem = Box::new(self.mem.clone());
                self.events.push(SimEvent::Keccak {
                    pc: insn.pc,
                    offset,
                    size,
                    mem,
                });
                self.stack.push(SymVal::expr(expr));
            }
            // Memory
            0x51 => {
                let off = self.pop();
                let value = off
                    .as_u64()
                    .and_then(|o| self.mem.words.get(&o).cloned())
                    .unwrap_or_else(|| SymVal::expr(format!("mload({})", off.render())));
                self.stack.push(value);
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                if let Some(off) = offset.as_u64() {
                    self.mem.words.insert(off, value);
                }
            }
            0x53 => {
                let offset = self.pop();
                let value = self.pop();
                if let Some(off) = offset.as_u64() {
                    self.mem.bytes.insert(off, value);
                }
            }
            // SLOAD/SSTORE (kept symbolic)
            0x54 => {
                let slot = self.pop();
                self.stack
                    .push(SymVal::expr(format!("sload({})", slot.render())));
            }
            0x55 => {
                let _slot = self.pop();
                let _value = self.pop();
            }
            // JUMP/JUMPI
            0x56 => {
                let _dest = self.pop();
            }
            0x57 => {
                let target = self.pop();
                let condition = self.pop();
                self.events.push(SimEvent::Jumpi {
                    pc: insn.pc,
                    condition,
                    target,
                });
            }
            // TLOAD/TSTORE/MCOPY
            0x5c => {
                let slot = self.pop();
                self.events.push(SimEvent::TLoad {
                    pc: insn.pc,
                    slot: slot.clone(),
                });
                self.stack
                    .push(SymVal::expr(format!("tload({})", slot.render())));
            }
            0x5d => {
                let slot = self.pop();
                let value = self.pop();
                self.events.push(SimEvent::TStore {
                    pc: insn.pc,
                    slot,
                    value,
                });
            }
            0x5e => {
                let dst = self.pop();
                let src = self.pop();
                let len = self.pop();
                self.events.push(SimEvent::MCopy {
                    pc: insn.pc,
                    dst,
                    src,
                    len,
                });
            }
            // Cancun blob opcodes
            0x49 => {
                let index = self.pop();
                self.events.push(SimEvent::BlobHash {
                    pc: insn.pc,
                    index: index.clone(),
                });
                self.stack
                    .push(SymVal::expr(format!("blobhash({})", index.render())));
            }
            0x4a => {
                self.events.push(SimEvent::BlobBaseFee { pc: insn.pc });
                self.stack.push(SymVal::expr("blobbasefee"));
            }
            // REVERT: top is offset, second is size.
            0xfd => {
                let offset = self.pop();
                let size = self.pop();
                let mem = Box::new(self.mem.clone());
                self.events.push(SimEvent::Revert {
                    pc: insn.pc,
                    offset,
                    size,
                    mem,
                });
            }
            // External calls: record args (top-first) so transient callback flow is visible.
            0xf1 | 0xf2 => {
                let kind = if byte == 0xf1 { "CALL" } else { "CALLCODE" };
                let args = (0..7).map(|_| self.pop()).collect();
                self.events.push(SimEvent::Call {
                    pc: insn.pc,
                    kind,
                    args,
                });
                self.stack.push(SymVal::expr(format!("result_{kind}")));
            }
            0xf4 | 0xfa => {
                let kind = if byte == 0xf4 {
                    "DELEGATECALL"
                } else {
                    "STATICCALL"
                };
                let args = (0..6).map(|_| self.pop()).collect();
                self.events.push(SimEvent::Call {
                    pc: insn.pc,
                    kind,
                    args,
                });
                self.stack.push(SymVal::expr(format!("result_{kind}")));
            }
            _ => {
                // Generic stack effect driven by the opcode table, never panicking on underflow.
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    let _ = self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.stack.push(SymVal::expr(format!(
                        "{}_{}",
                        insn.opcode.name.to_lowercase(),
                        insn.pc
                    )));
                }
            }
        }
    }
}

/// Render a KECCAK256 expression that includes the hashed scratch-space words, so two
/// dynamic slots hashed at the same offset with different contents stay distinct.
fn keccak_expr(offset: &SymVal, size: &SymVal, mem: &MemSnapshot) -> String {
    let mut out = format!("keccak256({}, {})", offset.render(), size.render());
    if let (Some(off), Some(len)) = (offset.as_u64(), size.as_u64())
        && len > 0
        && let Some(end) = off.checked_add(len)
    {
        let mut shown = 0usize;
        for (&pos, value) in mem.words.range(off..end) {
            if pos.checked_add(32).is_none_or(|word_end| word_end > end) {
                continue;
            }
            if shown >= 4 {
                out.push_str(", ...");
                break;
            }
            out.push_str(if shown == 0 { "[" } else { ", " });
            out.push_str(&format!(
                "{}={}",
                Word::from_u64(pos).compact_hex(),
                value.render()
            ));
            shown += 1;
        }
        if shown > 0 {
            out.push(']');
        }
    }
    out
}

fn simulate_slice(insns: &[Instruction]) -> Vec<SimEvent> {
    let mut sim = BlockSim::new();
    for insn in insns {
        sim.step(insn);
    }
    sim.events
}

// ---------------------------------------------------------------------------
// Executable-code decoding (metadata stripped + CFG reachable only)
// ---------------------------------------------------------------------------

struct ExecutableCode {
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    reachable_blocks: BTreeSet<usize>,
}

fn decode_executable(raw: &[u8]) -> ExecutableCode {
    let (exec, _meta) = strip_metadata(raw);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let mut reachable_blocks = BTreeSet::new();
    if cfg.blocks.contains_key(&0) {
        reachable_blocks = cfg.reachable_from(0, 4096);
    }
    ExecutableCode {
        insns,
        cfg,
        reachable_blocks,
    }
}

// ---------------------------------------------------------------------------
// Area 1: Panic / Error(string) / Yul scratch-space custom-error revert decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum ParameterWord {
    Constant(Word),
    Expression(String),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RevertKind {
    Panic {
        code: u64,
        name: &'static str,
    },
    ErrorString {
        message: Option<String>,
    },
    CustomError {
        selector: [u8; 4],
        selector_encoding: SelectorEncoding,
    },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RevertSite {
    pc: usize,
    block_pc: usize,
    payload_offset: Option<u64>,
    payload_len: Option<u64>,
    selector: Option<[u8; 4]>,
    selector_encoding: SelectorEncoding,
    kind: RevertKind,
    params: Vec<ParameterWord>,
}

fn panic_name(code: u64) -> &'static str {
    match code {
        0x00 => "generic_compiler_panic",
        0x01 => "assert_failed",
        0x11 => "arithmetic_overflow",
        0x12 => "division_by_zero",
        0x21 => "enum_conversion_out_of_range",
        0x22 => "storage_byte_array_encoding",
        0x31 => "pop_empty_array",
        0x32 => "array_index_out_of_bounds",
        0x41 => "memory_allocation_overflow",
        0x51 => "zero_internal_function",
        _ => "unknown_panic_code",
    }
}

fn selector_from_value(value: &SymVal) -> Option<([u8; 4], SelectorEncoding)> {
    match value {
        SymVal::SelectorWord { word, encoding } => {
            let sel = word.top4();
            (sel != [0, 0, 0, 0]).then_some((sel, *encoding))
        }
        SymVal::Const(word) => {
            let sel = word.top4();
            (sel != [0, 0, 0, 0] && word.low28_zero()).then_some((sel, SelectorEncoding::Other))
        }
        SymVal::Expr(_) => None,
    }
}

fn extract_selector(mem: &MemSnapshot, ptr: u64) -> Option<([u8; 4], SelectorEncoding)> {
    if let Some(value) = mem.words.get(&ptr)
        && let Some(found) = selector_from_value(value)
    {
        return Some(found);
    }
    // Yul/`--via-ir` can write a right-aligned selector with `mstore(sub(ptr, 28), sel)`:
    // the selector occupies the low 4 bytes of that word, which land at `[ptr..ptr+4)`.
    let shifted_ptr = ptr.checked_sub(28)?;
    if let Some(SymVal::Const(word)) = mem.words.get(&shifted_ptr)
        && word.0[..28].iter().all(|&b| b == 0)
    {
        let sel = [word.0[28], word.0[29], word.0[30], word.0[31]];
        if sel != [0, 0, 0, 0] {
            return Some((sel, SelectorEncoding::Offset28));
        }
    }
    None
}

fn decode_abi_string(mem: &MemSnapshot, ptr: u64) -> Option<String> {
    let offset = mem
        .words
        .get(&ptr.checked_add(4)?)
        .and_then(SymVal::as_u64)?;
    let len_pos = ptr.checked_add(4)?.checked_add(offset)?;
    let len = mem.words.get(&len_pos).and_then(SymVal::as_u64)?;
    if len > 1024 {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    let data_pos = len_pos.checked_add(32)?;
    let mut bytes = Vec::new();
    let mut pos = data_pos;
    while bytes.len() < len as usize {
        let word = mem.words.get(&pos).and_then(SymVal::as_const)?;
        bytes.extend_from_slice(&word.0);
        pos = pos.checked_add(32)?;
    }
    bytes.truncate(len as usize);
    String::from_utf8(bytes).ok()
}

fn extract_custom_error_params(
    mem: &MemSnapshot,
    ptr: u64,
    payload_len: Option<u64>,
) -> Vec<ParameterWord> {
    let count = match payload_len {
        Some(len) if len >= 4 => ((len - 4) / 32) as usize,
        _ => {
            let mut inferred = 0usize;
            for i in 0..8u64 {
                let Some(off) = ptr.checked_add(4).and_then(|base| base.checked_add(i * 32)) else {
                    break;
                };
                if mem.words.contains_key(&off) {
                    inferred = i as usize + 1;
                } else {
                    break;
                }
            }
            inferred
        }
    };
    let count = count.min(8);
    let mut params = Vec::with_capacity(count);
    for i in 0..count {
        let Some(off) = ptr
            .checked_add(4)
            .and_then(|base| base.checked_add((i as u64) * 32))
        else {
            params.push(ParameterWord::Unknown);
            continue;
        };
        let param = match mem.words.get(&off) {
            Some(SymVal::Const(w)) => ParameterWord::Constant(*w),
            Some(SymVal::SelectorWord { word, .. }) => ParameterWord::Constant(*word),
            Some(SymVal::Expr(s)) => ParameterWord::Expression(s.clone()),
            None => ParameterWord::Unknown,
        };
        params.push(param);
    }
    params
}

fn decode_revert_event(
    pc: usize,
    block_pc: usize,
    offset: &SymVal,
    size: &SymVal,
    mem: &MemSnapshot,
) -> RevertSite {
    let payload_offset = offset.as_u64();
    let payload_len = size.as_u64();
    // A decodable revert payload must carry at least a 4-byte selector. Bare or short
    // reverts (size < 4, including REVERT(0, 0)) are never custom errors even if scratch
    // memory still holds a selector from an earlier MSTORE.
    let (selector_info, ptr) = match (payload_offset, payload_len) {
        (Some(ptr), Some(len)) if len >= 4 => (extract_selector(mem, ptr), ptr),
        (Some(ptr), None) => (extract_selector(mem, ptr), ptr),
        _ => (None, 0),
    };
    let (selector, selector_encoding) = match selector_info {
        Some((sel, enc)) => (Some(sel), enc),
        None => (None, SelectorEncoding::Other),
    };

    let (kind, params) = match selector {
        Some([0x4e, 0x48, 0x7b, 0x71]) => {
            let code_word = ptr
                .checked_add(4)
                .and_then(|p| mem.words.get(&p))
                .and_then(SymVal::as_u64);
            let code = code_word.unwrap_or(0);
            let params = match code_word {
                Some(_) => vec![ParameterWord::Constant(Word::from_u64(code))],
                None => vec![ParameterWord::Unknown],
            };
            (
                RevertKind::Panic {
                    code,
                    name: panic_name(code),
                },
                params,
            )
        }
        Some([0x08, 0xc3, 0x79, 0xa0]) => {
            let message = decode_abi_string(mem, ptr);
            (RevertKind::ErrorString { message }, Vec::new())
        }
        Some(sel) => {
            let params = extract_custom_error_params(mem, ptr, payload_len);
            (
                RevertKind::CustomError {
                    selector: sel,
                    selector_encoding,
                },
                params,
            )
        }
        None => (RevertKind::Unknown, Vec::new()),
    };

    RevertSite {
        pc,
        block_pc,
        payload_offset,
        payload_len,
        selector,
        selector_encoding,
        kind,
        params,
    }
}

fn analyze_reverts_from(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> Vec<RevertSite> {
    let mut sites = Vec::new();
    for &block_pc in reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for event in simulate_slice(&insns[block.insn_start..block.insn_end]) {
            if let SimEvent::Revert {
                pc,
                offset,
                size,
                mem,
            } = event
            {
                sites.push(decode_revert_event(pc, block_pc, &offset, &size, &mem));
            }
        }
    }
    sites.sort_by_key(|s| (s.block_pc, s.pc));
    sites
}

fn analyze_reverts(raw: &[u8]) -> Vec<RevertSite> {
    let code = decode_executable(raw);
    analyze_reverts_from(&code.insns, &code.cfg, &code.reachable_blocks)
}

// ---------------------------------------------------------------------------
// Area 2a: Checked vs unchecked arithmetic detector
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArithmeticMode {
    Checked,
    Unchecked,
    Mixed,
    NoArithmetic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArithmeticSite {
    pc: usize,
    opcode: &'static str,
    guarded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FunctionArithmetic {
    selector: String,
    entry_pc: usize,
    mode: ArithmeticMode,
    sites: Vec<ArithmeticSite>,
    panic_0x11_blocks: Vec<usize>,
    panic_0x12_blocks: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArithmeticReport {
    functions: Vec<FunctionArithmetic>,
}

impl ArithmeticReport {
    fn function(&self, selector: &str) -> Option<&FunctionArithmetic> {
        self.functions.iter().find(|f| f.selector == selector)
    }
}

fn is_core_arithmetic(byte: u8) -> bool {
    matches!(byte, 0x01..=0x07 | 0x0a)
}

fn is_division_arithmetic(byte: u8) -> bool {
    matches!(byte, 0x04..=0x07)
}

fn analyze_arithmetic(raw: &[u8]) -> ArithmeticReport {
    let code = decode_executable(raw);
    let reverts = analyze_reverts_from(&code.insns, &code.cfg, &code.reachable_blocks);
    let panic_0x11_blocks: BTreeSet<usize> = reverts
        .iter()
        .filter_map(|site| match &site.kind {
            RevertKind::Panic { code: 0x11, .. } => Some(site.block_pc),
            _ => None,
        })
        .collect();
    let panic_0x12_blocks: BTreeSet<usize> = reverts
        .iter()
        .filter_map(|site| match &site.kind {
            RevertKind::Panic { code: 0x12, .. } => Some(site.block_pc),
            _ => None,
        })
        .collect();
    let mut panic_blocks = panic_0x11_blocks.clone();
    panic_blocks.extend(panic_0x12_blocks.iter().copied());

    let dispatch = analyze_dispatch_and_events(&code.insns, &code.cfg);
    let mut functions = Vec::with_capacity(dispatch.functions.len());

    for func in &dispatch.functions {
        let entry_pc = func.entry_pc;
        let function_blocks = code.cfg.reachable_from(entry_pc, 4096);
        let mut sites = Vec::new();
        let mut fn_panic_0x11 = BTreeSet::new();
        let mut fn_panic_0x12 = BTreeSet::new();

        for &block_pc in &function_blocks {
            if panic_0x11_blocks.contains(&block_pc) {
                fn_panic_0x11.insert(block_pc);
            }
            if panic_0x12_blocks.contains(&block_pc) {
                fn_panic_0x12.insert(block_pc);
            }
            let Some(block) = code.cfg.blocks.get(&block_pc) else {
                continue;
            };
            let slice = &code.insns[block.insn_start..block.insn_end];
            for (idx, insn) in slice.iter().enumerate() {
                if !is_core_arithmetic(insn.opcode.byte) {
                    continue;
                }
                let relevant_panic = if is_division_arithmetic(insn.opcode.byte) {
                    &panic_0x12_blocks
                } else {
                    &panic_0x11_blocks
                };
                let jumps_to_panic = block.edges.iter().any(|edge| {
                    matches!(
                        edge.kind,
                        EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
                    ) && relevant_panic.contains(&edge.target_pc)
                });
                let guarded = jumps_to_panic
                    && slice
                        .iter()
                        .skip(idx + 1)
                        .take(16)
                        .any(|after| matches!(after.opcode.byte, 0x10..=0x13));
                sites.push(ArithmeticSite {
                    pc: insn.pc,
                    opcode: insn.opcode.name,
                    guarded,
                });
            }
        }

        sites.sort_by_key(|s| s.pc);
        let panic_vec_11: Vec<usize> = fn_panic_0x11.iter().copied().collect();
        let panic_vec_12: Vec<usize> = fn_panic_0x12.iter().copied().collect();
        let guarded_count = sites.iter().filter(|s| s.guarded).count();
        let mode = if sites.is_empty() {
            ArithmeticMode::NoArithmetic
        } else if guarded_count == sites.len() {
            ArithmeticMode::Checked
        } else if guarded_count > 0 {
            ArithmeticMode::Mixed
        } else {
            ArithmeticMode::Unchecked
        };

        functions.push(FunctionArithmetic {
            selector: func.selector.clone(),
            entry_pc,
            mode,
            sites,
            panic_0x11_blocks: panic_vec_11,
            panic_0x12_blocks: panic_vec_12,
        });
    }

    functions.sort_by(|a, b| {
        a.selector
            .cmp(&b.selector)
            .then_with(|| a.entry_pc.cmp(&b.entry_pc))
    });
    ArithmeticReport { functions }
}

// ---------------------------------------------------------------------------
// Area 2b: Scratch-space KECCAK256 mapping / EIP-712 / packed-hash recognizer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum KeccakPattern {
    MappingSlot {
        base_slot: u64,
        key: String,
    },
    Eip712StructHash {
        typehash: Option<String>,
        size: u64,
    },
    PackedHash {
        offset: Option<u64>,
        size: Option<u64>,
        variable_size: bool,
    },
    ScratchWordHash {
        offset: u64,
        size: u64,
    },
    NonScratch {
        offset: String,
        size: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeccakSite {
    pc: usize,
    block_pc: usize,
    pattern: KeccakPattern,
}

fn find_typehash(mem: &MemSnapshot, ptr: u64, len: u64) -> Option<String> {
    let end = ptr.checked_add(len)?;
    for (&off, value) in mem.words.range(ptr..end) {
        if off.checked_add(32)? > end {
            continue;
        }
        if let SymVal::Const(word) = value
            && word.nonzero_byte_count() >= 12
        {
            return Some(word.to_hex());
        }
    }
    None
}

fn classify_keccak(
    pc: usize,
    block_pc: usize,
    offset: &SymVal,
    size: &SymVal,
    mem: &MemSnapshot,
) -> KeccakSite {
    let offset_u64 = offset.as_u64();
    let size_u64 = size.as_u64();
    let pattern = match offset_u64 {
        Some(ptr) if ptr == 0 || ptr == 0x20 => match size_u64 {
            Some(0x40) => {
                let w0 = mem.words.get(&ptr);
                let w1 = mem.words.get(&(ptr + 0x20));
                let second_small_slot = w1.and_then(SymVal::as_u64);
                if let (Some(base_slot), Some(key_word)) = (second_small_slot, w0) {
                    KeccakPattern::MappingSlot {
                        base_slot,
                        key: key_word.render(),
                    }
                } else if let Some(typehash) = find_typehash(mem, ptr, 0x40) {
                    KeccakPattern::Eip712StructHash {
                        typehash: Some(typehash),
                        size: 0x40,
                    }
                } else {
                    KeccakPattern::ScratchWordHash {
                        offset: ptr,
                        size: 0x40,
                    }
                }
            }
            Some(len) => {
                if len >= 0x40
                    && let Some(typehash) = find_typehash(mem, ptr, len)
                {
                    KeccakPattern::Eip712StructHash {
                        typehash: Some(typehash),
                        size: len,
                    }
                } else {
                    KeccakPattern::PackedHash {
                        offset: Some(ptr),
                        size: Some(len),
                        variable_size: false,
                    }
                }
            }
            None => KeccakPattern::PackedHash {
                offset: Some(ptr),
                size: None,
                variable_size: true,
            },
        },
        _ => KeccakPattern::NonScratch {
            offset: offset.render(),
            size: size.render(),
        },
    };
    KeccakSite {
        pc,
        block_pc,
        pattern,
    }
}

fn analyze_keccak_patterns(raw: &[u8]) -> Vec<KeccakSite> {
    let code = decode_executable(raw);
    let mut sites = Vec::new();
    for &block_pc in &code.reachable_blocks {
        let Some(block) = code.cfg.blocks.get(&block_pc) else {
            continue;
        };
        for event in simulate_slice(&code.insns[block.insn_start..block.insn_end]) {
            if let SimEvent::Keccak {
                pc,
                offset,
                size,
                mem,
            } = event
            {
                sites.push(classify_keccak(pc, block_pc, &offset, &size, &mem));
            }
        }
    }
    sites.sort_by_key(|s| (s.block_pc, s.pc));
    sites
}

// ---------------------------------------------------------------------------
// Area 3: Cancun opcode idiom analyzer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct ValueSummary {
    constant: Option<u64>,
    expr: String,
}

impl ValueSummary {
    fn from_sym(value: &SymVal) -> Self {
        Self {
            constant: value.as_u64(),
            expr: value.render(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TransientRole {
    Lock,
    Callback,
    Accounting,
    Generic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TransientSlotKind {
    Constant(Word),
    DynamicKeccak,
    Dynamic,
}

fn classify_transient_slot(slot: &SymVal) -> TransientSlotKind {
    match slot {
        SymVal::Const(word) => TransientSlotKind::Constant(*word),
        SymVal::SelectorWord { word, .. } => TransientSlotKind::Constant(*word),
        SymVal::Expr(text) if text.starts_with("keccak256(") => TransientSlotKind::DynamicKeccak,
        SymVal::Expr(_) => TransientSlotKind::Dynamic,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TransientSlotInfo {
    slot: String,
    kind: TransientSlotKind,
    reads: usize,
    writes: usize,
    read_before_write: bool,
    roles: Vec<TransientRole>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct McopySite {
    pc: usize,
    dst: ValueSummary,
    src: ValueSummary,
    len: ValueSummary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlobHashSite {
    pc: usize,
    index: ValueSummary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CancunFeature {
    TransientStorage,
    Mcopy,
    BlobHash,
    BlobBaseFee,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CancunAnalysis {
    features: Vec<CancunFeature>,
    tload_count: usize,
    tstore_count: usize,
    mcopy_count: usize,
    blobhash_count: usize,
    blobbasefee_count: usize,
    transient_slots: Vec<TransientSlotInfo>,
    mcopy_sites: Vec<McopySite>,
    blob_hash_sites: Vec<BlobHashSite>,
    is_cancun: bool,
    blob_aware: bool,
}

#[derive(Clone, Debug)]
struct SlotAcc {
    kind: TransientSlotKind,
    reads: usize,
    writes: usize,
    read_before_write: bool,
    boolean_store: bool,
    callback_value: bool,
    accounting_value: bool,
}

impl SlotAcc {
    fn new(kind: TransientSlotKind) -> Self {
        Self {
            kind,
            reads: 0,
            writes: 0,
            read_before_write: false,
            boolean_store: false,
            callback_value: false,
            accounting_value: false,
        }
    }
}

fn analyze_cancun(raw: &[u8]) -> CancunAnalysis {
    let code = decode_executable(raw);
    let mut slots: BTreeMap<String, SlotAcc> = BTreeMap::new();
    let mut guard_conditions: Vec<String> = Vec::new();
    let mut call_args: Vec<String> = Vec::new();
    let mut mcopy_sites = Vec::new();
    let mut blob_hash_sites = Vec::new();
    let mut tload_count = 0usize;
    let mut tstore_count = 0usize;
    let mut blobbasefee_count = 0usize;

    for &block_pc in &code.reachable_blocks {
        let Some(block) = code.cfg.blocks.get(&block_pc) else {
            continue;
        };
        for event in simulate_slice(&code.insns[block.insn_start..block.insn_end]) {
            match event {
                SimEvent::TLoad { slot, .. } => {
                    tload_count += 1;
                    let key = slot.render();
                    let kind = classify_transient_slot(&slot);
                    let acc = slots.entry(key).or_insert_with(|| SlotAcc::new(kind));
                    acc.reads += 1;
                    if acc.writes == 0 {
                        acc.read_before_write = true;
                    }
                }
                SimEvent::TStore { slot, value, .. } => {
                    tstore_count += 1;
                    let key = slot.render();
                    let kind = classify_transient_slot(&slot);
                    let acc = slots.entry(key).or_insert_with(|| SlotAcc::new(kind));
                    acc.writes += 1;
                    if value.as_u64().is_some_and(|v| v <= 1) {
                        acc.boolean_store = true;
                    }
                    let rendered = value.render();
                    if rendered.contains("caller") || rendered.contains("address") {
                        acc.callback_value = true;
                    }
                    if rendered.contains("add(")
                        || rendered.contains("sub(")
                        || rendered.contains("sload(")
                        || rendered.contains("callvalue")
                    {
                        acc.accounting_value = true;
                    }
                }
                SimEvent::Jumpi { condition, .. } => {
                    guard_conditions.push(condition.render());
                }
                SimEvent::Call { args, .. } => {
                    call_args.extend(args.iter().map(SymVal::render));
                }
                SimEvent::MCopy { pc, dst, src, len } => {
                    mcopy_sites.push(McopySite {
                        pc,
                        dst: ValueSummary::from_sym(&dst),
                        src: ValueSummary::from_sym(&src),
                        len: ValueSummary::from_sym(&len),
                    });
                }
                SimEvent::BlobHash { pc, index } => {
                    blob_hash_sites.push(BlobHashSite {
                        pc,
                        index: ValueSummary::from_sym(&index),
                    });
                }
                SimEvent::BlobBaseFee { .. } => {
                    blobbasefee_count += 1;
                }
                SimEvent::Revert { .. } | SimEvent::Keccak { .. } => {}
            }
        }
    }

    mcopy_sites.sort_by_key(|s| s.pc);
    blob_hash_sites.sort_by_key(|s| s.pc);

    let mut transient_slots = Vec::new();
    for (slot, acc) in slots {
        let tload_token = format!("tload({slot})");
        let guarded = guard_conditions
            .iter()
            .any(|cond| cond.contains(&tload_token));
        let used_in_call = call_args.iter().any(|arg| arg.contains(&tload_token));
        let is_lock = acc.reads > 0 && acc.writes > 0 && (guarded || acc.boolean_store);
        let is_callback = acc.callback_value || used_in_call;
        let is_accounting =
            acc.accounting_value || (acc.reads > 0 && acc.writes > 0 && !is_lock && !is_callback);

        let mut roles = Vec::new();
        if is_lock {
            roles.push(TransientRole::Lock);
        }
        if is_callback {
            roles.push(TransientRole::Callback);
        }
        if is_accounting {
            roles.push(TransientRole::Accounting);
        }
        if roles.is_empty() {
            roles.push(TransientRole::Generic);
        }
        roles.sort();
        transient_slots.push(TransientSlotInfo {
            slot,
            kind: acc.kind,
            reads: acc.reads,
            writes: acc.writes,
            read_before_write: acc.read_before_write,
            roles,
        });
    }

    let mcopy_count = mcopy_sites.len();
    let blobhash_count = blob_hash_sites.len();
    let mut features = Vec::new();
    if tload_count > 0 || tstore_count > 0 {
        features.push(CancunFeature::TransientStorage);
    }
    if mcopy_count > 0 {
        features.push(CancunFeature::Mcopy);
    }
    if blobhash_count > 0 {
        features.push(CancunFeature::BlobHash);
    }
    if blobbasefee_count > 0 {
        features.push(CancunFeature::BlobBaseFee);
    }
    features.sort();
    let is_cancun = !features.is_empty();
    let blob_aware = blobhash_count > 0 || blobbasefee_count > 0;

    CancunAnalysis {
        features,
        tload_count,
        tstore_count,
        mcopy_count,
        blobhash_count,
        blobbasefee_count,
        transient_slots,
        mcopy_sites,
        blob_hash_sites,
        is_cancun,
        blob_aware,
    }
}

// ---------------------------------------------------------------------------
// Area 4: Solidity --via-ir vs Legacy pipeline classifier
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pipeline {
    ViaIr,
    Legacy,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EvidenceTag {
    BinaryPivotDispatcher,
    SharedCallvalueHelperJump,
    ScratchSpaceRevert,
    McopyUsage,
    Push32ShiftedSelector,
    Shl224Selector,
    LinearEqDispatcher,
    LegacyInlineCallvalueGuards,
    LegacyPush4SelectorEq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PipelineEvidence {
    tag: EvidenceTag,
    pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PipelineClassification {
    pipeline: Pipeline,
    via_ir_score: i32,
    legacy_score: i32,
    evidence: Vec<PipelineEvidence>,
}

impl PipelineClassification {
    fn has_tag(&self, tag: EvidenceTag) -> bool {
        self.evidence.iter().any(|e| e.tag == tag)
    }

    /// Calibrated confidence in the chosen pipeline, bounded to [0.0, 1.0].
    /// Unknown classifications report zero confidence; weak/small evidence is discounted.
    fn confidence(&self) -> f64 {
        if self.pipeline == Pipeline::Unknown {
            return 0.0;
        }
        let via = self.via_ir_score.max(0) as f64;
        let legacy = self.legacy_score.max(0) as f64;
        let total = via + legacy;
        if total <= 0.0 {
            return 0.0;
        }
        let margin = (via - legacy).abs();
        let volume_discount = total / (total + 2.0);
        ((margin / total) * volume_discount).clamp(0.0, 1.0)
    }
}

fn tag_weight(tag: EvidenceTag) -> (i32, i32) {
    match tag {
        EvidenceTag::BinaryPivotDispatcher => (3, 0),
        EvidenceTag::SharedCallvalueHelperJump => (2, 0),
        EvidenceTag::ScratchSpaceRevert => (1, 0),
        EvidenceTag::McopyUsage => (2, 0),
        EvidenceTag::Push32ShiftedSelector => (2, 0),
        EvidenceTag::Shl224Selector => (1, 0),
        EvidenceTag::LinearEqDispatcher => (0, 2),
        EvidenceTag::LegacyInlineCallvalueGuards => (0, 2),
        EvidenceTag::LegacyPush4SelectorEq => (0, 1),
    }
}

fn classify_pipeline(raw: &[u8]) -> PipelineClassification {
    let code = decode_executable(raw);
    let insns = &code.insns;
    let cfg = &code.cfg;
    let reachable = &code.reachable_blocks;
    let mut evidence: BTreeSet<(EvidenceTag, usize)> = BTreeSet::new();

    let mut has_binary_pivot = false;
    let mut eq_pusher_pcs: Vec<usize> = Vec::new();

    for &block_pc in reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let ends_with_jumpi = slice.last().is_some_and(|i| i.opcode.byte == 0x57);
        let has_gt_or_lt = slice.iter().any(|i| matches!(i.opcode.byte, 0x10 | 0x11));
        let has_push4 = slice.iter().any(|i| i.opcode.byte == 0x63);
        let has_eq = slice.iter().any(|i| i.opcode.byte == 0x14);

        if ends_with_jumpi && has_gt_or_lt && has_push4 {
            has_binary_pivot = true;
            evidence.insert((EvidenceTag::BinaryPivotDispatcher, block_pc));
        }
        if ends_with_jumpi && has_eq && has_push4 {
            eq_pusher_pcs.push(block_pc);
        }

        for (idx, insn) in slice.iter().enumerate() {
            if insn.opcode.byte == 0x1b
                && idx > 0
                && slice[idx - 1].opcode.is_push()
                && slice[idx - 1].imm_as_u64() == Some(224)
            {
                evidence.insert((EvidenceTag::Shl224Selector, insn.pc));
            }
            if insn.opcode.byte == 0x7f {
                let word = Word::from_be_padded(&insn.immediate);
                if word.top4() != [0, 0, 0, 0] && word.low28_zero() {
                    evidence.insert((EvidenceTag::Push32ShiftedSelector, insn.pc));
                }
            }
        }
    }

    if !has_binary_pivot {
        for pc in eq_pusher_pcs {
            evidence.insert((EvidenceTag::LinearEqDispatcher, pc));
            evidence.insert((EvidenceTag::LegacyPush4SelectorEq, pc));
        }
    }

    // Incoming CFG edges for shared CALLVALUE helper detection.
    let mut predecessors: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (src_pc, block) in &cfg.blocks {
        if !reachable.contains(src_pc) {
            continue;
        }
        for edge in &block.edges {
            predecessors
                .entry(edge.target_pc)
                .or_default()
                .insert(*src_pc);
        }
    }
    let mut callvalue_blocks = Vec::new();
    let mut shared_callvalue = false;
    for &block_pc in reachable {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        if slice.iter().any(|i| i.opcode.byte == 0x34) {
            callvalue_blocks.push(block_pc);
            let preds = predecessors.get(&block_pc).map_or(0, BTreeSet::len);
            if preds >= 2 {
                shared_callvalue = true;
                evidence.insert((EvidenceTag::SharedCallvalueHelperJump, block_pc));
            }
        }
    }
    if !shared_callvalue && callvalue_blocks.len() >= 2 {
        for pc in callvalue_blocks {
            evidence.insert((EvidenceTag::LegacyInlineCallvalueGuards, pc));
        }
    }

    // Scratch-space reverts from decoded revert sites.
    for site in analyze_reverts_from(insns, cfg, reachable) {
        let has_selector = matches!(
            site.kind,
            RevertKind::Panic { .. }
                | RevertKind::ErrorString { .. }
                | RevertKind::CustomError { .. }
        );
        if has_selector && site.payload_offset == Some(0) {
            evidence.insert((EvidenceTag::ScratchSpaceRevert, site.pc));
        }
    }

    // MCOPY usage from the Cancun analyzer.
    let cancun = analyze_cancun(raw);
    if let Some(first) = cancun.mcopy_sites.first() {
        evidence.insert((EvidenceTag::McopyUsage, first.pc));
    }

    let unique_tags: BTreeSet<EvidenceTag> = evidence.iter().map(|(tag, _)| *tag).collect();
    let mut via_ir_score = 0i32;
    let mut legacy_score = 0i32;
    for tag in &unique_tags {
        let (via, legacy) = tag_weight(*tag);
        via_ir_score += via;
        legacy_score += legacy;
    }

    let has_strong_via = evidence.iter().any(|(tag, _)| {
        matches!(
            tag,
            EvidenceTag::BinaryPivotDispatcher
                | EvidenceTag::SharedCallvalueHelperJump
                | EvidenceTag::McopyUsage
                | EvidenceTag::Push32ShiftedSelector
        )
    });
    let has_strong_legacy = evidence.iter().any(|(tag, _)| {
        matches!(
            tag,
            EvidenceTag::LinearEqDispatcher | EvidenceTag::LegacyInlineCallvalueGuards
        )
    });

    let pipeline = if via_ir_score >= 2 && via_ir_score > legacy_score && has_strong_via {
        Pipeline::ViaIr
    } else if legacy_score >= 2 && legacy_score >= via_ir_score && has_strong_legacy {
        Pipeline::Legacy
    } else {
        Pipeline::Unknown
    };

    PipelineClassification {
        pipeline,
        via_ir_score,
        legacy_score,
        evidence: evidence
            .into_iter()
            .map(|(tag, pc)| PipelineEvidence { tag, pc })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Test bytecode builders
// ---------------------------------------------------------------------------

fn panic_bytecode(code: u64) -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(0x4e487b71);
    a.push_u64(0xe0);
    a.op(0x1b); // SHL(224, 0x4e487b71)
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, selector)
    a.push_u64(code);
    a.push_u64(4);
    a.op(0x52); // MSTORE(4, panic code)
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn custom_error_shl_two_params(selector: u32, p0: u64, p1: u64) -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_raw(&selector.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b); // SHL(224, selector)
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, selector)
    a.push_u64(p0);
    a.push_u64(4);
    a.op(0x52); // MSTORE(4, p0)
    a.push_u64(p1);
    a.push_u64(0x24);
    a.op(0x52); // MSTORE(0x24, p1)
    a.push_u64(0x44);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn custom_error_push32_symbolic_param(selector: u32) -> Vec<u8> {
    let mut a = Assembler::new();
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&selector.to_be_bytes());
    a.push_word32(&word);
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, right-padded selector)
    a.op(0x33); // CALLER
    a.push_u64(4);
    a.op(0x52); // MSTORE(4, caller)
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn error_string_bytecode(message: &str) -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_raw(&0x08c379a0u32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b); // SHL(224, selector)
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, selector)
    a.push_u64(0x20);
    a.push_u64(4);
    a.op(0x52); // MSTORE(4, string offset)
    a.push_u64(message.len() as u64);
    a.push_u64(0x24);
    a.op(0x52); // MSTORE(0x24, length)
    let mut chunk = [0u8; 32];
    let bytes = message.as_bytes();
    chunk[..bytes.len()].copy_from_slice(bytes);
    a.push_word32(&chunk);
    a.push_u64(0x44);
    a.op(0x52); // MSTORE(0x44, message word)
    a.push_u64(0x64);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn arithmetic_dispatch_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // LT -> calldatasize < 4
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35); // CALLDATALOAD
    a.push_u64(0xe0);
    a.op(0x1c); // SHR
    a.op(0x80); // DUP1
    a.push_raw(&0x11111111u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("checked_body");
    a.op(0x80);
    a.push_raw(&0x22222222u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("unchecked_body");
    a.jump("revert_block");

    a.jumpdest("checked_body");
    a.push_u64(5);
    a.push_u64(3);
    a.op(0x01); // ADD
    a.op(0x80); // DUP1
    a.push_u64(7);
    a.op(0x10); // LT overflow guard
    a.jumpi("panic_0x11");
    a.op(0x00); // STOP

    a.jumpdest("unchecked_body");
    a.push_u64(5);
    a.push_u64(3);
    a.op(0x01); // ADD
    a.op(0x50); // POP
    a.op(0x00); // STOP

    a.jumpdest("panic_0x11");
    a.push_raw(&0x4e487b71u32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x11);
    a.push_u64(4);
    a.op(0x52);
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);

    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn cancun_transient_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    // Lock guard: if tload(1) != 0 -> revert.
    a.push_u64(1);
    a.op(0x5c); // TLOAD
    a.op(0x15); // ISZERO
    a.jumpi("unlocked");
    a.jump("revert");
    a.jumpdest("revert");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);

    a.jumpdest("unlocked");
    // Store lock = 1 at slot 1.
    a.push_u64(1);
    a.push_u64(1);
    a.op(0x5d); // TSTORE(1, 1)
    // Callback slot 2 = caller.
    a.op(0x33); // CALLER
    a.push_u64(2);
    a.op(0x5d); // TSTORE(2, caller)
    // Accounting slot 3: tstore(3, tload(3) + 10).
    a.push_u64(3);
    a.op(0x5c); // TLOAD(3)
    a.push_u64(10);
    a.op(0x01); // ADD
    a.push_u64(3);
    a.op(0x5d); // TSTORE(3, delta)
    // Clear lock.
    a.push_u64(0);
    a.push_u64(1);
    a.op(0x5d); // TSTORE(1, 0)
    a.op(0x00);
    a.finish()
}

fn cancun_mcopy_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(0x20);
    a.push_u64(0x00);
    a.push_u64(0x40);
    a.op(0x5e); // MCOPY(0x40, 0x00, 0x20)
    a.op(0x36); // CALLDATASIZE
    a.push_u64(0x00);
    a.push_u64(0x80);
    a.op(0x5e); // MCOPY(0x80, 0x00, calldatasize)
    a.op(0x00);
    a.finish()
}

fn cancun_blob_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(0);
    a.op(0x49); // BLOBHASH(0)
    a.op(0x50); // POP
    a.op(0x4a); // BLOBBASEFEE
    a.op(0x50); // POP
    a.op(0x00);
    a.finish()
}

fn via_ir_pipeline_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c); // selector extraction (SHR)
    a.op(0x80); // DUP1
    a.push_raw(&0x80000000u32.to_be_bytes());
    a.op(0x11); // GT binary pivot
    a.jumpi("hi");
    a.op(0x80);
    a.push_raw(&0x11111111u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("func1");
    a.jump("revert_block");

    a.jumpdest("hi");
    a.op(0x80);
    a.push_raw(&0x99999999u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("func2");
    a.jump("revert_block");

    a.jumpdest("func1");
    a.push_u64(0x20);
    a.push_u64(0x00);
    a.push_u64(0x40);
    a.op(0x5e); // MCOPY
    a.jump("check_value");

    a.jumpdest("func2");
    a.jump("check_value");

    a.jumpdest("check_value");
    a.op(0x34); // CALLVALUE shared helper
    a.op(0x15);
    a.jumpi("ok");
    a.jump("revert_block");

    a.jumpdest("ok");
    a.op(0x00);

    a.jumpdest("revert_block");
    a.push_raw(&0xdeadbeefu32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b); // SHL(224, custom-error selector)
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

fn legacy_pipeline_bytecode() -> Vec<u8> {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_raw(&0x11111111u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("func1");
    a.op(0x80);
    a.push_raw(&0x22222222u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("func2");
    a.jump("revert_block");

    a.jumpdest("func1");
    a.op(0x34); // inline CALLVALUE guard
    a.op(0x15);
    a.jumpi("func1_ok");
    a.jump("revert_block");
    a.jumpdest("func1_ok");
    a.push_u64(5);
    a.push_u64(3);
    a.op(0x01);
    a.op(0x50);
    a.op(0x00);

    a.jumpdest("func2");
    a.op(0x34); // second inline CALLVALUE guard
    a.op(0x15);
    a.jumpi("func2_ok");
    a.jump("revert_block");
    a.jumpdest("func2_ok");
    a.push_u64(6);
    a.push_u64(4);
    a.op(0x01);
    a.op(0x50);
    a.op(0x00);

    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);
    a.finish()
}

// ---------------------------------------------------------------------------
// Tests: Area 1 (revert decoding)
// ---------------------------------------------------------------------------

#[test]
fn panic_codes_decode_overflow_divzero_and_oob() {
    let cases = [
        (0x11u64, "arithmetic_overflow"),
        (0x12u64, "division_by_zero"),
        (0x32u64, "array_index_out_of_bounds"),
    ];
    for (code, expected_name) in cases {
        let sites = analyze_reverts(&panic_bytecode(code));
        assert_eq!(sites.len(), 1);
        let site = &sites[0];
        assert_eq!(site.selector, Some([0x4e, 0x48, 0x7b, 0x71]));
        assert_eq!(site.selector_encoding, SelectorEncoding::Shl224);
        assert_eq!(site.payload_offset, Some(0));
        assert_eq!(site.payload_len, Some(0x24));
        assert_eq!(
            site.kind,
            RevertKind::Panic {
                code,
                name: expected_name,
            }
        );
        assert_eq!(
            site.params,
            vec![ParameterWord::Constant(Word::from_u64(code))]
        );
    }
}

#[test]
fn error_string_decodes_abi_message() {
    let sites = analyze_reverts(&error_string_bytecode("oops"));
    assert_eq!(sites.len(), 1);
    let site = &sites[0];
    assert_eq!(site.selector, Some([0x08, 0xc3, 0x79, 0xa0]));
    assert_eq!(
        site.kind,
        RevertKind::ErrorString {
            message: Some("oops".to_string()),
        }
    );
    assert_eq!(site.payload_len, Some(0x64));
}

#[test]
fn custom_error_shl224_two_params_scratch_memory() {
    let sites = analyze_reverts(&custom_error_shl_two_params(0xdeadbeef, 0x1234, 0xabcd));
    assert_eq!(sites.len(), 1);
    let site = &sites[0];
    assert_eq!(site.selector, Some([0xde, 0xad, 0xbe, 0xef]));
    assert_eq!(site.selector_encoding, SelectorEncoding::Shl224);
    assert_eq!(
        site.kind,
        RevertKind::CustomError {
            selector: [0xde, 0xad, 0xbe, 0xef],
            selector_encoding: SelectorEncoding::Shl224,
        }
    );
    assert_eq!(site.payload_offset, Some(0));
    assert_eq!(site.payload_len, Some(0x44));
    assert_eq!(site.params.len(), 2);
    assert_eq!(
        site.params[0],
        ParameterWord::Constant(Word::from_u64(0x1234))
    );
    assert_eq!(
        site.params[1],
        ParameterWord::Constant(Word::from_u64(0xabcd))
    );
}

#[test]
fn custom_error_push32_selector_and_symbolic_param() {
    let sites = analyze_reverts(&custom_error_push32_symbolic_param(0xcafebabe));
    assert_eq!(sites.len(), 1);
    let site = &sites[0];
    assert_eq!(site.selector, Some([0xca, 0xfe, 0xba, 0xbe]));
    assert_eq!(site.selector_encoding, SelectorEncoding::Push32);
    assert_eq!(
        site.kind,
        RevertKind::CustomError {
            selector: [0xca, 0xfe, 0xba, 0xbe],
            selector_encoding: SelectorEncoding::Push32,
        }
    );
    assert_eq!(site.payload_len, Some(0x24));
    assert_eq!(site.params.len(), 1);
    assert_eq!(
        site.params[0],
        ParameterWord::Expression("caller".to_string())
    );
}

#[test]
fn empty_revert_is_unknown_not_custom_error() {
    let raw = [0x5f, 0x5f, 0xfd];
    let sites = analyze_reverts(&raw);
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].kind, RevertKind::Unknown);
    assert_eq!(sites[0].selector, None);
    assert!(sites[0].params.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: Area 2 (arithmetic + keccak)
// ---------------------------------------------------------------------------

#[test]
fn checked_vs_unchecked_arithmetic_per_selector() {
    let raw = arithmetic_dispatch_bytecode();
    let report = analyze_arithmetic(&raw);
    assert_eq!(report.functions.len(), 2);

    let checked = report.function("0x11111111").expect("checked selector");
    assert_eq!(checked.mode, ArithmeticMode::Checked);
    assert_eq!(checked.sites.len(), 1);
    assert!(checked.sites[0].guarded);
    assert_eq!(checked.sites[0].opcode, "ADD");
    assert!(!checked.panic_0x11_blocks.is_empty());
    assert!(checked.entry_pc > 0);

    let unchecked = report.function("0x22222222").expect("unchecked selector");
    assert_eq!(unchecked.mode, ArithmeticMode::Unchecked);
    assert_eq!(unchecked.sites.len(), 1);
    assert!(!unchecked.sites[0].guarded);
    assert!(unchecked.panic_0x11_blocks.is_empty());
}

#[test]
fn function_without_arithmetic_is_classified_no_arithmetic() {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_raw(&0x33333333u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("body");
    a.jump("revert_block");
    a.jumpdest("body");
    a.push_u64(1);
    a.op(0x50);
    a.op(0x00);
    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);
    let report = analyze_arithmetic(&a.finish());
    let func = report.function("0x33333333").expect("selector");
    assert_eq!(func.mode, ArithmeticMode::NoArithmetic);
    assert!(func.sites.is_empty());
}

#[test]
fn scratch_keccak_mapping_eip712_and_packed_hash_patterns() {
    // Mapping: keccak256(msg.sender || slot 3).
    let mut a = Assembler::new();
    a.op(0x33); // CALLER
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, caller)
    a.push_u64(3);
    a.push_u64(0x20);
    a.op(0x52); // MSTORE(0x20, 3)
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20); // KECCAK256(0, 0x40)
    a.op(0x00);
    let mapping = analyze_keccak_patterns(&a.finish());
    assert_eq!(mapping.len(), 1);
    assert_eq!(
        mapping[0].pattern,
        KeccakPattern::MappingSlot {
            base_slot: 3,
            key: "caller".to_string(),
        }
    );
    assert!(mapping[0].pc > 0);

    // EIP-712 struct hash: keccak256(typehash || field).
    let mut typehash = [0u8; 32];
    for (i, b) in typehash.iter_mut().enumerate() {
        *b = 0x10u8.wrapping_add(i as u8).wrapping_mul(3);
    }
    let mut a = Assembler::new();
    a.push_word32(&typehash);
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, typehash)
    a.op(0x33); // CALLER
    a.push_u64(0x20);
    a.op(0x52); // MSTORE(0x20, field)
    a.push_u64(0x40);
    a.push_u64(0);
    a.op(0x20);
    a.op(0x00);
    let eip712 = analyze_keccak_patterns(&a.finish());
    assert_eq!(eip712.len(), 1);
    match &eip712[0].pattern {
        KeccakPattern::Eip712StructHash { typehash: th, size } => {
            assert_eq!(*size, 0x40);
            assert_eq!(
                th.as_deref(),
                Some(Word::from_be_padded(&typehash).to_hex().as_str())
            );
        }
        other => panic!("expected EIP-712 classification, got {other:?}"),
    }

    // Packed hash: keccak256(memory[0..20]) (non-word-length scratch slice).
    let mut a = Assembler::new();
    a.op(0x33);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x14); // 20 bytes
    a.push_u64(0);
    a.op(0x20);
    a.op(0x00);
    let packed = analyze_keccak_patterns(&a.finish());
    assert_eq!(packed.len(), 1);
    assert_eq!(
        packed[0].pattern,
        KeccakPattern::PackedHash {
            offset: Some(0),
            size: Some(0x14),
            variable_size: false,
        }
    );

    // Variable-length packed hash: keccak256(memory[0..calldatasize]).
    let mut a = Assembler::new();
    a.op(0x36); // CALLDATASIZE
    a.push_u64(0);
    a.op(0x20);
    a.op(0x00);
    let variable = analyze_keccak_patterns(&a.finish());
    assert_eq!(variable.len(), 1);
    assert_eq!(
        variable[0].pattern,
        KeccakPattern::PackedHash {
            offset: Some(0),
            size: None,
            variable_size: true,
        }
    );
}

// ---------------------------------------------------------------------------
// Tests: Area 3 (Cancun)
// ---------------------------------------------------------------------------

#[test]
fn cancun_transient_lock_callback_and_accounting_slots() {
    let raw = cancun_transient_bytecode();
    let cancun = analyze_cancun(&raw);
    assert!(cancun.is_cancun);
    assert!(!cancun.blob_aware);
    assert_eq!(cancun.features, vec![CancunFeature::TransientStorage]);
    assert_eq!(cancun.tload_count, 2);
    assert_eq!(cancun.tstore_count, 4);
    assert_eq!(cancun.mcopy_count, 0);
    assert!(cancun.mcopy_sites.is_empty());
    assert_eq!(cancun.transient_slots.len(), 3);

    let lock = cancun
        .transient_slots
        .iter()
        .find(|s| s.slot == "0x1")
        .expect("lock slot");
    assert!(lock.roles.contains(&TransientRole::Lock));
    assert!(!lock.roles.contains(&TransientRole::Callback));
    assert!(lock.reads >= 1);
    assert_eq!(lock.writes, 2);
    assert!(lock.read_before_write);

    let callback = cancun
        .transient_slots
        .iter()
        .find(|s| s.slot == "0x2")
        .expect("callback slot");
    assert!(callback.roles.contains(&TransientRole::Callback));
    assert_eq!(callback.writes, 1);
    assert_eq!(callback.reads, 0);

    let accounting = cancun
        .transient_slots
        .iter()
        .find(|s| s.slot == "0x3")
        .expect("accounting slot");
    assert!(accounting.roles.contains(&TransientRole::Accounting));
    assert_eq!(accounting.reads, 1);
    assert_eq!(accounting.writes, 1);
    assert!(accounting.read_before_write);
}

#[test]
fn cancun_mcopy_sites_and_memory_copy_profile() {
    let cancun = analyze_cancun(&cancun_mcopy_bytecode());
    assert!(cancun.is_cancun);
    assert_eq!(cancun.features, vec![CancunFeature::Mcopy]);
    assert_eq!(cancun.mcopy_count, 2);
    assert_eq!(cancun.mcopy_sites.len(), 2);
    assert_eq!(cancun.tload_count, 0);
    assert_eq!(cancun.tstore_count, 0);

    let first = &cancun.mcopy_sites[0];
    assert_eq!(first.dst.constant, Some(0x40));
    assert_eq!(first.src.constant, Some(0x00));
    assert_eq!(first.len.constant, Some(0x20));
    assert_eq!(first.dst.expr, "0x40");
    assert_eq!(first.src.expr, "0x0");
    assert_eq!(first.len.expr, "0x20");

    let second = &cancun.mcopy_sites[1];
    assert_eq!(second.dst.constant, Some(0x80));
    assert_eq!(second.src.constant, Some(0x00));
    assert_eq!(second.len.constant, None);
    assert_eq!(second.len.expr, "calldatasize");
    assert!(second.pc > first.pc);
}

#[test]
fn cancun_blob_opcode_profile() {
    let cancun = analyze_cancun(&cancun_blob_bytecode());
    assert!(cancun.is_cancun);
    assert!(cancun.blob_aware);
    assert_eq!(
        cancun.features,
        vec![CancunFeature::BlobHash, CancunFeature::BlobBaseFee]
    );
    assert_eq!(cancun.blobhash_count, 1);
    assert_eq!(cancun.blobbasefee_count, 1);
    assert_eq!(cancun.blob_hash_sites.len(), 1);
    assert_eq!(cancun.blob_hash_sites[0].index.constant, Some(0));
    assert_eq!(cancun.blob_hash_sites[0].index.expr, "0x0");
    assert_eq!(cancun.transient_slots.len(), 0);
}

#[test]
fn cancun_data_section_and_push_immediates_are_not_misparsed() {
    let mut a = Assembler::new();
    let mut immediate = [0u8; 32];
    immediate[0] = 0x5c;
    immediate[1] = 0x5d;
    immediate[2] = 0x5e;
    immediate[3] = 0x49;
    immediate[4] = 0x4a;
    a.push_word32(&immediate);
    a.op(0x50); // POP
    a.op(0x00); // STOP
    // Unreachable trailing data containing every Cancun opcode byte.
    let mut raw = a.finish();
    raw.extend_from_slice(&[0x5c, 0x5d, 0x5e, 0x49, 0x4a, 0x5c, 0x5d, 0x5e]);

    let cancun = analyze_cancun(&raw);
    assert!(!cancun.is_cancun);
    assert!(cancun.features.is_empty());
    assert_eq!(cancun.tload_count, 0);
    assert_eq!(cancun.tstore_count, 0);
    assert_eq!(cancun.mcopy_count, 0);
    assert_eq!(cancun.blobhash_count, 0);
    assert_eq!(cancun.blobbasefee_count, 0);
    assert!(cancun.transient_slots.is_empty());
    assert!(cancun.mcopy_sites.is_empty());
    assert!(cancun.blob_hash_sites.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: Area 4 (pipeline classification)
// ---------------------------------------------------------------------------

#[test]
fn pipeline_via_ir_binary_pivot_shared_callvalue_scratch_revert_mcopy() {
    let raw = via_ir_pipeline_bytecode();
    let result = classify_pipeline(&raw);
    assert_eq!(result.pipeline, Pipeline::ViaIr);
    assert!(result.via_ir_score > result.legacy_score);
    assert!(result.has_tag(EvidenceTag::BinaryPivotDispatcher));
    assert!(result.has_tag(EvidenceTag::SharedCallvalueHelperJump));
    assert!(result.has_tag(EvidenceTag::ScratchSpaceRevert));
    assert!(result.has_tag(EvidenceTag::McopyUsage));
    assert!(result.has_tag(EvidenceTag::Shl224Selector));
    assert!(!result.has_tag(EvidenceTag::LinearEqDispatcher));
    assert!(!result.has_tag(EvidenceTag::LegacyInlineCallvalueGuards));

    let pivot = result
        .evidence
        .iter()
        .find(|e| e.tag == EvidenceTag::BinaryPivotDispatcher)
        .expect("pivot evidence");
    assert!(pivot.pc > 0);
    // Sorted deterministic evidence list.
    let mut sorted = result.evidence.clone();
    sorted.sort_by_key(|e| (e.tag, e.pc));
    assert_eq!(sorted, result.evidence);
}

#[test]
fn pipeline_legacy_solidity_negative_control() {
    let result = classify_pipeline(&legacy_pipeline_bytecode());
    assert_eq!(result.pipeline, Pipeline::Legacy);
    assert!(result.legacy_score > result.via_ir_score);
    assert!(result.has_tag(EvidenceTag::LinearEqDispatcher));
    assert!(result.has_tag(EvidenceTag::LegacyInlineCallvalueGuards));
    assert!(result.has_tag(EvidenceTag::LegacyPush4SelectorEq));
    assert!(!result.has_tag(EvidenceTag::BinaryPivotDispatcher));
    assert!(!result.has_tag(EvidenceTag::SharedCallvalueHelperJump));
    assert!(!result.has_tag(EvidenceTag::McopyUsage));
    assert!(!result.has_tag(EvidenceTag::ScratchSpaceRevert));
}

#[test]
fn pipeline_push32_selector_evidence_and_unknown_controls() {
    // Custom error with right-padded PUSH32 selector plus MCOPY in a small via-ir sketch.
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_raw(&0x80000000u32.to_be_bytes());
    a.op(0x11);
    a.jumpi("body");
    a.jump("revert_block");
    a.jumpdest("body");
    a.push_u64(0x20);
    a.push_u64(0x00);
    a.push_u64(0x40);
    a.op(0x5e);
    a.jump("revert_block");
    a.jumpdest("revert_block");
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&0xfadedcabu32.to_be_bytes());
    a.push_word32(&word);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);
    let result = classify_pipeline(&a.finish());
    assert_eq!(result.pipeline, Pipeline::ViaIr);
    assert!(result.has_tag(EvidenceTag::Push32ShiftedSelector));
    assert!(result.has_tag(EvidenceTag::BinaryPivotDispatcher));
    assert!(result.has_tag(EvidenceTag::McopyUsage));

    let empty = classify_pipeline(&[]);
    assert_eq!(empty.pipeline, Pipeline::Unknown);
    assert_eq!(empty.via_ir_score, 0);
    assert_eq!(empty.legacy_score, 0);
    assert!(empty.evidence.is_empty());

    let plain = classify_pipeline(&[0x5f, 0x5f, 0xfd]);
    assert_eq!(plain.pipeline, Pipeline::Unknown);
}

// ---------------------------------------------------------------------------
// Tests: edge cases, adversarial inputs, determinism
// ---------------------------------------------------------------------------

#[test]
fn adversarial_truncated_and_empty_bytecode_never_panics() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x5e],                                           // bare MCOPY
        vec![0x5d],                                           // bare TSTORE
        vec![0x5c],                                           // bare TLOAD
        vec![0x49],                                           // bare BLOBHASH
        vec![0x4a],                                           // bare BLOBBASEFEE
        vec![0xfd],                                           // bare REVERT
        vec![0x60, 0x5c],                                     // truncated PUSH1 at EOF
        vec![0x7f, 0x5c, 0x5d, 0x5e, 0x49],                   // truncated PUSH32 at EOF
        vec![0x60, 0x11, 0x60, 0x04, 0x52, 0xfd],             // MSTORE then revert, no selector
        vec![0x60, 0x20, 0x60, 0x00, 0x60, 0x40, 0x5e, 0xfd], // truncated MCOPY-ish
        vec![0x33, 0x60, 0x01, 0x5d, 0x00],                   // TSTORE then stop
        vec![0x60, 0x01, 0x5c, 0x15, 0x60, 0x04, 0x57, 0xfd], // TLOAD guard
        vec![0x81, 0x91, 0x50, 0x00],                         // DUP2/SWAP2 with underflow
        vec![0x20, 0xfd],                                     // underflow KECCAK then REVERT
    ];

    for raw in cases {
        let a = analyze_reverts(&raw);
        let b = analyze_reverts(&raw);
        assert_eq!(a, b);

        let a = analyze_arithmetic(&raw);
        let b = analyze_arithmetic(&raw);
        assert_eq!(a, b);

        let a = analyze_keccak_patterns(&raw);
        let b = analyze_keccak_patterns(&raw);
        assert_eq!(a, b);

        let a = analyze_cancun(&raw);
        let b = analyze_cancun(&raw);
        assert_eq!(a, b);

        let a = classify_pipeline(&raw);
        let b = classify_pipeline(&raw);
        assert_eq!(a, b);
    }

    let empty = analyze_cancun(&[]);
    assert!(!empty.is_cancun);
    assert!(empty.features.is_empty());
    assert!(empty.transient_slots.is_empty());
    assert!(analyze_reverts(&[]).is_empty());
    assert!(analyze_keccak_patterns(&[]).is_empty());
    assert!(analyze_arithmetic(&[]).functions.is_empty());
}

#[test]
fn rich_bytecode_analysis_is_deterministic() {
    let raw = via_ir_pipeline_bytecode();
    let first_reverts = analyze_reverts(&raw);
    let first_arith = analyze_arithmetic(&raw);
    let first_keccak = analyze_keccak_patterns(&raw);
    let first_cancun = analyze_cancun(&raw);
    let first_pipeline = classify_pipeline(&raw);

    for _ in 0..4 {
        assert_eq!(first_reverts, analyze_reverts(&raw));
        assert_eq!(first_arith, analyze_arithmetic(&raw));
        assert_eq!(first_keccak, analyze_keccak_patterns(&raw));
        assert_eq!(first_cancun, analyze_cancun(&raw));
        assert_eq!(first_pipeline, classify_pipeline(&raw));
    }

    assert!(!first_reverts.is_empty());
    assert!(first_cancun.mcopy_count >= 1);
    assert!(first_keccak.is_empty());
    assert_eq!(first_pipeline.pipeline, Pipeline::ViaIr);
}

// ---------------------------------------------------------------------------
// Red-team regression hardening tests
// ---------------------------------------------------------------------------

#[test]
fn cancun_tstore_and_mcopy_operand_order_is_exact() {
    // TSTORE pops key (top) then value (second); distinct constants catch swapped operands.
    let mut a = Assembler::new();
    a.push_u64(0x11); // value (second)
    a.push_u64(0x22); // key (top)
    a.op(0x5d); // TSTORE(key=0x22, value=0x11)
    a.op(0x33); // CALLER (value)
    a.push_u64(0x33); // key (top)
    a.op(0x5d); // TSTORE(key=0x33, value=caller)

    // PUSH32 constant transient slot read.
    let mut big_slot = [0u8; 32];
    big_slot[0] = 0xaa;
    big_slot[31] = 0x07;
    a.push_word32(&big_slot);
    a.op(0x5c); // TLOAD(PUSH32 <slot>)
    a.op(0x50); // POP

    // MCOPY pops destOffset (top), offset (second), size (third).
    a.push_u64(0x10); // size
    a.push_u64(0x20); // src
    a.push_u64(0x40); // dest (top)
    a.op(0x5e);
    a.op(0x00);

    let cancun = analyze_cancun(&a.finish());
    assert_eq!(cancun.tload_count, 1);
    assert_eq!(cancun.tstore_count, 2);

    let key22 = cancun
        .transient_slots
        .iter()
        .find(|s| s.slot == "0x22")
        .expect("TSTORE key must be the top-of-stack operand");
    assert_eq!(
        key22.kind,
        TransientSlotKind::Constant(Word::from_u64(0x22))
    );
    assert_eq!(key22.writes, 1);
    assert_eq!(key22.reads, 0);
    assert!(
        cancun.transient_slots.iter().all(|s| s.slot != "0x11"),
        "TSTORE value must never be recorded as a slot key"
    );

    let callback = cancun
        .transient_slots
        .iter()
        .find(|s| s.slot == "0x33")
        .expect("callback slot 0x33");
    assert!(callback.roles.contains(&TransientRole::Callback));
    assert_eq!(callback.writes, 1);

    let big = cancun
        .transient_slots
        .iter()
        .find(|s| s.kind == TransientSlotKind::Constant(Word(big_slot)))
        .expect("PUSH32 constant slot");
    assert_eq!(big.reads, 1);
    assert!(big.slot.starts_with("0xaa"));

    assert_eq!(cancun.mcopy_count, 1);
    let copy = &cancun.mcopy_sites[0];
    assert_eq!(copy.dst.constant, Some(0x40));
    assert_eq!(copy.src.constant, Some(0x20));
    assert_eq!(copy.len.constant, Some(0x10));
}

#[test]
fn bare_and_short_reverts_after_mstore_are_not_custom_errors() {
    // Scratch memory holds a valid Panic selector, but REVERT(0, 0) returns no data.
    let mut a = Assembler::new();
    a.push_u64(0x4e487b71);
    a.push_u64(0xe0);
    a.op(0x1b); // SHL(224, 0x4e487b71)
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, panic selector)
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd); // REVERT(0, 0)
    let sites = analyze_reverts(&a.finish());
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].kind, RevertKind::Unknown);
    assert_eq!(sites[0].selector, None);
    assert_eq!(sites[0].payload_len, Some(0));
    assert!(sites[0].params.is_empty());

    // Same for a custom-error selector with payload size 3 (< 4-byte selector).
    let mut a = Assembler::new();
    a.push_raw(&0xdeadbeefu32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(3);
    a.push_u64(0);
    a.op(0xfd);
    let sites = analyze_reverts(&a.finish());
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].kind, RevertKind::Unknown);
    assert_eq!(sites[0].selector, None);
    assert_eq!(sites[0].payload_len, Some(3));
    assert!(sites[0].params.is_empty());
}

#[test]
fn all_solidity_panic_codes_decode_accurately() {
    let cases = [
        (0x00u64, "generic_compiler_panic"),
        (0x01, "assert_failed"),
        (0x11, "arithmetic_overflow"),
        (0x12, "division_by_zero"),
        (0x21, "enum_conversion_out_of_range"),
        (0x22, "storage_byte_array_encoding"),
        (0x31, "pop_empty_array"),
        (0x32, "array_index_out_of_bounds"),
        (0x41, "memory_allocation_overflow"),
        (0x51, "zero_internal_function"),
    ];
    for (code, expected_name) in cases {
        let sites = analyze_reverts(&panic_bytecode(code));
        assert_eq!(sites.len(), 1);
        assert_eq!(
            sites[0].kind,
            RevertKind::Panic {
                code,
                name: expected_name,
            }
        );
    }
    assert_eq!(panic_name(0x99), "unknown_panic_code");
}

#[test]
fn custom_error_offset28_selector_and_three_params_no_off_by_one() {
    // `mstore(ptr - 28, sel)` with ptr = 0x1c places the right-aligned selector at 0x1c.
    let mut a = Assembler::new();
    a.push_raw(&0xdeadbeefu32.to_be_bytes()); // right-aligned selector value
    a.push_u64(0); // ptr - 28
    a.op(0x52); // MSTORE(0, selector)
    a.push_u64(0x1111);
    a.push_u64(0x20); // ptr + 4
    a.op(0x52);
    a.push_u64(0x2222);
    a.push_u64(0x40); // ptr + 36
    a.op(0x52);
    a.push_u64(0x3333);
    a.push_u64(0x60); // ptr + 68
    a.op(0x52);
    a.push_u64(0x64); // payload size = 4 + 3 * 32
    a.push_u64(0x1c); // payload offset = ptr
    a.op(0xfd);

    let sites = analyze_reverts(&a.finish());
    assert_eq!(sites.len(), 1);
    let site = &sites[0];
    assert_eq!(site.selector, Some([0xde, 0xad, 0xbe, 0xef]));
    assert_eq!(site.selector_encoding, SelectorEncoding::Offset28);
    assert_eq!(site.payload_offset, Some(0x1c));
    assert_eq!(site.payload_len, Some(0x64));
    assert_eq!(
        site.kind,
        RevertKind::CustomError {
            selector: [0xde, 0xad, 0xbe, 0xef],
            selector_encoding: SelectorEncoding::Offset28,
        }
    );
    assert_eq!(
        site.params,
        vec![
            ParameterWord::Constant(Word::from_u64(0x1111)),
            ParameterWord::Constant(Word::from_u64(0x2222)),
            ParameterWord::Constant(Word::from_u64(0x3333)),
        ]
    );
}

#[test]
fn view_function_without_core_arithmetic_is_no_arithmetic() {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_raw(&0x33333333u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("body");
    a.jump("revert_block");

    a.jumpdest("body");
    a.push_u64(0);
    a.op(0x54); // SLOAD(0)
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, value)
    a.push_u64(0x20);
    a.push_u64(0);
    a.op(0xf3); // RETURN(0, 0x20)

    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);

    let report = analyze_arithmetic(&a.finish());
    let func = report.function("0x33333333").expect("view selector");
    assert_eq!(func.mode, ArithmeticMode::NoArithmetic);
    assert!(func.sites.is_empty());
    assert_ne!(func.mode, ArithmeticMode::Unchecked);
}

#[test]
fn mixed_checked_and_unchecked_arithmetic_reports_mixed() {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_raw(&0x66666666u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("body");
    a.jump("revert_block");

    a.jumpdest("body");
    a.push_u64(5);
    a.push_u64(3);
    a.op(0x01); // ADD (checked below)
    a.op(0x80); // DUP1
    a.push_u64(7);
    a.op(0x10); // LT guard
    a.jumpi("panic_0x11");

    // Fallthrough block: unchecked SUB, no edge to a panic block.
    a.push_u64(6);
    a.push_u64(2);
    a.op(0x03); // SUB (unchecked)
    a.op(0x50);
    a.op(0x00);

    a.jumpdest("panic_0x11");
    a.push_raw(&0x4e487b71u32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x11);
    a.push_u64(4);
    a.op(0x52);
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);

    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);

    let report = analyze_arithmetic(&a.finish());
    let func = report.function("0x66666666").expect("mixed selector");
    assert_eq!(func.mode, ArithmeticMode::Mixed);
    assert_eq!(func.sites.len(), 2);
    assert_eq!(func.sites.iter().filter(|s| s.guarded).count(), 1);
    let opcodes: BTreeSet<&str> = func.sites.iter().map(|s| s.opcode).collect();
    assert_eq!(opcodes, BTreeSet::from(["ADD", "SUB"]));
    assert!(!func.panic_0x11_blocks.is_empty());
}

#[test]
fn div_and_mod_guarded_by_panic_0x12_are_checked() {
    let mut a = Assembler::new();
    a.push_u64(4);
    a.op(0x36);
    a.op(0x10);
    a.jumpi("revert_block");
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0xe0);
    a.op(0x1c);

    a.op(0x80);
    a.push_raw(&0x44444444u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("div_func");
    a.op(0x80);
    a.push_raw(&0x55555555u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("mod_func");
    a.op(0x80);
    a.push_raw(&0x66666666u32.to_be_bytes());
    a.op(0x14);
    a.jumpi("div_unchecked_func");
    a.jump("revert_block");

    a.jumpdest("div_func");
    a.push_u64(100);
    a.push_u64(2);
    a.op(0x04); // DIV
    a.push_u64(0);
    a.op(0x10); // LT
    a.jumpi("panic_0x12");
    a.op(0x00);

    a.jumpdest("mod_func");
    a.push_u64(7);
    a.push_u64(3);
    a.op(0x06); // MOD
    a.push_u64(0);
    a.op(0x10);
    a.jumpi("panic_0x12");
    a.op(0x00);

    a.jumpdest("div_unchecked_func");
    a.push_u64(9);
    a.push_u64(3);
    a.op(0x04); // DIV without panic edge
    a.op(0x50);
    a.op(0x00);

    a.jumpdest("panic_0x12");
    a.push_raw(&0x4e487b71u32.to_be_bytes());
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(0);
    a.op(0x52);
    a.push_u64(0x12);
    a.push_u64(4);
    a.op(0x52);
    a.push_u64(0x24);
    a.push_u64(0);
    a.op(0xfd);

    a.jumpdest("revert_block");
    a.push_u64(0);
    a.push_u64(0);
    a.op(0xfd);

    let report = analyze_arithmetic(&a.finish());

    let div_checked = report.function("0x44444444").expect("checked DIV");
    assert_eq!(div_checked.mode, ArithmeticMode::Checked);
    assert_eq!(div_checked.sites.len(), 1);
    assert_eq!(div_checked.sites[0].opcode, "DIV");
    assert!(div_checked.sites[0].guarded);
    assert!(!div_checked.panic_0x12_blocks.is_empty());
    assert!(div_checked.panic_0x11_blocks.is_empty());

    let mod_checked = report.function("0x55555555").expect("checked MOD");
    assert_eq!(mod_checked.mode, ArithmeticMode::Checked);
    assert_eq!(mod_checked.sites.len(), 1);
    assert_eq!(mod_checked.sites[0].opcode, "MOD");
    assert!(mod_checked.sites[0].guarded);
    assert!(!mod_checked.panic_0x12_blocks.is_empty());

    let div_unchecked = report.function("0x66666666").expect("unchecked DIV");
    assert_eq!(div_unchecked.mode, ArithmeticMode::Unchecked);
    assert_eq!(div_unchecked.sites.len(), 1);
    assert_eq!(div_unchecked.sites[0].opcode, "DIV");
    assert!(!div_unchecked.sites[0].guarded);
    assert!(div_unchecked.panic_0x12_blocks.is_empty());
    assert!(div_unchecked.panic_0x11_blocks.is_empty());
}

#[test]
fn dynamic_keccak_transient_slot_accounting_is_distinguished() {
    let mut a = Assembler::new();
    for currency in [0x1111u64, 0x2222u64] {
        a.push_u64(currency);
        a.push_u64(0);
        a.op(0x52); // MSTORE(0, currency)
        a.push_u64(3);
        a.push_u64(0x20);
        a.op(0x52); // MSTORE(0x20, slot 3)
        a.push_u64(0x40);
        a.push_u64(0);
        a.op(0x20); // KECCAK256(0, 0x40)
        a.op(0x80); // DUP1 -> keep slot key
        a.op(0x5c); // TLOAD(dynamic_slot)
        a.push_u64(5);
        a.op(0x01); // ADD(tload(slot), 5)
        a.op(0x90); // SWAP1 -> [value, slot]
        a.op(0x5d); // TSTORE(dynamic_slot, add(tload(slot), 5))
    }
    a.op(0x00);

    let cancun = analyze_cancun(&a.finish());
    assert_eq!(cancun.tload_count, 2);
    assert_eq!(cancun.tstore_count, 2);
    assert_eq!(
        cancun.transient_slots.len(),
        2,
        "keccak-derived slots with different memory contents must not be merged"
    );
    assert!(
        cancun
            .transient_slots
            .iter()
            .all(|s| matches!(s.kind, TransientSlotKind::DynamicKeccak))
    );
    assert!(
        cancun
            .transient_slots
            .iter()
            .all(|s| s.slot.contains("keccak256(") && s.reads == 1 && s.writes == 1)
    );
    assert!(
        cancun
            .transient_slots
            .iter()
            .all(|s| s.roles.contains(&TransientRole::Accounting))
    );
    assert!(
        cancun
            .transient_slots
            .iter()
            .any(|s| s.slot.contains("0x1111"))
    );
    assert!(
        cancun
            .transient_slots
            .iter()
            .any(|s| s.slot.contains("0x2222"))
    );
}

#[test]
fn cancun_data_section_and_cbor_trailer_are_not_misparsed() {
    let mut a = Assembler::new();
    let cancun_in_push4 = [0x5c, 0x5d, 0x5e, 0x49];
    a.push_raw(&cancun_in_push4);
    a.op(0x50); // POP
    a.op(0x00); // STOP
    let mut raw = a.finish();
    // Unreachable data section after STOP containing all Cancun opcode bytes (with JUMPDEST).
    raw.extend_from_slice(&[0x5b, 0x5c, 0x5d, 0x5e, 0x49, 0x4a]);
    // Valid Solidity CBOR auxdata map with a byte string containing Cancun opcode bytes.
    let cbor: Vec<u8> = vec![
        0xa2, // map(2)
        0x64, b's', b'o', b'l', b'c', // "solc"
        0x43, 0x00, 0x08, 0x14, // [0, 8, 20]
        0x61, b'x', // "x"
        0x45, 0x5c, 0x5d, 0x5e, 0x49, 0x4a, // bytes with Cancun opcodes
    ];
    raw.extend_from_slice(&cbor);
    raw.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    let (_, meta) = strip_metadata(&raw);
    assert!(
        meta.is_some(),
        "test trailer must be a valid parseable CBOR map"
    );

    let cancun = analyze_cancun(&raw);
    assert!(!cancun.is_cancun);
    assert!(cancun.features.is_empty());
    assert_eq!(cancun.tload_count, 0);
    assert_eq!(cancun.tstore_count, 0);
    assert_eq!(cancun.mcopy_count, 0);
    assert_eq!(cancun.blobhash_count, 0);
    assert_eq!(cancun.blobbasefee_count, 0);
    assert!(cancun.transient_slots.is_empty());
    assert!(cancun.mcopy_sites.is_empty());
    assert!(cancun.blob_hash_sites.is_empty());
}

#[test]
fn pipeline_confidence_is_bounded_and_tiny_contracts_are_not_via_ir() {
    let tiny_cases = [
        Vec::new(),
        vec![0x00],
        vec![0x5f, 0x5f, 0xfd],
        vec![0x60, 0x01, 0x50, 0x00],
    ];
    for raw in &tiny_cases {
        let result = classify_pipeline(raw);
        assert_eq!(result.pipeline, Pipeline::Unknown);
        assert_eq!(result.confidence(), 0.0);
        assert!((0.0..=1.0).contains(&result.confidence()));
    }

    // Weak-only evidence (SHL224 selector + scratch-space revert) must not trigger ViaIr.
    let tiny_custom_error = custom_error_shl_two_params(0xdeadbeef, 1, 2);
    let result = classify_pipeline(&tiny_custom_error);
    assert!(result.via_ir_score > 0);
    assert!(!result.has_tag(EvidenceTag::BinaryPivotDispatcher));
    assert_eq!(result.pipeline, Pipeline::Unknown);
    assert_eq!(result.confidence(), 0.0);

    for raw in [via_ir_pipeline_bytecode(), legacy_pipeline_bytecode()] {
        let result = classify_pipeline(&raw);
        let confidence = result.confidence();
        assert!((0.0..=1.0).contains(&confidence));
        assert!(confidence > 0.0 && confidence <= 1.0);
        assert_eq!(confidence, classify_pipeline(&raw).confidence());
    }
}

#[test]
fn adversarial_24kib_contract_with_max_sizes_stays_bounded_and_deterministic() {
    let mut raw = vec![0x33u8]; // CALLER -> symbolic expression root
    let max_word = [0xffu8; 32];
    let tail_len = 33 + 1 + 1 + 1 + 33 + 1 + 1; // 71 bytes
    // Exponential DUP1/ADD expression growth, bounded by expression truncation.
    while raw.len() + 2 + tail_len <= 24 * 1024 {
        raw.push(0x80); // DUP1
        raw.push(0x01); // ADD
    }
    while raw.len() + tail_len < 24 * 1024 {
        let remaining = 24 * 1024 - tail_len - raw.len();
        if remaining >= 2 {
            raw.push(0x5f); // PUSH0
            raw.push(0x50); // POP
        } else {
            raw.push(0x5f);
        }
    }
    // MCOPY(dest=0, src=0, size=u256::MAX)
    raw.push(0x7f);
    raw.extend_from_slice(&max_word);
    raw.push(0x5f);
    raw.push(0x5f);
    raw.push(0x5e);
    // REVERT(offset=0, size=u256::MAX)
    raw.push(0x7f);
    raw.extend_from_slice(&max_word);
    raw.push(0x5f);
    raw.push(0xfd);
    assert_eq!(raw.len(), 24 * 1024);

    let start = std::time::Instant::now();
    let reverts = analyze_reverts(&raw);
    let arith = analyze_arithmetic(&raw);
    let keccak = analyze_keccak_patterns(&raw);
    let cancun = analyze_cancun(&raw);
    let pipeline = classify_pipeline(&raw);
    assert!(start.elapsed() < std::time::Duration::from_secs(10));

    assert_eq!(reverts.len(), 1);
    assert_eq!(reverts[0].kind, RevertKind::Unknown);
    assert!(keccak.is_empty());
    assert_eq!(cancun.mcopy_count, 1);
    assert_eq!(cancun.mcopy_sites[0].len.constant, None);
    assert!(arith.functions.is_empty());
    assert!((0.0..=1.0).contains(&pipeline.confidence()));

    // Deterministic across repeated runs.
    assert_eq!(reverts, analyze_reverts(&raw));
    assert_eq!(arith, analyze_arithmetic(&raw));
    assert_eq!(keccak, analyze_keccak_patterns(&raw));
    assert_eq!(cancun, analyze_cancun(&raw));
    assert_eq!(pipeline, classify_pipeline(&raw));

    // Extreme u64 memory offset must not overflow internal offset arithmetic.
    let mut a = Assembler::new();
    a.push_u64(0x4e487b71);
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(u64::MAX);
    a.op(0x52); // MSTORE(u64::MAX, panic selector)
    a.push_u64(0x24);
    a.push_u64(u64::MAX);
    a.op(0xfd);
    let extreme = analyze_reverts(&a.finish());
    assert_eq!(extreme.len(), 1);
    assert_eq!(extreme[0].payload_offset, Some(u64::MAX));
    assert_eq!(
        extreme[0].kind,
        RevertKind::Panic {
            code: 0,
            name: "generic_compiler_panic",
        }
    );
}
