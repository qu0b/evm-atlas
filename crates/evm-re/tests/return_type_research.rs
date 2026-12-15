//! Stage-3 research prototype: static ABI return-type inference from EVM function bodies.
//!
//! Self-contained prototype built on `evm_re::{disasm, cfg}` (no new crate dependencies).
//! It abstractly executes a function's CFG, tracking operand types and constant-offset
//! memory writes (`MSTORE`), then classifies every reachable `RETURN` / `STOP` outcome
//! into ABI return types.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_STEPS: usize = 20_000;
const MAX_STACK: usize = 1024;
const MAX_MEM_OFFSET: u64 = 1 << 20;

/// Abstract ABI type inferred for a stack/memory value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ty {
    Unknown,
    Bool,
    Address,
    Uint(u16),
    Int(u16),
    Bytes4,
    Bytes,
}

/// Lightweight provenance for recognizing `SHR(96, SHL(96, x))` address casts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Prov {
    None,
    Shl(u64),
}

/// Abstract value: inferred type, optional exact 256-bit constant, and provenance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Value {
    ty: Ty,
    word: Option<[u8; 32]>,
    prov: Prov,
}

impl Value {
    fn unknown() -> Self {
        Self {
            ty: Ty::Unknown,
            word: None,
            prov: Prov::None,
        }
    }

    fn typed(ty: Ty) -> Self {
        Self {
            ty,
            word: None,
            prov: Prov::None,
        }
    }

    fn constant(word: [u8; 32]) -> Self {
        Self {
            ty: Ty::Unknown,
            word: Some(word),
            prov: Prov::None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    stack: Vec<Value>,
    memory: BTreeMap<u64, Value>,
}

impl State {
    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or_else(Value::unknown)
    }

    fn push(&mut self, value: Value) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(value);
        }
    }
}

enum Step {
    Next,
    HaltReturn(Vec<String>),
    HaltVoid,
    HaltIgnore,
}

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

fn word_to_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&byte| byte == 0)
}

fn word_is_one(word: &[u8; 32]) -> bool {
    *word == word_from_u64(1)
}

fn word_and(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_not(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for (i, out_byte) in out.iter_mut().enumerate().rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        *out_byte = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for (i, out_byte) in out.iter_mut().enumerate().rev() {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            *out_byte = (diff + 256) as u8;
            borrow = 1;
        } else {
            *out_byte = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_mul(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let x = word_to_u64(a)?;
    let y = word_to_u64(b)?;
    let product = u128::from(x) * u128::from(y);
    let mut out = [0u8; 32];
    out[16..32].copy_from_slice(&product.to_be_bytes());
    Some(out)
}

fn word_div(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let x = word_to_u64(a)?;
    let y = word_to_u64(b)?;
    Some(word_from_u64(x.checked_div(y).unwrap_or(0)))
}

fn word_mod(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let x = word_to_u64(a)?;
    let y = word_to_u64(b)?;
    Some(word_from_u64(x.checked_rem(y).unwrap_or(0)))
}

fn word_shl(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, out_byte) in out.iter_mut().enumerate() {
        let j = i + byte_shift;
        if j >= 32 {
            continue;
        }
        let mut value = word[j] << bit_shift;
        if bit_shift > 0 && j + 1 < 32 {
            value |= word[j + 1] >> (8 - bit_shift);
        }
        *out_byte = value;
    }
    out
}

fn word_shr(word: &[u8; 32], shift: u64) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let shift = shift as usize;
    let byte_shift = shift / 8;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for (i, out_byte) in out.iter_mut().enumerate() {
        if i < byte_shift {
            continue;
        }
        let j = i - byte_shift;
        let mut value = word[j] >> bit_shift;
        if bit_shift > 0 && j > 0 {
            value |= word[j - 1] << (8 - bit_shift);
        }
        *out_byte = value;
    }
    out
}

fn signextend_word(word: &[u8; 32], byte_index: u64) -> [u8; 32] {
    if byte_index >= 31 {
        return *word;
    }
    let keep_from = 31 - byte_index as usize;
    let fill = if word[keep_from] & 0x80 != 0 {
        0xff
    } else {
        0x00
    };
    let mut out = *word;
    for byte in &mut out[..keep_from] {
        *byte = fill;
    }
    out
}

/// `(1 << bits) - 1` as a 32-byte big-endian word.
fn mask_word(bits: u16) -> [u8; 32] {
    let bits = bits.min(256) as usize;
    let full_bytes = bits / 8;
    let remainder = bits % 8;
    let mut word = [0u8; 32];
    for byte in word.iter_mut().rev().take(full_bytes) {
        *byte = 0xff;
    }
    if remainder > 0 && full_bytes < 32 {
        word[31 - full_bytes] = (1u8 << remainder) - 1;
    }
    word
}

fn bytes4_mask() -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..4].fill(0xff);
    word
}

/// Recognize low-bit masks `(1 << k) - 1`, the 160-bit address mask, and the
/// right-padded 4-byte mask as ABI types.
fn classify_mask(word: &[u8; 32]) -> Option<(Ty, u16)> {
    if *word == bytes4_mask() {
        return Some((Ty::Bytes4, 32));
    }
    if word_is_zero(word) {
        return None;
    }
    let mut bit_len = 256u32;
    for &byte in word {
        if byte == 0 {
            bit_len -= 8;
        } else {
            bit_len -= byte.leading_zeros();
            break;
        }
    }
    let bit_len = bit_len as u16;
    if *word != mask_word(bit_len) {
        return None;
    }
    if bit_len == 1 {
        Some((Ty::Bool, 1))
    } else if bit_len == 160 {
        Some((Ty::Address, 160))
    } else if bit_len.is_multiple_of(8) {
        Some((Ty::Uint(bit_len), bit_len))
    } else {
        None
    }
}

fn ty_width(ty: Ty) -> u16 {
    match ty {
        Ty::Bool => 1,
        Ty::Address => 160,
        Ty::Uint(bits) | Ty::Int(bits) => bits,
        Ty::Bytes4 => 32,
        Ty::Unknown | Ty::Bytes => 0,
    }
}

fn combine_with_mask(other: Ty, mask_ty: Ty, mask_bits: u16) -> Ty {
    if other == Ty::Unknown || mask_bits == 0 {
        return mask_ty;
    }
    if mask_bits >= ty_width(other) {
        other
    } else {
        mask_ty
    }
}

fn shr_type(shift: u64) -> Ty {
    if shift >= 256 {
        return Ty::Unknown;
    }
    let width = 256 - shift;
    if width == 160 {
        Ty::Address
    } else if (8..=256).contains(&width) && width.is_multiple_of(8) {
        Ty::Uint(width as u16)
    } else {
        Ty::Uint(256)
    }
}

fn signed_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let a_negative = a[0] & 0x80 != 0;
    let b_negative = b[0] & 0x80 != 0;
    match (a_negative, b_negative) {
        (true, false) => true,
        (false, true) => false,
        _ => a < b,
    }
}

fn both_words(a: &Value, b: &Value) -> Option<([u8; 32], [u8; 32])> {
    Some((a.word?, b.word?))
}

fn constant_u64(value: &Value) -> Option<u64> {
    value.word.as_ref().and_then(word_to_u64)
}

fn push_numeric(state: &mut State, word: Option<[u8; 32]>) {
    state.push(Value {
        ty: Ty::Uint(256),
        word,
        prov: Prov::None,
    });
}

fn push_bool(state: &mut State, word: Option<[u8; 32]>) {
    state.push(Value {
        ty: Ty::Bool,
        word,
        prov: Prov::None,
    });
}

fn effective_type(value: &Value) -> Ty {
    match value.ty {
        Ty::Unknown => match value.word {
            Some(word) if word_is_zero(&word) || word_is_one(&word) => Ty::Bool,
            _ => Ty::Uint(256),
        },
        ty => ty,
    }
}

fn type_name(ty: Ty) -> String {
    match ty {
        Ty::Bool => "bool".to_string(),
        Ty::Address => "address".to_string(),
        Ty::Uint(bits) => format!("uint{bits}"),
        Ty::Int(bits) => format!("int{bits}"),
        Ty::Bytes4 => "bytes4".to_string(),
        Ty::Bytes => "bytes".to_string(),
        Ty::Unknown => "uint256".to_string(),
    }
}

fn classify_return(
    offset: Option<u64>,
    len: Option<u64>,
    memory: &BTreeMap<u64, Value>,
) -> Vec<String> {
    if len == Some(0) {
        return Vec::new();
    }
    let (Some(offset), Some(len)) = (offset, len) else {
        return vec!["uint256".to_string()];
    };

    // Dynamic ABI encoding: head word at `offset` points 0x20 bytes to the tail, which
    // starts with a length word followed by padded payload bytes/words.
    if let Some(head) = memory.get(&offset)
        && let Some(word) = head.word
        && word_to_u64(&word) == Some(32)
        && len >= 96
        && memory.contains_key(&offset.saturating_add(32))
    {
        return vec![type_name(Ty::Bytes)];
    }

    if len % 32 != 0 {
        return vec![type_name(Ty::Bytes)];
    }
    let words = len / 32;
    if words > 64 {
        return vec![type_name(Ty::Bytes)];
    }
    let mut out = Vec::with_capacity(words as usize);
    for index in 0..words {
        let slot = offset.saturating_add(index.saturating_mul(32));
        let ty = memory
            .get(&slot)
            .map(effective_type)
            .unwrap_or(Ty::Uint(256));
        out.push(type_name(ty));
    }
    out
}

fn step_insn(state: &mut State, insn: &Instruction) -> Step {
    let byte = insn.opcode.byte;
    match byte {
        0x00 => return Step::HaltVoid,
        0xf3 => {
            let offset = state.pop();
            let len = state.pop();
            return Step::HaltReturn(classify_return(
                constant_u64(&offset),
                constant_u64(&len),
                &state.memory,
            ));
        }
        0xfd..=0xff => return Step::HaltIgnore,
        _ => {}
    }

    match byte {
        0x5f => state.push(Value::constant([0u8; 32])),
        0x60..=0x7f => {
            if let Some(word) = insn.imm_as_word32() {
                state.push(Value::constant(word));
            } else {
                state.push(Value::unknown());
            }
        }
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x80);
            if state.stack.len() > depth {
                let value = state.stack[state.stack.len() - 1 - depth].clone();
                state.push(value);
            } else {
                state.push(Value::unknown());
            }
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x90 + 1);
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            state.pop();
        }
        0x51 => {
            let offset = state.pop();
            let value = constant_u64(&offset)
                .and_then(|o| state.memory.get(&o).cloned())
                .unwrap_or_else(Value::unknown);
            state.push(value);
        }
        0x52 => {
            let offset = state.pop();
            let value = state.pop();
            match constant_u64(&offset) {
                Some(o) if o <= MAX_MEM_OFFSET => {
                    state.memory.insert(o, value);
                }
                _ => state.memory.clear(),
            }
        }
        0x53 => {
            let offset = state.pop();
            state.pop();
            match constant_u64(&offset) {
                Some(o) => {
                    state.memory.remove(&o);
                }
                None => state.memory.clear(),
            }
        }
        0x54 => {
            state.pop();
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x55 => {
            state.pop();
            state.pop();
        }
        0x56 => {
            state.pop();
        }
        0x57 => {
            state.pop();
            state.pop();
        }
        0x5c => {
            state.pop();
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x5d => {
            state.pop();
            state.pop();
        }
        0x5e => {
            state.pop();
            state.pop();
            state.pop();
            state.memory.clear();
        }
        0x37 | 0x39 | 0x3e => {
            state.pop();
            state.pop();
            state.pop();
            state.memory.clear();
        }
        0x3c => {
            for _ in 0..4 {
                state.pop();
            }
            state.memory.clear();
        }
        0x20 => {
            state.pop();
            state.pop();
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x30 | 0x32 | 0x33 | 0x41 => {
            state.push(Value::typed(Ty::Address));
        }
        0x31 | 0x35 | 0x3b | 0x3f | 0x40 | 0x49 | 0x1e => {
            state.pop();
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x42..=0x48 | 0x4a | 0x58 | 0x59 | 0x5a => {
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x01 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| word_add(&aw, &bw));
            push_numeric(state, word);
        }
        0x02 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_mul(&aw, &bw));
            push_numeric(state, word);
        }
        0x03 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| word_sub(&aw, &bw));
            push_numeric(state, word);
        }
        0x04 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_div(&aw, &bw));
            push_numeric(state, word);
        }
        0x06 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_mod(&aw, &bw));
            push_numeric(state, word);
        }
        0x05 | 0x07 | 0x0a => {
            state.pop();
            state.pop();
            push_numeric(state, None);
        }
        0x08 | 0x09 => {
            state.pop();
            state.pop();
            state.pop();
            push_numeric(state, None);
        }
        0x0b => {
            let byte_index = state.pop();
            let value = state.pop();
            let index_const = constant_u64(&byte_index);
            let word = match (index_const, value.word) {
                (Some(index), Some(word)) => Some(signextend_word(&word, index)),
                _ => None,
            };
            let ty = match index_const {
                Some(index) if index < 31 => Ty::Int((index as u16 + 1) * 8),
                _ => Ty::Int(256),
            };
            state.push(Value {
                ty,
                word,
                prov: Prov::None,
            });
        }
        0x10..=0x14 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| {
                let result = match byte {
                    0x10 => aw < bw,
                    0x11 => aw > bw,
                    0x12 => signed_lt(&aw, &bw),
                    0x13 => signed_lt(&bw, &aw),
                    _ => aw == bw,
                };
                word_from_u64(u64::from(result))
            });
            push_bool(state, word);
        }
        0x15 => {
            let a = state.pop();
            let word = a
                .word
                .map(|word| word_from_u64(u64::from(word_is_zero(&word))));
            push_bool(state, word);
        }
        0x16 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| word_and(&aw, &bw));
            let ty = if let Some((mask_ty, bits)) = a.word.as_ref().and_then(classify_mask) {
                combine_with_mask(b.ty, mask_ty, bits)
            } else if let Some((mask_ty, bits)) = b.word.as_ref().and_then(classify_mask) {
                combine_with_mask(a.ty, mask_ty, bits)
            } else if a.ty == b.ty && !matches!(a.ty, Ty::Unknown | Ty::Bytes) {
                a.ty
            } else {
                Ty::Uint(256)
            };
            state.push(Value {
                ty,
                word,
                prov: Prov::None,
            });
        }
        0x17 | 0x18 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| {
                if byte == 0x17 {
                    word_or(&aw, &bw)
                } else {
                    word_xor(&aw, &bw)
                }
            });
            let ty = if a.ty == b.ty && !matches!(a.ty, Ty::Unknown | Ty::Bytes) {
                a.ty
            } else {
                Ty::Uint(256)
            };
            state.push(Value {
                ty,
                word,
                prov: Prov::None,
            });
        }
        0x19 => {
            let a = state.pop();
            let word = a.word.as_ref().map(word_not);
            push_numeric(state, word);
        }
        0x1a => {
            let index = state.pop();
            let value = state.pop();
            let word = match (constant_u64(&index), value.word) {
                (Some(i), Some(word)) if i < 32 => Some(word_from_u64(u64::from(word[i as usize]))),
                (Some(_), Some(_)) => Some([0u8; 32]),
                _ => None,
            };
            state.push(Value {
                ty: Ty::Uint(8),
                word,
                prov: Prov::None,
            });
        }
        0x1b => {
            let shift = state.pop();
            let value = state.pop();
            let shift_const = constant_u64(&shift);
            let word = match (shift_const, value.word) {
                (Some(amount), Some(word)) => Some(word_shl(&word, amount)),
                _ => None,
            };
            let (ty, prov) = match shift_const {
                Some(0) => (value.ty, value.prov),
                Some(224) => (Ty::Bytes4, Prov::Shl(224)),
                Some(amount) if amount < 256 => (Ty::Unknown, Prov::Shl(amount)),
                _ => (Ty::Unknown, Prov::None),
            };
            state.push(Value { ty, word, prov });
        }
        0x1c => {
            let shift = state.pop();
            let value = state.pop();
            let shift_const = constant_u64(&shift);
            let word = match (shift_const, value.word) {
                (Some(amount), Some(word)) => Some(word_shr(&word, amount)),
                _ => None,
            };
            let ty = match shift_const {
                Some(0) => value.ty,
                Some(amount) => {
                    if let Prov::Shl(inner) = value.prov
                        && inner == amount
                        && 256u64.saturating_sub(amount) == 160
                    {
                        Ty::Address
                    } else {
                        shr_type(amount)
                    }
                }
                None => Ty::Unknown,
            };
            state.push(Value {
                ty,
                word,
                prov: Prov::None,
            });
        }
        0x1d => {
            let shift = state.pop();
            let value = state.pop();
            let ty = match constant_u64(&shift) {
                Some(0) => value.ty,
                Some(amount) => {
                    let width = 256u64.saturating_sub(amount);
                    if (8..=256).contains(&width) && width.is_multiple_of(8) {
                        Ty::Int(width as u16)
                    } else {
                        Ty::Int(256)
                    }
                }
                None => Ty::Int(256),
            };
            state.push(Value {
                ty,
                word: None,
                prov: Prov::None,
            });
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.push(Value::unknown());
            }
        }
    }

    Step::Next
}

fn find_entry_block(entry_pc: usize, cfg: &ControlFlowGraph) -> Option<usize> {
    if cfg.blocks.contains_key(&entry_pc) {
        return Some(entry_pc);
    }
    cfg.blocks
        .iter()
        .rev()
        .find(|(start_pc, block)| **start_pc <= entry_pc && entry_pc < block.end_pc)
        .map(|(start_pc, _)| *start_pc)
}

fn merge_types(a: &str, b: &str) -> String {
    if a == b {
        return a.to_string();
    }
    if let (Some(a_bits), Some(b_bits)) = (uint_bits(a), uint_bits(b)) {
        return format!("uint{}", a_bits.max(b_bits));
    }
    if let (Some(a_bits), Some(b_bits)) = (int_bits(a), int_bits(b)) {
        return format!("int{}", a_bits.max(b_bits));
    }
    "uint256".to_string()
}

fn uint_bits(name: &str) -> Option<u16> {
    name.strip_prefix("uint")?.parse::<u16>().ok()
}

fn int_bits(name: &str) -> Option<u16> {
    name.strip_prefix("int")?.parse::<u16>().ok()
}

fn merge_outcomes(outcomes: &BTreeSet<Vec<String>>) -> Vec<String> {
    let non_void: Vec<&Vec<String>> = outcomes.iter().filter(|types| !types.is_empty()).collect();
    if non_void.is_empty() {
        return Vec::new();
    }
    let max_len = non_void.iter().map(|types| types.len()).max().unwrap_or(0);
    if non_void.iter().any(|types| types.len() != max_len) {
        return vec!["uint256".to_string(); max_len];
    }
    let mut merged = non_void[0].clone();
    for types in non_void.iter().skip(1) {
        for (slot, ty) in merged.iter_mut().zip(types.iter()) {
            *slot = merge_types(slot, ty);
        }
    }
    merged
}

/// Infer the ABI return types of the function reachable from `entry_pc`.
///
/// Traces abstract stack/memory state along all statically reachable CFG paths and merges
/// `RETURN` outcomes conservatively (widening incompatible branches to `uint256`).
fn infer_return_types(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<String> {
    let Some(entry_block) = find_entry_block(entry_pc, cfg) else {
        return Vec::new();
    };

    let mut visited: BTreeSet<(usize, State)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, State)> = VecDeque::new();
    let initial = State::default();
    visited.insert((entry_block, initial.clone()));
    queue.push_back((entry_block, initial));

    let mut outcomes: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut steps = 0usize;

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if steps >= MAX_STEPS {
            break;
        }
        steps += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        if block.insn_end > insns.len() || block.insn_start > block.insn_end {
            continue;
        }

        let start_idx = if entry_pc > block.start_pc {
            (block.insn_start..block.insn_end)
                .find(|&index| insns[index].pc == entry_pc)
                .unwrap_or(block.insn_start)
        } else {
            block.insn_start
        };

        let mut halted = false;
        for insn in &insns[start_idx..block.insn_end] {
            match step_insn(&mut state, insn) {
                Step::Next => {}
                Step::HaltReturn(types) => {
                    outcomes.insert(types);
                    halted = true;
                    break;
                }
                Step::HaltVoid => {
                    outcomes.insert(Vec::new());
                    halted = true;
                    break;
                }
                Step::HaltIgnore => {
                    halted = true;
                    break;
                }
            }
        }
        if halted {
            continue;
        }

        for edge in &block.edges {
            let key = (edge.target_pc, state.clone());
            if visited.insert(key) {
                queue.push_back((edge.target_pc, state.clone()));
            }
        }
    }

    merge_outcomes(&outcomes)
}

/// Minimal deterministic assembler for hand-built research fixtures.
struct Asm(Vec<u8>);

impl Asm {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn op(mut self, byte: u8) -> Self {
        self.0.push(byte);
        self
    }

    fn push(mut self, bytes: &[u8]) -> Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.0.push(0x5f + bytes.len() as u8);
        self.0.extend_from_slice(bytes);
        self
    }

    fn push_u64(mut self, value: u64) -> Self {
        if value == 0 {
            self.0.push(0x5f);
            return self;
        }
        let be = value.to_be_bytes();
        let first = be.iter().position(|&byte| byte != 0).unwrap_or(7);
        let bytes = &be[first..];
        self.0.push(0x5f + bytes.len() as u8);
        self.0.extend_from_slice(bytes);
        self
    }

    /// Push `n` bytes of `0xff` (e.g. an unsigned mask).
    fn push_ff(mut self, n: usize) -> Self {
        assert!((1..=32).contains(&n));
        self.0.push(0x5f + n as u8);
        self.0.extend(std::iter::repeat_n(0xffu8, n));
        self
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn infer_code(code: &[u8]) -> Vec<String> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    infer_return_types(0, &insns, &cfg)
}

fn return_slot_body(value_builder: impl FnOnce(Asm) -> Asm) -> Vec<u8> {
    value_builder(Asm::new())
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0xf3)
        .finish()
}

#[test]
fn void_stop_function_returns_empty() {
    let code = Asm::new()
        .push_u64(0x00)
        .op(0x35)
        .push_u64(0x00)
        .op(0x55)
        .op(0x00)
        .finish();
    assert_eq!(infer_code(&code), Vec::<String>::new());
}

#[test]
fn void_return_zero_length_returns_empty() {
    let code = Asm::new().push_u64(0x00).push_u64(0x00).op(0xf3).finish();
    assert_eq!(infer_code(&code), Vec::<String>::new());
}

#[test]
fn total_supply_sload_returns_uint256() {
    let code = return_slot_body(|asm| asm.push_u64(0x02).op(0x54));
    assert_eq!(infer_code(&code), vec!["uint256"]);
}

#[test]
fn owner_masked_address_returns_address() {
    let code = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_ff(20).op(0x16));
    assert_eq!(infer_code(&code), vec!["address"]);
}

#[test]
fn owner_shift_cast_returns_address() {
    let code = return_slot_body(|asm| {
        asm.push_u64(0x00)
            .op(0x54)
            .push_u64(0x60)
            .op(0x1b)
            .push_u64(0x60)
            .op(0x1c)
    });
    assert_eq!(infer_code(&code), vec!["address"]);
}

#[test]
fn caller_returns_address() {
    let code = return_slot_body(|asm| asm.op(0x33));
    assert_eq!(infer_code(&code), vec!["address"]);
}

#[test]
fn paused_masked_iszero_iszero_returns_bool() {
    let code = return_slot_body(|asm| {
        asm.push_u64(0x00)
            .op(0x54)
            .push_u64(0xff)
            .op(0x16)
            .op(0x15)
            .op(0x15)
    });
    assert_eq!(infer_code(&code), vec!["bool"]);
}

#[test]
fn bool_constant_zero_and_one_returns_bool() {
    let zero = return_slot_body(|asm| asm.push_u64(0x00));
    let one = return_slot_body(|asm| asm.push_u64(0x01));
    assert_eq!(infer_code(&zero), vec!["bool"]);
    assert_eq!(infer_code(&one), vec!["bool"]);
}

#[test]
fn decimals_masked_literal_returns_uint8() {
    let code = return_slot_body(|asm| asm.push_u64(0x12).push_u64(0xff).op(0x16));
    assert_eq!(infer_code(&code), vec!["uint8"]);
}

#[test]
fn signextend_returns_signed_int() {
    let code = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0x00).op(0x0b));
    assert_eq!(infer_code(&code), vec!["int8"]);

    let code16 = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0x01).op(0x0b));
    assert_eq!(infer_code(&code16), vec!["int16"]);
}

#[test]
fn shl_224_and_high_mask_return_bytes4() {
    let shifted =
        return_slot_body(|asm| asm.push(&[0xde, 0xad, 0xbe, 0xef]).push_u64(0xe0).op(0x1b));
    assert_eq!(infer_code(&shifted), vec!["bytes4"]);

    let mut high_mask = [0u8; 32];
    high_mask[..4].fill(0xff);
    let masked = return_slot_body(|asm| asm.push_u64(0x1234).push(&high_mask).op(0x16));
    assert_eq!(infer_code(&masked), vec!["bytes4"]);
}

#[test]
fn get_reserves_packed_tuple_returns_three_components() {
    let code = Asm::new()
        // word 0: uint112
        .push_u64(0x00)
        .op(0x54)
        .push_ff(14)
        .op(0x16)
        .push_u64(0x00)
        .op(0x52)
        // word 1: uint112
        .push_u64(0x01)
        .op(0x54)
        .push_ff(14)
        .op(0x16)
        .push_u64(0x20)
        .op(0x52)
        // word 2: uint32
        .push_u64(0x02)
        .op(0x54)
        .push_ff(4)
        .op(0x16)
        .push_u64(0x40)
        .op(0x52)
        .push_u64(0x60)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["uint112", "uint112", "uint32"]);
}

#[test]
fn dynamic_abi_encoded_string_returns_bytes() {
    let mut payload = [0u8; 32];
    payload[..4].copy_from_slice(b"USDC");
    let code = Asm::new()
        // head: offset 0x20
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        // tail length: 4
        .push_u64(0x04)
        .push_u64(0x20)
        .op(0x52)
        // tail payload: "USDC" left-aligned in one word
        .push(&payload)
        .push_u64(0x40)
        .op(0x52)
        .push_u64(0x60)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["bytes"]);
}

#[test]
fn conflicting_return_branches_widen_to_uint256() {
    // 0x00: cond = 1
    // 0x02: target = 0x10
    // 0x04: JUMPI
    // 0x05: fallthrough returns uint256 (SLOAD)
    // 0x10: JUMPDEST, target returns masked address
    let code = Asm::new()
        .push_u64(0x01)
        .push_u64(0x10)
        .op(0x57)
        // fallthrough: uint256 return
        .push_u64(0x00)
        .op(0x54)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0xf3)
        // target at 0x10: address return
        .op(0x5b)
        .push_u64(0x00)
        .op(0x54)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["uint256"]);
}

#[test]
fn empty_malformed_and_cyclic_bytecode_never_panic() {
    let empty_insns = disassemble(&[]);
    let empty_cfg = ControlFlowGraph::build(&empty_insns);
    assert_eq!(
        infer_return_types(0, &empty_insns, &empty_cfg),
        Vec::<String>::new()
    );
    assert_eq!(
        infer_return_types(999, &empty_insns, &empty_cfg),
        Vec::<String>::new()
    );

    // Truncated PUSH at EOF, stack underflow, and unknown opcode.
    let malformed = [0x60, 0x01, 0x01, 0x52, 0xf3, 0x60];
    let malformed_insns = disassemble(&malformed);
    let malformed_cfg = ControlFlowGraph::build(&malformed_insns);
    let first = infer_return_types(0, &malformed_insns, &malformed_cfg);
    let second = infer_return_types(0, &malformed_insns, &malformed_cfg);
    assert_eq!(first, second);

    // Static jump cycle: JUMPDEST; PUSH0; JUMP -> back to JUMPDEST.
    let cyclic = Asm::new().op(0x5b).push_u64(0x00).op(0x56).finish();
    let cyclic_insns = disassemble(&cyclic);
    let cyclic_cfg = ControlFlowGraph::build(&cyclic_insns);
    assert_eq!(
        infer_return_types(0, &cyclic_insns, &cyclic_cfg),
        Vec::<String>::new()
    );
    assert_eq!(
        infer_return_types(0, &cyclic_insns, &cyclic_cfg),
        Vec::<String>::new()
    );

    // Unknown / invalid halting bytes.
    let unknown_insns = disassemble(&[0x0c, 0x00]);
    let unknown_cfg = ControlFlowGraph::build(&unknown_insns);
    assert_eq!(
        infer_return_types(0, &unknown_insns, &unknown_cfg),
        Vec::<String>::new()
    );
}
