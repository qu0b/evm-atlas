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
const MAX_INSN_STEPS: usize = 500_000;
const MAX_VISITED_STATES: usize = 1024;
const MAX_STACK: usize = 1024;
const MAX_MEM_OFFSET: u64 = 1 << 20;
const MAX_MEM_BYTES: usize = 3072;
const MAX_MEM_WORDS: usize = 128;
const MAX_DYNAMIC_WORDS: u64 = 64;

/// Abstract ABI type inferred for a stack/memory value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ty {
    Unknown,
    Bool,
    Address,
    Uint(u16),
    Int(u16),
    /// Right-padded fixed `bytesN` (high `bits` kept, low bits zero).
    BytesN(u16),
}

/// Lightweight provenance for recognizing `SHR(96, SHL(96, x))` address casts and
/// `RETURNDATASIZE`-sized pass-through copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Prov {
    None,
    Shl(u64),
    ReturndataSize,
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

/// Bounded byte-oriented memory plus exact word/type entries for aligned `MSTORE`s.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Memory {
    words: BTreeMap<u64, Value>,
    bytes: BTreeMap<u64, Option<u8>>,
    clobbered: bool,
    forwarded: BTreeSet<u64>,
    forwarded_unknown: bool,
}

impl Memory {
    fn clear_all(&mut self) {
        self.words.clear();
        self.bytes.clear();
        self.forwarded.clear();
        self.forwarded_unknown = false;
        self.clobbered = true;
    }

    fn remove_word_overlaps(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let lower = start.saturating_sub(32);
        let keys: Vec<u64> = self
            .words
            .range(lower..end)
            .filter(|entry| entry.0.saturating_add(32) > start)
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            self.words.remove(&key);
        }
    }

    fn remove_byte_overlaps(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let keys: Vec<u64> = self.bytes.range(start..end).map(|(&k, _)| k).collect();
        for key in keys {
            self.bytes.remove(&key);
        }
    }

    fn remove_forwarded_overlaps(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.forwarded
            .retain(|&offset| !(offset >= start && offset < end));
    }

    fn enforce_caps(&mut self) {
        if self.words.len() > MAX_MEM_WORDS || self.bytes.len() > MAX_MEM_BYTES {
            self.clear_all();
        }
    }

    fn write_word(&mut self, offset: Option<u64>, value: Value) {
        let Some(offset) = offset else {
            self.clear_all();
            return;
        };
        if offset > MAX_MEM_OFFSET {
            self.clear_all();
            return;
        }
        let end = offset.saturating_add(32);
        self.remove_word_overlaps(offset, end);
        self.remove_byte_overlaps(offset, end);
        self.remove_forwarded_overlaps(offset, end);
        if self.words.len() >= MAX_MEM_WORDS || self.bytes.len().saturating_add(32) > MAX_MEM_BYTES
        {
            self.clear_all();
        }
        self.words.insert(offset, value.clone());
        match value.word {
            Some(word) => {
                for (index, byte) in word.iter().enumerate() {
                    self.bytes.insert(offset + index as u64, Some(*byte));
                }
            }
            None => {
                for index in 0..32u64 {
                    self.bytes.insert(offset + index, None);
                }
            }
        }
        self.enforce_caps();
    }

    fn write_byte(&mut self, offset: Option<u64>, value: Value) {
        let Some(offset) = offset else {
            self.clear_all();
            return;
        };
        if offset > MAX_MEM_OFFSET {
            self.clear_all();
            return;
        }
        let lower = offset.saturating_sub(31);
        let keys: Vec<u64> = self
            .words
            .range(lower..=offset)
            .filter(|entry| entry.0.saturating_add(32) > offset)
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            self.words.remove(&key);
        }
        self.forwarded
            .retain(|&forward_start| !(offset >= forward_start && offset < forward_start + 32));
        if self.bytes.len() >= MAX_MEM_BYTES {
            self.clear_all();
        }
        let byte = value.word.map(|word| word[31]);
        self.bytes.insert(offset, byte);
        self.enforce_caps();
    }

    /// Mark `[offset, offset + size)` as unknown (writes/copies/call output).
    fn clobber_range(&mut self, offset: Option<u64>, size: Option<u64>) {
        match (offset, size) {
            (_, Some(0)) => {}
            (Some(offset), Some(size))
                if offset <= MAX_MEM_OFFSET
                    && size <= MAX_MEM_BYTES as u64
                    && offset.saturating_add(size) <= MAX_MEM_OFFSET =>
            {
                let end = offset.saturating_add(size);
                self.remove_word_overlaps(offset, end);
                self.remove_byte_overlaps(offset, end);
                self.remove_forwarded_overlaps(offset, end);
                if self.bytes.len().saturating_add(size as usize) > MAX_MEM_BYTES {
                    self.clear_all();
                    return;
                }
                for index in 0..size {
                    self.bytes.insert(offset + index, None);
                }
                self.enforce_caps();
            }
            _ => self.clear_all(),
        }
    }

    fn read_word(&self, offset: u64) -> Value {
        if offset > MAX_MEM_OFFSET {
            return Value::unknown();
        }
        if let Some(value) = self.words.get(&offset) {
            return value.clone();
        }
        if self.forwarded_unknown
            || self
                .forwarded
                .iter()
                .any(|&f| offset < f.saturating_add(32) && offset.saturating_add(32) > f)
        {
            return Value::unknown();
        }
        let mut word = [0u8; 32];
        for index in 0..32u64 {
            match self.bytes.get(&(offset + index)) {
                Some(Some(byte)) => word[index as usize] = *byte,
                Some(None) => return Value::unknown(),
                None => {
                    if self.clobbered {
                        return Value::unknown();
                    }
                }
            }
        }
        Value::constant(word)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    stack: Vec<Value>,
    memory: Memory,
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

/// Inferred return component; `weak_bool` marks a bare constant 0/1 that is ambiguous
/// between `bool` and any zero value when merged across branches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RetType {
    name: String,
    weak_bool: bool,
}

impl RetType {
    fn strong(ty: Ty) -> Self {
        Self {
            name: type_name(ty),
            weak_bool: false,
        }
    }

    fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            weak_bool: false,
        }
    }

    fn weak_bool() -> Self {
        Self {
            name: "bool".to_string(),
            weak_bool: true,
        }
    }
}

enum Step {
    Next,
    HaltReturn(Vec<RetType>),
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

/// `(1 << bits) - 1` with the ones in the most-significant `bits` positions.
fn high_mask_word(bits: u16) -> [u8; 32] {
    let bits = bits.min(256) as usize;
    let full_bytes = bits / 8;
    let remainder = bits % 8;
    let mut word = [0u8; 32];
    for byte in word.iter_mut().take(full_bytes) {
        *byte = 0xff;
    }
    if remainder > 0 && full_bytes < 32 {
        word[full_bytes] = 0xffu8 << (8 - remainder);
    }
    word
}

fn low_mask_bits(word: &[u8; 32]) -> Option<u16> {
    let mut bits = 0u16;
    for &byte in word.iter().rev() {
        if byte == 0xff {
            bits += 8;
            continue;
        }
        if byte == 0 {
            break;
        }
        let ones = byte.trailing_ones() as u16;
        if byte != (((1u16 << ones) - 1) as u8) {
            return None;
        }
        bits += ones;
        break;
    }
    if *word == mask_word(bits) {
        Some(bits)
    } else {
        None
    }
}

fn high_mask_bits(word: &[u8; 32]) -> Option<u16> {
    let mut bits = 0u16;
    for &byte in word.iter() {
        if byte == 0xff {
            bits += 8;
            continue;
        }
        if byte == 0 {
            break;
        }
        let ones = byte.leading_ones() as u16;
        let mask = if ones >= 8 {
            0xff
        } else {
            0xffu8 << (8 - ones)
        };
        if byte != mask {
            return None;
        }
        bits += ones;
        break;
    }
    if bits > 0 && *word == high_mask_word(bits) {
        Some(bits)
    } else {
        None
    }
}

fn low_mask_type(bits: u16) -> Option<(Ty, u16)> {
    match bits {
        0 => None,
        1 => Some((Ty::Bool, 1)),
        160 => Some((Ty::Address, 160)),
        _ if bits <= 256 && bits.is_multiple_of(8) => Some((Ty::Uint(bits), bits)),
        _ => None,
    }
}

/// Recognize low-bit masks (`uintN`, `bool`, `address`) and right-padded high-bit
/// masks (`bytesN`) as ABI types. Full-width `bytes32` is indistinguishable from
/// `uint256` and therefore stays `uint256`.
fn classify_mask(word: &[u8; 32]) -> Option<(Ty, u16)> {
    if word_is_zero(word) {
        return None;
    }
    if let Some(bits) = low_mask_bits(word) {
        return low_mask_type(bits);
    }
    if let Some(bits) = high_mask_bits(word) {
        if bits == 256 {
            return Some((Ty::Uint(256), 256));
        }
        if bits.is_multiple_of(8) && (8..=248).contains(&bits) {
            return Some((Ty::BytesN(bits), bits));
        }
    }
    None
}

fn ty_width(ty: Ty) -> u16 {
    match ty {
        Ty::Bool => 1,
        Ty::Address => 160,
        Ty::Uint(bits) | Ty::Int(bits) | Ty::BytesN(bits) => bits,
        Ty::Unknown => 0,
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
    Some((*a.word.as_ref()?, *b.word.as_ref()?))
}

fn constant_u64(value: &Value) -> Option<u64> {
    value.word.as_ref().and_then(word_to_u64)
}

fn push_typed(state: &mut State, ty: Ty, word: Option<[u8; 32]>) {
    state.push(Value {
        ty,
        word,
        prov: Prov::None,
    });
}

fn push_numeric(state: &mut State, word: Option<[u8; 32]>) {
    push_typed(state, Ty::Uint(256), word);
}

fn push_bool(state: &mut State, word: Option<[u8; 32]>) {
    push_typed(state, Ty::Bool, word);
}

fn arithmetic_type(a: &Value, b: &Value) -> Ty {
    if matches!(a.ty, Ty::Int(_)) || matches!(b.ty, Ty::Int(_)) {
        Ty::Int(256)
    } else {
        Ty::Uint(256)
    }
}

fn static_ret_type(value: &Value, allow_weak_bool: bool) -> RetType {
    match value.ty {
        Ty::Unknown => match value.word {
            Some(word) if allow_weak_bool && (word_is_zero(&word) || word_is_one(&word)) => {
                RetType::weak_bool()
            }
            _ => RetType::strong(Ty::Uint(256)),
        },
        ty => RetType::strong(ty),
    }
}

fn type_name(ty: Ty) -> String {
    match ty {
        Ty::Bool => "bool".to_string(),
        Ty::Address => "address".to_string(),
        Ty::Uint(bits) => format!("uint{bits}"),
        Ty::Int(bits) => format!("int{bits}"),
        Ty::BytesN(bits) => format!("bytes{}", bits / 8),
        Ty::Unknown => "uint256".to_string(),
    }
}

fn merge_ret_types(a: &RetType, b: &RetType) -> RetType {
    if a == b {
        return a.clone();
    }
    match (a.weak_bool, b.weak_bool) {
        (true, true) => RetType::weak_bool(),
        (true, false) => b.clone(),
        (false, true) => a.clone(),
        (false, false) => RetType::named(merge_types(&a.name, &b.name)),
    }
}

#[derive(Clone, Debug)]
struct TailCandidate {
    ret: RetType,
    priority: u8,
}

fn array_element_name(memory: &Memory, tail_start: u64, length: u64) -> (String, bool) {
    let mut element: Option<RetType> = None;
    let mut typed_evidence = false;
    for index in 0..length {
        let slot = tail_start + 32 + index * 32;
        let value = memory.read_word(slot);
        if value.ty != Ty::Unknown {
            typed_evidence = true;
        }
        let current = static_ret_type(&value, false);
        element = Some(match element {
            Some(previous) => merge_ret_types(&previous, &current),
            None => current,
        });
    }
    let name = element
        .map(|ret| ret.name)
        .unwrap_or_else(|| "uint256".to_string());
    (format!("{name}[]"), typed_evidence)
}

fn tail_candidates(memory: &Memory, tail_start: u64, desired_consumed: u64) -> Vec<TailCandidate> {
    let mut out = Vec::new();
    if desired_consumed < 32 {
        return out;
    }
    let Some(word) = memory.read_word(tail_start).word else {
        return out;
    };
    let Some(length) = word_to_u64(&word) else {
        return out;
    };

    // `bytes`/`string`: 32-byte length word + ceil(length / 32) padded words.
    if length <= desired_consumed
        && let Some(consumed) = length.div_ceil(32).checked_mul(32)
        && let Some(consumed) = consumed.checked_add(32)
        && consumed == desired_consumed
    {
        out.push(TailCandidate {
            ret: RetType::named("bytes"),
            priority: 1,
        });
    }

    // Dynamic array: 32-byte length word + `length` ABI words.
    if length <= MAX_DYNAMIC_WORDS
        && let Some(consumed) = length.checked_mul(32)
        && let Some(consumed) = consumed.checked_add(32)
        && consumed == desired_consumed
    {
        let (name, typed_evidence) = array_element_name(memory, tail_start, length);
        out.push(TailCandidate {
            ret: RetType::named(name),
            priority: if typed_evidence { 2 } else { 0 },
        });
    }

    out.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.ret.name.cmp(&right.ret.name))
    });
    out
}

/// Try to interpret the return buffer as an ABI tuple head with dynamic tail(s).
/// Every tail must lie outside the head, tails must be contiguous, and the final tail
/// must exactly consume the reported return length.
fn infer_dynamic_tuple(
    offset: u64,
    len: u64,
    words: usize,
    memory: &Memory,
) -> Option<Vec<RetType>> {
    for head_words in 1..=words {
        let head_end = (head_words as u64).checked_mul(32)?;
        if head_end > len {
            break;
        }
        let mut head_values = Vec::with_capacity(head_words);
        for index in 0..head_words {
            head_values.push(memory.read_word(offset + index as u64 * 32));
        }

        let mut dynamic_slots: Vec<(usize, u64)> = Vec::new();
        for (index, value) in head_values.iter().enumerate() {
            if !matches!(value.ty, Ty::Unknown | Ty::Uint(_)) {
                continue;
            }
            let Some(target) = value.word.as_ref().and_then(word_to_u64) else {
                continue;
            };
            if target < head_end || !target.is_multiple_of(32) || target >= len {
                continue;
            }
            if target.checked_add(32)? > len {
                continue;
            }
            dynamic_slots.push((index, target));
        }
        if dynamic_slots.is_empty() {
            continue;
        }
        dynamic_slots.sort_by_key(|&(_, target)| target);
        if dynamic_slots[0].1 != head_end {
            continue;
        }
        if dynamic_slots.windows(2).any(|pair| pair[0].1 >= pair[1].1) {
            continue;
        }

        let mut resolved: Vec<(usize, RetType)> = Vec::new();
        let mut valid = true;
        for index in 0..dynamic_slots.len() {
            let (slot, target) = dynamic_slots[index];
            let end = if index + 1 < dynamic_slots.len() {
                dynamic_slots[index + 1].1
            } else {
                len
            };
            let desired = end - target;
            let tail_start = offset.checked_add(target)?;
            let candidates = tail_candidates(memory, tail_start, desired);
            if let Some(candidate) = candidates.into_iter().next() {
                resolved.push((slot, candidate.ret));
            } else {
                valid = false;
                break;
            }
        }
        if !valid {
            continue;
        }

        let mut types = Vec::with_capacity(head_words);
        for (index, value) in head_values.iter().enumerate() {
            if let Some((_, ret)) = resolved.iter().find(|(slot, _)| *slot == index) {
                types.push(ret.clone());
            } else {
                // Bare constant 0/1 is only unique enough to call `bool` in a
                // single-component return context.
                types.push(static_ret_type(value, head_words == 1));
            }
        }
        return Some(types);
    }
    None
}

fn classify_return(offset: &Value, len: &Value, memory: &Memory) -> Vec<RetType> {
    if len.word.as_ref().is_some_and(word_is_zero) {
        return Vec::new();
    }

    // Proxy / wrapper pass-through: RETURNDATACOPY(0, 0, RETURNDATASIZE) followed by
    // RETURN(0, RETURNDATASIZE). The payload is opaque dynamic return data.
    if len.prov == Prov::ReturndataSize {
        let forwarded = match constant_u64(offset) {
            Some(position) => memory.forwarded.contains(&position) || memory.forwarded_unknown,
            None => memory.forwarded_unknown || !memory.forwarded.is_empty(),
        };
        if forwarded {
            return vec![RetType::named("bytes")];
        }
    }

    let Some(len) = constant_u64(len) else {
        if let Some(word) = &len.word
            && !word_is_zero(word)
        {
            // Known constant length that does not fit in u64: oversized byte payload.
            return vec![RetType::named("bytes")];
        }
        return vec![RetType::strong(Ty::Uint(256))];
    };
    if len == 0 {
        return Vec::new();
    }
    if !len.is_multiple_of(32) {
        return vec![RetType::named("bytes")];
    }
    let words = len / 32;
    if words == 0 {
        return Vec::new();
    }
    if words > MAX_DYNAMIC_WORDS {
        return vec![RetType::named("bytes")];
    }
    let Some(offset) = constant_u64(offset) else {
        return vec![RetType::strong(Ty::Uint(256))];
    };
    if offset > MAX_MEM_OFFSET {
        return vec![RetType::strong(Ty::Uint(256)); words as usize];
    }

    if let Some(types) = infer_dynamic_tuple(offset, len, words as usize, memory) {
        return types;
    }

    let mut out = Vec::with_capacity(words as usize);
    for index in 0..words {
        let slot = offset + index * 32;
        let value = memory.read_word(slot);
        out.push(static_ret_type(&value, words == 1));
    }
    out
}

fn step_insn(state: &mut State, insn: &Instruction) -> Step {
    let byte = insn.opcode.byte;
    if insn.opcode.name == "UNKNOWN" {
        return Step::HaltIgnore;
    }
    match byte {
        0x00 => return Step::HaltVoid,
        0xf3 => {
            let offset = state.pop();
            let len = state.pop();
            return Step::HaltReturn(classify_return(&offset, &len, &state.memory));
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
                .map(|position| state.memory.read_word(position))
                .unwrap_or_else(Value::unknown);
            state.push(value);
        }
        0x52 => {
            let offset = state.pop();
            let value = state.pop();
            state.memory.write_word(constant_u64(&offset), value);
        }
        0x53 => {
            let offset = state.pop();
            let value = state.pop();
            state.memory.write_byte(constant_u64(&offset), value);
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
            let dest = state.pop();
            state.pop();
            let size = state.pop();
            if constant_u64(&size) != Some(0) {
                state
                    .memory
                    .clobber_range(constant_u64(&dest), constant_u64(&size));
            }
        }
        0x37 | 0x39 => {
            let dest = state.pop();
            state.pop();
            let size = state.pop();
            if constant_u64(&size) != Some(0) {
                state
                    .memory
                    .clobber_range(constant_u64(&dest), constant_u64(&size));
            }
        }
        0x3c => {
            state.pop();
            let dest = state.pop();
            state.pop();
            let size = state.pop();
            if constant_u64(&size) != Some(0) {
                state
                    .memory
                    .clobber_range(constant_u64(&dest), constant_u64(&size));
            }
        }
        0x3e => {
            let dest = state.pop();
            state.pop();
            let size = state.pop();
            let is_returndata_size = size.prov == Prov::ReturndataSize;
            let dest_const = constant_u64(&dest);
            let size_const = constant_u64(&size);
            if size_const != Some(0) {
                state.memory.clobber_range(dest_const, size_const);
            }
            if is_returndata_size {
                match dest_const {
                    Some(position) if position <= MAX_MEM_OFFSET => {
                        state.memory.forwarded.insert(position);
                    }
                    _ => state.memory.forwarded_unknown = true,
                }
            }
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
        0x3d => {
            state.push(Value {
                ty: Ty::Uint(256),
                word: None,
                prov: Prov::ReturndataSize,
            });
        }
        0x34 | 0x36 | 0x38 | 0x3a | 0x42..=0x48 | 0x4a | 0x58 | 0x59 | 0x5a => {
            state.push(Value::typed(Ty::Uint(256)));
        }
        0x01 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| word_add(&aw, &bw));
            push_typed(state, arithmetic_type(&a, &b), word);
        }
        0x02 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_mul(&aw, &bw));
            push_typed(state, arithmetic_type(&a, &b), word);
        }
        0x03 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).map(|(aw, bw)| word_sub(&aw, &bw));
            push_typed(state, arithmetic_type(&a, &b), word);
        }
        0x04 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_div(&aw, &bw));
            push_numeric(state, word);
        }
        0x05 | 0x07 => {
            state.pop();
            state.pop();
            push_typed(state, Ty::Int(256), None);
        }
        0x06 => {
            let a = state.pop();
            let b = state.pop();
            let word = both_words(&a, &b).and_then(|(aw, bw)| word_mod(&aw, &bw));
            push_numeric(state, word);
        }
        0x08 | 0x09 => {
            state.pop();
            state.pop();
            state.pop();
            push_numeric(state, None);
        }
        0x0a => {
            state.pop();
            state.pop();
            push_numeric(state, None);
        }
        0x0b => {
            let byte_index = state.pop();
            let value = state.pop();
            let index_const = constant_u64(&byte_index);
            let word = match (index_const, value.word.as_ref()) {
                (Some(index), Some(word)) => Some(signextend_word(word, index)),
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
            } else if a.ty == b.ty && a.ty != Ty::Unknown {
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
            let ty = if a.ty == b.ty && a.ty != Ty::Unknown {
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
            let word = match (shift_const, value.word.as_ref()) {
                (Some(amount), Some(word)) => Some(word_shl(word, amount)),
                _ => None,
            };
            let (ty, prov) = match shift_const {
                Some(0) => (value.ty, value.prov),
                Some(amount) if amount < 256 => {
                    let width = 256 - amount;
                    if amount.is_multiple_of(8) && (8..=248).contains(&width) {
                        (Ty::BytesN(width as u16), Prov::Shl(amount))
                    } else {
                        (Ty::Unknown, Prov::Shl(amount))
                    }
                }
                Some(_) => (Ty::Uint(256), Prov::None),
                None => (Ty::Unknown, Prov::None),
            };
            state.push(Value { ty, word, prov });
        }
        0x1c => {
            let shift = state.pop();
            let value = state.pop();
            let shift_const = constant_u64(&shift);
            let word = match (shift_const, value.word.as_ref()) {
                (Some(amount), Some(word)) => Some(word_shr(word, amount)),
                _ => None,
            };
            let ty = match shift_const {
                Some(0) => value.ty,
                Some(amount) => {
                    if let Prov::Shl(inner) = value.prov
                        && inner == amount
                    {
                        let width = 256u64.saturating_sub(amount);
                        if width == 160 {
                            Ty::Address
                        } else if (8..=256).contains(&width) && width.is_multiple_of(8) {
                            Ty::Uint(width as u16)
                        } else {
                            Ty::Uint(256)
                        }
                    } else {
                        Ty::Uint(256)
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
                _ => Ty::Int(256),
            };
            state.push(Value {
                ty,
                word: None,
                prov: Prov::None,
            });
        }
        0xf0 => {
            for _ in 0..3 {
                state.pop();
            }
            state.push(Value::typed(Ty::Address));
        }
        0xf5 => {
            for _ in 0..4 {
                state.pop();
            }
            state.push(Value::typed(Ty::Address));
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            let arity = if byte == 0xf1 || byte == 0xf2 { 7 } else { 6 };
            let mut args = Vec::with_capacity(arity);
            for _ in 0..arity {
                args.push(state.pop());
            }
            let (offset_index, size_index) = if arity == 7 { (5, 6) } else { (4, 5) };
            let out_offset = &args[offset_index];
            let out_size = &args[size_index];
            if constant_u64(out_size) != Some(0) {
                state
                    .memory
                    .clobber_range(constant_u64(out_offset), constant_u64(out_size));
            }
            state.push(Value::typed(Ty::Uint(256)));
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
    if let (Some(a_elem), Some(b_elem)) = (a.strip_suffix("[]"), b.strip_suffix("[]")) {
        return format!("{}[]", merge_types(a_elem, b_elem));
    }
    "uint256".to_string()
}

fn uint_bits(name: &str) -> Option<u16> {
    name.strip_prefix("uint")?.parse::<u16>().ok()
}

fn int_bits(name: &str) -> Option<u16> {
    name.strip_prefix("int")?.parse::<u16>().ok()
}

fn merge_outcomes(outcomes: &BTreeSet<Vec<RetType>>) -> Vec<String> {
    let non_void: Vec<&Vec<RetType>> = outcomes.iter().filter(|types| !types.is_empty()).collect();
    if non_void.is_empty() {
        return Vec::new();
    }
    let max_len = non_void.iter().map(|types| types.len()).max().unwrap_or(0);
    if non_void.iter().any(|types| types.len() != max_len) {
        return vec!["uint256".to_string(); max_len];
    }
    let mut merged: Vec<RetType> = non_void[0].clone();
    for types in non_void.iter().skip(1) {
        for (slot, ty) in merged.iter_mut().zip(types.iter()) {
            *slot = merge_ret_types(slot, ty);
        }
    }
    merged.into_iter().map(|ret| ret.name).collect()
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

    let mut outcomes: BTreeSet<Vec<RetType>> = BTreeSet::new();
    let mut steps = 0usize;
    let mut insn_steps = 0usize;

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if steps >= MAX_STEPS || insn_steps >= MAX_INSN_STEPS {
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
            if insn_steps >= MAX_INSN_STEPS {
                halted = true;
                break;
            }
            insn_steps += 1;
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

        if visited.len() >= MAX_VISITED_STATES {
            continue;
        }
        for edge in &block.edges {
            if visited.len() >= MAX_VISITED_STATES {
                break;
            }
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

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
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
#[test]
fn multi_branch_address_and_address_zero_merge_to_address() {
    // Branch A returns address(0) (bare constant zero), branch B returns a masked CALLER.
    // The ambiguous constant-zero branch must not turn the merged result into uint256.
    let zero_branch = Asm::new()
        .push_u64(0x00)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    let jumpi_len = 5usize;
    let target = jumpi_len + zero_branch.len();
    let address_branch = Asm::new()
        .op(0x5b)
        .op(0x33)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    let mut code = Asm::new()
        .push_u64(0x01)
        .push_u64(target as u64)
        .op(0x57)
        .raw(&zero_branch)
        .finish();
    code.extend_from_slice(&address_branch);
    assert_eq!(infer_code(&code), vec!["address"]);
}

#[test]
fn high_mask_bytes_n_versus_low_mask_uint_n() {
    let mut mask4 = [0u8; 32];
    mask4[..4].fill(0xff);
    let bytes4 = return_slot_body(|asm| asm.push_u64(0x1234).push(&mask4).op(0x16));
    assert_eq!(infer_code(&bytes4), vec!["bytes4"]);

    let mut mask8 = [0u8; 32];
    mask8[..8].fill(0xff);
    let bytes8 = return_slot_body(|asm| asm.push_u64(0x12345678).push(&mask8).op(0x16));
    assert_eq!(infer_code(&bytes8), vec!["bytes8"]);

    let uint32 = return_slot_body(|asm| asm.push_u64(0x12345678).push_ff(4).op(0x16));
    assert_eq!(infer_code(&uint32), vec!["uint32"]);

    let uint64 = return_slot_body(|asm| asm.push_u64(0x12345678).push_ff(8).op(0x16));
    assert_eq!(infer_code(&uint64), vec!["uint64"]);
}

#[test]
fn signextend_signed_widths_and_signed_division() {
    let int128 = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0x0f).op(0x0b));
    assert_eq!(infer_code(&int128), vec!["int128"]);

    let int256 = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0x1f).op(0x0b));
    assert_eq!(infer_code(&int256), vec!["int256"]);

    let sdiv = return_slot_body(|asm| asm.push_u64(0x0a).push_u64(0x03).op(0x05));
    assert_eq!(infer_code(&sdiv), vec!["int256"]);
}

#[test]
fn arithmetic_shifts_do_not_falsely_narrow_uint_or_int() {
    let shr = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0xf8).op(0x1c));
    assert_eq!(infer_code(&shr), vec!["uint256"]);

    let sar = return_slot_body(|asm| asm.push_u64(0x00).op(0x54).push_u64(0x08).op(0x1d));
    assert_eq!(infer_code(&sar), vec!["int256"]);
}

#[test]
fn returndatacopy_passthrough_proxy_returns_bytes() {
    let code = Asm::new()
        .op(0x3d) // RETURNDATASIZE (size)
        .push_u64(0x00) // returndata source offset
        .push_u64(0x00) // destination memory offset
        .op(0x3e) // RETURNDATACOPY
        .op(0x3d) // RETURNDATASIZE (return length)
        .push_u64(0x00) // return offset
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["bytes"]);
    assert_eq!(infer_code(&code), vec!["bytes"]);
}

#[test]
fn dynamic_abi_empty_string_uint_array_and_address_array() {
    let empty_string = Asm::new()
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x00)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&empty_string), vec!["bytes"]);

    let uint_array = Asm::new()
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x02)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x01)
        .op(0x54)
        .push_u64(0x40)
        .op(0x52)
        .push_u64(0x02)
        .op(0x54)
        .push_u64(0x60)
        .op(0x52)
        .push_u64(0x80)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&uint_array), vec!["uint256[]"]);

    let address_array = Asm::new()
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x02)
        .push_u64(0x20)
        .op(0x52)
        .op(0x33)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x40)
        .op(0x52)
        .op(0x30)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x60)
        .op(0x52)
        .push_u64(0x80)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&address_array), vec!["address[]"]);
}

#[test]
fn dynamic_tuple_address_string_merges_components() {
    let mut payload = [0u8; 32];
    payload[..2].copy_from_slice(b"hi");
    let code = Asm::new()
        .op(0x33)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x40)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x02)
        .push_u64(0x40)
        .op(0x52)
        .push(&payload)
        .push_u64(0x60)
        .op(0x52)
        .push_u64(0x80)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["address", "bytes"]);
}

#[test]
fn fixed_multi_word_tuples_not_misread_as_dynamic_bytes() {
    let two_word = Asm::new()
        .push_u64(0x07)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x09)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&two_word), vec!["uint256", "uint256"]);

    let zero_word_pair = Asm::new()
        .push_u64(0x00)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x00)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x40)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&zero_word_pair), vec!["uint256", "uint256"]);

    let three_word = Asm::new()
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x2a)
        .push_u64(0x20)
        .op(0x52)
        .push_u64(0x07)
        .push_u64(0x40)
        .op(0x52)
        .push_u64(0x60)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(
        infer_code(&three_word),
        vec!["uint256", "uint256", "uint256"]
    );
}

#[test]
fn free_memory_pointer_return_buffer_is_resolved() {
    // MSTORE(0x40, 0x80); store masked CALLER at MLOAD(0x40); RETURN(MLOAD(0x40), 0x20).
    let code = Asm::new()
        .push_u64(0x80)
        .push_u64(0x40)
        .op(0x52)
        .op(0x33)
        .push_ff(20)
        .op(0x16)
        .push_u64(0x40)
        .op(0x51)
        .op(0x52)
        .push_u64(0x20)
        .push_u64(0x40)
        .op(0x51)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&code), vec!["address"]);
}

#[test]
fn adversarial_return_sizes_bytewise_buffers_and_24k_code_are_bounded() {
    let max_len = [0xffu8; 32];
    let huge_len = Asm::new().push(&max_len).push_u64(0x00).op(0xf3).finish();
    assert_eq!(infer_code(&huge_len), vec!["bytes"]);

    let far_offset = Asm::new()
        .push_u64(0x20)
        .push_u64(u64::MAX)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&far_offset), vec!["uint256"]);

    // Byte-wise MSTORE8 construction of a padded dynamic payload.
    let bytewise = Asm::new()
        .push_u64(0x20)
        .push_u64(0x00)
        .op(0x52)
        .push_u64(0x02)
        .push_u64(0x20)
        .op(0x52)
        .push(b"o")
        .push_u64(0x40)
        .op(0x53)
        .push(b"k")
        .push_u64(0x41)
        .op(0x53)
        .push_u64(0x60)
        .push_u64(0x00)
        .op(0xf3)
        .finish();
    assert_eq!(infer_code(&bytewise), vec!["bytes"]);

    // 24 KiB single-block preamble then a static return.
    let mut big = Vec::with_capacity(24 * 1024 + 16);
    for _ in 0..(24 * 1024 / 2) {
        big.push(0x58); // PC
        big.push(0x50); // POP
    }
    big.extend_from_slice(
        &Asm::new()
            .push_u64(0x2a)
            .push_u64(0x00)
            .op(0x52)
            .push_u64(0x20)
            .push_u64(0x00)
            .op(0xf3)
            .finish(),
    );
    let first = infer_code(&big);
    let second = infer_code(&big);
    assert_eq!(first, second);
    assert_eq!(first, vec!["uint256"]);
}
