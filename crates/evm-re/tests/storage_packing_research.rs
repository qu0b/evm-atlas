//! Stage-3 research prototype: recover packed Solidity storage-slot layouts.
//!
//! This is a self-contained, deterministic static analyzer built only on top of
//! `evm_re::{disassemble, ControlFlowGraph}`. It recognizes packed field reads
//! expressed through `AND`/`SHR`/`DIV`/`SHL`/`SIGNEXTEND` and packed
//! read-modify-write `SSTORE` updates using a clear-and-insert bit mask.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::BTreeMap;

const AND: u8 = 0x16;
const OR: u8 = 0x17;
const XOR: u8 = 0x18;
const NOT: u8 = 0x19;
const ISZERO: u8 = 0x15;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const DIV: u8 = 0x04;
const MUL: u8 = 0x02;
const SIGNEXTEND: u8 = 0x0b;
const KECCAK256: u8 = 0x20;
const MSTORE: u8 = 0x52;

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_EXPR_NODES: u32 = 512;

/// Inferred Solidity type of a packed storage field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldType {
    Address,
    Bool,
    Bytes(u32),
    Int(u32),
    Uint(u32),
}

/// Two recovered fields in the same slot whose bit ranges intersect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldOverlap {
    pub slot: u64,
    pub first: PackedField,
    pub second: PackedField,
}

/// A recovered storage field within a 256-bit storage slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedField {
    pub slot: u64,
    pub byte_offset: u32,
    pub bit_width: u32,
    pub field_type: FieldType,
    pub read: bool,
    pub written: bool,
}

/// Minimal 256-bit unsigned word, stored as four little-endian 64-bit limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Word([u64; 4]);

impl Word {
    const ZERO: Self = Self([0; 4]);
    const ALL: Self = Self([u64::MAX; 4]);

    fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(chunk);
        }
        Self(limbs)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    fn count_ones(self) -> u32 {
        self.0.iter().map(|limb| limb.count_ones()).sum()
    }

    fn trailing_zeros(self) -> u32 {
        for (i, &limb) in self.0.iter().enumerate() {
            if limb != 0 {
                return i as u32 * 64 + limb.trailing_zeros();
            }
        }
        256
    }

    fn low_mask(width: u32) -> Self {
        if width >= 256 {
            return Self([u64::MAX; 4]);
        }
        if width == 0 {
            return Self::ZERO;
        }
        let full = (width / 64) as usize;
        let rem = width % 64;
        let mut limbs = [0u64; 4];
        for limb in limbs.iter_mut().take(full) {
            *limb = u64::MAX;
        }
        if rem > 0 {
            limbs[full] = (1u64 << rem) - 1;
        }
        Self(limbs)
    }

    /// True if the set bits form exactly one contiguous run (not necessarily
    /// starting at bit zero).
    fn is_contiguous_ones(self) -> bool {
        let ones = self.count_ones();
        if ones == 0 {
            return false;
        }
        self.shr(self.trailing_zeros()) == Self::low_mask(ones)
    }

    /// Mask with bits `>= bit` set (clamped to the 256-bit word).
    fn ge_mask(bit: u32) -> Self {
        if bit == 0 {
            Self::ALL
        } else if bit >= 256 {
            Self::ZERO
        } else {
            Self::low_mask(bit).not()
        }
    }

    fn not(self) -> Self {
        Self(self.0.map(|limb| !limb))
    }

    fn and(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & other.0[i]))
    }

    fn or(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | other.0[i]))
    }

    fn xor(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] ^ other.0[i]))
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().skip(word_shift) {
            let src = i - word_shift;
            *slot = if bit_shift == 0 {
                self.0[src]
            } else {
                self.0[src] << bit_shift
            };
            if bit_shift != 0 && src > 0 {
                *slot |= self.0[src - 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().take(4 - word_shift) {
            let src = i + word_shift;
            *slot = if bit_shift == 0 {
                self.0[src]
            } else {
                self.0[src] >> bit_shift
            };
            if bit_shift != 0 && src + 1 < 4 {
                *slot |= self.0[src + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }
}

/// Symbolic expression tree preserved while lifting one basic block.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const(Word),
    Unknown,
    SLoad(Box<Expr>),
    /// Canonical operand order: for `SHL`/`SHR`/`SAR` `lhs` is the value and
    /// `rhs` is the shift amount; for `DIV`/`SUB`/`MOD` `lhs` is the dividend,
    /// minuend or numerator and `rhs` is the second operand.
    Binary {
        op: u8,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unary {
        op: u8,
        arg: Box<Expr>,
    },
    Apply {
        op: u8,
        args: Vec<Expr>,
    },
    /// Storage slot of a mapping entry: `keccak256(key, base_slot)`.
    KeccakSlot {
        key: Box<Expr>,
        base: Box<Expr>,
    },
}

#[derive(Debug, Default, Clone, Copy)]
struct FieldAccum {
    read: bool,
    written: bool,
    bool_hint: bool,
    signed_hint: bool,
    bytes_hint: bool,
}

/// Recover the deterministic list of packed storage fields for `bytecode`.
pub fn recover_packed_fields(bytecode: &[u8]) -> Vec<PackedField> {
    recover_packed_fields_with_warnings(bytecode).0
}

/// Recover packed fields plus any same-slot bit-range overlap warnings.
pub fn recover_packed_fields_with_warnings(
    bytecode: &[u8],
) -> (Vec<PackedField>, Vec<FieldOverlap>) {
    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    let mut accum: BTreeMap<(u64, u32, u32), FieldAccum> = BTreeMap::new();

    for block_pc in cfg.reachable_from(0, MAX_REACHABLE_BLOCKS) {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            lift_block(&insns[block.insn_start..block.insn_end], &mut accum);
        }
    }

    let fields: Vec<PackedField> = accum
        .into_iter()
        .map(|((slot, byte_offset, bit_width), state)| {
            let field_type = if state.signed_hint {
                FieldType::Int(bit_width)
            } else if bit_width == 8 && state.bool_hint {
                FieldType::Bool
            } else if state.bytes_hint {
                FieldType::Bytes(bit_width)
            } else if bit_width == 160 {
                FieldType::Address
            } else {
                FieldType::Uint(bit_width)
            };
            PackedField {
                slot,
                byte_offset,
                bit_width,
                field_type,
                read: state.read,
                written: state.written,
            }
        })
        .collect();
    let warnings = find_field_overlaps(&fields);
    (fields, warnings)
}

/// Deterministically report fields in the same slot whose bit ranges overlap.
pub fn find_field_overlaps(fields: &[PackedField]) -> Vec<FieldOverlap> {
    let mut sorted: Vec<&PackedField> = fields.iter().collect();
    sorted.sort_by_key(|field| {
        let start = u64::from(field.byte_offset) * 8;
        let end = start + u64::from(field.bit_width);
        (field.slot, start, end, field.bit_width)
    });

    let mut warnings = Vec::new();
    let mut active: Option<&PackedField> = None;
    for field in sorted {
        let start = u64::from(field.byte_offset) * 8;
        let end = start + u64::from(field.bit_width);
        if let Some(previous) = active {
            let prev_start = u64::from(previous.byte_offset) * 8;
            let prev_end = prev_start + u64::from(previous.bit_width);
            if field.slot == previous.slot
                && field.bit_width > 0
                && previous.bit_width > 0
                && start < prev_end
                && prev_start < end
            {
                warnings.push(FieldOverlap {
                    slot: field.slot,
                    first: *previous,
                    second: *field,
                });
            }
            if field.slot == previous.slot && end <= prev_end {
                continue;
            }
        }
        active = Some(field);
    }
    warnings
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn expr_size_within(expr: &Expr, limit: u32) -> u32 {
    let mut count = 0u32;
    let mut pending = vec![expr];
    while let Some(current) = pending.pop() {
        if count >= limit {
            return limit + 1;
        }
        count += 1;
        match current {
            Expr::Const(_) | Expr::Unknown => {}
            Expr::SLoad(slot) => pending.push(slot),
            Expr::Binary { lhs, rhs, .. } => {
                pending.push(lhs);
                pending.push(rhs);
            }
            Expr::Unary { arg, .. } => pending.push(arg),
            Expr::Apply { args, .. } => pending.extend(args.iter()),
            Expr::KeccakSlot { key, base } => {
                pending.push(key);
                pending.push(base);
            }
        }
    }
    count
}

fn slot_identity(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(word) => word.to_u64(),
        Expr::KeccakSlot { base, .. } => slot_identity(base),
        _ => None,
    }
}

fn lift_block(insns: &[Instruction], accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>) {
    let mut stack: Vec<Expr> = Vec::new();
    let mut memory: BTreeMap<u64, Expr> = BTreeMap::new();

    for insn in insns {
        let op = insn.opcode.byte;
        match op {
            0x5f => stack.push(Expr::Const(Word::ZERO)),
            0x60..=0x7f => {
                let word = insn
                    .imm_as_word32()
                    .map(Word::from_be_bytes)
                    .unwrap_or(Word::ZERO);
                stack.push(Expr::Const(word));
            }
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize;
                let value = if stack.len() > depth {
                    let source = &stack[stack.len() - 1 - depth];
                    if expr_size_within(source, MAX_EXPR_NODES) > MAX_EXPR_NODES {
                        Expr::Unknown
                    } else {
                        source.clone()
                    }
                } else {
                    Expr::Unknown
                };
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let value = pop(&mut stack);
                extract_reads_into(&value, false, accum);
            }
            0x54 => {
                let slot = pop(&mut stack);
                extract_reads_into(&slot, false, accum);
                let load = Expr::SLoad(Box::new(slot));
                if expr_size_within(&load, MAX_EXPR_NODES) > MAX_EXPR_NODES {
                    stack.push(Expr::Unknown);
                } else {
                    stack.push(load);
                }
            }
            0x55 => {
                let slot = pop(&mut stack);
                let value = pop(&mut stack);
                handle_sstore(&slot, &value, accum);
            }
            MSTORE => {
                let offset = pop(&mut stack);
                let value = pop(&mut stack);
                extract_reads_into(&value, false, accum);
                if let Some(offset) = const_u64(&offset) {
                    let end = offset.saturating_add(32);
                    let start = offset.saturating_sub(31);
                    let stale: Vec<u64> = memory.range(start..end).map(|(key, _)| *key).collect();
                    for key in stale {
                        memory.remove(&key);
                    }
                    if expr_size_within(&value, MAX_EXPR_NODES) <= MAX_EXPR_NODES {
                        memory.insert(offset, value);
                    }
                }
            }
            KECCAK256 => {
                let offset = pop(&mut stack);
                let size = pop(&mut stack);
                extract_reads_into(&offset, false, accum);
                extract_reads_into(&size, false, accum);
                let mut hashed = Expr::Apply {
                    op,
                    args: vec![offset.clone(), size.clone()],
                };
                if let (Some(offset), Some(size)) = (const_u64(&offset), const_u64(&size))
                    && size == 64
                    && let Some(base_offset) = offset.checked_add(32)
                    && let (Some(key), Some(base)) = (memory.get(&offset), memory.get(&base_offset))
                {
                    hashed = Expr::KeccakSlot {
                        key: Box::new(key.clone()),
                        base: Box::new(base.clone()),
                    };
                }
                if expr_size_within(&hashed, MAX_EXPR_NODES) > MAX_EXPR_NODES {
                    stack.push(Expr::Unknown);
                } else {
                    stack.push(hashed);
                }
            }
            ISZERO | NOT => {
                let arg = pop(&mut stack);
                if expr_size_within(&arg, MAX_EXPR_NODES) >= MAX_EXPR_NODES {
                    extract_reads_into(&arg, false, accum);
                    stack.push(Expr::Unknown);
                } else {
                    stack.push(combine_unary(op, arg));
                }
            }
            0x01 | 0x02 | 0x03 | DIV | 0x05 | 0x06 | 0x07 | 0x0a | SIGNEXTEND | 0x10 | 0x11
            | 0x12 | 0x13 | 0x14 | AND | OR | XOR | 0x1a | SHL | SHR | 0x1d => {
                let top = pop(&mut stack);
                let second = pop(&mut stack);
                let top_size = expr_size_within(&top, MAX_EXPR_NODES);
                let second_size = expr_size_within(&second, MAX_EXPR_NODES);
                if top_size.saturating_add(second_size) >= MAX_EXPR_NODES {
                    extract_reads_into(&top, false, accum);
                    extract_reads_into(&second, false, accum);
                    stack.push(Expr::Unknown);
                } else {
                    stack.push(combine_binary(op, top, second));
                }
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                let mut args = Vec::with_capacity(inputs);
                for _ in 0..inputs {
                    args.push(pop(&mut stack));
                }
                if outputs > 0 {
                    let expr = Expr::Apply { op, args };
                    if expr_size_within(&expr, MAX_EXPR_NODES) > MAX_EXPR_NODES {
                        stack.push(Expr::Unknown);
                    } else {
                        stack.push(expr);
                    }
                } else {
                    for arg in &args {
                        extract_reads_into(arg, false, accum);
                    }
                }
            }
        }
    }

    for expr in &stack {
        extract_reads_into(expr, false, accum);
    }
}

fn combine_binary(op: u8, top: Expr, second: Expr) -> Expr {
    let (lhs, rhs) = match op {
        SHL | SHR | 0x1d => (second, top),
        _ => (top, second),
    };
    if let (Expr::Const(a), Expr::Const(b)) = (&lhs, &rhs)
        && let Some(folded) = fold_binary(op, *a, *b)
    {
        return folded;
    }
    Expr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn combine_unary(op: u8, arg: Expr) -> Expr {
    match (op, &arg) {
        (ISZERO, Expr::Const(word)) => Expr::Const(if word.is_zero() {
            Word::from_u64(1)
        } else {
            Word::ZERO
        }),
        (NOT, Expr::Const(word)) => Expr::Const(word.not()),
        _ => Expr::Unary {
            op,
            arg: Box::new(arg),
        },
    }
}

fn fold_binary(op: u8, lhs: Word, rhs: Word) -> Option<Expr> {
    let word = match op {
        DIV => {
            if rhs.is_zero() {
                Word::ZERO
            } else if rhs.count_ones() == 1 {
                lhs.shr(rhs.trailing_zeros())
            } else {
                return None;
            }
        }
        AND => lhs.and(rhs),
        OR => lhs.or(rhs),
        XOR => lhs.xor(rhs),
        SHL => {
            let shift = rhs.to_u64().unwrap_or(u64::MAX);
            if shift >= 256 {
                Word::ZERO
            } else {
                lhs.shl(shift as u32)
            }
        }
        SHR => {
            let shift = rhs.to_u64().unwrap_or(u64::MAX);
            if shift >= 256 {
                Word::ZERO
            } else {
                lhs.shr(shift as u32)
            }
        }
        _ => return None,
    };
    Some(Expr::Const(word))
}

fn const_word(expr: &Expr) -> Option<Word> {
    match expr {
        Expr::Const(word) => Some(*word),
        _ => None,
    }
}

fn const_u64(expr: &Expr) -> Option<u64> {
    const_word(expr)?.to_u64()
}

fn const_shift(expr: &Expr) -> Option<ShiftAmount> {
    let word = const_word(expr)?;
    match word.to_u64() {
        Some(value) if value < 256 => Some(ShiftAmount::Bits(value as u32)),
        _ => Some(ShiftAmount::TooLarge),
    }
}

#[derive(Debug, Clone, Copy)]
enum ShiftAmount {
    Bits(u32),
    TooLarge,
}

fn const_power_two_shift(word: Word) -> Option<u32> {
    if word.count_ones() != 1 {
        return None;
    }
    let shift = word.trailing_zeros();
    (shift < 256).then_some(shift)
}

fn record_read(
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
    slot: u64,
    byte_offset: u32,
    bit_width: u32,
    bool_hint: bool,
    signed_hint: bool,
    bytes_hint: bool,
) {
    let entry = accum.entry((slot, byte_offset, bit_width)).or_default();
    entry.read = true;
    entry.bool_hint |= bool_hint;
    entry.signed_hint |= signed_hint;
    entry.bytes_hint |= bytes_hint;
}

/// A bit range in the original slot read by an expression derived from `SLOAD`.
#[derive(Debug, Clone, Copy)]
struct FieldSpec {
    slot: u64,
    /// Original slot bits that influence the expression value.
    support: Word,
    /// Original slot bit corresponding to value bit zero.
    value_pos: i32,
    signed: bool,
    left_aligned: bool,
}

enum FieldClass {
    Field(FieldSpec),
    Zero,
    Unsupported,
}

fn map_value_mask(mask: Word, value_pos: i32) -> Word {
    if value_pos >= 0 {
        let shift = value_pos.unsigned_abs();
        if shift >= 256 {
            Word::ZERO
        } else {
            mask.shl(shift)
        }
    } else {
        let shift = value_pos.unsigned_abs();
        if shift >= 256 {
            Word::ZERO
        } else {
            mask.shr(shift)
        }
    }
}

fn finalize_field(spec: FieldSpec) -> FieldClass {
    if spec.support.is_zero() {
        FieldClass::Zero
    } else if spec.support.is_contiguous_ones() {
        FieldClass::Field(spec)
    } else {
        FieldClass::Unsupported
    }
}

fn apply_shr(spec: FieldSpec, shift: u32) -> FieldClass {
    let new_pos = spec.value_pos.saturating_add(shift as i32);
    if new_pos >= 256 {
        return FieldClass::Zero;
    }
    let support = if new_pos <= 0 {
        spec.support
    } else {
        spec.support.and(Word::ge_mask(new_pos as u32))
    };
    finalize_field(FieldSpec {
        support,
        value_pos: new_pos,
        ..spec
    })
}

fn apply_shl(spec: FieldSpec, shift: u32) -> FieldClass {
    let cutoff = spec.value_pos + (256 - shift as i32);
    let mut support = spec.support;
    if cutoff <= 0 {
        return FieldClass::Zero;
    }
    if cutoff < 256 {
        support = support.and(Word::low_mask(cutoff as u32));
    }
    let left_aligned = spec.left_aligned || ((8..=248).contains(&shift) && shift.is_multiple_of(8));
    finalize_field(FieldSpec {
        support,
        value_pos: spec.value_pos - shift as i32,
        left_aligned,
        ..spec
    })
}

fn classify_and(expr: &Expr, mask: Word, depth: u32) -> FieldClass {
    if mask.is_zero() {
        return FieldClass::Zero;
    }
    match classify_field_depth(expr, depth + 1) {
        FieldClass::Field(spec) => {
            let mapped = map_value_mask(mask, spec.value_pos);
            let support = spec.support.and(mapped);
            finalize_field(FieldSpec { support, ..spec })
        }
        FieldClass::Zero => FieldClass::Zero,
        FieldClass::Unsupported => FieldClass::Unsupported,
    }
}

fn classify_field_depth(expr: &Expr, depth: u32) -> FieldClass {
    if depth > MAX_EXPR_NODES {
        return FieldClass::Unsupported;
    }
    match expr {
        Expr::SLoad(slot) => match slot_identity(slot) {
            Some(slot) => FieldClass::Field(FieldSpec {
                slot,
                support: Word::ALL,
                value_pos: 0,
                signed: false,
                left_aligned: false,
            }),
            None => FieldClass::Unsupported,
        },
        Expr::Binary { op, lhs, rhs } => match *op {
            SHR => match const_shift(rhs) {
                Some(ShiftAmount::TooLarge) => FieldClass::Zero,
                Some(ShiftAmount::Bits(shift)) => match classify_field_depth(lhs, depth + 1) {
                    FieldClass::Field(spec) => apply_shr(spec, shift),
                    other => other,
                },
                None => FieldClass::Unsupported,
            },
            DIV => {
                let (divisor_word, value_expr) = match (const_word(lhs), const_word(rhs)) {
                    (_, Some(divisor)) => (divisor, lhs.as_ref()),
                    (Some(divisor), None) => (divisor, rhs.as_ref()),
                    _ => return FieldClass::Unsupported,
                };
                if divisor_word.is_zero() {
                    return FieldClass::Zero;
                }
                let Some(shift) = const_power_two_shift(divisor_word) else {
                    return FieldClass::Unsupported;
                };
                match classify_field_depth(value_expr, depth + 1) {
                    FieldClass::Field(spec) => apply_shr(spec, shift),
                    other => other,
                }
            }
            SHL => match const_shift(rhs) {
                Some(ShiftAmount::TooLarge) => FieldClass::Zero,
                Some(ShiftAmount::Bits(shift)) => match classify_field_depth(lhs, depth + 1) {
                    FieldClass::Field(spec) => apply_shl(spec, shift),
                    other => other,
                },
                None => FieldClass::Unsupported,
            },
            AND => match (const_word(lhs), const_word(rhs)) {
                (Some(mask), None) => classify_and(rhs, mask, depth),
                (None, Some(mask)) => classify_and(lhs, mask, depth),
                (Some(left), Some(right)) => {
                    if left.and(right).is_zero() {
                        FieldClass::Zero
                    } else {
                        FieldClass::Unsupported
                    }
                }
                (None, None) => FieldClass::Unsupported,
            },
            SIGNEXTEND => {
                let (byte_word, value_expr) = match (const_word(lhs), const_word(rhs)) {
                    (Some(byte_word), _) => (byte_word, rhs.as_ref()),
                    (None, Some(byte_word)) => (byte_word, lhs.as_ref()),
                    (None, None) => return FieldClass::Unsupported,
                };
                let byte_index = byte_word.to_u64().unwrap_or(u64::MAX);
                let sign_width = if byte_index >= 31 {
                    256
                } else {
                    (byte_index as u32 + 1) * 8
                };
                match classify_field_depth(value_expr, depth + 1) {
                    FieldClass::Field(spec) => {
                        let mapped = map_value_mask(Word::low_mask(sign_width), spec.value_pos);
                        let support = spec.support.and(mapped);
                        finalize_field(FieldSpec {
                            support,
                            signed: true,
                            ..spec
                        })
                    }
                    other => other,
                }
            }
            _ => FieldClass::Unsupported,
        },
        _ => FieldClass::Unsupported,
    }
}

fn record_field_spec(
    spec: FieldSpec,
    bool_hint: bool,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) {
    if spec.support.is_zero() || !spec.support.is_contiguous_ones() {
        return;
    }
    let start = spec.support.trailing_zeros();
    let width = spec.support.count_ones();
    if width == 0 || start >= 256 || start.saturating_add(width) > 256 {
        return;
    }
    record_read(
        accum,
        spec.slot,
        start / 8,
        width,
        bool_hint,
        spec.signed,
        spec.left_aligned,
    );
}

fn extract_reads_into(
    expr: &Expr,
    bool_hint: bool,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) {
    extract_reads_depth(expr, bool_hint, accum, 0);
}

fn extract_nested_slot_reads(
    expr: &Expr,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
    depth: u32,
) {
    if depth > MAX_EXPR_NODES {
        return;
    }
    match expr {
        Expr::Const(_) | Expr::Unknown => {}
        Expr::SLoad(slot) => extract_reads_depth(slot, false, accum, depth + 1),
        Expr::Unary { arg, .. } => extract_nested_slot_reads(arg, accum, depth + 1),
        Expr::Binary { lhs, rhs, .. } => {
            extract_nested_slot_reads(lhs, accum, depth + 1);
            extract_nested_slot_reads(rhs, accum, depth + 1);
        }
        Expr::Apply { args, .. } => {
            for arg in args {
                extract_nested_slot_reads(arg, accum, depth + 1);
            }
        }
        Expr::KeccakSlot { key, base } => {
            extract_nested_slot_reads(key, accum, depth + 1);
            extract_nested_slot_reads(base, accum, depth + 1);
        }
    }
}

fn extract_reads_depth(
    expr: &Expr,
    bool_hint: bool,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
    depth: u32,
) {
    if depth > MAX_EXPR_NODES {
        return;
    }
    match classify_field_depth(expr, depth) {
        FieldClass::Field(spec) => {
            record_field_spec(spec, bool_hint, accum);
            extract_nested_slot_reads(expr, accum, depth + 1);
            return;
        }
        FieldClass::Zero => return,
        FieldClass::Unsupported => {}
    }

    match expr {
        Expr::Const(_) | Expr::Unknown => {}
        Expr::SLoad(slot) => extract_reads_depth(slot, bool_hint, accum, depth + 1),
        Expr::Unary { op: ISZERO, arg } => {
            let is_double = matches!(arg.as_ref(), Expr::Unary { op: ISZERO, .. });
            extract_reads_depth(arg, bool_hint || is_double, accum, depth + 1);
        }
        Expr::Unary { arg, .. } => extract_reads_depth(arg, bool_hint, accum, depth + 1),
        Expr::Binary { lhs, rhs, .. } => {
            extract_reads_depth(lhs, bool_hint, accum, depth + 1);
            extract_reads_depth(rhs, false, accum, depth + 1);
        }
        Expr::Apply { args, .. } => {
            for arg in args {
                extract_reads_depth(arg, bool_hint, accum, depth + 1);
            }
        }
        Expr::KeccakSlot { key, base } => {
            extract_reads_depth(key, bool_hint, accum, depth + 1);
            extract_reads_depth(base, false, accum, depth + 1);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WriteSupport {
    support: Word,
    bool_hint: bool,
    signed_hint: bool,
}

fn classify_write_support(expr: &Expr, depth: u32) -> Option<WriteSupport> {
    if depth > MAX_EXPR_NODES {
        return None;
    }
    match expr {
        Expr::Const(_) => Some(WriteSupport {
            support: Word::ZERO,
            bool_hint: false,
            signed_hint: false,
        }),
        Expr::Unknown | Expr::Apply { .. } | Expr::SLoad(_) | Expr::KeccakSlot { .. } => {
            Some(WriteSupport {
                support: Word::ALL,
                bool_hint: false,
                signed_hint: false,
            })
        }
        Expr::Unary { op, arg } => {
            let inner = classify_write_support(arg, depth + 1)?;
            if *op == ISZERO {
                Some(WriteSupport {
                    support: Word::from_u64(1),
                    bool_hint: true,
                    signed_hint: inner.signed_hint,
                })
            } else {
                Some(inner)
            }
        }
        Expr::Binary { op, lhs, rhs } => match *op {
            AND => match (const_word(lhs), const_word(rhs)) {
                (Some(mask), None) => {
                    let inner = classify_write_support(rhs, depth + 1)?;
                    Some(WriteSupport {
                        support: inner.support.and(mask),
                        ..inner
                    })
                }
                (None, Some(mask)) => {
                    let inner = classify_write_support(lhs, depth + 1)?;
                    Some(WriteSupport {
                        support: inner.support.and(mask),
                        ..inner
                    })
                }
                (Some(left), Some(right)) => Some(WriteSupport {
                    support: left.and(right),
                    bool_hint: false,
                    signed_hint: false,
                }),
                (None, None) => {
                    let left = classify_write_support(lhs, depth + 1)?;
                    let right = classify_write_support(rhs, depth + 1)?;
                    Some(WriteSupport {
                        support: left.support.and(right.support),
                        bool_hint: left.bool_hint || right.bool_hint,
                        signed_hint: left.signed_hint || right.signed_hint,
                    })
                }
            },
            OR | XOR => {
                let left = classify_write_support(lhs, depth + 1)?;
                let right = classify_write_support(rhs, depth + 1)?;
                Some(WriteSupport {
                    support: left.support.or(right.support),
                    bool_hint: left.bool_hint || right.bool_hint,
                    signed_hint: left.signed_hint || right.signed_hint,
                })
            }
            SHL => match const_shift(rhs) {
                Some(ShiftAmount::TooLarge) => Some(WriteSupport {
                    support: Word::ZERO,
                    bool_hint: false,
                    signed_hint: false,
                }),
                Some(ShiftAmount::Bits(shift)) => {
                    let inner = classify_write_support(lhs, depth + 1)?;
                    Some(WriteSupport {
                        support: inner.support.shl(shift),
                        ..inner
                    })
                }
                None => None,
            },
            SHR => match const_shift(rhs) {
                Some(ShiftAmount::TooLarge) => Some(WriteSupport {
                    support: Word::ZERO,
                    bool_hint: false,
                    signed_hint: false,
                }),
                Some(ShiftAmount::Bits(shift)) => {
                    let inner = classify_write_support(lhs, depth + 1)?;
                    Some(WriteSupport {
                        support: inner.support.shr(shift),
                        ..inner
                    })
                }
                None => None,
            },
            DIV => {
                let divisor = const_word(rhs)?;
                if divisor.is_zero() {
                    return Some(WriteSupport {
                        support: Word::ZERO,
                        bool_hint: false,
                        signed_hint: false,
                    });
                }
                let shift = const_power_two_shift(divisor)?;
                let inner = classify_write_support(lhs, depth + 1)?;
                Some(WriteSupport {
                    support: inner.support.shr(shift),
                    ..inner
                })
            }
            MUL => {
                let shift = match (const_word(lhs), const_word(rhs)) {
                    (Some(word), None) => const_power_two_shift(word)?,
                    (None, Some(word)) => const_power_two_shift(word)?,
                    _ => return None,
                };
                let value = if const_word(lhs).is_some() { rhs } else { lhs };
                let inner = classify_write_support(value, depth + 1)?;
                Some(WriteSupport {
                    support: inner.support.shl(shift),
                    ..inner
                })
            }
            SIGNEXTEND => {
                let _ = const_word(lhs)?;
                let inner = classify_write_support(rhs, depth + 1)?;
                Some(WriteSupport {
                    signed_hint: true,
                    ..inner
                })
            }
            _ => None,
        },
    }
}

fn flatten_or<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>, depth: u32) {
    if depth > MAX_EXPR_NODES {
        out.push(expr);
        return;
    }
    if let Expr::Binary { op: OR, lhs, rhs } = expr {
        flatten_or(lhs, out, depth + 1);
        flatten_or(rhs, out, depth + 1);
    } else {
        out.push(expr);
    }
}

fn handle_sstore(
    slot_expr: &Expr,
    value_expr: &Expr,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) {
    let Some(slot) = slot_identity(slot_expr) else {
        extract_reads_into(slot_expr, false, accum);
        extract_reads_into(value_expr, false, accum);
        return;
    };

    let mut operands = Vec::new();
    flatten_or(value_expr, &mut operands, 0);

    let mut has_clear = false;
    let mut preserve_mask: Option<Word> = None;
    let mut inserted: Vec<&Expr> = Vec::new();
    for operand in operands {
        if let Some(mask) = sload_preserve_mask(operand, slot) {
            has_clear = true;
            preserve_mask = Some(match preserve_mask {
                Some(previous) => previous.and(mask),
                None => mask,
            });
        } else {
            inserted.push(operand);
        }
    }
    let complement = preserve_mask.map(Word::not);

    let mut fields: Vec<(u32, u32, bool, bool)> = Vec::new();
    for expr in &inserted {
        let Some(write) = classify_write_support(expr, 0) else {
            continue;
        };
        let mut support = write.support;
        if let Some(complement) = complement {
            support = support.and(complement);
        }
        if support.is_zero() || !support.is_contiguous_ones() {
            continue;
        }
        let start = support.trailing_zeros();
        if start >= 256 {
            continue;
        }
        let width = if write.bool_hint {
            8.min(256u32.saturating_sub(start)).max(1)
        } else {
            support.count_ones()
        };
        if width == 0 || start.saturating_add(width) > 256 {
            continue;
        }
        fields.push((start, width, write.bool_hint, write.signed_hint));
    }

    if fields.is_empty()
        && has_clear
        && let Some(complement) = complement
        && complement.is_contiguous_ones()
    {
        let start = complement.trailing_zeros();
        let width = complement.count_ones();
        if start < 256 && start.saturating_add(width) <= 256 {
            fields.push((start, width, false, false));
        }
    }

    if !fields.is_empty() {
        for (start, width, bool_hint, signed_hint) in fields {
            let entry = accum.entry((slot, start / 8, width)).or_default();
            entry.written = true;
            if has_clear {
                entry.read = true;
            }
            entry.bool_hint |= bool_hint;
            entry.signed_hint |= signed_hint;
        }
        for expr in inserted {
            extract_reads_into(expr, false, accum);
        }
        return;
    }

    let entry = accum.entry((slot, 0, 256)).or_default();
    entry.written = true;
    extract_reads_into(value_expr, false, accum);
}

/// Match `AND(SLOAD(slot), const_mask)` and return `const_mask` (the bits
/// preserved by the clear step).
fn sload_preserve_mask(expr: &Expr, slot: u64) -> Option<Word> {
    let Expr::Binary { op: AND, lhs, rhs } = expr else {
        return None;
    };
    if let Some(mask) = const_word(lhs)
        && is_sload_of_slot(rhs, slot)
    {
        return Some(mask);
    }
    if let Some(mask) = const_word(rhs)
        && is_sload_of_slot(lhs, slot)
    {
        return Some(mask);
    }
    None
}

fn is_sload_of_slot(expr: &Expr, slot: u64) -> bool {
    matches!(expr, Expr::SLoad(inner) if slot_identity(inner) == Some(slot))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOAD: u8 = 0x54;
    const SSTORE: u8 = 0x55;
    const POP: u8 = 0x50;
    const STOP: u8 = 0x00;
    const JUMPDEST: u8 = 0x5b;
    const JUMP: u8 = 0x56;
    const CALLVALUE: u8 = 0x34;
    const CALLER: u8 = 0x33;

    /// Tiny hand assembler for readable storage-pattern bytecode.
    struct Asm {
        code: Vec<u8>,
    }

    impl Asm {
        fn new() -> Self {
            Self { code: Vec::new() }
        }

        fn op(mut self, byte: u8) -> Self {
            self.code.push(byte);
            self
        }

        fn push_bytes(mut self, bytes: &[u8]) -> Self {
            let start = bytes.iter().position(|&b| b != 0);
            match start {
                None => self.code.push(0x5f),
                Some(index) => {
                    let significant = &bytes[index..];
                    assert!(significant.len() <= 32);
                    self.code.push(0x5f + significant.len() as u8);
                    self.code.extend_from_slice(significant);
                }
            }
            self
        }

        fn push_u8(self, value: u8) -> Self {
            self.push_bytes(&[value])
        }

        /// Push a low-`width`-bit all-ones mask as a minimal big-endian PUSH.
        fn push_mask(self, width: usize) -> Self {
            let byte_len = width.div_ceil(8);
            let mut bytes = vec![0xffu8; byte_len];
            let rem = width % 8;
            if rem != 0 {
                bytes[0] = (1u8 << rem) - 1;
            }
            self.push_bytes(&bytes)
        }

        fn finish(self) -> Vec<u8> {
            self.code
        }
    }

    fn shifted_mask_bytes(width: u32, shift: u32) -> [u8; 32] {
        assert!(width > 0 && shift + width <= 256);
        let mut out = [0u8; 32];
        for bit in shift..shift + width {
            let byte = 31 - (bit / 8) as usize;
            out[byte] |= 1u8 << (bit % 8);
        }
        out
    }

    fn push_mapping_slot(asm: Asm) -> Asm {
        // mapping at base slot 5: keccak256(0x2a, 5) via scratch memory.
        asm.push_u8(0x2a)
            .push_u8(0x00)
            .op(MSTORE)
            .push_u8(0x05)
            .push_u8(0x20)
            .op(MSTORE)
            .push_u8(0x40)
            .push_u8(0x00)
            .op(KECCAK256)
    }

    #[test]
    fn recovers_uniswap_v2_pair_slot8() {
        let code = Asm::new()
            // reserve0: uint112 at byte offset 0
            .push_u8(8)
            .op(SLOAD)
            .push_mask(112)
            .op(AND)
            .op(POP)
            // reserve1: uint112 at byte offset 14 (shift 112)
            .push_u8(8)
            .op(SLOAD)
            .push_u8(112)
            .op(SHR)
            .push_mask(112)
            .op(AND)
            .op(POP)
            // blockTimestampLast: uint32 at byte offset 28 (shift 224)
            .push_u8(8)
            .op(SLOAD)
            .push_u8(224)
            .op(SHR)
            .push_mask(32)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 8,
                    byte_offset: 0,
                    bit_width: 112,
                    field_type: FieldType::Uint(112),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 8,
                    byte_offset: 14,
                    bit_width: 112,
                    field_type: FieldType::Uint(112),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 8,
                    byte_offset: 28,
                    bit_width: 32,
                    field_type: FieldType::Uint(32),
                    read: true,
                    written: false,
                },
            ]
        );
        // Deterministic across repeated runs.
        assert_eq!(fields, recover_packed_fields(&code));
    }

    #[test]
    fn recovers_ownable_and_pausable_slot0() {
        let code = Asm::new()
            // address owner at byte offset 0 (160 bits)
            .push_u8(0)
            .op(SLOAD)
            .push_mask(160)
            .op(AND)
            .op(POP)
            // bool paused at byte offset 20 (shift 160, width 8, double ISZERO)
            .push_u8(0)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_mask(8)
            .op(AND)
            .op(ISZERO)
            .op(ISZERO)
            .op(POP)
            // uint8 version at byte offset 21 (shift 168, width 8)
            .push_u8(0)
            .op(SLOAD)
            .push_u8(168)
            .op(SHR)
            .push_mask(8)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 0,
                    byte_offset: 0,
                    bit_width: 160,
                    field_type: FieldType::Address,
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 20,
                    bit_width: 8,
                    field_type: FieldType::Bool,
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 21,
                    bit_width: 8,
                    field_type: FieldType::Uint(8),
                    read: true,
                    written: false,
                },
            ]
        );
    }

    #[test]
    fn recovers_legacy_solidity_div_shift() {
        // 2^160 = 0x01 followed by 20 zero bytes.
        let mut divisor = [0u8; 21];
        divisor[0] = 1;

        let code = Asm::new()
            // EVM DIV computes top / second, so push the divisor first.
            .push_bytes(&divisor)
            .push_u8(0)
            .op(SLOAD)
            .op(DIV)
            .push_mask(8)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![PackedField {
                slot: 0,
                byte_offset: 20,
                bit_width: 8,
                field_type: FieldType::Uint(8),
                read: true,
                written: false,
            }]
        );
    }

    #[test]
    fn recovers_packed_read_modify_write_bool_flag() {
        // Clear byte 20 (bits [160..168)) while preserving every other bit.
        let mut clear_mask = [0xffu8; 32];
        clear_mask[11] = 0x00;

        let code = Asm::new()
            // Owner read at offset 0 must remain read-only.
            .push_u8(0)
            .op(SLOAD)
            .push_mask(160)
            .op(AND)
            .op(POP)
            // SSTORE(0, (SLOAD(0) & clear_mask) | (bool << 160))
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&clear_mask)
            .op(AND)
            .op(CALLVALUE)
            .op(ISZERO)
            .op(ISZERO)
            .push_u8(160)
            .op(SHL)
            .op(OR)
            .push_u8(0)
            .op(SSTORE)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 0,
                    byte_offset: 0,
                    bit_width: 160,
                    field_type: FieldType::Address,
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 20,
                    bit_width: 8,
                    field_type: FieldType::Bool,
                    read: true,
                    written: true,
                },
            ]
        );
        assert!(
            fields.iter().all(|field| field.bit_width != 256),
            "packed RMW must not degrade into a full-word field"
        );
    }

    #[test]
    fn recovers_clear_only_rmw_and_full_word_counter() {
        // SSTORE(0, SLOAD(0) & ~(0xff << 160)) clears the byte at offset 20.
        let mut clear_mask = [0xffu8; 32];
        clear_mask[11] = 0x00;
        let clear_only = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&clear_mask)
            .op(AND)
            .push_u8(0)
            .op(SSTORE)
            .op(STOP)
            .finish();
        assert_eq!(
            recover_packed_fields(&clear_only),
            vec![PackedField {
                slot: 0,
                byte_offset: 20,
                bit_width: 8,
                field_type: FieldType::Uint(8),
                read: true,
                written: true,
            }]
        );

        // Full-word uint256 counter at slot 2: SLOAD + 1 -> SSTORE.
        let counter = Asm::new()
            .push_u8(2)
            .op(SLOAD)
            .push_u8(1)
            .op(0x01) // ADD
            .push_u8(2)
            .op(SSTORE)
            .op(STOP)
            .finish();
        assert_eq!(
            recover_packed_fields(&counter),
            vec![PackedField {
                slot: 2,
                byte_offset: 0,
                bit_width: 256,
                field_type: FieldType::Uint(256),
                read: true,
                written: true,
            }]
        );
    }

    #[test]
    fn ignores_unreachable_blocks() {
        // Live block reads slot 0 and stops; the second block after STOP is
        // unreachable through the CFG and must be ignored.
        let code = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .op(POP)
            .op(STOP)
            .push_u8(2)
            .op(SLOAD)
            .op(POP)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![PackedField {
                slot: 0,
                byte_offset: 0,
                bit_width: 256,
                field_type: FieldType::Uint(256),
                read: true,
                written: false,
            }]
        );
    }

    #[test]
    fn handles_malformed_cyclic_and_empty_bytecode() {
        // Empty input.
        assert!(recover_packed_fields(&[]).is_empty());

        // Truncated PUSH immediates, stack underflow and unknown opcodes must
        // never panic and must stay deterministic.
        let malformed: [&[u8]; 6] = [
            &[0x60],
            &[0x7f, 0x01],
            &[0x60, 0x01],
            &[0x01],
            &[0x55],
            &[0xef, 0x60, 0x00, 0x54, 0x00],
        ];
        for code in malformed {
            let first = recover_packed_fields(code);
            let second = recover_packed_fields(code);
            assert_eq!(first, second);
            assert!(first.iter().all(|field| field.slot <= 1));
        }

        // Cyclic control flow: JUMPDEST; PUSH1 0; SLOAD; POP; PUSH1 0; JUMP.
        let cyclic = [JUMPDEST, 0x60, 0x00, SLOAD, POP, 0x60, 0x00, JUMP];
        let first = recover_packed_fields(&cyclic);
        assert_eq!(
            first,
            vec![PackedField {
                slot: 0,
                byte_offset: 0,
                bit_width: 256,
                field_type: FieldType::Uint(256),
                read: true,
                written: false,
            }]
        );
        assert_eq!(first, recover_packed_fields(&cyclic));
    }

    #[test]
    fn recovers_mask_then_shift_extraction() {
        // Reversed order: SHR(160, AND(SLOAD(0), 0xff << 160)).
        let code = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&shifted_mask_bytes(8, 160))
            .op(AND)
            .push_u8(160)
            .op(SHR)
            .op(POP)
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&shifted_mask_bytes(8, 168))
            .op(AND)
            .push_u8(168)
            .op(SHR)
            .op(POP)
            .op(STOP)
            .finish();

        let fields = recover_packed_fields(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 0,
                    byte_offset: 20,
                    bit_width: 8,
                    field_type: FieldType::Uint(8),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 21,
                    bit_width: 8,
                    field_type: FieldType::Uint(8),
                    read: true,
                    written: false,
                },
            ]
        );
    }

    #[test]
    fn recovers_legacy_div_shift_with_mask_before_div() {
        // 2^160 = 0x01 followed by 20 zero bytes.
        let mut divisor = [0u8; 21];
        divisor[0] = 1;
        let code = Asm::new()
            .push_bytes(&divisor)
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&shifted_mask_bytes(8, 160))
            .op(AND)
            .op(DIV)
            .op(POP)
            .op(STOP)
            .finish();

        assert_eq!(
            recover_packed_fields(&code),
            vec![PackedField {
                slot: 0,
                byte_offset: 20,
                bit_width: 8,
                field_type: FieldType::Uint(8),
                read: true,
                written: false,
            }]
        );
    }

    #[test]
    fn recovers_signed_packed_int16_int64_and_int128_fields() {
        let code = Asm::new()
            // int16 at byte offset 20: SIGNEXTEND(1, AND(SHR(160, SLOAD(0)), 0xffff))
            .push_u8(0)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_mask(16)
            .op(AND)
            .push_u8(1)
            .op(SIGNEXTEND)
            .op(POP)
            // int64 at byte offset 21: SIGNEXTEND(7, SHR(168, SLOAD(0)))
            .push_u8(0)
            .op(SLOAD)
            .push_u8(168)
            .op(SHR)
            .push_u8(7)
            .op(SIGNEXTEND)
            .op(POP)
            // int128 at byte offset 0 of slot 1: SIGNEXTEND(15, SLOAD(1))
            .push_u8(1)
            .op(SLOAD)
            .push_u8(15)
            .op(SIGNEXTEND)
            .op(POP)
            .op(STOP)
            .finish();

        assert_eq!(
            recover_packed_fields(&code),
            vec![
                PackedField {
                    slot: 0,
                    byte_offset: 20,
                    bit_width: 16,
                    field_type: FieldType::Int(16),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 21,
                    bit_width: 64,
                    field_type: FieldType::Int(64),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 1,
                    byte_offset: 0,
                    bit_width: 128,
                    field_type: FieldType::Int(128),
                    read: true,
                    written: false,
                },
            ]
        );
    }

    #[test]
    fn recovers_multi_field_single_sstore_struct_packing() {
        // (address owner, uint64 expiry, bool active) packed into slot 3 and
        // initialized through one nested OR chain in a single SSTORE.
        let code = Asm::new()
            .op(CALLER)
            .push_mask(160)
            .op(AND)
            .op(CALLVALUE)
            .push_mask(64)
            .op(AND)
            .push_u8(160)
            .op(SHL)
            .op(OR)
            .op(CALLVALUE)
            .op(ISZERO)
            .op(ISZERO)
            .push_u8(224)
            .op(SHL)
            .op(OR)
            .push_u8(3)
            .op(SSTORE)
            .op(STOP)
            .finish();

        let (fields, warnings) = recover_packed_fields_with_warnings(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 3,
                    byte_offset: 0,
                    bit_width: 160,
                    field_type: FieldType::Address,
                    read: false,
                    written: true,
                },
                PackedField {
                    slot: 3,
                    byte_offset: 20,
                    bit_width: 64,
                    field_type: FieldType::Uint(64),
                    read: false,
                    written: true,
                },
                PackedField {
                    slot: 3,
                    byte_offset: 28,
                    bit_width: 8,
                    field_type: FieldType::Bool,
                    read: false,
                    written: true,
                },
            ]
        );
        assert!(warnings.is_empty());
    }

    #[test]
    fn recovers_packed_fields_inside_mapping_value() {
        // Struct value stored at keccak256(key, slot 5): address owner at
        // offset 0 and bool active at byte offset 20.
        let code = push_mapping_slot(Asm::new())
            .op(SLOAD)
            .push_mask(160)
            .op(AND)
            .op(POP)
            .push_u8(0x40)
            .push_u8(0x00)
            .op(KECCAK256)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_mask(8)
            .op(AND)
            .op(ISZERO)
            .op(ISZERO)
            .op(POP)
            .op(STOP)
            .finish();

        let (fields, warnings) = recover_packed_fields_with_warnings(&code);
        assert_eq!(
            fields,
            vec![
                PackedField {
                    slot: 5,
                    byte_offset: 0,
                    bit_width: 160,
                    field_type: FieldType::Address,
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 5,
                    byte_offset: 20,
                    bit_width: 8,
                    field_type: FieldType::Bool,
                    read: true,
                    written: false,
                },
            ]
        );
        assert!(warnings.is_empty());
    }

    #[test]
    fn recovers_mapping_read_modify_write_packed_bool() {
        let mut clear_mask = [0xffu8; 32];
        clear_mask[11] = 0x00;
        let mut asm = push_mapping_slot(Asm::new())
            .op(SLOAD)
            .push_bytes(&clear_mask)
            .op(AND)
            .op(CALLVALUE)
            .op(ISZERO)
            .op(ISZERO)
            .push_u8(160)
            .op(SHL)
            .op(OR);
        asm = push_mapping_slot(asm).op(SSTORE).op(STOP);

        assert_eq!(
            recover_packed_fields(&asm.finish()),
            vec![PackedField {
                slot: 5,
                byte_offset: 20,
                bit_width: 8,
                field_type: FieldType::Bool,
                read: true,
                written: true,
            }]
        );
    }

    #[test]
    fn assembles_sorted_non_overlapping_slot_layout() {
        let code = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .push_mask(160)
            .op(AND)
            .op(POP)
            .push_u8(0)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_mask(8)
            .op(AND)
            .op(ISZERO)
            .op(ISZERO)
            .op(POP)
            .push_u8(0)
            .op(SLOAD)
            .push_u8(168)
            .op(SHR)
            .push_mask(64)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        let (fields, warnings) = recover_packed_fields_with_warnings(&code);
        assert!(warnings.is_empty());
        assert_eq!(
            fields
                .iter()
                .map(|field| (field.byte_offset, field.bit_width, field.field_type))
                .collect::<Vec<_>>(),
            vec![
                (0, 160, FieldType::Address),
                (20, 8, FieldType::Bool),
                (21, 64, FieldType::Uint(64)),
            ]
        );
        assert_eq!(fields, recover_packed_fields(&code));
    }

    #[test]
    fn flags_overlapping_fields_in_same_slot() {
        // Conflicting reads of slot 0: [0..160) and [128..256).
        let code = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .push_mask(160)
            .op(AND)
            .op(POP)
            .push_u8(0)
            .op(SLOAD)
            .push_u8(128)
            .op(SHR)
            .push_mask(128)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        let (fields, warnings) = recover_packed_fields_with_warnings(&code);
        assert_eq!(fields.len(), 2);
        assert_eq!(
            fields[0],
            PackedField {
                slot: 0,
                byte_offset: 0,
                bit_width: 160,
                field_type: FieldType::Address,
                read: true,
                written: false,
            }
        );
        assert_eq!(
            fields[1],
            PackedField {
                slot: 0,
                byte_offset: 16,
                bit_width: 128,
                field_type: FieldType::Uint(128),
                read: true,
                written: false,
            }
        );
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].slot, 0);
        assert_eq!(warnings[0].first.byte_offset, 0);
        assert_eq!(warnings[0].first.bit_width, 160);
        assert_eq!(warnings[0].second.byte_offset, 16);
        assert_eq!(warnings[0].second.bit_width, 128);
        assert_eq!(recover_packed_fields(&code), fields);
    }

    #[test]
    fn recovers_left_aligned_bytesn_packed_fields() {
        let shifted_mask32 = shifted_mask_bytes(32, 224);
        let code = Asm::new()
            // bytes4 at byte offset 20: SHL(224, SHR(160, SLOAD(0)))
            .push_u8(0)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_u8(224)
            .op(SHL)
            .op(POP)
            // bytes1 at byte offset 21: SHL(248, SHR(168, SLOAD(0)))
            .push_u8(0)
            .op(SLOAD)
            .push_u8(168)
            .op(SHR)
            .push_u8(248)
            .op(SHL)
            .op(POP)
            // Masked variant merges with the bytes4 field above.
            .push_u8(0)
            .op(SLOAD)
            .push_u8(160)
            .op(SHR)
            .push_u8(224)
            .op(SHL)
            .push_bytes(&shifted_mask32)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();

        assert_eq!(
            recover_packed_fields(&code),
            vec![
                PackedField {
                    slot: 0,
                    byte_offset: 20,
                    bit_width: 32,
                    field_type: FieldType::Bytes(32),
                    read: true,
                    written: false,
                },
                PackedField {
                    slot: 0,
                    byte_offset: 21,
                    bit_width: 8,
                    field_type: FieldType::Bytes(8),
                    read: true,
                    written: false,
                },
            ]
        );
    }

    #[test]
    fn ignores_adversarial_shifts_and_masks_without_overflow() {
        let max = [0xffu8; 32];

        // SHR(u256::MAX, SLOAD(0)) evaluates to zero and must not record a field.
        let huge_shr = Asm::new()
            .push_u8(0)
            .op(SLOAD)
            .push_bytes(&max)
            .op(SHR)
            .op(POP)
            .op(STOP)
            .finish();
        assert!(recover_packed_fields(&huge_shr).is_empty());

        // SHL(256, SLOAD(1)) also evaluates to zero.
        let shift_256 = Asm::new()
            .push_u8(1)
            .op(SLOAD)
            .push_bytes(&[0x01, 0x00])
            .op(SHL)
            .op(POP)
            .op(STOP)
            .finish();
        assert!(recover_packed_fields(&shift_256).is_empty());

        // Zero mask reads nothing; all-ones mask yields a full 256-bit field.
        let zero_mask = Asm::new()
            .push_u8(2)
            .op(SLOAD)
            .push_u8(0)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();
        assert!(recover_packed_fields(&zero_mask).is_empty());

        let all_ones_mask = Asm::new()
            .push_u8(3)
            .op(SLOAD)
            .push_bytes(&max)
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();
        assert_eq!(
            recover_packed_fields(&all_ones_mask),
            vec![PackedField {
                slot: 3,
                byte_offset: 0,
                bit_width: 256,
                field_type: FieldType::Uint(256),
                read: true,
                written: false,
            }]
        );

        // Non-power-of-two DIV and non-contiguous masks must stay bounded and
        // deterministic rather than panicking or overflowing.
        let non_power_div = Asm::new()
            .push_u8(3)
            .push_u8(4)
            .op(SLOAD)
            .op(DIV)
            .op(POP)
            .op(STOP)
            .finish();
        let first = recover_packed_fields(&non_power_div);
        assert_eq!(first, recover_packed_fields(&non_power_div));
        assert!(first.iter().all(|field| field.bit_width <= 256));

        let non_contiguous = Asm::new()
            .push_u8(5)
            .op(SLOAD)
            .push_bytes(&[0x0f, 0x0f])
            .op(AND)
            .op(POP)
            .op(STOP)
            .finish();
        let first = recover_packed_fields(&non_contiguous);
        assert_eq!(first, recover_packed_fields(&non_contiguous));
        assert!(first.iter().all(|field| field.bit_width <= 256));
    }

    #[test]
    fn handles_24k_bytecode_and_exponential_dups_deterministically() {
        // 24 KiB reachable bytecode with one packed read at the start.
        let mut large = vec![0x60, 0x00, SLOAD, POP];
        while large.len() + 3 <= 24 * 1024 {
            large.push(0x5f);
            large.push(POP);
        }
        large.push(STOP);
        assert!(large.len() <= 24 * 1024);
        let first = recover_packed_fields(&large);
        assert_eq!(
            first,
            vec![PackedField {
                slot: 0,
                byte_offset: 0,
                bit_width: 256,
                field_type: FieldType::Uint(256),
                read: true,
                written: false,
            }]
        );
        assert_eq!(first, recover_packed_fields(&large));

        // Nominally exponential DUP1/ADD expression growth must stay bounded.
        let mut exponential = vec![0x60, 0x01];
        for _ in 0..8000 {
            exponential.push(0x80);
            exponential.push(0x01);
        }
        exponential.push(POP);
        exponential.push(STOP);
        assert!(exponential.len() <= 24 * 1024);
        let first = recover_packed_fields(&exponential);
        assert_eq!(first, recover_packed_fields(&exponential));
        assert!(first.iter().all(|field| field.bit_width <= 256));
    }
}
