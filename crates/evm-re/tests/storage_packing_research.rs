//! Stage-3 research prototype: recover packed Solidity storage-slot layouts.
//!
//! This is a self-contained, deterministic static analyzer built only on top of
//! `evm_re::{disassemble, ControlFlowGraph}`. It recognizes packed field reads
//! expressed through `AND`/`SHR`/`DIV` and packed read-modify-write `SSTORE`
//! updates using a clear-and-insert bit mask.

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

const MAX_REACHABLE_BLOCKS: usize = 4096;

/// Inferred Solidity type of a packed storage field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldType {
    Address,
    Bool,
    Uint(u32),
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
}

#[derive(Debug, Default, Clone, Copy)]
struct FieldAccum {
    read: bool,
    written: bool,
    bool_hint: bool,
}

struct RmwField {
    shift: u32,
    width: u32,
    bool_hint: bool,
    extra_reads: Option<Expr>,
}

/// Recover the deterministic list of packed storage fields for `bytecode`.
pub fn recover_packed_fields(bytecode: &[u8]) -> Vec<PackedField> {
    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    let mut accum: BTreeMap<(u64, u32, u32), FieldAccum> = BTreeMap::new();

    for block_pc in cfg.reachable_from(0, MAX_REACHABLE_BLOCKS) {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            lift_block(&insns[block.insn_start..block.insn_end], &mut accum);
        }
    }

    accum
        .into_iter()
        .map(|((slot, byte_offset, bit_width), state)| {
            let field_type = if bit_width == 160 {
                FieldType::Address
            } else if bit_width == 8 && state.bool_hint {
                FieldType::Bool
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
        .collect()
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn lift_block(insns: &[Instruction], accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>) {
    let mut stack: Vec<Expr> = Vec::new();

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
                    stack[stack.len() - 1 - depth].clone()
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
                stack.push(Expr::SLoad(Box::new(slot)));
            }
            0x55 => {
                let slot = pop(&mut stack);
                let value = pop(&mut stack);
                handle_sstore(&slot, &value, accum);
            }
            ISZERO | NOT => {
                let arg = pop(&mut stack);
                stack.push(combine_unary(op, arg));
            }
            0x01 | 0x02 | 0x03 | DIV | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
            | 0x13 | 0x14 | AND | OR | XOR | 0x1a | SHL | SHR | 0x1d => {
                let top = pop(&mut stack);
                let second = pop(&mut stack);
                stack.push(combine_binary(op, top, second));
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                let outputs = insn.opcode.outputs as usize;
                let mut args = Vec::with_capacity(inputs);
                for _ in 0..inputs {
                    args.push(pop(&mut stack));
                }
                if outputs > 0 {
                    stack.push(Expr::Apply { op, args });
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
            let shift = rhs.to_u64()?;
            if shift > 256 {
                return None;
            }
            lhs.shl(shift as u32)
        }
        SHR => {
            let shift = rhs.to_u64()?;
            if shift > 256 {
                return None;
            }
            lhs.shr(shift as u32)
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

fn const_u32(expr: &Expr) -> Option<u32> {
    let value = const_word(expr)?.to_u64()?;
    if value <= 256 {
        Some(value as u32)
    } else {
        None
    }
}

fn record_read(
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
    slot: u64,
    byte_offset: u32,
    bit_width: u32,
    bool_hint: bool,
) {
    let entry = accum.entry((slot, byte_offset, bit_width)).or_default();
    entry.read = true;
    entry.bool_hint |= bool_hint;
}

fn extract_reads_into(
    expr: &Expr,
    bool_hint: bool,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) {
    match expr {
        Expr::Const(_) | Expr::Unknown => {}
        Expr::SLoad(slot_expr) => {
            if let Some(slot) = const_u64(slot_expr) {
                record_read(accum, slot, 0, 256, bool_hint);
            }
            extract_reads_into(slot_expr, false, accum);
        }
        Expr::Unary { op: ISZERO, arg } => {
            if matches!(arg.as_ref(), Expr::Unary { op: ISZERO, .. }) {
                extract_reads_into(arg, true, accum);
            } else {
                extract_reads_into(arg, bool_hint, accum);
            }
        }
        Expr::Unary { arg, .. } => extract_reads_into(arg, bool_hint, accum),
        Expr::Binary { op: AND, lhs, rhs } => match (const_word(lhs), const_word(rhs)) {
            (Some(mask), None) => {
                if !extract_masked_read(rhs, mask, bool_hint, accum) {
                    extract_reads_into(lhs, bool_hint, accum);
                    extract_reads_into(rhs, bool_hint, accum);
                }
            }
            (None, Some(mask)) => {
                if !extract_masked_read(lhs, mask, bool_hint, accum) {
                    extract_reads_into(lhs, bool_hint, accum);
                    extract_reads_into(rhs, bool_hint, accum);
                }
            }
            _ => {
                extract_reads_into(lhs, bool_hint, accum);
                extract_reads_into(rhs, bool_hint, accum);
            }
        },
        Expr::Binary { op: SHR | DIV, .. } => {
            if let Some((slot, shift)) = extract_sload_shift(expr) {
                let width = 256u32.saturating_sub(shift);
                if width > 0 {
                    record_read(accum, slot, shift / 8, width, bool_hint);
                }
            } else if let Expr::Binary { lhs, rhs, .. } = expr {
                extract_reads_into(lhs, bool_hint, accum);
                extract_reads_into(rhs, bool_hint, accum);
            }
        }
        Expr::Binary { lhs, rhs, .. } => {
            extract_reads_into(lhs, bool_hint, accum);
            extract_reads_into(rhs, bool_hint, accum);
        }
        Expr::Apply { args, .. } => {
            for arg in args {
                extract_reads_into(arg, bool_hint, accum);
            }
        }
    }
}

fn extract_masked_read(
    expr: &Expr,
    mask: Word,
    bool_hint: bool,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) -> bool {
    let width = mask.count_ones();
    if width == 0 {
        return false;
    }
    let Some((slot, shift)) = extract_sload_shift(expr) else {
        return false;
    };
    record_read(accum, slot, shift / 8, width, bool_hint);
    true
}

/// Extract `(slot, shift_bits)` from `SLOAD(s)` or a shifted slot value:
/// `SHR(shift, SLOAD(s))` or legacy `DIV(SLOAD(s), 2^shift)`.
fn extract_sload_shift(expr: &Expr) -> Option<(u64, u32)> {
    match expr {
        Expr::SLoad(slot) => Some((const_u64(slot)?, 0)),
        Expr::Binary { op: SHR, lhs, rhs } => {
            let shift = const_u32(rhs)?;
            let Expr::SLoad(slot) = lhs.as_ref() else {
                return None;
            };
            Some((const_u64(slot)?, shift))
        }
        Expr::Binary { op: DIV, lhs, rhs } => {
            let divisor = const_word(rhs)?;
            if divisor.count_ones() != 1 {
                return None;
            }
            let Expr::SLoad(slot) = lhs.as_ref() else {
                return None;
            };
            Some((const_u64(slot)?, divisor.trailing_zeros()))
        }
        _ => None,
    }
}

fn handle_sstore(
    slot_expr: &Expr,
    value_expr: &Expr,
    accum: &mut BTreeMap<(u64, u32, u32), FieldAccum>,
) {
    let Some(slot) = const_u64(slot_expr) else {
        extract_reads_into(value_expr, false, accum);
        return;
    };

    if let Some(rmw) = match_packed_rmw(slot, value_expr) {
        let entry = accum.entry((slot, rmw.shift / 8, rmw.width)).or_default();
        entry.read = true;
        entry.written = true;
        entry.bool_hint |= rmw.bool_hint;
        if let Some(extra) = &rmw.extra_reads {
            extract_reads_into(extra, false, accum);
        }
        return;
    }

    let entry = accum.entry((slot, 0, 256)).or_default();
    entry.written = true;
    extract_reads_into(value_expr, false, accum);
}

fn match_packed_rmw(slot: u64, value: &Expr) -> Option<RmwField> {
    if let Expr::Binary { op: OR, lhs, rhs } = value {
        let clear_and_other = sload_clear_mask(lhs, slot)
            .map(|mask| (mask, rhs.as_ref()))
            .or_else(|| sload_clear_mask(rhs, slot).map(|mask| (mask, lhs.as_ref())));
        if let Some((clear_mask, other)) = clear_and_other {
            let field_mask = clear_mask.not();
            if field_mask.is_contiguous_ones() {
                return Some(RmwField {
                    shift: field_mask.trailing_zeros(),
                    width: field_mask.count_ones(),
                    bool_hint: has_bool_wrap(other),
                    extra_reads: Some(other.clone()),
                });
            }
        }
    }

    if let Some(clear_mask) = sload_clear_mask(value, slot) {
        let field_mask = clear_mask.not();
        if field_mask.is_contiguous_ones() {
            return Some(RmwField {
                shift: field_mask.trailing_zeros(),
                width: field_mask.count_ones(),
                bool_hint: false,
                extra_reads: None,
            });
        }
    }

    None
}

/// Match `AND(SLOAD(slot), const_mask)` and return `const_mask` (the bits
/// preserved by the clear step).
fn sload_clear_mask(expr: &Expr, slot: u64) -> Option<Word> {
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
    matches!(expr, Expr::SLoad(inner) if const_u64(inner) == Some(slot))
}

fn has_bool_wrap(expr: &Expr) -> bool {
    match expr {
        Expr::Const(_) | Expr::Unknown => false,
        Expr::SLoad(arg) => has_bool_wrap(arg),
        Expr::Unary { op: ISZERO, arg } => {
            matches!(arg.as_ref(), Expr::Unary { op: ISZERO, .. }) || has_bool_wrap(arg)
        }
        Expr::Unary { arg, .. } => has_bool_wrap(arg),
        Expr::Binary { lhs, rhs, .. } => has_bool_wrap(lhs) || has_bool_wrap(rhs),
        Expr::Apply { args, .. } => args.iter().any(has_bool_wrap),
    }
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
}
