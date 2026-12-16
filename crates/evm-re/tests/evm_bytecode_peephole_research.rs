//! Stage-3 research prototype: a semantics-preserving within-basic-block EVM peephole
//! optimizer plus a concrete 256-bit EVM reference interpreter used as an equivalence oracle.
//!
//! The optimizer never crosses a `JUMPDEST` boundary, never removes side-effecting
//! instructions, performs exact 256-bit modular constant folding (including `DIV`/`MOD`
//! by zero yielding zero), and iterates a small rule set to a bounded fixpoint. Every
//! rewrite is checked against the concrete interpreter over deterministic, edge-case,
//! adversarial, and randomized programs.

use evm_re::disasm::{Instruction, disassemble};
use evm_re::opcode::decode_opcode;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Minimal exact 256-bit unsigned integer (little-endian 64-bit limbs)
// ---------------------------------------------------------------------------

/// Unsigned 256-bit word with exact EVM modular arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);
    const MAX: Self = Self([u64::MAX; 4]);

    const fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, &byte) in bytes.iter().enumerate() {
            let bit = (31 - i) * 8;
            limbs[bit / 64] |= (byte as u64) << (bit % 64);
        }
        Self(limbs)
    }

    fn from_be_slice(bytes: &[u8]) -> Self {
        let mut padded = [0u8; 32];
        let len = bytes.len().min(32);
        padded[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
        Self::from_be_bytes(padded)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let bit = (31 - i) * 8;
            *slot = ((self.0[bit / 64] >> (bit % 64)) & 0xff) as u8;
        }
        out
    }

    /// Big-endian bytes with leading zero bytes stripped; zero yields an empty vector.
    fn to_minimal_bytes(self) -> Vec<u8> {
        let bytes = self.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(32);
        if first == 32 {
            Vec::new()
        } else {
            bytes[first..].to_vec()
        }
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn as_usize(self) -> Option<usize> {
        if self.0[1] != 0 || self.0[2] != 0 || self.0[3] != 0 {
            return None;
        }
        usize::try_from(self.0[0]).ok()
    }

    fn low_byte(self) -> u8 {
        self.0[0] as u8
    }

    fn bit(self, index: usize) -> u64 {
        (self.0[index / 64] >> (index % 64)) & 1
    }

    fn set_bit(&mut self, index: usize) {
        self.0[index / 64] |= 1u64 << (index % 64);
    }

    fn shl_one(self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for (i, limb) in self.0.iter().enumerate() {
            let next_carry = *limb >> 63;
            out[i] = (*limb << 1) | carry;
            carry = next_carry;
        }
        Self(out)
    }

    fn wrapping_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            let (diff1, borrow1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (diff2, borrow2) = diff1.overflowing_sub(borrow);
            *slot = diff2;
            borrow = u64::from(borrow1 || borrow2);
        }
        Self(out)
    }

    fn wrapping_mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let product = self.0[i] as u128 * rhs.0[j] as u128 + out[i + j] as u128 + carry;
                out[i + j] = product as u64;
                carry = product >> 64;
            }
        }
        Self(out)
    }

    fn div_rem(self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for bit in (0..256).rev() {
            remainder = remainder.shl_one();
            if self.bit(bit) != 0 {
                remainder.0[0] |= 1;
            }
            if remainder >= divisor {
                remainder = remainder.wrapping_sub(divisor);
                quotient.set_bit(bit);
            }
        }
        (quotient, remainder)
    }

    /// EVM `DIV`: division by zero yields zero.
    fn evm_div(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            Self::ZERO
        } else {
            self.div_rem(divisor).0
        }
    }

    /// EVM `MOD`: modulo zero yields zero.
    fn evm_mod(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            Self::ZERO
        } else {
            self.div_rem(divisor).1
        }
    }

    fn bit_and(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn bit_or(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }

    fn bit_xor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }

    fn bit_not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn shl(self, shift: Self) -> Self {
        let Some(amount) = shift.as_usize() else {
            return Self::ZERO;
        };
        if amount >= 256 {
            return Self::ZERO;
        }
        let word_shift = amount / 64;
        let bit_shift = amount % 64;
        let mut out = [0u64; 4];
        for (dest, slot) in out.iter_mut().enumerate() {
            if dest < word_shift {
                continue;
            }
            let src = dest - word_shift;
            let mut value = self.0[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                value |= self.0[src - 1] >> (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn shr(self, shift: Self) -> Self {
        let Some(amount) = shift.as_usize() else {
            return Self::ZERO;
        };
        if amount >= 256 {
            return Self::ZERO;
        }
        let word_shift = amount / 64;
        let bit_shift = amount % 64;
        let mut out = [0u64; 4];
        for (dest, slot) in out.iter_mut().enumerate() {
            let src = dest + word_shift;
            if src >= 4 {
                continue;
            }
            let mut value = self.0[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 4 {
                value |= self.0[src + 1] << (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn is_negative(self) -> bool {
        (self.0[3] >> 63) != 0
    }

    fn signed_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    fn sdiv(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            return Self::ZERO;
        }
        let a_neg = self.is_negative();
        let b_neg = divisor.is_negative();
        let a_abs = if a_neg { self.signed_neg() } else { self };
        let b_abs = if b_neg { divisor.signed_neg() } else { divisor };
        let quotient = a_abs.div_rem(b_abs).0;
        if a_neg != b_neg {
            quotient.signed_neg()
        } else {
            quotient
        }
    }

    fn smod(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            return Self::ZERO;
        }
        let a_neg = self.is_negative();
        let b_neg = divisor.is_negative();
        let a_abs = if a_neg { self.signed_neg() } else { self };
        let b_abs = if b_neg { divisor.signed_neg() } else { divisor };
        let remainder = a_abs.div_rem(b_abs).1;
        if a_neg {
            remainder.signed_neg()
        } else {
            remainder
        }
    }

    fn sar(self, shift: Self) -> Self {
        let Some(amount) = shift.as_usize() else {
            return if self.is_negative() {
                Self::MAX
            } else {
                Self::ZERO
            };
        };
        if amount >= 256 {
            return if self.is_negative() {
                Self::MAX
            } else {
                Self::ZERO
            };
        }
        if amount == 0 {
            return self;
        }
        let shifted = self.shr(shift);
        if self.is_negative() {
            shifted.bit_or(Self::MAX.shl(Self::from_u64((256 - amount) as u64)))
        } else {
            shifted
        }
    }

    /// EVM `BYTE`: index is big-endian, 0 is the most significant byte.
    fn byte_at(self, index: Self) -> Self {
        let Some(index) = index.as_usize() else {
            return Self::ZERO;
        };
        if index >= 32 {
            return Self::ZERO;
        }
        Self::from_u64(self.to_be_bytes()[index] as u64)
    }

    /// Divide a little-endian wide integer by `modulus`, returning the remainder.
    /// The running remainder is kept in 257 bits via the carry bit so wide
    /// dividends (512-bit products/sums) never lose their top bit.
    fn mod_wide(limbs: &[u64], modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let mut remainder = Self::ZERO;
        for &limb in limbs.iter().rev() {
            for bit in (0..64).rev() {
                let carry = remainder.bit(255) != 0;
                remainder = remainder.shl_one();
                if (limb >> bit) & 1 != 0 {
                    remainder.0[0] |= 1;
                }
                if carry || remainder >= modulus {
                    remainder = remainder.wrapping_sub(modulus);
                }
            }
        }
        remainder
    }

    /// EVM `ADDMOD`: `(self + rhs) mod modulus` without 256-bit intermediate wrap.
    fn addmod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let mut wide = [0u64; 5];
        let mut carry = 0u128;
        for (i, slot) in wide.iter_mut().enumerate().take(4) {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        wide[4] = carry as u64;
        Self::mod_wide(&wide, modulus)
    }

    /// EVM `MULMOD`: `(self * rhs) mod modulus` without 256-bit intermediate wrap.
    fn mulmod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let idx = i + j;
                let product = self.0[i] as u128 * rhs.0[j] as u128 + wide[idx] as u128 + carry;
                wide[idx] = product as u64;
                carry = product >> 64;
            }
            wide[i + 4] = carry as u64;
        }
        Self::mod_wide(&wide, modulus)
    }

    /// EVM `EXP`: `self ** exponent mod 2^256`, with `0 ** 0 == 1`.
    fn exp(self, exponent: Self) -> Self {
        let mut result = Self::ONE;
        let mut base = self;
        let mut remaining = exponent;
        for _ in 0..256 {
            if remaining.0[0] & 1 != 0 {
                result = result.wrapping_mul(base);
            }
            remaining = remaining.shr(Self::ONE);
            if remaining.is_zero() {
                break;
            }
            base = base.wrapping_mul(base);
        }
        result
    }

    /// EVM `SIGNEXTEND`: extend `value` from byte index `byte_index` (0 = LSB).
    fn signextend(byte_index: Self, value: Self) -> Self {
        let Some(index) = byte_index.as_usize() else {
            return value;
        };
        if index >= 31 {
            return value;
        }
        let sign_bit = (index + 1) * 8 - 1;
        let low_mask = Self::ONE
            .shl(Self::from_u64((sign_bit + 1) as u64))
            .wrapping_sub(Self::ONE);
        if value.bit(sign_bit) != 0 {
            value.bit_or(low_mask.bit_not())
        } else {
            value.bit_and(low_mask)
        }
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => {}
                non_equal => return non_equal,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn bool_to_u256(value: bool) -> U256 {
    if value { U256::ONE } else { U256::ZERO }
}

// ---------------------------------------------------------------------------
// Concrete 256-bit EVM reference interpreter (stack, memory, storage, logs)
// ---------------------------------------------------------------------------

const MEMORY_LIMIT: usize = 1 << 20;
const STACK_LIMIT: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HaltStatus {
    Stopped,
    Returned(Vec<u8>),
    Reverted(Vec<u8>),
    Invalid,
    SelfDestruct(U256),
    OutOfFuel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LogEntry {
    topics: Vec<U256>,
    data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecOutcome {
    stack: Vec<U256>,
    memory: Vec<u8>,
    storage: BTreeMap<U256, U256>,
    transient: BTreeMap<U256, U256>,
    logs: Vec<LogEntry>,
    external_calls: u64,
    status: HaltStatus,
}

#[derive(Debug, Clone)]
struct ExecEnv {
    calldata: Vec<u8>,
    callvalue: U256,
    caller: U256,
    address: U256,
    gas: U256,
}

impl Default for ExecEnv {
    fn default() -> Self {
        Self {
            calldata: Vec::new(),
            callvalue: U256::ZERO,
            caller: U256::ZERO,
            address: U256::ZERO,
            gas: U256::from_u64(1_000_000),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExecResult {
    outcome: ExecOutcome,
    steps: usize,
}

fn stack_pop(stack: &mut Vec<U256>) -> Result<U256, ()> {
    stack.pop().ok_or(())
}

fn stack_push(stack: &mut Vec<U256>, value: U256) -> Result<(), ()> {
    if stack.len() >= STACK_LIMIT {
        return Err(());
    }
    stack.push(value);
    Ok(())
}

fn stack_binary<F>(stack: &mut Vec<U256>, op: F) -> Result<(), ()>
where
    F: FnOnce(U256, U256) -> U256,
{
    // EVM convention: the first popped value is the top of stack (`a`).
    let a = stack_pop(stack)?;
    let b = stack_pop(stack)?;
    stack_push(stack, op(a, b))
}

fn stack_unary<F>(stack: &mut Vec<U256>, op: F) -> Result<(), ()>
where
    F: FnOnce(U256) -> U256,
{
    let a = stack_pop(stack)?;
    stack_push(stack, op(a))
}

fn ensure_memory(memory: &mut Vec<u8>, end: usize) -> Result<(), ()> {
    if end > MEMORY_LIMIT {
        return Err(());
    }
    let rounded = end.div_ceil(32) * 32;
    if memory.len() < rounded {
        memory.resize(rounded, 0);
    }
    Ok(())
}

fn memory_read(memory: &mut Vec<u8>, offset: usize, size: usize) -> Result<Vec<u8>, ()> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let end = offset.checked_add(size).ok_or(())?;
    ensure_memory(memory, end)?;
    Ok(memory[offset..end].to_vec())
}

fn memory_write(memory: &mut Vec<u8>, offset: usize, data: &[u8]) -> Result<(), ()> {
    if data.is_empty() {
        return Ok(());
    }
    let end = offset.checked_add(data.len()).ok_or(())?;
    ensure_memory(memory, end)?;
    memory[offset..end].copy_from_slice(data);
    Ok(())
}

fn as_usize_or_error(value: U256) -> Result<usize, ()> {
    value.as_usize().ok_or(())
}

fn execute(code: &[u8], env: &ExecEnv, initial_storage: &BTreeMap<U256, U256>) -> ExecResult {
    let valid_jumpdests: BTreeSet<usize> = disassemble(code)
        .into_iter()
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| insn.pc)
        .collect();

    let mut stack: Vec<U256> = Vec::new();
    let mut memory: Vec<u8> = Vec::new();
    let mut storage: BTreeMap<U256, U256> = initial_storage.clone();
    let mut transient: BTreeMap<U256, U256> = BTreeMap::new();
    let mut logs: Vec<LogEntry> = Vec::new();
    let mut external_calls: u64 = 0;
    let mut status = HaltStatus::Stopped;
    let mut pc = 0usize;
    let mut steps = 0usize;
    let mut fuel = 2_000_000u64.max(code.len() as u64 * 64 + 100_000);
    let mut halted = false;

    while pc < code.len() && !halted {
        if fuel == 0 {
            status = HaltStatus::OutOfFuel;
            break;
        }
        fuel -= 1;
        steps += 1;
        let op_pc = pc;
        let opcode = code[pc];
        pc += 1;

        let result: Result<(), ()> = (|| -> Result<(), ()> {
            match opcode {
                0x00 => {
                    status = HaltStatus::Stopped;
                    halted = true;
                    Ok(())
                }
                0x01 => stack_binary(&mut stack, |a, b| a.wrapping_add(b)),
                0x02 => stack_binary(&mut stack, |a, b| a.wrapping_mul(b)),
                0x03 => stack_binary(&mut stack, |a, b| a.wrapping_sub(b)),
                0x04 => stack_binary(&mut stack, |a, b| a.evm_div(b)),
                0x05 => stack_binary(&mut stack, |a, b| a.sdiv(b)),
                0x06 => stack_binary(&mut stack, |a, b| a.evm_mod(b)),
                0x07 => stack_binary(&mut stack, |a, b| a.smod(b)),
                0x08 => {
                    let a = stack_pop(&mut stack)?;
                    let b = stack_pop(&mut stack)?;
                    let modulus = stack_pop(&mut stack)?;
                    stack_push(&mut stack, a.addmod(b, modulus))
                }
                0x09 => {
                    let a = stack_pop(&mut stack)?;
                    let b = stack_pop(&mut stack)?;
                    let modulus = stack_pop(&mut stack)?;
                    stack_push(&mut stack, a.mulmod(b, modulus))
                }
                0x0a => stack_binary(&mut stack, |base, exponent| base.exp(exponent)),
                0x0b => stack_binary(&mut stack, |byte_index, value| {
                    U256::signextend(byte_index, value)
                }),
                0x10 => stack_binary(&mut stack, |a, b| bool_to_u256(a < b)),
                0x11 => stack_binary(&mut stack, |a, b| bool_to_u256(a > b)),
                0x12 => stack_binary(&mut stack, |a, b| bool_to_u256(a.slt(b))),
                0x13 => stack_binary(&mut stack, |a, b| bool_to_u256(a.sgt(b))),
                0x14 => stack_binary(&mut stack, |a, b| bool_to_u256(a == b)),
                0x15 => stack_unary(&mut stack, |a| bool_to_u256(a.is_zero())),
                0x16 => stack_binary(&mut stack, |a, b| a.bit_and(b)),
                0x17 => stack_binary(&mut stack, |a, b| a.bit_or(b)),
                0x18 => stack_binary(&mut stack, |a, b| a.bit_xor(b)),
                0x19 => stack_unary(&mut stack, |a| a.bit_not()),
                0x1a => stack_binary(&mut stack, |index, word| word.byte_at(index)),
                0x1b => stack_binary(&mut stack, |shift, value| value.shl(shift)),
                0x1c => stack_binary(&mut stack, |shift, value| value.shr(shift)),
                0x1d => stack_binary(&mut stack, |shift, value| value.sar(shift)),
                0x30 => stack_push(&mut stack, env.address),
                0x31 | 0x3b | 0x3f | 0x40 | 0x49 => {
                    stack_pop(&mut stack)?;
                    stack_push(&mut stack, U256::ZERO)
                }
                0x32 => stack_push(&mut stack, U256::ZERO),
                0x33 => stack_push(&mut stack, env.caller),
                0x34 => stack_push(&mut stack, env.callvalue),
                0x35 => {
                    let offset = stack_pop(&mut stack)?;
                    let mut word = [0u8; 32];
                    if let Some(offset) = offset.as_usize() {
                        for (i, slot) in word.iter_mut().enumerate() {
                            if let Some(&byte) = env.calldata.get(offset.saturating_add(i)) {
                                *slot = byte;
                            }
                        }
                    }
                    stack_push(&mut stack, U256::from_be_bytes(word))
                }
                0x36 => stack_push(&mut stack, U256::from_u64(env.calldata.len() as u64)),
                0x37 => {
                    let mem_offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let data_offset = stack_pop(&mut stack)?;
                    let size = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let mut data = vec![0u8; size];
                    if let Some(data_offset) = data_offset.as_usize() {
                        for (i, slot) in data.iter_mut().enumerate() {
                            if let Some(&byte) = env.calldata.get(data_offset.saturating_add(i)) {
                                *slot = byte;
                            }
                        }
                    }
                    memory_write(&mut memory, mem_offset, &data)
                }
                0x38 => stack_push(&mut stack, U256::from_u64(code.len() as u64)),
                0x39 => {
                    let mem_offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let code_offset = stack_pop(&mut stack)?;
                    let size = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let mut data = vec![0u8; size];
                    if let Some(code_offset) = code_offset.as_usize() {
                        for (i, slot) in data.iter_mut().enumerate() {
                            if let Some(&byte) = code.get(code_offset.saturating_add(i)) {
                                *slot = byte;
                            }
                        }
                    }
                    memory_write(&mut memory, mem_offset, &data)
                }
                0x3a | 0x41 | 0x42 | 0x43 | 0x44 | 0x45 | 0x46 | 0x47 | 0x48 | 0x4a => {
                    stack_push(&mut stack, U256::ZERO)
                }
                0x3d => stack_push(&mut stack, U256::ZERO),
                0x50 => {
                    stack_pop(&mut stack)?;
                    Ok(())
                }
                0x51 => {
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let data = memory_read(&mut memory, offset, 32)?;
                    stack_push(&mut stack, U256::from_be_slice(&data))
                }
                0x52 => {
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let value = stack_pop(&mut stack)?;
                    memory_write(&mut memory, offset, &value.to_be_bytes())
                }
                0x53 => {
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let value = stack_pop(&mut stack)?;
                    memory_write(&mut memory, offset, &[value.low_byte()])
                }
                0x54 => {
                    let key = stack_pop(&mut stack)?;
                    stack_push(&mut stack, storage.get(&key).copied().unwrap_or(U256::ZERO))
                }
                0x55 => {
                    let key = stack_pop(&mut stack)?;
                    let value = stack_pop(&mut stack)?;
                    storage.insert(key, value);
                    Ok(())
                }
                0x56 => {
                    let dest = as_usize_or_error(stack_pop(&mut stack)?)?;
                    if valid_jumpdests.contains(&dest) {
                        pc = dest;
                        Ok(())
                    } else {
                        Err(())
                    }
                }
                0x57 => {
                    let dest = stack_pop(&mut stack)?;
                    let condition = stack_pop(&mut stack)?;
                    if condition.is_zero() {
                        Ok(())
                    } else {
                        let dest = as_usize_or_error(dest)?;
                        if valid_jumpdests.contains(&dest) {
                            pc = dest;
                            Ok(())
                        } else {
                            Err(())
                        }
                    }
                }
                0x58 => stack_push(&mut stack, U256::from_u64(op_pc as u64)),
                0x59 => stack_push(&mut stack, U256::from_u64(memory.len() as u64)),
                0x5a => stack_push(&mut stack, env.gas),
                0x5b => Ok(()),
                0x5c => {
                    let key = stack_pop(&mut stack)?;
                    let value = transient.get(&key).copied().unwrap_or(U256::ZERO);
                    stack_push(&mut stack, value)
                }
                0x5d => {
                    let key = stack_pop(&mut stack)?;
                    let value = stack_pop(&mut stack)?;
                    transient.insert(key, value);
                    Ok(())
                }
                0x5f => stack_push(&mut stack, U256::ZERO),
                0x60..=0x7f => {
                    let width = (opcode - 0x5f) as usize;
                    let mut bytes = [0u8; 32];
                    for i in 0..width {
                        let byte = code.get(pc).copied().unwrap_or(0);
                        pc += 1;
                        bytes[32 - width + i] = byte;
                    }
                    stack_push(&mut stack, U256::from_be_bytes(bytes))
                }
                0x80..=0x8f => {
                    let depth = (opcode - 0x80) as usize + 1;
                    if stack.len() < depth {
                        Err(())
                    } else {
                        let value = stack[stack.len() - depth];
                        stack_push(&mut stack, value)
                    }
                }
                0x90..=0x9f => {
                    let depth = (opcode - 0x90) as usize + 1;
                    if stack.len() <= depth {
                        Err(())
                    } else {
                        let top = stack.len() - 1;
                        let other = top - depth;
                        stack.swap(top, other);
                        Ok(())
                    }
                }
                0xa0..=0xa4 => {
                    let topic_count = (opcode - 0xa0) as usize;
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let size = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let mut topics = Vec::with_capacity(topic_count);
                    for _ in 0..topic_count {
                        topics.push(stack_pop(&mut stack)?);
                    }
                    let data = memory_read(&mut memory, offset, size)?;
                    logs.push(LogEntry { topics, data });
                    Ok(())
                }
                0xf0 => {
                    stack_pop(&mut stack)?;
                    stack_pop(&mut stack)?;
                    stack_pop(&mut stack)?;
                    external_calls += 1;
                    stack_push(&mut stack, U256::ZERO)
                }
                0xf1 | 0xf2 => {
                    for _ in 0..7 {
                        stack_pop(&mut stack)?;
                    }
                    external_calls += 1;
                    stack_push(&mut stack, U256::ZERO)
                }
                0xf3 => {
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let size = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let data = memory_read(&mut memory, offset, size)?;
                    status = HaltStatus::Returned(data);
                    halted = true;
                    Ok(())
                }
                0xf4 | 0xfa => {
                    for _ in 0..6 {
                        stack_pop(&mut stack)?;
                    }
                    external_calls += 1;
                    stack_push(&mut stack, U256::ZERO)
                }
                0xf5 => {
                    for _ in 0..4 {
                        stack_pop(&mut stack)?;
                    }
                    external_calls += 1;
                    stack_push(&mut stack, U256::ZERO)
                }
                0xfd => {
                    let offset = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let size = as_usize_or_error(stack_pop(&mut stack)?)?;
                    let data = memory_read(&mut memory, offset, size)?;
                    status = HaltStatus::Reverted(data);
                    halted = true;
                    Ok(())
                }
                0xfe => {
                    status = HaltStatus::Invalid;
                    halted = true;
                    Ok(())
                }
                0xff => {
                    let beneficiary = stack_pop(&mut stack)?;
                    status = HaltStatus::SelfDestruct(beneficiary);
                    halted = true;
                    Ok(())
                }
                _ => Err(()),
            }
        })();

        if result.is_err() {
            status = HaltStatus::Invalid;
            break;
        }
    }

    ExecResult {
        outcome: ExecOutcome {
            stack,
            memory,
            storage,
            transient,
            logs,
            external_calls,
            status,
        },
        steps,
    }
}

// ---------------------------------------------------------------------------
// Peephole optimizer (within-basic-block, bounded fixpoint)
// ---------------------------------------------------------------------------

const MAX_FIXPOINT_ROUNDS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PeepholeReport {
    original_instruction_count: usize,
    simplified_instruction_count: usize,
    eliminated_instruction_count: usize,
    reduction_percent: f64,
    original_byte_len: usize,
    simplified_byte_len: usize,
    fixpoint_rounds: usize,
    rule_counts: BTreeMap<String, u64>,
    equivalence_verified: bool,
}

#[derive(Debug, Clone)]
struct PeepholeOptimization {
    code: Vec<u8>,
    original_instructions: Vec<Instruction>,
    simplified_instructions: Vec<Instruction>,
    report: PeepholeReport,
}

impl PeepholeOptimization {
    fn report_json(&self) -> String {
        serde_json::to_string_pretty(&self.report).expect("report serialization cannot fail")
    }
}

fn bump_rule(counts: &mut BTreeMap<String, u64>, rule: &str) {
    *counts.entry(rule.to_string()).or_default() += 1;
}

fn bump_rule_n(counts: &mut BTreeMap<String, u64>, rule: &str, amount: u64) {
    if amount == 0 {
        return;
    }
    *counts.entry(rule.to_string()).or_default() += amount;
}

fn is_push_byte(byte: u8) -> bool {
    byte == 0x5f || (0x60..=0x7f).contains(&byte)
}

fn is_dup_byte(byte: u8) -> bool {
    (0x80..=0x8f).contains(&byte)
}

fn is_swap_byte(byte: u8) -> bool {
    (0x90..=0x9f).contains(&byte)
}

fn is_halting_instruction(insn: &Instruction) -> bool {
    matches!(insn.opcode.byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) || insn.opcode.name == "UNKNOWN"
}

fn push_value(insn: &Instruction) -> Option<U256> {
    match insn.opcode.byte {
        0x5f => Some(U256::ZERO),
        byte if (0x60..=0x7f).contains(&byte) => Some(U256::from_be_slice(&insn.immediate)),
        _ => None,
    }
}

fn make_instruction(byte: u8, immediate: Vec<u8>, pc: usize) -> Instruction {
    Instruction {
        pc,
        opcode: decode_opcode(byte),
        immediate,
    }
}

fn make_push(value: U256, pc: usize) -> Instruction {
    let bytes = value.to_minimal_bytes();
    if bytes.is_empty() {
        make_instruction(0x5f, Vec::new(), pc)
    } else {
        let opcode = 0x5f + bytes.len() as u8;
        make_instruction(opcode, bytes, pc)
    }
}

/// Fold a binary EVM operation. `top` is the first popped operand and `second`
/// is the second popped operand (the one pushed earlier).
fn fold_binary(opcode: u8, top: U256, second: U256) -> Option<U256> {
    match opcode {
        0x01 => Some(top.wrapping_add(second)),
        0x02 => Some(top.wrapping_mul(second)),
        0x03 => Some(top.wrapping_sub(second)),
        0x04 => Some(top.evm_div(second)),
        0x05 => Some(top.sdiv(second)),
        0x06 => Some(top.evm_mod(second)),
        0x07 => Some(top.smod(second)),
        0x0a => Some(top.exp(second)),
        0x0b => Some(U256::signextend(top, second)),
        0x10 => Some(bool_to_u256(top < second)),
        0x11 => Some(bool_to_u256(top > second)),
        0x12 => Some(bool_to_u256(top.slt(second))),
        0x13 => Some(bool_to_u256(top.sgt(second))),
        0x14 => Some(bool_to_u256(top == second)),
        0x16 => Some(top.bit_and(second)),
        0x17 => Some(top.bit_or(second)),
        0x18 => Some(top.bit_xor(second)),
        0x1a => Some(second.byte_at(top)),
        0x1b => Some(second.shl(top)),
        0x1c => Some(second.shr(top)),
        0x1d => Some(second.sar(top)),
        _ => None,
    }
}

/// Conservative stack-height interval for the current point in a block.
/// `min` is a proven lower bound (to preserve stack-underflow halts) and `max`
/// is a proven upper bound (to preserve stack-overflow halts at 1024 items).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StackBounds {
    min: usize,
    max: usize,
}

impl StackBounds {
    const fn exact(depth: usize) -> Self {
        Self {
            min: depth,
            max: depth,
        }
    }

    const fn unknown() -> Self {
        Self {
            min: 0,
            max: STACK_LIMIT,
        }
    }

    fn has_at_least(self, count: usize) -> bool {
        self.min >= count
    }

    fn can_push(self, count: usize) -> bool {
        self.max.saturating_add(count) <= STACK_LIMIT
    }

    fn grow(self, delta: usize) -> Self {
        Self {
            min: self.min.saturating_add(delta).min(STACK_LIMIT),
            max: self.max.saturating_add(delta).min(STACK_LIMIT),
        }
    }
}

fn apply_stack_effect(bounds: &mut StackBounds, byte: u8) {
    let info = decode_opcode(byte);
    let inputs = info.inputs as usize;
    let outputs = info.outputs as usize;
    // Lower bound: if an operand may be missing, keep the conservative lower
    // bound at zero so underflow-hiding rewrites stay disabled.
    if bounds.min < inputs {
        bounds.min = 0;
    } else {
        bounds.min = (bounds.min - inputs + outputs).min(STACK_LIMIT);
    }
    // Upper bound: an instruction can only overflow if its post-stack exceeds
    // the 1024 limit; continuing paths always stay at or below the limit.
    if bounds.max < inputs {
        bounds.min = 0;
        bounds.max = STACK_LIMIT;
    } else {
        bounds.max = (bounds.max - inputs + outputs).min(STACK_LIMIT);
    }
}

/// Check that every jump is a direct `PUSH <valid JUMPDEST>; JUMP|JUMPI` pair.
/// Indirect or invalid-target jumps make code shrinking/relocation unsound.
fn validate_direct_jumps(instructions: &[Instruction]) -> bool {
    let jumpdests: BTreeSet<usize> = instructions
        .iter()
        .filter(|insn| insn.opcode.byte == 0x5b)
        .map(|insn| insn.pc)
        .collect();
    for (index, insn) in instructions.iter().enumerate() {
        if !matches!(insn.opcode.byte, 0x56 | 0x57) {
            continue;
        }
        let Some(previous) = index.checked_sub(1).and_then(|i| instructions.get(i)) else {
            return false;
        };
        if !is_push_byte(previous.opcode.byte) {
            return false;
        }
        let Some(target) = push_value(previous).and_then(|value| value.as_usize()) else {
            return false;
        };
        if !jumpdests.contains(&target) {
            return false;
        }
    }
    true
}

/// Encode `value` as a PUSH immediate of exactly `width` bytes, refusing to
/// silently truncate values that no longer fit the original width.
fn encode_fixed_width(value: U256, width: usize) -> Option<Vec<u8>> {
    if width == 0 || width > 32 {
        return None;
    }
    let minimal = value.to_minimal_bytes();
    if minimal.len() > width {
        return None;
    }
    let mut out = vec![0u8; width];
    out[width - minimal.len()..].copy_from_slice(&minimal);
    Some(out)
}

/// Apply one left-to-right rewrite pass over a single basic block.
///
/// `bounds` tracks both a lower and an upper stack-height bound; every rewrite
/// preserves both bounds and only fires when operand availability and 1024-item
/// stack-overflow behavior are provably unchanged.
fn rewrite_pass(
    input: &[Instruction],
    counts: &mut BTreeMap<String, u64>,
    entry: StackBounds,
    allow_growth: bool,
) -> (Vec<Instruction>, bool, StackBounds) {
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0usize;
    let mut bounds = entry;

    while i < input.len() {
        let first = input[i].opcode.byte;
        let next = input.get(i + 1).map(|insn| insn.opcode.byte);
        let next2 = input.get(i + 2).map(|insn| insn.opcode.byte);
        let next3 = input.get(i + 3).map(|insn| insn.opcode.byte);

        // Stack-neutral eliminations. Each requires its exact operand count and,
        // for anything that pushes, a proven non-full stack (max < 1024).
        if is_push_byte(first) && next == Some(0x50) && bounds.can_push(1) {
            bump_rule(counts, "push_pop");
            changed = true;
            i += 2;
            continue;
        }
        if is_dup_byte(first)
            && next == Some(0x50)
            && bounds.has_at_least((first - 0x80) as usize + 1)
            && bounds.can_push(1)
        {
            bump_rule(counts, "dup_pop");
            changed = true;
            i += 2;
            continue;
        }
        if is_swap_byte(first)
            && next == Some(first)
            && bounds.has_at_least((first - 0x90) as usize + 2)
        {
            bump_rule(counts, "swap_swap");
            changed = true;
            i += 2;
            continue;
        }
        if first == 0x19 && next == Some(0x19) && bounds.has_at_least(1) {
            bump_rule(counts, "double_not");
            changed = true;
            i += 2;
            continue;
        }
        if first == 0x15 && next == Some(0x15) && next2 == Some(0x15) && bounds.has_at_least(1) {
            out.push(make_instruction(0x15, Vec::new(), input[i].pc));
            bump_rule(counts, "triple_iszero");
            changed = true;
            i += 3;
            continue;
        }

        // Algebraic identities involving a constant push followed by a pure op.
        // The binary op consumes the push plus one pre-existing stack item.
        if bounds.has_at_least(1)
            && bounds.can_push(1)
            && let Some(value) = push_value(&input[i])
            && let Some(op) = next
        {
            let zero = value.is_zero();
            let one = value == U256::ONE;
            let all_ones = value == U256::MAX;
            let identity_rule = if zero && op == 0x01 {
                Some("add_zero")
            } else if one && op == 0x02 {
                Some("mul_one")
            } else if zero && op == 0x17 {
                Some("or_zero")
            } else if zero && op == 0x18 {
                Some("xor_zero")
            } else if all_ones && op == 0x16 {
                Some("and_max")
            } else if zero && matches!(op, 0x1b..=0x1d) {
                Some("shift_zero")
            } else {
                None
            };
            if let Some(rule) = identity_rule {
                bump_rule(counts, rule);
                changed = true;
                i += 2;
                continue;
            }
        }

        // `DUP1` self identities.
        if first == 0x80 && bounds.has_at_least(1) && bounds.can_push(1) {
            match next {
                Some(0x18) => {
                    out.push(make_instruction(0x50, Vec::new(), input[i].pc));
                    out.push(make_instruction(0x5f, Vec::new(), input[i].pc));
                    bump_rule(counts, "dup1_xor");
                    changed = true;
                    i += 2;
                    continue;
                }
                Some(0x03) => {
                    out.push(make_instruction(0x50, Vec::new(), input[i].pc));
                    out.push(make_instruction(0x5f, Vec::new(), input[i].pc));
                    bump_rule(counts, "dup1_sub");
                    changed = true;
                    i += 2;
                    continue;
                }
                Some(0x16) => {
                    bump_rule(counts, "dup1_and");
                    changed = true;
                    i += 2;
                    continue;
                }
                Some(0x17) => {
                    bump_rule(counts, "dup1_or");
                    changed = true;
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }

        // Constant folding of ternary `PUSH a; PUSH b; PUSH c; ADDMOD|MULMOD`.
        if let (Some(third), Some(second), Some(top)) = (
            push_value(&input[i]),
            input.get(i + 1).and_then(push_value),
            input.get(i + 2).and_then(push_value),
        ) && let Some(op) = next3
            && matches!(op, 0x08 | 0x09)
            && bounds.can_push(3)
        {
            let folded = if op == 0x08 {
                top.addmod(second, third)
            } else {
                top.mulmod(second, third)
            };
            let new_insn = make_push(folded, input[i].pc);
            let old_len = input[i].byte_len()
                + input[i + 1].byte_len()
                + input[i + 2].byte_len()
                + input[i + 3].byte_len();
            if allow_growth || new_insn.byte_len() <= old_len {
                out.push(new_insn);
                bump_rule(counts, "fold_ternary");
                changed = true;
                i += 4;
                bounds = bounds.grow(1);
                continue;
            }
        }

        // Constant folding of `PUSH a; PUSH b; op`.
        if let (Some(second), Some(top)) =
            (push_value(&input[i]), input.get(i + 1).and_then(push_value))
            && let Some(op) = next2
            && let Some(folded) = fold_binary(op, top, second)
            && bounds.can_push(2)
        {
            let new_insn = make_push(folded, input[i].pc);
            let old_len = input[i].byte_len() + input[i + 1].byte_len() + input[i + 2].byte_len();
            if allow_growth || new_insn.byte_len() <= old_len {
                out.push(new_insn);
                bump_rule(counts, "fold_binary");
                changed = true;
                i += 3;
                bounds = bounds.grow(1);
                continue;
            }
        }

        // Constant folding of unary `PUSH a; NOT/ISZERO`. Look ahead so the
        // stack-neutral `NOT; NOT` and `ISZERO; ISZERO; ISZERO` rules keep
        // priority and their firing counts stay observable.
        if let Some(value) = push_value(&input[i])
            && bounds.can_push(1)
        {
            if next == Some(0x19) && next2 != Some(0x19) {
                let new_insn = make_push(value.bit_not(), input[i].pc);
                let old_len = input[i].byte_len() + input[i + 1].byte_len();
                if allow_growth || new_insn.byte_len() <= old_len {
                    out.push(new_insn);
                    bump_rule(counts, "fold_unary");
                    changed = true;
                    i += 2;
                    bounds = bounds.grow(1);
                    continue;
                }
            }
            if next == Some(0x15) && !(next2 == Some(0x15) && next3 == Some(0x15)) {
                let folded = bool_to_u256(value.is_zero());
                let new_insn = make_push(folded, input[i].pc);
                let old_len = input[i].byte_len() + input[i + 1].byte_len();
                if allow_growth || new_insn.byte_len() <= old_len {
                    out.push(new_insn);
                    bump_rule(counts, "fold_unary");
                    changed = true;
                    i += 2;
                    bounds = bounds.grow(1);
                    continue;
                }
            }
        }

        out.push(input[i].clone());
        apply_stack_effect(&mut bounds, first);
        i += 1;
    }

    (out, changed, bounds)
}

fn optimize_block(
    block: &[Instruction],
    counts: &mut BTreeMap<String, u64>,
    entry: StackBounds,
    allow_growth: bool,
) -> (Vec<Instruction>, usize, StackBounds, bool) {
    let mut current = block.to_vec();
    let mut terminated = false;

    // Dead-tail elimination: drop everything after the first halting opcode
    // in this block, which by construction ends at the next JUMPDEST.
    if let Some(pos) = current.iter().position(is_halting_instruction) {
        terminated = true;
        let removed = current.len().saturating_sub(pos + 1);
        if removed > 0 {
            bump_rule_n(counts, "dead_tail", removed as u64);
            current.truncate(pos + 1);
        }
    }

    let mut rounds = 0usize;
    let mut exit_bounds = entry;
    for _ in 0..MAX_FIXPOINT_ROUNDS {
        rounds += 1;
        let (next, changed, bounds) = rewrite_pass(&current, counts, entry, allow_growth);
        current = next;
        exit_bounds = bounds;
        if !changed {
            break;
        }
    }
    (current, rounds, exit_bounds, terminated)
}

fn encode_instructions(instructions: &[Instruction]) -> Vec<u8> {
    let mut code = Vec::new();
    for insn in instructions {
        let byte = insn.opcode.byte;
        code.push(byte);
        if (0x60..=0x7f).contains(&byte) {
            let width = insn.opcode.immediate_len as usize;
            let mut immediate = insn.immediate.clone();
            immediate.resize(width, 0);
            code.extend_from_slice(&immediate);
        }
    }
    code
}

/// Relocate direct `PUSH target; JUMP|JUMPI` constants after block shrinking.
/// The PUSH width is kept unchanged (leading zeros added as needed) so this
/// pass never shifts an already-computed destination a second time. Returns
/// false if a target cannot be represented faithfully; the caller then falls
/// back to the unoptimized program.
fn relocate_jump_targets(instructions: &mut [Instruction]) -> bool {
    let mut pc = 0usize;
    let mut mapping: BTreeMap<usize, usize> = BTreeMap::new();
    for insn in instructions.iter() {
        if insn.opcode.byte == 0x5b {
            mapping.insert(insn.pc, pc);
        }
        pc += insn.byte_len();
    }
    if mapping.is_empty() {
        return true;
    }

    for i in 0..instructions.len() {
        let byte = instructions[i].opcode.byte;
        if !(0x60..=0x7f).contains(&byte) {
            continue;
        }
        let is_jump_feed = instructions
            .get(i + 1)
            .is_some_and(|insn| matches!(insn.opcode.byte, 0x56 | 0x57));
        if !is_jump_feed {
            continue;
        }
        let old_target = U256::from_be_slice(&instructions[i].immediate);
        let Some(old_target) = old_target.as_usize() else {
            return false;
        };
        let Some(&new_target) = mapping.get(&old_target) else {
            return false;
        };
        let width = instructions[i].immediate.len();
        let Ok(new_target_u64) = u64::try_from(new_target) else {
            return false;
        };
        let Some(immediate) = encode_fixed_width(U256::from_u64(new_target_u64), width) else {
            return false;
        };
        instructions[i].immediate = immediate;
    }
    true
}

fn optimize_bytecode_with_env(code: &[u8], env: &ExecEnv) -> PeepholeOptimization {
    let original_instructions = disassemble(code);
    let original_count = original_instructions.len();
    let has_jump = original_instructions
        .iter()
        .any(|insn| matches!(insn.opcode.byte, 0x56 | 0x57));
    // Opcodes whose result depends on code positions/length/hash/gas: any
    // size-changing rewrite would change their observable value.
    let position_sensitive = original_instructions.iter().any(|insn| {
        matches!(
            insn.opcode.byte,
            0x38 | 0x39 | 0x3b | 0x3c | 0x3f | 0x58 | 0x5a
        )
    });
    let can_optimize =
        !position_sensitive && (!has_jump || validate_direct_jumps(&original_instructions));
    let allow_growth = !has_jump;

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_rounds = 0usize;
    let mut simplified_instructions: Vec<Instruction>;
    let simplified_code: Vec<u8>;

    if can_optimize {
        let mut blocks: Vec<Vec<Instruction>> = Vec::new();
        let mut current: Vec<Instruction> = Vec::new();
        for insn in original_instructions.iter().cloned() {
            if insn.opcode.byte == 0x5b && !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            current.push(insn);
        }
        if !current.is_empty() {
            blocks.push(current);
        }

        simplified_instructions = Vec::new();
        let mut next_entry = StackBounds::exact(0);
        let mut previous_terminated = false;
        for (index, block) in blocks.iter().enumerate() {
            let starts_jumpdest = block.first().is_some_and(|insn| insn.opcode.byte == 0x5b);
            let entry = if index == 0 {
                if starts_jumpdest && has_jump {
                    StackBounds::unknown()
                } else {
                    StackBounds::exact(0)
                }
            } else if starts_jumpdest && has_jump {
                // Any JUMP/JUMPI may arrive with an arbitrary stack height.
                StackBounds::unknown()
            } else if previous_terminated {
                // No jumps exist, so a block after a halt is unreachable; its
                // local stack can be modeled as empty without weakening any
                // reachable rewrite.
                StackBounds::exact(0)
            } else {
                next_entry
            };
            let (optimized, rounds, exit_bounds, terminated) =
                optimize_block(block, &mut counts, entry, allow_growth);
            total_rounds += rounds;
            simplified_instructions.extend(optimized);
            next_entry = exit_bounds;
            previous_terminated = terminated;
        }

        let relocation_ok = !has_jump || relocate_jump_targets(&mut simplified_instructions);
        if relocation_ok {
            simplified_code = encode_instructions(&simplified_instructions);
        } else {
            simplified_instructions = original_instructions.clone();
            simplified_code = code.to_vec();
            counts.clear();
            total_rounds = 0;
        }
    } else {
        simplified_instructions = original_instructions.clone();
        simplified_code = code.to_vec();
    }
    let simplified_count = simplified_instructions.len();
    let eliminated = original_count.saturating_sub(simplified_count);
    let reduction_percent = if original_count == 0 {
        0.0
    } else {
        ((eliminated as f64 * 10_000.0) / original_count as f64).round() / 100.0
    };

    let empty_storage = BTreeMap::new();
    let original_outcome = execute(code, env, &empty_storage).outcome;
    let simplified_outcome = execute(&simplified_code, env, &empty_storage).outcome;
    let equivalence_verified = original_outcome == simplified_outcome;

    let report = PeepholeReport {
        original_instruction_count: original_count,
        simplified_instruction_count: simplified_count,
        eliminated_instruction_count: eliminated,
        reduction_percent,
        original_byte_len: code.len(),
        simplified_byte_len: simplified_code.len(),
        fixpoint_rounds: total_rounds,
        rule_counts: counts,
        equivalence_verified,
    };

    PeepholeOptimization {
        code: simplified_code,
        original_instructions,
        simplified_instructions,
        report,
    }
}

fn optimize_bytecode(code: &[u8]) -> PeepholeOptimization {
    optimize_bytecode_with_env(code, &ExecEnv::default())
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn uint(value: u64) -> U256 {
    U256::from_u64(value)
}

/// Canonical minimal PUSH encoding of a 256-bit value.
fn push_bytes(value: U256) -> Vec<u8> {
    let bytes = value.to_minimal_bytes();
    if bytes.is_empty() {
        vec![0x5f]
    } else {
        let mut out = Vec::with_capacity(bytes.len() + 1);
        out.push(0x5f + bytes.len() as u8);
        out.extend_from_slice(&bytes);
        out
    }
}

fn push_wide_bytes(width: usize, value: U256) -> Vec<u8> {
    assert!((1..=32).contains(&width));
    let minimal = value.to_minimal_bytes();
    assert!(minimal.len() <= width);
    let mut out = vec![0x5f + width as u8];
    out.extend(std::iter::repeat_n(0u8, width - minimal.len()));
    out.extend_from_slice(&minimal);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn assert_equivalent_with_env(
    original: &[u8],
    simplified: &[u8],
    env: &ExecEnv,
    storage: &BTreeMap<U256, U256>,
) -> ExecOutcome {
    let original_result = execute(original, env, storage);
    let simplified_result = execute(simplified, env, storage);
    assert_eq!(
        original_result.outcome, simplified_result.outcome,
        "semantic mismatch between original {original:02x?} and simplified {simplified:02x?}"
    );
    original_result.outcome
}

fn optimized_opcodes(opt: &PeepholeOptimization) -> Vec<u8> {
    opt.simplified_instructions
        .iter()
        .map(|insn| insn.opcode.byte)
        .collect()
}

fn run_default(code: &[u8]) -> ExecResult {
    execute(code, &ExecEnv::default(), &BTreeMap::new())
}

fn eval_stack(code: &[u8]) -> Vec<U256> {
    let result = run_default(code);
    assert_eq!(
        result.outcome.status,
        HaltStatus::Stopped,
        "expected STOP outcome for {code:02x?}"
    );
    result.outcome.stack
}

fn min_int256() -> U256 {
    U256::ONE.shl(uint(255))
}

fn max_int256() -> U256 {
    min_int256().wrapping_sub(U256::ONE)
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn random_u256(rng: &mut Rng) -> U256 {
    match rng.next_usize(6) {
        0 => U256::ZERO,
        1 => U256::ONE,
        2 => U256::MAX,
        3 => U256::from_u64(rng.next_u64() % 0x1_0000),
        4 => U256::from_u64(rng.next_u64() & 0xff),
        _ => {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_exact_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
            }
            U256::from_be_bytes(bytes)
        }
    }
}

fn append_random_push(rng: &mut Rng, out: &mut Vec<u8>) {
    let value = random_u256(rng);
    random_push_appendix(rng, value, out);
}

fn random_push_appendix(rng: &mut Rng, value: U256, out: &mut Vec<u8>) {
    let minimal = value.to_minimal_bytes();
    if minimal.is_empty() {
        if rng.next_usize(2) == 0 {
            out.push(0x5f);
        } else {
            out.push(0x60);
            out.push(0x00);
        }
        return;
    }
    let extra = if rng.next_usize(3) == 0 {
        rng.next_usize(3)
    } else {
        0
    };
    let width = (minimal.len() + extra).min(32);
    out.push(0x5f + width as u8);
    // If clamping trimmed the value, fall back to the minimal encoding.
    if width < minimal.len() {
        out.pop();
        out.push(0x5f + minimal.len() as u8);
        out.extend_from_slice(&minimal);
        return;
    }
    out.extend(std::iter::repeat_n(0u8, width - minimal.len()));
    out.extend_from_slice(&minimal);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn push_pop_and_dup_pop_are_eliminated() {
    let code = cat(&[
        &push_wide_bytes(1, uint(5)),
        &[0x50],
        &push_wide_bytes(2, uint(0x1234)),
        &[0x50],
        &[0x5f, 0x50],
        &push_wide_bytes(1, uint(7)),
        &[0x80, 0x50], // DUP1; POP
        &push_wide_bytes(1, uint(9)),
        &[0x81, 0x50], // DUP2; POP
        &[0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&3));
    assert_eq!(opt.report.rule_counts.get("dup_pop"), Some(&2));
    assert_eq!(
        optimized_opcodes(&opt),
        vec![0x60, 0x60, 0x00],
        "only live pushes and STOP should remain"
    );
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(7), uint(9)]);
    assert_eq!(outcome.status, HaltStatus::Stopped);
}

#[test]
fn swap_not_and_iszero_stack_neutral_rules() {
    let code = cat(&[
        &push_bytes(uint(5)),
        &push_bytes(uint(9)),
        &[0x90, 0x90],       // SWAP1; SWAP1
        &[0x19, 0x19],       // NOT; NOT
        &[0x15, 0x15, 0x15], // ISZERO; ISZERO; ISZERO
        &[0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.rule_counts.get("swap_swap"), Some(&1));
    assert_eq!(opt.report.rule_counts.get("double_not"), Some(&1));
    assert_eq!(opt.report.rule_counts.get("triple_iszero"), Some(&1));
    assert_eq!(optimized_opcodes(&opt), vec![0x60, 0x5f, 0x00]);
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(5), uint(0)]);

    // Higher SWAPn is also self-inverse.
    let swap2 = cat(&[
        &push_bytes(uint(1)),
        &push_bytes(uint(2)),
        &push_bytes(uint(3)),
        &[0x91, 0x91, 0x00],
    ]);
    let opt2 = optimize_bytecode(&swap2);
    assert_eq!(opt2.report.rule_counts.get("swap_swap"), Some(&1));
    assert_equivalent_with_env(&swap2, &opt2.code, &ExecEnv::default(), &BTreeMap::new());
}

#[test]
fn algebraic_identities_for_arithmetic_and_bitwise() {
    let env = ExecEnv {
        callvalue: uint(0x1234_5678),
        ..ExecEnv::default()
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("add_zero", cat(&[&[0x34], &[0x5f, 0x01, 0x00]])),
        (
            "mul_one",
            cat(&[&[0x34], &push_bytes(uint(1)), &[0x02, 0x00]]),
        ),
        ("or_zero", cat(&[&[0x34], &[0x5f, 0x17, 0x00]])),
        ("xor_zero", cat(&[&[0x34], &[0x5f, 0x18, 0x00]])),
        (
            "and_max",
            cat(&[&[0x34], &push_bytes(U256::MAX), &[0x16, 0x00]]),
        ),
        ("shift_zero", cat(&[&[0x34], &[0x5f, 0x1b, 0x00]])),
        ("shift_zero", cat(&[&[0x34], &[0x5f, 0x1c, 0x00]])),
    ];
    for (rule, code) in cases {
        let opt = optimize_bytecode_with_env(&code, &env);
        assert!(
            opt.report.rule_counts.get(rule).copied().unwrap_or(0) >= 1,
            "rule {rule} did not fire for {code:02x?}: {:?}",
            opt.report.rule_counts
        );
        assert_eq!(optimized_opcodes(&opt), vec![0x34, 0x00]);
        let outcome = assert_equivalent_with_env(&code, &opt.code, &env, &BTreeMap::new());
        assert_eq!(outcome.stack, vec![env.callvalue]);
    }
}

#[test]
fn dup1_self_identities() {
    let env = ExecEnv {
        callvalue: uint(0xdead_beef),
        ..ExecEnv::default()
    };
    let cases: Vec<(&str, u8, U256)> = vec![
        ("dup1_xor", 0x18, U256::ZERO),
        ("dup1_sub", 0x03, U256::ZERO),
        ("dup1_and", 0x16, env.callvalue),
        ("dup1_or", 0x17, env.callvalue),
    ];
    for (rule, op, expected) in cases {
        let code = cat(&[&[0x34, 0x80], &[op, 0x00]]);
        let opt = optimize_bytecode_with_env(&code, &env);
        assert_eq!(
            opt.report.rule_counts.get(rule),
            Some(&1),
            "rule {rule} should fire once"
        );
        let outcome = assert_equivalent_with_env(&code, &opt.code, &env, &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected]);
        if matches!(rule, "dup1_and" | "dup1_or") {
            assert_eq!(optimized_opcodes(&opt), vec![0x34, 0x00]);
        } else {
            assert_eq!(optimized_opcodes(&opt), vec![0x34, 0x50, 0x5f, 0x00]);
        }
    }
}

#[test]
fn constant_folding_all_binary_ops_and_unary_ops() {
    let mut word_bytes = [0u8; 32];
    word_bytes[0] = 0x12;
    word_bytes[16] = 0x34;
    word_bytes[31] = 0x56;
    let word = U256::from_be_bytes(word_bytes);

    let binary_cases: Vec<(u8, U256, U256, U256)> = vec![
        (0x01, uint(10), uint(20), uint(30)),
        (0x02, uint(7), uint(6), uint(42)),
        (0x03, uint(3), uint(10), uint(7)),
        (0x04, uint(2), uint(10), uint(5)),
        (0x06, uint(3), uint(10), uint(1)),
        (0x16, uint(0xf0), uint(0x3c), uint(0x30)),
        (0x17, uint(0xf0), uint(0x0c), uint(0xfc)),
        (0x18, uint(0xf0), uint(0x0c), uint(0xfc)),
        (0x10, uint(5), uint(3), U256::ONE),
        (0x11, uint(5), uint(3), U256::ZERO),
        (0x14, uint(5), uint(5), U256::ONE),
        (0x1a, word, uint(0), uint(0x12)),
        (0x1a, word, uint(16), uint(0x34)),
        (0x1a, word, uint(31), uint(0x56)),
        (0x1a, word, uint(32), U256::ZERO),
        (0x1b, uint(1), uint(4), uint(16)),
        (0x1c, uint(16), uint(2), uint(4)),
    ];

    for (op, below, top, expected) in binary_cases {
        let code = cat(&[&push_bytes(below), &push_bytes(top), &[op], &[0x00]]);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get("fold_binary"),
            Some(&1),
            "op {op:#04x} should fold exactly once"
        );
        assert_eq!(opt.simplified_instructions.len(), 2);
        assert_eq!(push_value(&opt.simplified_instructions[0]), Some(expected));
        assert_eq!(opt.simplified_instructions[1].opcode.byte, 0x00);
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "op {op:#04x}");
    }

    let unary_cases: Vec<(u8, U256, U256)> = vec![
        (0x19, uint(0x0f), uint(0x0f).bit_not()),
        (0x19, U256::ZERO, U256::MAX),
        (0x15, U256::ZERO, U256::ONE),
        (0x15, U256::ONE, U256::ZERO),
        (0x15, U256::MAX, U256::ZERO),
    ];
    for (op, value, expected) in unary_cases {
        let code = cat(&[&push_bytes(value), &[op], &[0x00]]);
        let opt = optimize_bytecode(&code);
        assert_eq!(opt.report.rule_counts.get("fold_unary"), Some(&1));
        assert_eq!(opt.simplified_instructions.len(), 2);
        assert_eq!(push_value(&opt.simplified_instructions[0]), Some(expected));
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "unary op {op:#04x}");
    }
}

#[test]
fn constant_folding_256bit_wrap_and_div_mod_zero() {
    let cases: Vec<(&str, U256, U256, u8, U256)> = vec![
        ("max_plus_one_wraps", U256::MAX, U256::ONE, 0x01, U256::ZERO),
        (
            "zero_minus_one_underflows",
            U256::ONE,
            U256::ZERO,
            0x03,
            U256::MAX,
        ),
        ("div_by_zero_is_zero", U256::ZERO, uint(7), 0x04, U256::ZERO),
        ("mod_by_zero_is_zero", U256::ZERO, uint(7), 0x06, U256::ZERO),
        (
            "mul_wraps_256",
            U256::MAX,
            uint(2),
            0x02,
            U256::MAX.wrapping_sub(U256::ONE),
        ),
        (
            "limb_carry",
            U256::from_u64(u64::MAX),
            U256::ONE,
            0x01,
            U256::from_u64(1u64 << 32).shl(uint(32)),
        ),
    ];
    for (name, below, top, op, expected) in cases {
        let code = cat(&[&push_bytes(below), &push_bytes(top), &[op, 0x00]]);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get("fold_binary"),
            Some(&1),
            "{name} should fold"
        );
        assert_eq!(
            push_value(&opt.simplified_instructions[0]),
            Some(expected),
            "{name}"
        );
        // Minimal encoding: zero is PUSH0, full-width values are PUSH32.
        if expected.is_zero() {
            assert_eq!(opt.simplified_instructions[0].opcode.byte, 0x5f, "{name}");
        }
        if expected == U256::MAX {
            assert_eq!(opt.simplified_instructions[0].opcode.byte, 0x7f, "{name}");
        }
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "{name}");
    }
}

#[test]
fn constant_folding_respects_top_of_stack_operand_order() {
    let cases: Vec<(&str, U256, U256, u8, U256)> = vec![
        ("div_top_is_dividend", uint(2), uint(10), 0x04, uint(5)),
        ("div_reverse", uint(10), uint(2), 0x04, U256::ZERO),
        ("mod_top_is_dividend", uint(3), uint(10), 0x06, uint(1)),
        ("sub_top_minus_second", uint(3), uint(10), 0x03, uint(7)),
        (
            "sub_reverse_wraps",
            uint(10),
            uint(3),
            0x03,
            uint(3).wrapping_sub(uint(10)),
        ),
        ("lt_top_less_than_second", uint(5), uint(3), 0x10, U256::ONE),
        ("lt_reverse", uint(3), uint(5), 0x10, U256::ZERO),
        (
            "gt_top_greater_than_second",
            uint(3),
            uint(5),
            0x11,
            U256::ONE,
        ),
        ("gt_reverse", uint(5), uint(3), 0x11, U256::ZERO),
        ("shl_shift_is_top", uint(1), uint(4), 0x1b, uint(16)),
        ("shl_reverse", uint(4), uint(1), 0x1b, uint(8)),
        ("shr_shift_is_top", uint(0x10), uint(2), 0x1c, uint(4)),
        ("shr_reverse", uint(2), uint(0x10), 0x1c, U256::ZERO),
    ];
    for (name, below, top, op, expected) in cases {
        let code = cat(&[&push_bytes(below), &push_bytes(top), &[op, 0x00]]);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            push_value(&opt.simplified_instructions[0]),
            Some(expected),
            "{name}"
        );
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "{name}");
    }

    let mut word_bytes = [0u8; 32];
    word_bytes[0] = 0x12;
    word_bytes[2] = 0x34;
    let word = U256::from_be_bytes(word_bytes);
    let byte_code = cat(&[&push_bytes(word), &push_bytes(uint(2)), &[0x1a, 0x00]]);
    let byte_opt = optimize_bytecode(&byte_code);
    assert_eq!(
        push_value(&byte_opt.simplified_instructions[0]),
        Some(uint(0x34))
    );
    assert_equivalent_with_env(
        &byte_code,
        &byte_opt.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
}

#[test]
fn cascaded_fixpoint_collapse_to_single_push() {
    // PUSH 2; PUSH 3; ADD; PUSH 0; OR; NOT; NOT; STOP
    // EVM top-of-stack: ADD = 3 + 2 = 5; OR = 0 | 5 = 5; NOT; NOT cancels.
    let code = cat(&[
        &push_bytes(uint(2)),
        &push_bytes(uint(3)),
        &[0x01],
        &push_bytes(U256::ZERO),
        &[0x17],
        &[0x19, 0x19],
        &[0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.simplified_instructions.len(), 2);
    assert_eq!(push_value(&opt.simplified_instructions[0]), Some(uint(5)));
    assert_eq!(opt.simplified_instructions[1].opcode.byte, 0x00);
    assert_eq!(opt.code, vec![0x60, 0x05, 0x00]);
    assert_eq!(opt.report.rule_counts.get("fold_binary"), Some(&1));
    assert_eq!(opt.report.rule_counts.get("double_not"), Some(&1));
    assert_eq!(opt.report.simplified_instruction_count, 2);
    assert_eq!(opt.report.eliminated_instruction_count, 6);
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(5)]);
}

#[test]
fn fixpoint_handles_multiple_rounds_for_rewrites() {
    // Pass 1: DUP1; XOR -> POP; PUSH0, exposing PUSH0; POP pairs.
    // Pass 2: both PUSH0; POP pairs vanish.
    let code = cat(&[&[0x5f], &[0x80, 0x18], &[0x50], &[0x00]]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(
        opt.report.rule_counts.get("dup1_xor"),
        Some(&1),
        "rule counts: {:?}",
        opt.report.rule_counts
    );
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&2));
    assert!(
        opt.report.fixpoint_rounds >= 3,
        "expected at least three pass rounds (2 changing + 1 stable), got {}",
        opt.report.fixpoint_rounds
    );
    assert_eq!(optimized_opcodes(&opt), vec![0x00]);
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert!(outcome.stack.is_empty());
}

#[test]
fn jumpdest_is_a_hard_barrier() {
    // PUSH 2 and PUSH 3 MUST NOT fold across JUMPDEST.
    let code = cat(&[
        &push_bytes(uint(2)),
        &[0x5b],
        &push_bytes(uint(3)),
        &[0x01, 0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(optimized_opcodes(&opt), vec![0x60, 0x5b, 0x60, 0x01, 0x00]);
    assert_eq!(opt.report.eliminated_instruction_count, 0);
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(5)]);

    // PUSH; POP must also stay separated by a JUMPDEST.
    let barrier = cat(&[&push_bytes(uint(5)), &[0x5b], &[0x50, 0x00]]);
    let opt_barrier = optimize_bytecode(&barrier);
    assert_eq!(
        optimized_opcodes(&opt_barrier),
        vec![0x60, 0x5b, 0x50, 0x00]
    );
    assert_eq!(opt_barrier.report.eliminated_instruction_count, 0);
    assert_equivalent_with_env(
        &barrier,
        &opt_barrier.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );

    // Local rewrites on either side of the barrier still fire.
    let mixed = cat(&[&[0x5f, 0x50], &[0x5b], &[0x5f, 0x50, 0x00]]);
    let opt_mixed = optimize_bytecode(&mixed);
    assert_eq!(opt_mixed.report.rule_counts.get("push_pop"), Some(&2));
    assert_eq!(optimized_opcodes(&opt_mixed), vec![0x5b, 0x00]);
    assert_equivalent_with_env(
        &mixed,
        &opt_mixed.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
}

#[test]
fn side_effects_sstore_mstore_log_are_preserved() {
    let code = cat(&[
        // SSTORE(key=1, value=42): push value then key.
        &push_bytes(uint(0x2a)),
        &push_bytes(uint(1)),
        &[0x55],
        &[0x5f, 0x50], // removable noise
        // MSTORE(offset=0x20, value=0x99)
        &push_bytes(uint(0x99)),
        &push_bytes(uint(0x20)),
        &[0x52],
        &[0x5f, 0x50],
        // LOG0(offset=0, size=32)
        &push_bytes(uint(0x20)),
        &push_bytes(uint(0)),
        &[0xa0],
        &[0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&2));
    let ops = optimized_opcodes(&opt);
    for required in [0x55u8, 0x52, 0xa0] {
        assert!(
            ops.contains(&required),
            "missing side-effect opcode {required:#04x}"
        );
    }
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.storage.get(&uint(1)), Some(&uint(0x2a)));
    assert_eq!(outcome.memory[0x20 + 31], 0x99);
    assert_eq!(outcome.logs.len(), 1);
    assert_eq!(outcome.logs[0].data.len(), 32);
    assert_eq!(outcome.logs[0].data[31], 0);
}

#[test]
fn call_and_revert_are_preserved() {
    let mut call_code = vec![0x5f, 0x50]; // removable noise
    for _ in 0..7 {
        call_code.extend_from_slice(&[0x5f]);
    }
    call_code.extend_from_slice(&[0xf1, 0x50, 0x00]);
    let opt_call = optimize_bytecode(&call_code);
    assert!(opt_call.report.equivalence_verified);
    let call_ops = optimized_opcodes(&opt_call);
    assert!(call_ops.contains(&0xf1));
    let call_outcome = assert_equivalent_with_env(
        &call_code,
        &opt_call.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
    assert_eq!(call_outcome.external_calls, 1);

    let revert_code = cat(&[
        &push_bytes(uint(0x2a)),
        &push_bytes(uint(0)),
        &[0x52],
        &push_bytes(uint(0x20)),
        &push_bytes(uint(0)),
        &[0xfd],
        &push_bytes(uint(99)),
        &[0x50, 0x00],
    ]);
    let opt_revert = optimize_bytecode(&revert_code);
    let revert_ops = optimized_opcodes(&opt_revert);
    assert!(revert_ops.contains(&0xfd));
    assert_eq!(
        revert_ops.last(),
        Some(&0xfd),
        "dead tail after REVERT must vanish"
    );
    let outcome = assert_equivalent_with_env(
        &revert_code,
        &opt_revert.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
    match &outcome.status {
        HaltStatus::Reverted(data) => {
            assert_eq!(data.len(), 32);
            assert_eq!(data[31], 0x2a);
        }
        other => panic!("expected REVERT outcome, got {other:?}"),
    }
}

#[test]
fn dead_tail_elimination_stops_at_jumpdest() {
    let code = cat(&[
        &[0x00],
        &push_bytes(uint(99)),
        &push_bytes(uint(98)),
        &[0x01],
        &[0x5b],
        &push_bytes(uint(7)),
        &push_bytes(uint(8)),
        &[0x01, 0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert!(
        opt.report
            .rule_counts
            .get("dead_tail")
            .copied()
            .unwrap_or(0)
            >= 3,
        "dead tail count: {:?}",
        opt.report.rule_counts
    );
    assert_eq!(
        optimized_opcodes(&opt),
        vec![0x00, 0x5b, 0x60, 0x00],
        "JUMPDEST and following foldable code must survive"
    );
    assert_eq!(push_value(&opt.simplified_instructions[2]), Some(uint(15)));
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.status, HaltStatus::Stopped);
    assert!(outcome.stack.is_empty());
}

#[test]
fn dead_tail_elimination_after_each_halting_opcode() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("stop", cat(&[&[0x00], &push_bytes(uint(99)), &[0x00]])),
        (
            "return",
            cat(&[
                &push_bytes(uint(0)),
                &push_bytes(uint(0)),
                &[0xf3],
                &push_bytes(uint(99)),
                &[0x00],
            ]),
        ),
        (
            "revert",
            cat(&[
                &push_bytes(uint(0)),
                &push_bytes(uint(0)),
                &[0xfd],
                &push_bytes(uint(99)),
                &[0x00],
            ]),
        ),
        ("invalid", cat(&[&[0xfe], &push_bytes(uint(99)), &[0x00]])),
        (
            "selfdestruct",
            cat(&[
                &push_bytes(uint(1)),
                &[0xff],
                &push_bytes(uint(99)),
                &[0x00],
            ]),
        ),
    ];
    for (name, code) in cases {
        let opt = optimize_bytecode(&code);
        assert!(
            opt.report
                .rule_counts
                .get("dead_tail")
                .copied()
                .unwrap_or(0)
                >= 1,
            "{name}: {:?}",
            opt.report.rule_counts
        );
        assert_eq!(
            opt.simplified_instructions.len(),
            opt.original_instructions.len() - 2,
            "{name}: exactly the trailing PUSH and STOP should be dead"
        );
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    }
}

#[test]
fn empty_bytecode_and_zero_metrics() {
    let opt = optimize_bytecode(&[]);
    assert!(opt.original_instructions.is_empty());
    assert!(opt.simplified_instructions.is_empty());
    assert!(opt.code.is_empty());
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.original_instruction_count, 0);
    assert_eq!(opt.report.simplified_instruction_count, 0);
    assert_eq!(opt.report.eliminated_instruction_count, 0);
    assert_eq!(opt.report.reduction_percent, 0.0);
    assert!(opt.report.rule_counts.is_empty());
    let outcome = assert_equivalent_with_env(&[], &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.status, HaltStatus::Stopped);
    assert!(outcome.stack.is_empty());
}

#[test]
fn stack_underflow_and_truncated_bytecode_do_not_panic() {
    for code in [
        vec![0x01],             // ADD with empty stack
        vec![0x50],             // POP with empty stack
        vec![0x60, 0x01, 0x01], // one operand missing for ADD
        vec![0x80],             // DUP1 with empty stack
        vec![0x90],             // SWAP1 with empty stack
        vec![0x90, 0x90],       // SWAP1 pair must not hide an underflow
        vec![0x19, 0x19],       // NOT pair must not hide an underflow
        vec![0x80, 0x16],       // DUP1; AND must not hide an underflow
        vec![0x5f, 0x01],       // PUSH0; ADD has no second operand
        vec![0x61, 0x12],       // truncated PUSH2 at EOF
    ] {
        let opt = optimize_bytecode(&code);
        assert!(
            opt.report.equivalence_verified,
            "equivalence must hold for malformed code {code:02x?}"
        );
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        if code == [0x61, 0x12] {
            assert_eq!(outcome.status, HaltStatus::Stopped);
            assert_eq!(outcome.stack, vec![uint(0x1200)]);
        } else {
            assert_eq!(outcome.status, HaltStatus::Invalid);
        }
    }
}

#[test]
fn twenty_four_kib_nop_sled_is_bounded_and_eliminated() {
    let mut sled = Vec::with_capacity(24 * 1024);
    while sled.len() < 24 * 1024 {
        sled.extend_from_slice(&[0x5f, 0x50]); // PUSH0; POP
    }
    assert!(sled.len() >= 24 * 1024);
    let start = Instant::now();
    let opt = optimize_bytecode(&sled);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "optimizer took too long on 24 KiB NOP sled: {elapsed:?}"
    );
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.original_instruction_count, 2 * (24 * 1024 / 2));
    assert_eq!(opt.report.simplified_instruction_count, 0);
    assert_eq!(
        opt.report.rule_counts.get("push_pop"),
        Some(&((24 * 1024 / 2) as u64))
    );
    assert!(opt.code.is_empty());
    assert!(opt.report.fixpoint_rounds <= 8);
    assert_equivalent_with_env(&sled, &opt.code, &ExecEnv::default(), &BTreeMap::new());

    // Barrier-heavy 24 KiB JUMPDEST sled must also stay bounded and panic-free.
    let jumpdest_sled = vec![0x5b; 24 * 1024];
    let start = Instant::now();
    let opt_jumpdest = optimize_bytecode(&jumpdest_sled);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(opt_jumpdest.report.equivalence_verified);
    assert_eq!(opt_jumpdest.report.simplified_instruction_count, 24 * 1024);
    assert_equivalent_with_env(
        &jumpdest_sled,
        &opt_jumpdest.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
}

#[test]
fn deterministic_json_report() {
    let code = cat(&[
        &push_bytes(uint(2)),
        &push_bytes(uint(3)),
        &[0x01],
        &[0x5f, 0x50],
        &[0x19, 0x19],
        &[0x00],
    ]);
    let first = optimize_bytecode(&code);
    let second = optimize_bytecode(&code);
    assert_eq!(first.report, second.report);
    assert_eq!(first.code, second.code);

    let json_first = first.report_json();
    let json_second = second.report_json();
    assert_eq!(json_first, json_second);

    let parsed: serde_json::Value = serde_json::from_str(&json_first).expect("valid report json");
    assert_eq!(
        parsed["equivalence_verified"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        parsed["original_instruction_count"],
        serde_json::json!(first.report.original_instruction_count)
    );
    assert_eq!(
        parsed["simplified_instruction_count"],
        serde_json::json!(first.report.simplified_instruction_count)
    );
    assert_adjust_report_numbers(&parsed, &first.report);

    // Keys in rule_counts must be emitted in deterministic sorted order.
    let keys: Vec<&String> = first.report.rule_counts.keys().collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort();
    assert_eq!(keys, sorted_keys);
    assert!(first.report.reduction_percent > 0.0);
}

fn assert_adjust_report_numbers(parsed: &serde_json::Value, report: &PeepholeReport) {
    assert_eq!(
        parsed["eliminated_instruction_count"],
        serde_json::json!(report.eliminated_instruction_count)
    );
    assert_eq!(
        parsed["original_byte_len"],
        serde_json::json!(report.original_byte_len)
    );
    assert_eq!(
        parsed["simplified_byte_len"],
        serde_json::json!(report.simplified_byte_len)
    );
    assert_eq!(
        parsed["reduction_percent"],
        serde_json::json!(report.reduction_percent)
    );
    assert_eq!(
        parsed["fixpoint_rounds"],
        serde_json::json!(report.fixpoint_rounds)
    );
    let counts = parsed["rule_counts"]
        .as_object()
        .expect("rule_counts must be an object");
    assert_eq!(counts.len(), report.rule_counts.len());
}

#[test]
fn jump_destination_relocation_preserves_semantics() {
    // PUSH1 1; POP; PUSH1 target; JUMP; JUMPDEST; PUSH1 7; STOP
    // The fold shrinks the code before the JUMP; the jump target constant is
    // relocated from 0x06 to the new JUMPDEST offset 0x03.
    let code = vec![
        0x60, 0x01, 0x50, // PUSH1 1; POP
        0x60, 0x06, // PUSH1 6 (original JUMPDEST pc)
        0x56, // JUMP
        0x5b, // JUMPDEST at pc 6
        0x60, 0x07, 0x00,
    ];
    let opt = optimize_bytecode(&code);
    assert!(opt.report.equivalence_verified);
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&1));
    assert_eq!(opt.simplified_instructions.len(), 5);
    let relocated = U256::from_be_slice(&opt.simplified_instructions[0].immediate);
    assert_eq!(relocated, uint(3));
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(7)]);
    assert_eq!(outcome.status, HaltStatus::Stopped);
}

#[test]
fn one_hundred_plus_randomized_programs_preserve_semantics() {
    let binary_ops: [u8; 13] = [
        0x01, 0x02, 0x03, 0x04, 0x06, 0x16, 0x17, 0x18, 0x10, 0x11, 0x14, 0x1b, 0x1c,
    ];
    let mut total_original = 0usize;
    let mut total_simplified = 0usize;
    let mut total_eliminated = 0usize;
    let mut verified = 0usize;

    for seed in 1..=128u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut code = Vec::new();
        let ops = 24 + rng.next_usize(36);
        let mut depth = 0usize;

        for _ in 0..ops {
            match rng.next_usize(18) {
                0..=3 => {
                    append_random_push(&mut rng, &mut code);
                    depth += 1;
                }
                4 if depth >= 1 => {
                    code.push(0x50);
                    depth -= 1;
                }
                5 if depth >= 1 => {
                    code.push(0x80);
                    depth += 1;
                }
                6 if depth >= 2 => {
                    let choice = 2 + rng.next_usize(3);
                    code.push(0x7f + choice as u8); // DUP2..DUP4
                    depth += 1;
                }
                7 if depth >= 2 => {
                    code.push(0x90 + rng.next_usize(2) as u8); // SWAP1..SWAP2
                }
                8 if depth >= 1 => {
                    code.push(if rng.next_usize(2) == 0 { 0x19 } else { 0x15 });
                }
                9 if depth >= 2 => {
                    let op = binary_ops[rng.next_usize(binary_ops.len())];
                    code.push(op);
                    depth -= 1;
                }
                10 => {
                    code.push(0x5b); // JUMPDEST barrier
                }
                11 => {
                    // MSTORE with a small bounded offset (pushes and pops two).
                    append_random_push(&mut rng, &mut code);
                    code.extend_from_slice(&push_bytes(uint(rng.next_usize(96) as u64)));
                    code.push(0x52);
                }
                12 => {
                    // SSTORE with a small key (pushes and pops two).
                    append_random_push(&mut rng, &mut code);
                    code.extend_from_slice(&push_bytes(uint(rng.next_usize(16) as u64)));
                    code.push(0x55);
                }
                13 if depth >= 1 => {
                    code.push(0x51); // MLOAD
                }
                14 if depth >= 1 => {
                    code.push(0x54); // SLOAD
                }
                15 => {
                    // LOG0 over a small memory window (pushes and pops two).
                    code.extend_from_slice(&push_bytes(uint(rng.next_usize(16) as u64)));
                    code.extend_from_slice(&push_bytes(uint(rng.next_usize(64) as u64)));
                    code.push(0xa0);
                }
                16 if depth == 0 || rng.next_usize(2) == 0 => {
                    // Explicit stack-neutral noise patterns.
                    match rng.next_usize(5) {
                        0 => {
                            append_random_push(&mut rng, &mut code);
                            code.push(0x50);
                        }
                        1 => {
                            random_push_appendix(&mut rng, uint(7), &mut code);
                            code.extend_from_slice(&[0x80, 0x50]);
                            depth += 1;
                        }
                        2 => {
                            append_random_push(&mut rng, &mut code);
                            code.extend_from_slice(&[0x19, 0x19]);
                            depth += 1;
                        }
                        3 => {
                            append_random_push(&mut rng, &mut code);
                            code.extend_from_slice(&[0x15, 0x15, 0x15]);
                            depth += 1;
                        }
                        4 if depth >= 2 => {
                            code.extend_from_slice(&[0x90, 0x90]);
                        }
                        _ => {
                            append_random_push(&mut rng, &mut code);
                            depth += 1;
                        }
                    }
                }
                _ => {
                    append_random_push(&mut rng, &mut code);
                    depth += 1;
                }
            }
        }

        // Terminate deterministically with one of several halt forms.
        match rng.next_usize(3) {
            0 => code.push(0x00),
            1 => {
                code.extend_from_slice(&push_bytes(uint(0)));
                code.extend_from_slice(&push_bytes(uint(0)));
                code.push(0xf3);
            }
            _ => {
                code.extend_from_slice(&push_bytes(uint(0)));
                code.extend_from_slice(&push_bytes(uint(0)));
                code.push(0xfd);
            }
        }

        // Per-seed environment and initial storage exercise memory/storage paths.
        let mut calldata = vec![0u8; rng.next_usize(64)];
        for slot in &mut calldata {
            *slot = (rng.next_u64() & 0xff) as u8;
        }
        let env = ExecEnv {
            calldata,
            callvalue: random_u256(&mut rng),
            caller: random_u256(&mut rng),
            address: random_u256(&mut rng),
            gas: U256::from_u64(50_000),
        };
        let mut storage = BTreeMap::new();
        storage.insert(uint(rng.next_usize(16) as u64), random_u256(&mut rng));

        let opt = optimize_bytecode_with_env(&code, &env);
        assert!(
            opt.report.equivalence_verified,
            "seed {seed}: default-env equivalence failed"
        );
        assert_equivalent_with_env(&code, &opt.code, &env, &storage);

        total_original += opt.report.original_instruction_count;
        total_simplified += opt.report.simplified_instruction_count;
        total_eliminated += opt.report.eliminated_instruction_count;
        if opt.report.eliminated_instruction_count > 0 {
            verified += 1;
        }
    }

    assert!(
        verified >= 100,
        "expected at least 100 randomized programs to shrink, got {verified}"
    );
    assert!(total_original > total_simplified);
    assert!(total_eliminated > 0);
}

#[test]
fn interpreter_addmod_mulmod_exact_wide_reduction() {
    let max = U256::MAX;
    let addmod_code = |a: U256, b: U256, n: U256| {
        cat(&[
            &push_bytes(n),
            &push_bytes(b),
            &push_bytes(a),
            &[0x08, 0x00],
        ])
    };
    let mulmod_code = |a: U256, b: U256, n: U256| {
        cat(&[
            &push_bytes(n),
            &push_bytes(b),
            &push_bytes(a),
            &[0x09, 0x00],
        ])
    };

    assert_eq!(eval_stack(&addmod_code(max, max, uint(3))), vec![uint(0)]);
    assert_eq!(eval_stack(&addmod_code(max, max, uint(7))), vec![uint(2)]);
    assert_eq!(eval_stack(&addmod_code(max, max, uint(11))), vec![uint(5)]);
    assert_eq!(
        eval_stack(&addmod_code(max, max, U256::ZERO)),
        vec![U256::ZERO]
    );
    assert_eq!(
        eval_stack(&addmod_code(uint(5), uint(7), uint(10))),
        vec![uint(2)]
    );
    assert_eq!(eval_stack(&addmod_code(max, uint(1), max)), vec![uint(1)]);
    assert_eq!(eval_stack(&addmod_code(max, max, max)), vec![U256::ZERO]);

    assert_eq!(eval_stack(&mulmod_code(max, max, uint(11))), vec![uint(9)]);
    assert_eq!(eval_stack(&mulmod_code(max, max, uint(7))), vec![uint(1)]);
    assert_eq!(
        eval_stack(&mulmod_code(max, max, U256::ZERO)),
        vec![U256::ZERO]
    );
    assert_eq!(
        eval_stack(&mulmod_code(min_int256(), uint(2), uint(7))),
        vec![uint(2)]
    );
    assert_eq!(
        eval_stack(&mulmod_code(U256::ZERO, U256::ZERO, U256::ZERO)),
        vec![U256::ZERO]
    );
    let two_128 = U256::ONE.shl(uint(128));
    assert_eq!(
        eval_stack(&mulmod_code(two_128, two_128, max)),
        vec![uint(1)]
    );

    let ternary_cases: [(u8, U256); 2] = [(0x08, uint(5)), (0x09, uint(9))];
    for (op, expected) in ternary_cases {
        let code = cat(&[
            &push_bytes(uint(11)),
            &push_bytes(max),
            &push_bytes(max),
            &[op, 0x00],
        ]);
        let opt = optimize_bytecode(&code);
        assert_eq!(opt.report.rule_counts.get("fold_ternary"), Some(&1));
        assert_eq!(push_value(&opt.simplified_instructions[0]), Some(expected));
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "op {op:#04x}");
    }
}

#[test]
fn interpreter_signed_arithmetic_and_shift_edges() {
    let min = min_int256();
    let max_int = max_int256();
    let neg_one = U256::MAX;
    let neg8 = U256::ZERO.wrapping_sub(uint(8));

    assert_eq!(min.sdiv(neg_one), min);
    assert_eq!(min.sdiv(uint(2)), min.sar(uint(1)));
    assert_eq!(uint(7).sdiv(U256::ZERO), U256::ZERO);
    assert_eq!(min.sdiv(U256::ZERO), U256::ZERO);
    assert_eq!(uint(10).sdiv(uint(3)), uint(3));

    assert_eq!(neg8.smod(uint(3)), U256::ZERO.wrapping_sub(uint(2)));
    assert_eq!(uint(8).smod(U256::ZERO.wrapping_sub(uint(3))), uint(2));
    assert_eq!(uint(8).smod(neg_one), U256::ZERO);
    assert_eq!(uint(8).smod(U256::ZERO), U256::ZERO);
    assert_eq!(neg8.smod(U256::ZERO), U256::ZERO);

    assert_eq!(U256::ONE.shl(uint(255)), min);
    assert_eq!(U256::ONE.shl(uint(256)), U256::ZERO);
    assert_eq!(U256::ONE.shl(uint(257)), U256::ZERO);
    assert_eq!(U256::ONE.shl(U256::MAX), U256::ZERO);
    assert_eq!(min.shr(uint(255)), U256::ONE);
    assert_eq!(min.shr(uint(256)), U256::ZERO);
    assert_eq!(min.shr(uint(257)), U256::ZERO);
    assert_eq!(min.sar(uint(0)), min);
    assert_eq!(min.sar(uint(1)), min.shr(uint(1)).bit_or(min));
    assert_eq!(min.sar(uint(255)), U256::MAX);
    assert_eq!(min.sar(uint(256)), U256::MAX);
    assert_eq!(min.sar(uint(257)), U256::MAX);
    assert_eq!(min.sar(U256::MAX), U256::MAX);
    assert_eq!(max_int.sar(uint(256)), U256::ZERO);
    assert_eq!(max_int.sar(uint(255)), U256::ZERO);
    assert_eq!(max_int.sar(uint(1)), max_int.shr(uint(1)));

    assert_eq!(U256::MAX.byte_at(uint(0)), uint(0xff));
    assert_eq!(U256::MAX.byte_at(uint(31)), uint(0xff));
    assert_eq!(U256::MAX.byte_at(uint(32)), U256::ZERO);
    assert_eq!(U256::MAX.byte_at(U256::MAX), U256::ZERO);

    assert_eq!(
        U256::signextend(uint(0), uint(0x80)),
        U256::MAX.wrapping_sub(uint(0x7f))
    );
    assert_eq!(U256::signextend(uint(0), uint(0x7f)), uint(0x7f));
    assert_eq!(
        U256::signextend(uint(1), uint(0x8034)),
        U256::MAX.wrapping_sub(uint(0x7fcb))
    );
    assert_eq!(U256::signextend(uint(31), uint(0x1234)), uint(0x1234));
    assert_eq!(U256::signextend(uint(32), uint(0x1234)), uint(0x1234));
    assert_eq!(U256::signextend(U256::MAX, uint(0x1234)), uint(0x1234));

    assert_eq!(U256::ZERO.exp(U256::ZERO), U256::ONE);
    assert_eq!(uint(2).exp(uint(3)), uint(8));
    assert_eq!(uint(2).exp(uint(255)), min);
    assert_eq!(uint(2).exp(uint(256)), U256::ZERO);
    assert_eq!(U256::ZERO.exp(uint(5)), U256::ZERO);
    assert_eq!(U256::MAX.exp(uint(2)), U256::ONE);

    let sdiv_code = cat(&[&push_bytes(neg_one), &push_bytes(min), &[0x05, 0x00]]);
    assert_eq!(eval_stack(&sdiv_code), vec![min]);
    let smod_code = cat(&[&push_bytes(uint(3)), &push_bytes(neg8), &[0x07, 0x00]]);
    assert_eq!(
        eval_stack(&smod_code),
        vec![U256::ZERO.wrapping_sub(uint(2))]
    );
    let sar_code = cat(&[&push_bytes(min), &push_bytes(uint(256)), &[0x1d, 0x00]]);
    assert_eq!(eval_stack(&sar_code), vec![U256::MAX]);
    let exp_code = cat(&[&push_bytes(uint(3)), &push_bytes(uint(2)), &[0x0a, 0x00]]);
    assert_eq!(eval_stack(&exp_code), vec![uint(8)]);
    let sext_code = cat(&[&push_bytes(uint(0x80)), &push_bytes(uint(0)), &[0x0b, 0x00]]);
    assert_eq!(
        eval_stack(&sext_code),
        vec![U256::MAX.wrapping_sub(uint(0x7f))]
    );
}

#[test]
fn constant_folding_new_arithmetic_ops_matches_interpreter() {
    let min = min_int256();
    let max_int = max_int256();
    let neg8 = U256::ZERO.wrapping_sub(uint(8));
    let sext_expected = U256::MAX.wrapping_sub(uint(0x7fcb));
    let cases: Vec<(u8, U256, U256, U256)> = vec![
        (0x05, U256::MAX, min, min),
        (0x05, uint(3), uint(10), uint(3)),
        (0x05, U256::ZERO, uint(7), U256::ZERO),
        (0x07, uint(3), neg8, U256::ZERO.wrapping_sub(uint(2))),
        (0x07, U256::ZERO.wrapping_sub(uint(3)), uint(8), uint(2)),
        (0x07, U256::ZERO, neg8, U256::ZERO),
        (0x12, uint(0), min, U256::ONE),
        (0x12, min, uint(0), U256::ZERO),
        (0x13, uint(0), max_int, U256::ONE),
        (0x13, max_int, uint(0), U256::ZERO),
        (0x1d, min, uint(256), U256::MAX),
        (0x1d, min, uint(255), U256::MAX),
        (0x1d, U256::MAX, uint(256), U256::MAX),
        (0x1d, max_int, uint(256), U256::ZERO),
        (0x1d, min, uint(0), min),
        (0x1d, max_int, uint(1), max_int.shr(uint(1))),
        (0x0a, uint(3), uint(2), uint(8)),
        (0x0a, U256::ZERO, U256::ZERO, U256::ONE),
        (0x0a, uint(256), uint(2), U256::ZERO),
        (0x0a, uint(255), uint(2), min),
        (
            0x0b,
            uint(0x80),
            uint(0),
            U256::MAX.wrapping_sub(uint(0x7f)),
        ),
        (0x0b, uint(0x7f), uint(0), uint(0x7f)),
        (0x0b, uint(0x8034), uint(1), sext_expected),
        (0x0b, uint(0x1234), uint(31), uint(0x1234)),
        (0x0b, uint(0x1234), uint(32), uint(0x1234)),
        (0x0b, uint(0x1234), U256::MAX, uint(0x1234)),
        (0x1a, U256::MAX, uint(0), uint(0xff)),
        (0x1a, U256::MAX, uint(31), uint(0xff)),
        (0x1a, U256::MAX, uint(32), U256::ZERO),
    ];
    for (op, below, top, expected) in cases {
        let code = cat(&[&push_bytes(below), &push_bytes(top), &[op, 0x00]]);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get("fold_binary"),
            Some(&1),
            "op {op:#04x} below {below:?} top {top:?}"
        );
        assert_eq!(
            push_value(&opt.simplified_instructions[0]),
            Some(expected),
            "op {op:#04x}"
        );
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.stack, vec![expected], "op {op:#04x}");
    }
}

#[test]
fn stack_overflow_blocks_push_pop_and_self_identity_rewrites() {
    let full_extra_cases: Vec<(&str, Vec<u8>)> = vec![
        ("push_pop", vec![0x5f, 0x50, 0x00]),
        ("dup_pop", vec![0x80, 0x50, 0x00]),
        ("dup1_and", vec![0x80, 0x16, 0x00]),
        ("add_zero", vec![0x5f, 0x01, 0x00]),
    ];
    for (rule, extra) in full_extra_cases {
        let mut code = vec![0x5f; 1024];
        code.extend_from_slice(&extra);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get(rule).copied().unwrap_or(0),
            0,
            "rule {rule} must not fire when the stack may be full"
        );
        assert!(opt.report.equivalence_verified);
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.status, HaltStatus::Invalid, "rule {rule}");
    }

    let safe_extra_cases: Vec<(&str, Vec<u8>)> = vec![
        ("push_pop", vec![0x5f, 0x50, 0x00]),
        ("dup_pop", vec![0x80, 0x50, 0x00]),
        ("dup1_and", vec![0x80, 0x16, 0x00]),
    ];
    for (rule, extra) in safe_extra_cases {
        let mut code = vec![0x5f; 1023];
        code.extend_from_slice(&extra);
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get(rule),
            Some(&1),
            "rule {rule} should fire at depth 1023"
        );
        assert!(opt.report.equivalence_verified);
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.status, HaltStatus::Stopped, "rule {rule}");
        assert_eq!(outcome.stack.len(), 1023, "rule {rule}");
    }
}

#[test]
fn underflow_sensitive_rules_preserve_halts() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("dup1_xor", vec![0x80, 0x18, 0x00]),
        ("dup1_sub", vec![0x80, 0x03, 0x00]),
        ("dup1_and", vec![0x80, 0x16, 0x00]),
        ("dup1_or", vec![0x80, 0x17, 0x00]),
        ("dup_pop", vec![0x80, 0x50, 0x00]),
        ("swap_swap", vec![0x90, 0x90, 0x00]),
        ("double_not", vec![0x19, 0x19, 0x00]),
        ("triple_iszero", vec![0x15, 0x15, 0x15, 0x00]),
        ("swap_swap", cat(&[&[0x5f], &[0x90, 0x90, 0x00]])),
        ("swap_swap", cat(&[&[0x5f, 0x5f], &[0x91, 0x91, 0x00]])),
        ("add_zero", vec![0x5f, 0x01, 0x00]),
    ];
    for (rule, code) in cases {
        let opt = optimize_bytecode(&code);
        assert_eq!(
            opt.report.rule_counts.get(rule).copied().unwrap_or(0),
            0,
            "rule {rule} fired on underflowing {code:02x?}: {:?}",
            opt.report.rule_counts
        );
        assert!(opt.report.equivalence_verified);
        let outcome =
            assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
        assert_eq!(outcome.status, HaltStatus::Invalid, "rule {rule}");
    }
}

#[test]
fn iszero_pairs_are_not_erased_and_triples_fold_to_one() {
    let env_zero = ExecEnv::default();
    let env_five = ExecEnv {
        callvalue: uint(5),
        ..ExecEnv::default()
    };

    let pair = vec![0x34, 0x15, 0x15, 0x00];
    let opt_pair = optimize_bytecode_with_env(&pair, &env_zero);
    assert!(opt_pair.report.equivalence_verified);
    assert_eq!(
        optimized_opcodes(&opt_pair)
            .iter()
            .filter(|&&byte| byte == 0x15)
            .count(),
        2,
        "double ISZERO must be preserved (it normalizes to bool)"
    );
    let out_zero = assert_equivalent_with_env(&pair, &opt_pair.code, &env_zero, &BTreeMap::new());
    assert_eq!(out_zero.stack, vec![U256::ZERO]);
    let out_five = assert_equivalent_with_env(&pair, &opt_pair.code, &env_five, &BTreeMap::new());
    assert_eq!(out_five.stack, vec![U256::ONE]);

    let triple = vec![0x34, 0x15, 0x15, 0x15, 0x00];
    let opt_triple = optimize_bytecode_with_env(&triple, &env_zero);
    assert_eq!(opt_triple.report.rule_counts.get("triple_iszero"), Some(&1));
    assert_eq!(
        optimized_opcodes(&opt_triple)
            .iter()
            .filter(|&&byte| byte == 0x15)
            .count(),
        1
    );
    let out_zero =
        assert_equivalent_with_env(&triple, &opt_triple.code, &env_zero, &BTreeMap::new());
    assert_eq!(out_zero.stack, vec![U256::ONE]);
    let out_five =
        assert_equivalent_with_env(&triple, &opt_triple.code, &env_five, &BTreeMap::new());
    assert_eq!(out_five.stack, vec![U256::ZERO]);
}

#[test]
fn position_sensitive_opcodes_disable_rewrites() {
    let cases: Vec<Vec<u8>> = vec![
        cat(&[&push_bytes(uint(5)), &[0x50, 0x38, 0x00]]),
        cat(&[&push_bytes(uint(5)), &[0x50, 0x58, 0x00]]),
        cat(&[
            &push_bytes(uint(5)),
            &[0x50],
            &push_bytes(uint(4)),
            &push_bytes(uint(2)),
            &push_bytes(uint(0)),
            &[0x39, 0x00],
        ]),
        cat(&[&push_bytes(uint(5)), &[0x50], &[0x5f, 0x3b, 0x00]]),
        cat(&[&push_bytes(uint(5)), &[0x50], &[0x5f, 0x3f, 0x00]]),
        cat(&[&push_bytes(uint(5)), &[0x50, 0x5a, 0x00]]),
    ];
    for code in cases {
        let opt = optimize_bytecode(&code);
        assert!(
            opt.report.rule_counts.is_empty(),
            "position-sensitive code must not be rewritten: {:?}",
            opt.report.rule_counts
        );
        assert_eq!(opt.code, code);
        assert!(opt.report.equivalence_verified);
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    }

    let codesize = cat(&[&push_bytes(uint(5)), &[0x50, 0x38, 0x00]]);
    assert_eq!(eval_stack(&codesize), vec![uint(5)]);
    let pc = cat(&[&push_bytes(uint(5)), &[0x50, 0x58, 0x00]]);
    assert_eq!(eval_stack(&pc), vec![uint(3)]);
    let codecopy = cat(&[
        &push_bytes(uint(5)),
        &[0x50],
        &push_bytes(uint(4)),
        &push_bytes(uint(2)),
        &push_bytes(uint(0)),
        &[0x39, 0x00],
    ]);
    let outcome = run_default(&codecopy).outcome;
    assert_eq!(&outcome.memory[..4], &[0x50, 0x60, 0x04, 0x60]);
    let gas = cat(&[&push_bytes(uint(5)), &[0x50, 0x5a, 0x00]]);
    assert_eq!(eval_stack(&gas), vec![ExecEnv::default().gas]);
}

#[test]
fn unsafe_and_invalid_jump_targets_disable_rewrites() {
    let indirect = cat(&[
        &push_bytes(uint(6)),
        &push_bytes(uint(1)),
        &[0x50, 0x56, 0x5b, 0x00],
    ]);
    let opt_indirect = optimize_bytecode(&indirect);
    assert!(opt_indirect.report.rule_counts.is_empty());
    assert_eq!(opt_indirect.code, indirect);
    assert!(opt_indirect.report.equivalence_verified);
    let out_indirect = assert_equivalent_with_env(
        &indirect,
        &opt_indirect.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
    assert_eq!(out_indirect.status, HaltStatus::Stopped);
    assert!(
        out_indirect.stack.is_empty(),
        "JUMP consumes its destination"
    );

    let invalid = cat(&[&[0x5f, 0x50], &push_bytes(uint(3)), &[0x56, 0x5b, 0x00]]);
    let opt_invalid = optimize_bytecode(&invalid);
    assert!(opt_invalid.report.rule_counts.is_empty());
    assert_eq!(opt_invalid.code, invalid);
    assert!(opt_invalid.report.equivalence_verified);
    let out_invalid = assert_equivalent_with_env(
        &invalid,
        &opt_invalid.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
    assert_eq!(out_invalid.status, HaltStatus::Invalid);

    let huge = cat(&[&[0x5f, 0x50], &push_bytes(U256::MAX), &[0x56, 0x5b, 0x00]]);
    let opt_huge = optimize_bytecode(&huge);
    assert!(opt_huge.report.rule_counts.is_empty());
    assert_eq!(opt_huge.code, huge);
    let out_huge =
        assert_equivalent_with_env(&huge, &opt_huge.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(out_huge.status, HaltStatus::Invalid);
}

#[test]
fn conditional_cfg_jumpi_relocation_preserves_semantics() {
    let code = vec![
        0x5f, 0x50, // PUSH0; POP noise
        0x34, // CALLVALUE
        0x60, 0x09, // PUSH1 9 (original JUMPDEST pc)
        0x57, // JUMPI
        0x60, 0x11, // PUSH1 0x11
        0x00, // STOP
        0x5b, // JUMPDEST at pc 9
        0x60, 0x22, // PUSH1 0x22
        0x00, // STOP
    ];
    assert_eq!(code.len(), 13);
    let opt = optimize_bytecode(&code);
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&1));
    assert!(opt.report.equivalence_verified);
    assert!(
        opt.simplified_instructions.iter().any(|insn| {
            insn.opcode.byte == 0x60 && U256::from_be_slice(&insn.immediate) == uint(7)
        }),
        "JUMPI target should be relocated to 7: {:?}",
        opt.simplified_instructions
    );

    let env_zero = ExecEnv::default();
    let env_nonzero = ExecEnv {
        callvalue: uint(5),
        ..ExecEnv::default()
    };
    let out_zero = assert_equivalent_with_env(&code, &opt.code, &env_zero, &BTreeMap::new());
    assert_eq!(out_zero.status, HaltStatus::Stopped);
    assert_eq!(out_zero.stack, vec![uint(0x11)]);
    let out_nonzero = assert_equivalent_with_env(&code, &opt.code, &env_nonzero, &BTreeMap::new());
    assert_eq!(out_nonzero.status, HaltStatus::Stopped);
    assert_eq!(out_nonzero.stack, vec![uint(0x22)]);
}

#[test]
fn side_effect_tstore_and_zero_size_memory_edges() {
    let code = cat(&[
        &push_bytes(uint(0x42)),
        &push_bytes(uint(1)),
        &[0x5d],
        &[0x5f, 0x50],
        &push_bytes(uint(1)),
        &[0x5c, 0x00],
    ]);
    let opt = optimize_bytecode(&code);
    assert_eq!(opt.report.rule_counts.get("push_pop"), Some(&1));
    assert!(optimized_opcodes(&opt).contains(&0x5d));
    assert!(optimized_opcodes(&opt).contains(&0x5c));
    let outcome =
        assert_equivalent_with_env(&code, &opt.code, &ExecEnv::default(), &BTreeMap::new());
    assert_eq!(outcome.stack, vec![uint(0x42)]);
    assert_eq!(outcome.transient.get(&uint(1)), Some(&uint(0x42)));

    let huge_offset = uint((MEMORY_LIMIT + 64) as u64);
    let zero_copy = cat(&[
        &push_bytes(U256::ZERO),
        &push_bytes(U256::MAX),
        &push_bytes(huge_offset),
        &[0x37, 0x59, 0x00],
    ]);
    let out = run_default(&zero_copy);
    assert_eq!(out.outcome.status, HaltStatus::Stopped);
    assert_eq!(out.outcome.stack, vec![U256::ZERO]);
    assert!(out.outcome.memory.is_empty());

    let zero_return = cat(&[&push_bytes(U256::ZERO), &push_bytes(huge_offset), &[0xf3]]);
    assert_eq!(
        run_default(&zero_return).outcome.status,
        HaltStatus::Returned(Vec::new())
    );
    let zero_revert = cat(&[&push_bytes(U256::ZERO), &push_bytes(huge_offset), &[0xfd]]);
    assert_eq!(
        run_default(&zero_revert).outcome.status,
        HaltStatus::Reverted(Vec::new())
    );
    let zero_log = cat(&[
        &push_bytes(U256::ZERO),
        &push_bytes(huge_offset),
        &[0xa0, 0x00],
    ]);
    let out = run_default(&zero_log);
    assert_eq!(out.outcome.logs.len(), 1);
    assert!(out.outcome.logs[0].data.is_empty());
}

#[test]
fn randomized_corner_value_differential_equivalence() {
    let corners = [
        U256::ZERO,
        U256::ONE,
        uint(2),
        U256::MAX,
        min_int256(),
        max_int256(),
        uint(31),
        uint(32),
        uint(255),
        uint(256),
        uint(257),
    ];
    let binary_ops: [u8; 21] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16,
        0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d,
    ];
    let mut total_eliminated = 0usize;

    for seed in 1..=64u64 {
        let mut rng = Rng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut code = Vec::new();
        let mut depth = 0usize;

        for _ in 0..4 {
            code.extend_from_slice(&push_bytes(corners[rng.next_usize(corners.len())]));
            depth += 1;
        }
        let ops = 24 + rng.next_usize(32);
        for _ in 0..ops {
            match rng.next_usize(16) {
                0..=4 => {
                    code.extend_from_slice(&push_bytes(corners[rng.next_usize(corners.len())]));
                    depth += 1;
                }
                5..=8 if depth >= 2 => {
                    code.push(binary_ops[rng.next_usize(binary_ops.len())]);
                    depth -= 1;
                }
                9 if depth >= 1 => {
                    code.push(if rng.next_usize(2) == 0 { 0x15 } else { 0x19 });
                }
                10 if depth >= 3 => {
                    code.push(if rng.next_usize(2) == 0 { 0x08 } else { 0x09 });
                    depth -= 2;
                }
                11 if depth >= 1 => {
                    code.push(0x50);
                    depth -= 1;
                }
                12 if depth >= 1 => {
                    code.push(0x80);
                    depth += 1;
                }
                13 if depth >= 2 => {
                    let dup_index = if depth >= 3 { 1 + rng.next_usize(2) } else { 1 };
                    code.push(0x80 + dup_index as u8);
                    depth += 1;
                }
                14 if depth >= 2 => {
                    let op = if depth >= 3 && rng.next_usize(2) == 0 {
                        0x91
                    } else {
                        0x90
                    };
                    code.push(op);
                }
                15 => {
                    code.push(0x5b);
                }
                _ => {
                    code.extend_from_slice(&push_bytes(corners[rng.next_usize(corners.len())]));
                    code.push(0x50);
                }
            }
        }
        code.push(0x00);

        let env = ExecEnv {
            callvalue: corners[rng.next_usize(corners.len())],
            ..ExecEnv::default()
        };
        let opt = optimize_bytecode_with_env(&code, &env);
        assert!(
            opt.report.equivalence_verified,
            "seed {seed}: default-env equivalence failed for {code:02x?}"
        );
        assert_equivalent_with_env(&code, &opt.code, &env, &BTreeMap::new());
        total_eliminated += opt.report.eliminated_instruction_count;
    }

    assert!(
        total_eliminated > 0,
        "randomized corner programs should exercise some rewrites"
    );
}

#[test]
fn fixpoint_adversarial_chains_are_bounded() {
    let mut chain = Vec::new();
    chain.extend_from_slice(&push_bytes(uint(1)));
    chain.extend_from_slice(&push_bytes(uint(1)));
    chain.push(0x01);
    while chain.len() + 3 <= 24 * 1024 {
        chain.extend_from_slice(&push_bytes(uint(1)));
        chain.push(0x01);
    }
    chain.push(0x00);
    assert!(chain.len() > 20 * 1024);

    let start = Instant::now();
    let opt_chain = optimize_bytecode(&chain);
    let chain_elapsed = start.elapsed();
    assert!(
        chain_elapsed < Duration::from_secs(2),
        "accumulator chain optimization took {chain_elapsed:?}"
    );
    assert!(opt_chain.report.equivalence_verified);
    assert!(opt_chain.report.fixpoint_rounds <= MAX_FIXPOINT_ROUNDS);
    assert_equivalent_with_env(
        &chain,
        &opt_chain.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );

    let mut swap_chain = vec![0x60, 0x01, 0x60, 0x02];
    let mut pair_count = 0u64;
    while swap_chain.len() + 2 <= 24 * 1024 {
        swap_chain.extend_from_slice(&[0x90, 0x90]);
        pair_count += 1;
    }
    swap_chain.push(0x00);
    let start = Instant::now();
    let opt_swap = optimize_bytecode(&swap_chain);
    let swap_elapsed = start.elapsed();
    assert!(
        swap_elapsed < Duration::from_secs(2),
        "SWAP1 pair chain optimization took {swap_elapsed:?}"
    );
    assert!(opt_swap.report.equivalence_verified);
    assert_eq!(
        opt_swap.report.rule_counts.get("swap_swap"),
        Some(&pair_count)
    );
    assert!(opt_swap.report.fixpoint_rounds <= 4);
    let out_swap = assert_equivalent_with_env(
        &swap_chain,
        &opt_swap.code,
        &ExecEnv::default(),
        &BTreeMap::new(),
    );
    assert_eq!(out_swap.stack, vec![uint(1), uint(2)]);
}

// Additional trait helpers used by the interpreter above.
impl U256 {
    fn slt(self, rhs: Self) -> bool {
        match (self.is_negative(), rhs.is_negative()) {
            (true, false) => true,
            (false, true) => false,
            _ => self < rhs,
        }
    }

    fn sgt(self, rhs: Self) -> bool {
        match (self.is_negative(), rhs.is_negative()) {
            (true, false) => false,
            (false, true) => true,
            _ => self > rhs,
        }
    }
}
