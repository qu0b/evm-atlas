//! Stage-3 research prototype: bounded constant-propagation, opaque-predicate elimination,
//! dead-block pruning, trampoline collapsing and a 256-bit reference-EVM differential oracle.
//!
//! This file is intentionally self-contained so it touches no library code and can be dropped
//! without merge conflicts. It reuses `evm_re::disasm` / `evm_re::opcode` / `evm_re::cfg`.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::opcode::decode_opcode;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// 256-bit unsigned integer (little-endian limbs, wrapping EVM arithmetic)
// ---------------------------------------------------------------------------

const U256_ZERO: U256 = U256([0, 0, 0, 0]);
const U256_ONE: U256 = U256([1, 0, 0, 0]);
const U256_MAX: U256 = U256([u64::MAX; 4]);

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(limbs)
    }

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 32 - (i + 1) * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(chunk);
        }
        Self(limbs)
    }

    fn from_be_slice(bytes: &[u8]) -> Self {
        let mut padded = [0u8; 32];
        if bytes.len() >= 32 {
            padded.copy_from_slice(&bytes[bytes.len() - 32..]);
        } else {
            padded[32 - bytes.len()..].copy_from_slice(bytes);
        }
        Self::from_be_bytes(padded)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = 32 - (i + 1) * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    fn to_be_bytes_width(self, width: u8) -> Vec<u8> {
        let w = width as usize;
        if w == 0 {
            return Vec::new();
        }
        let full = self.to_be_bytes();
        full[32 - w..].to_vec()
    }

    fn fits_width(self, width: u8) -> bool {
        if width >= 32 {
            return true;
        }
        if width == 0 {
            return self.is_zero();
        }
        let bytes = self.to_be_bytes();
        bytes[..32 - width as usize].iter().all(|&b| b == 0)
    }

    fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    fn bit(self, index: usize) -> bool {
        if index >= 256 {
            return false;
        }
        ((self.0[index / 64] >> (index % 64)) & 1) != 0
    }

    fn set_bit(&mut self, index: usize) {
        if index < 256 {
            self.0[index / 64] |= 1u64 << (index % 64);
        }
    }

    fn low_usize(self) -> Option<usize> {
        if self.0[1] | self.0[2] | self.0[3] != 0 {
            return None;
        }
        usize::try_from(self.0[0]).ok()
    }

    fn low_u64(self) -> Option<u64> {
        if self.0[1] | self.0[2] | self.0[3] != 0 {
            return None;
        }
        Some(self.0[0])
    }

    fn is_negative(self) -> bool {
        self.bit(255)
    }

    fn neg(self) -> Self {
        U256_ZERO.wrapping_sub(self)
    }

    fn shl1(&mut self) {
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
    }

    fn shl_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return U256_ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word = shift / 64;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().skip(word) {
            let src = i - word;
            let mut v = self.0[src] << bit;
            if bit > 0 && src > 0 {
                v |= self.0[src - 1] >> (64 - bit);
            }
            *slot = v;
        }
        Self(out)
    }

    fn shr_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return U256_ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word = shift / 64;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + word;
            if src < 4 {
                let mut v = self.0[src] >> bit;
                if bit > 0 && src + 1 < 4 {
                    v |= self.0[src + 1] << (64 - bit);
                }
                *slot = v;
            }
        }
        Self(out)
    }

    fn sar_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return if self.is_negative() {
                U256_MAX
            } else {
                U256_ZERO
            };
        }
        let mut out = self.shr_bits(shift);
        if self.is_negative() && shift > 0 {
            for i in (256 - shift)..256 {
                out.set_bit(i);
            }
        }
        out
    }

    fn wrapping_add(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn wrapping_sub(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = self.0[i] as u128;
            let b = other.0[i] as u128 + borrow;
            if a >= b {
                *slot = (a - b) as u64;
                borrow = 0;
            } else {
                *slot = (a + (1u128 << 64) - b) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn wrapping_mul(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let idx = i + j;
                let prod = self.0[i] as u128 * other.0[j] as u128 + out[idx] as u128 + carry;
                out[idx] = prod as u64;
                carry = prod >> 64;
            }
        }
        Self(out)
    }

    fn div_rem(self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (U256_ZERO, self);
        }
        if self < divisor {
            return (U256_ZERO, self);
        }
        let mut quotient = U256_ZERO;
        let mut remainder = U256_ZERO;
        for i in (0..256).rev() {
            let carry = remainder.bit(255);
            remainder.shl1();
            if self.bit(i) {
                remainder.0[0] |= 1;
            }
            if carry || remainder >= divisor {
                remainder = remainder.wrapping_sub(divisor);
                quotient.set_bit(i);
            }
        }
        (quotient, remainder)
    }

    fn unsigned_div(self, divisor: Self) -> Self {
        self.div_rem(divisor).0
    }

    fn unsigned_mod(self, divisor: Self) -> Self {
        self.div_rem(divisor).1
    }

    fn signed_div(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            return U256_ZERO;
        }
        let a = if self.is_negative() { self.neg() } else { self };
        let b = if divisor.is_negative() {
            divisor.neg()
        } else {
            divisor
        };
        let q = a.unsigned_div(b);
        if self.is_negative() != divisor.is_negative() {
            q.neg()
        } else {
            q
        }
    }

    fn signed_mod(self, divisor: Self) -> Self {
        if divisor.is_zero() {
            return U256_ZERO;
        }
        let a = if self.is_negative() { self.neg() } else { self };
        let b = if divisor.is_negative() {
            divisor.neg()
        } else {
            divisor
        };
        let r = a.unsigned_mod(b);
        if self.is_negative() { r.neg() } else { r }
    }

    fn add_mod(self, other: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return U256_ZERO;
        }
        let a = self.unsigned_mod(modulus);
        let b = other.unsigned_mod(modulus);
        if a.is_zero() {
            return b;
        }
        if b.is_zero() {
            return a;
        }
        let space = modulus.wrapping_sub(b);
        if a >= space {
            a.wrapping_sub(space)
        } else {
            a.wrapping_add(b)
        }
    }

    fn mul_mod(self, other: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return U256_ZERO;
        }
        let a = self.unsigned_mod(modulus);
        let mut result = U256_ZERO;
        for i in (0..256).rev() {
            result = result.add_mod(result, modulus);
            if other.bit(i) {
                result = result.add_mod(a, modulus);
            }
        }
        result
    }

    fn exp(self, exponent: Self) -> Self {
        let mut result = U256_ONE;
        let mut base = self;
        let mut e = exponent;
        while !e.is_zero() {
            if e.bit(0) {
                result = result.wrapping_mul(base);
            }
            base = base.wrapping_mul(base);
            e = e.shr_bits(1);
        }
        result
    }

    fn slt(self, other: Self) -> bool {
        if self.is_negative() != other.is_negative() {
            self.is_negative()
        } else {
            self < other
        }
    }

    fn sgt(self, other: Self) -> bool {
        other.slt(self)
    }

    fn clz(self) -> Self {
        for i in (0..4).rev() {
            let limb = self.0[i];
            if limb != 0 {
                let leading_in_limb = limb.leading_zeros() as usize;
                let highest_index = i * 64 + (64 - leading_in_limb);
                return U256::from_u64((256 - highest_index) as u64);
            }
        }
        U256::from_u64(256)
    }

    fn signextend(byte_index: Self, value: Self) -> Self {
        let Some(index) = byte_index.low_u64() else {
            return value;
        };
        if index >= 31 {
            return value;
        }
        let bit_pos = (index as usize) * 8 + 7;
        let negative = value.bit(bit_pos);
        let mut out = value;
        for i in (bit_pos + 1)..256 {
            if negative {
                out.set_bit(i);
            } else {
                out.0[i / 64] &= !(1u64 << (i % 64));
            }
        }
        out
    }

    fn byte_at(index: Self, value: Self) -> Self {
        let Some(idx) = index.low_usize() else {
            return U256_ZERO;
        };
        if idx >= 32 {
            return U256_ZERO;
        }
        let bytes = value.to_be_bytes();
        U256::from_u64(bytes[idx] as u64)
    }

    fn bit_and(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    fn bit_or(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    fn bit_xor(self, other: Self) -> Self {
        Self([
            self.0[0] ^ other.0[0],
            self.0[1] ^ other.0[1],
            self.0[2] ^ other.0[2],
            self.0[3] ^ other.0[3],
        ])
    }

    fn bit_not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn min_int256() -> Self {
        let mut out = U256_ZERO;
        out.set_bit(255);
        out
    }

    fn max_int256() -> Self {
        let mut out = U256_MAX;
        out.0[3] &= !(1u64 << 63);
        out
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => {}
                ord => return ord,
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

fn bool_u256(value: bool) -> U256 {
    if value { U256_ONE } else { U256_ZERO }
}

fn eval_binary(op: u8, top: U256, second: U256) -> Option<U256> {
    let out = match op {
        0x01 => top.wrapping_add(second),
        0x02 => top.wrapping_mul(second),
        0x03 => top.wrapping_sub(second),
        0x04 => top.unsigned_div(second),
        0x05 => top.signed_div(second),
        0x06 => top.unsigned_mod(second),
        0x07 => top.signed_mod(second),
        0x0a => top.exp(second),
        0x0b => U256::signextend(top, second),
        0x10 => bool_u256(top < second),
        0x11 => bool_u256(top > second),
        0x12 => bool_u256(top.slt(second)),
        0x13 => bool_u256(top.sgt(second)),
        0x14 => bool_u256(top == second),
        0x16 => top.bit_and(second),
        0x17 => top.bit_or(second),
        0x18 => top.bit_xor(second),
        0x1a => U256::byte_at(top, second),
        0x1b => {
            let shift = top.low_usize();
            match shift {
                Some(s) => second.shl_bits(s),
                None => U256_ZERO,
            }
        }
        0x1c => {
            let shift = top.low_usize();
            match shift {
                Some(s) => second.shr_bits(s),
                None => U256_ZERO,
            }
        }
        0x1d => {
            let shift = top.low_usize();
            match shift {
                Some(s) => second.sar_bits(s),
                None => {
                    if second.is_negative() {
                        U256_MAX
                    } else {
                        U256_ZERO
                    }
                }
            }
        }
        _ => return None,
    };
    Some(out)
}

fn eval_unary(op: u8, value: U256) -> Option<U256> {
    match op {
        0x15 => Some(bool_u256(value.is_zero())),
        0x19 => Some(value.bit_not()),
        0x1e => Some(value.clz()),
        _ => None,
    }
}

fn op_is_binary_value(op: u8) -> bool {
    matches!(
        op,
        0x01..=0x07
            | 0x0a
            | 0x0b
            | 0x10..=0x14
            | 0x16..=0x18
            | 0x1a..=0x1d
    )
}

// ---------------------------------------------------------------------------
// Reference EVM (bounded, 256-bit, differential-oracle oriented)
// ---------------------------------------------------------------------------

const MAX_EVM_STEPS: usize = 200_000;
const MAX_EVM_MEMORY: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
enum HaltKind {
    Stop,
    Return,
    Revert,
    Invalid,
    SelfDestruct,
    BadJump,
    StackUnderflow,
    StackOverflow,
    MemoryLimit,
    StepLimit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExecResult {
    halt_kind: HaltKind,
    return_data: Vec<u8>,
    storage_writes: BTreeMap<U256, U256>,
    final_stack: Vec<U256>,
}

#[derive(Clone, Debug)]
struct ExecInput {
    calldata: Vec<u8>,
    callvalue: U256,
    caller: [u8; 20],
    address: [u8; 20],
}

#[derive(Clone, Debug)]
struct ReferenceVm<'a> {
    code: &'a [u8],
    input: &'a ExecInput,
    valid_jumpdests: BTreeSet<usize>,
    stack: Vec<U256>,
    memory: Vec<u8>,
    storage: BTreeMap<U256, U256>,
    transient: BTreeMap<U256, U256>,
    pc: usize,
    steps: usize,
    max_steps: usize,
    return_data: Vec<u8>,
}

fn valid_jumpdests(code: &[u8]) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let byte = code[pc];
        if byte == 0x5b {
            out.insert(pc);
        }
        let imm = decode_opcode(byte).immediate_len as usize;
        pc += 1 + imm;
    }
    out
}

impl<'a> ReferenceVm<'a> {
    fn new(
        code: &'a [u8],
        input: &'a ExecInput,
        valid_jumpdests: BTreeSet<usize>,
        max_steps: usize,
    ) -> Self {
        Self {
            code,
            input,
            valid_jumpdests,
            stack: Vec::with_capacity(64),
            memory: Vec::new(),
            storage: BTreeMap::new(),
            transient: BTreeMap::new(),
            pc: 0,
            steps: 0,
            max_steps,
            return_data: Vec::new(),
        }
    }

    fn pop(&mut self) -> Result<U256, HaltKind> {
        self.stack.pop().ok_or(HaltKind::StackUnderflow)
    }

    fn push(&mut self, value: U256) -> Result<(), HaltKind> {
        if self.stack.len() >= 1024 {
            return Err(HaltKind::StackOverflow);
        }
        self.stack.push(value);
        Ok(())
    }

    fn ensure_memory(&mut self, end: usize) -> Result<(), HaltKind> {
        if end > MAX_EVM_MEMORY {
            return Err(HaltKind::MemoryLimit);
        }
        if end > self.memory.len() {
            let rounded = end.div_ceil(32) * 32;
            if rounded > MAX_EVM_MEMORY + 31 {
                return Err(HaltKind::MemoryLimit);
            }
            self.memory.resize(rounded, 0);
        }
        Ok(())
    }

    fn mem_range(&mut self, offset: U256, size: U256) -> Result<(usize, usize), HaltKind> {
        let off = offset.low_usize().ok_or(HaltKind::MemoryLimit)?;
        let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
        if len == 0 {
            return Ok((off.min(MAX_EVM_MEMORY), 0));
        }
        let end = off.checked_add(len).ok_or(HaltKind::MemoryLimit)?;
        self.ensure_memory(end)?;
        Ok((off, len))
    }

    fn write_memory(&mut self, offset: U256, data: &[u8]) -> Result<(), HaltKind> {
        let off = offset.low_usize().ok_or(HaltKind::MemoryLimit)?;
        if data.is_empty() {
            return Ok(());
        }
        let end = off.checked_add(data.len()).ok_or(HaltKind::MemoryLimit)?;
        self.ensure_memory(end)?;
        self.memory[off..end].copy_from_slice(data);
        Ok(())
    }

    fn read_memory(&mut self, offset: U256, size: U256) -> Result<Vec<u8>, HaltKind> {
        let (off, len) = self.mem_range(offset, size)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        Ok(self.memory[off..off + len].to_vec())
    }

    fn finish(mut self, halt_kind: HaltKind) -> ExecResult {
        if matches!(
            halt_kind,
            HaltKind::Revert
                | HaltKind::Invalid
                | HaltKind::BadJump
                | HaltKind::StackUnderflow
                | HaltKind::StackOverflow
                | HaltKind::MemoryLimit
        ) {
            self.storage.clear();
        }
        ExecResult {
            halt_kind,
            return_data: self.return_data,
            storage_writes: self.storage,
            final_stack: self.stack,
        }
    }

    fn run(mut self) -> ExecResult {
        loop {
            if self.steps >= self.max_steps {
                return self.finish(HaltKind::StepLimit);
            }
            if self.pc >= self.code.len() {
                return self.finish(HaltKind::Stop);
            }
            self.steps += 1;
            let result = self.step();
            match result {
                Ok(Some(halt)) => return self.finish(halt),
                Ok(None) => {}
                Err(halt) => return self.finish(halt),
            }
        }
    }

    fn step(&mut self) -> Result<Option<HaltKind>, HaltKind> {
        let this_pc = self.pc;
        let byte = self.code[this_pc];
        let info = decode_opcode(byte);
        self.pc = this_pc + 1;
        match byte {
            0x00 => return Ok(Some(HaltKind::Stop)),
            0x01..=0x07 | 0x0a | 0x0b => {
                let top = self.pop()?;
                let second = self.pop()?;
                let out = eval_binary(byte, top, second).ok_or(HaltKind::Invalid)?;
                self.push(out)?;
            }
            0x08 | 0x09 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let modulus = self.pop()?;
                let out = if byte == 0x08 {
                    a.add_mod(b, modulus)
                } else {
                    a.mul_mod(b, modulus)
                };
                self.push(out)?;
            }
            0x10..=0x14 => {
                let top = self.pop()?;
                let second = self.pop()?;
                let out = eval_binary(byte, top, second).ok_or(HaltKind::Invalid)?;
                self.push(out)?;
            }
            0x15 | 0x19 | 0x1e => {
                let value = self.pop()?;
                let out = eval_unary(byte, value).ok_or(HaltKind::Invalid)?;
                self.push(out)?;
            }
            0x16..=0x18 | 0x1a..=0x1d => {
                let top = self.pop()?;
                let second = self.pop()?;
                let out = eval_binary(byte, top, second).ok_or(HaltKind::Invalid)?;
                self.push(out)?;
            }
            0x20 => {
                let offset = self.pop()?;
                let size = self.pop()?;
                let data = self.read_memory(offset, size)?;
                let mut hasher = Keccak::v256();
                hasher.update(&data);
                let mut hash = [0u8; 32];
                hasher.finalize(&mut hash);
                self.push(U256::from_be_bytes(hash))?;
            }
            0x30 => {
                let mut word = [0u8; 32];
                word[12..].copy_from_slice(&self.input.address);
                self.push(U256::from_be_bytes(word))?;
            }
            0x31 | 0x3b | 0x3f | 0x40 | 0x49 => {
                let _ = self.pop()?;
                self.push(U256_ZERO)?;
            }
            0x32 | 0x3a | 0x41..=0x48 | 0x4a => {
                self.push(U256_ZERO)?;
            }
            0x33 => {
                let mut word = [0u8; 32];
                word[12..].copy_from_slice(&self.input.caller);
                self.push(U256::from_be_bytes(word))?;
            }
            0x34 => self.push(self.input.callvalue)?,
            0x35 => {
                let offset = self.pop()?;
                let mut buf = [0u8; 32];
                if let Some(off) = offset.low_usize()
                    && off < self.input.calldata.len()
                {
                    let avail = (self.input.calldata.len() - off).min(32);
                    buf[..avail].copy_from_slice(&self.input.calldata[off..off + avail]);
                }
                self.push(U256::from_be_bytes(buf))?;
            }
            0x36 => self.push(U256::from_u64(self.input.calldata.len() as u64))?,
            0x37 => {
                let mem_off = self.pop()?;
                let data_off = self.pop()?;
                let size = self.pop()?;
                let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
                let mut data = vec![0u8; len];
                if let Some(off) = data_off.low_usize()
                    && off < self.input.calldata.len()
                {
                    let avail = (self.input.calldata.len() - off).min(len);
                    data[..avail].copy_from_slice(&self.input.calldata[off..off + avail]);
                }
                self.write_memory(mem_off, &data)?;
            }
            0x38 => self.push(U256::from_u64(self.code.len() as u64))?,
            0x39 => {
                let mem_off = self.pop()?;
                let code_off = self.pop()?;
                let size = self.pop()?;
                let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
                let mut data = vec![0u8; len];
                if let Some(off) = code_off.low_usize()
                    && off < self.code.len()
                {
                    let avail = (self.code.len() - off).min(len);
                    data[..avail].copy_from_slice(&self.code[off..off + avail]);
                }
                self.write_memory(mem_off, &data)?;
            }
            0x3c => {
                let _addr = self.pop()?;
                let mem_off = self.pop()?;
                let _code_off = self.pop()?;
                let size = self.pop()?;
                let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
                let data = vec![0u8; len];
                self.write_memory(mem_off, &data)?;
            }
            0x3d => self.push(U256::from_u64(self.return_data.len() as u64))?,
            0x3e => {
                let mem_off = self.pop()?;
                let data_off = self.pop()?;
                let size = self.pop()?;
                let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
                let mut data = vec![0u8; len];
                if let Some(off) = data_off.low_usize()
                    && off < self.return_data.len()
                {
                    let avail = (self.return_data.len() - off).min(len);
                    data[..avail].copy_from_slice(&self.return_data[off..off + avail]);
                }
                self.write_memory(mem_off, &data)?;
            }
            0x50 => {
                let _ = self.pop()?;
            }
            0x51 => {
                let offset = self.pop()?;
                let data = self.read_memory(offset, U256::from_u64(32))?;
                let mut buf = [0u8; 32];
                buf.copy_from_slice(&data);
                self.push(U256::from_be_bytes(buf))?;
            }
            0x52 => {
                let offset = self.pop()?;
                let value = self.pop()?;
                let bytes = value.to_be_bytes();
                self.write_memory(offset, &bytes)?;
            }
            0x53 => {
                let offset = self.pop()?;
                let value = self.pop()?;
                self.write_memory(offset, &[value.0[0] as u8])?;
            }
            0x54 => {
                let key = self.pop()?;
                let value = self.storage.get(&key).copied().unwrap_or(U256_ZERO);
                self.push(value)?;
            }
            0x55 => {
                let key = self.pop()?;
                let value = self.pop()?;
                self.storage.insert(key, value);
            }
            0x56 => {
                let dest = self.pop()?;
                let Some(pc) = dest.low_usize() else {
                    return Err(HaltKind::BadJump);
                };
                if !self.valid_jumpdests.contains(&pc) {
                    return Err(HaltKind::BadJump);
                }
                self.pc = pc;
            }
            0x57 => {
                let dest = self.pop()?;
                let condition = self.pop()?;
                if !condition.is_zero() {
                    let Some(pc) = dest.low_usize() else {
                        return Err(HaltKind::BadJump);
                    };
                    if !self.valid_jumpdests.contains(&pc) {
                        return Err(HaltKind::BadJump);
                    }
                    self.pc = pc;
                }
            }
            0x58 => self.push(U256::from_u64(this_pc as u64))?,
            0x59 => self.push(U256::from_u64(self.memory.len() as u64))?,
            0x5a => self.push(U256::from_u64(1_000_000))?,
            0x5b => {}
            0x5c => {
                let key = self.pop()?;
                let value = self.transient.get(&key).copied().unwrap_or(U256_ZERO);
                self.push(value)?;
            }
            0x5d => {
                let key = self.pop()?;
                let value = self.pop()?;
                self.transient.insert(key, value);
            }
            0x5e => {
                let dest = self.pop()?;
                let src = self.pop()?;
                let size = self.pop()?;
                let len = size.low_usize().ok_or(HaltKind::MemoryLimit)?;
                let (src_off, _) = self.mem_range(src, size)?;
                let (dest_off, _) = self.mem_range(dest, size)?;
                if len > 0 {
                    let data = self.memory[src_off..src_off + len].to_vec();
                    self.write_memory(U256::from_u64(dest_off as u64), &data)?;
                }
            }
            0x5f => self.push(U256_ZERO)?,
            0x60..=0x7f => {
                let width = info.immediate_len as usize;
                let mut imm = [0u8; 32];
                for i in 0..width {
                    let src = this_pc + 1 + i;
                    if src < self.code.len() {
                        imm[32 - width + i] = self.code[src];
                    }
                }
                self.pc = this_pc + 1 + width;
                self.push(U256::from_be_bytes(imm))?;
            }
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize + 1;
                if self.stack.len() < depth {
                    return Err(HaltKind::StackUnderflow);
                }
                let value = self.stack[self.stack.len() - depth];
                self.push(value)?;
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90) as usize + 1;
                if self.stack.len() <= depth {
                    return Err(HaltKind::StackUnderflow);
                }
                let top_idx = self.stack.len() - 1;
                let other_idx = top_idx - depth;
                self.stack.swap(top_idx, other_idx);
            }
            0xa0..=0xa4 => {
                for _ in 0..info.inputs {
                    let _ = self.pop()?;
                }
            }
            0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa => {
                for _ in 0..info.inputs {
                    let _ = self.pop()?;
                }
                for _ in 0..info.outputs {
                    self.push(U256_ZERO)?;
                }
            }
            0xf3 => {
                let offset = self.pop()?;
                let size = self.pop()?;
                self.return_data = self.read_memory(offset, size)?;
                return Ok(Some(HaltKind::Return));
            }
            0xfd => {
                let offset = self.pop()?;
                let size = self.pop()?;
                self.return_data = self.read_memory(offset, size)?;
                return Ok(Some(HaltKind::Revert));
            }
            0xfe => return Ok(Some(HaltKind::Invalid)),
            0xff => {
                let _ = self.pop()?;
                return Ok(Some(HaltKind::SelfDestruct));
            }
            _ => return Ok(Some(HaltKind::Invalid)),
        }
        Ok(None)
    }
}

fn exec_evm(
    code: &[u8],
    input: &ExecInput,
    jumps: &BTreeSet<usize>,
    max_steps: usize,
) -> ExecResult {
    ReferenceVm::new(code, input, jumps.clone(), max_steps).run()
}

fn default_input(calldata: Vec<u8>, callvalue: U256) -> ExecInput {
    let mut caller = [0u8; 20];
    caller[19] = 0x11;
    let mut address = [0u8; 20];
    address[19] = 0x22;
    ExecInput {
        calldata,
        callvalue,
        caller,
        address,
    }
}

fn next_prng(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn random_u256(state: &mut u64) -> U256 {
    let a = next_prng(state);
    let b = next_prng(state);
    let c = next_prng(state);
    let d = next_prng(state);
    U256::from_limbs([a, b, c, d])
}

fn equivalence_vectors() -> Vec<ExecInput> {
    let mut vectors = Vec::new();
    let corners = [
        U256_ZERO,
        U256_ONE,
        U256::from_u64(2),
        U256::from_u64(3),
        U256::from_u64(7),
        U256::min_int256(),
        U256::max_int256(),
        U256_MAX,
    ];
    for (i, word) in corners.into_iter().enumerate() {
        let callvalue = if i % 2 == 0 { U256_ZERO } else { word };
        vectors.push(default_input(word.to_be_bytes().to_vec(), callvalue));
    }
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..64u64 {
        let word = random_u256(&mut state);
        let callvalue = if i % 3 == 0 {
            random_u256(&mut state)
        } else {
            U256_ZERO
        };
        vectors.push(default_input(word.to_be_bytes().to_vec(), callvalue));
    }
    vectors
}

fn verify_equivalence(original: &[u8], deobfuscated: &[u8]) -> bool {
    if original == deobfuscated {
        return true;
    }
    let original_jumps = valid_jumpdests(original);
    let deob_jumps = valid_jumpdests(deobfuscated);
    for input in equivalence_vectors() {
        let a = exec_evm(original, &input, &original_jumps, MAX_EVM_STEPS);
        let b = exec_evm(deobfuscated, &input, &deob_jumps, MAX_EVM_STEPS);
        if a != b {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// IR and deobfuscator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum IrKind {
    Op(u8),
    Push {
        width: u8,
        value: U256,
        target: Option<usize>,
    },
}

#[derive(Clone, Debug)]
struct IrNode {
    label: Option<usize>,
    kind: IrKind,
}

impl IrNode {
    fn op(byte: u8) -> Self {
        Self {
            label: None,
            kind: IrKind::Op(byte),
        }
    }

    fn push_literal(width: u8, value: U256) -> Self {
        Self {
            label: None,
            kind: IrKind::Push {
                width,
                value,
                target: None,
            },
        }
    }

    fn is_op(&self, byte: u8) -> bool {
        matches!(self.kind, IrKind::Op(b) if b == byte)
    }

    fn literal_value(&self) -> Option<U256> {
        match &self.kind {
            IrKind::Push {
                value,
                target: None,
                ..
            } => Some(*value),
            _ => None,
        }
    }

    fn jump_target(&self) -> Option<usize> {
        match &self.kind {
            IrKind::Push {
                target: Some(t), ..
            } => Some(*t),
            _ => None,
        }
    }
}

fn is_halting_opcode(byte: u8) -> bool {
    matches!(byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff)
        || decode_opcode(byte).is_terminator && !matches!(byte, 0x56 | 0x57)
}

fn is_terminator_node(node: &IrNode) -> bool {
    match node.kind {
        IrKind::Op(byte) => {
            matches!(byte, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff)
                || decode_opcode(byte).is_terminator
        }
        IrKind::Push { .. } => false,
    }
}

fn minimal_push(value: U256) -> IrNode {
    if value.is_zero() {
        return IrNode::push_literal(0, U256_ZERO);
    }
    for width in 1u8..=32 {
        if value.fits_width(width) {
            return IrNode::push_literal(width, value);
        }
    }
    IrNode::push_literal(32, value)
}

fn push1_const(value: u64) -> IrNode {
    minimal_push(U256::from_u64(value))
}

#[derive(Clone, Debug)]
struct BlockRange {
    start: usize,
    end: usize,
    label: Option<usize>,
}

fn build_block_ranges(nodes: &[IrNode]) -> Vec<BlockRange> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (i, node) in nodes.iter().enumerate() {
        if node.label.is_some() || node.is_op(0x5b) {
            leaders.insert(i);
        }
        if i + 1 < nodes.len() && is_terminator_node(node) {
            leaders.insert(i + 1);
        }
    }
    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut blocks = Vec::with_capacity(leader_vec.len());
    for (i, &start) in leader_vec.iter().enumerate() {
        let end = if i + 1 < leader_vec.len() {
            leader_vec[i + 1]
        } else {
            nodes.len()
        };
        if start < end {
            blocks.push(BlockRange {
                start,
                end,
                label: nodes[start].label,
            });
        }
    }
    blocks
}

fn window_has_boundary(block: &[IrNode], i: usize, len: usize) -> bool {
    block[i..i + len]
        .iter()
        .enumerate()
        .any(|(offset, node)| node.is_op(0x5b) || (offset > 0 && node.label.is_some()))
}

fn match_algebraic_pattern(block: &[IrNode], i: usize) -> Option<(usize, Vec<IrNode>)> {
    let end = block.len();
    if i + 7 <= end
        && !window_has_boundary(block, i, 7)
        && block[i].is_op(0x80)
        && block[i + 1].is_op(0x80)
        && block[i + 2].literal_value() == Some(U256_ONE)
        && block[i + 3].is_op(0x01)
        && block[i + 4].is_op(0x02)
        && block[i + 5].literal_value() == Some(U256_ONE)
        && block[i + 6].is_op(0x16)
    {
        // (x * (x + 1)) & 1 == 0, preserving the original x and the depth>=1 requirement.
        return Some((
            7,
            vec![
                IrNode::op(0x80),
                IrNode::op(0x50),
                IrNode::push_literal(0, U256_ZERO),
            ],
        ));
    }
    if i + 1 < end && !window_has_boundary(block, i, 2) && block[i].is_op(0x80) {
        let second = match block[i + 1].kind {
            IrKind::Op(byte) => byte,
            _ => return None,
        };
        let replacement = match second {
            0x14 => Some((vec![IrNode::op(0x50), push1_const(1)], "dup1_eq")),
            0x18 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_xor",
            )),
            0x03 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_sub",
            )),
            0x10 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_lt",
            )),
            0x11 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_gt",
            )),
            0x12 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_slt",
            )),
            0x13 => Some((
                vec![IrNode::op(0x50), IrNode::push_literal(0, U256_ZERO)],
                "dup1_sgt",
            )),
            _ => None,
        };
        if let Some((replacement, _)) = replacement {
            return Some((2, replacement));
        }
    }
    None
}

fn match_constant_fold(block: &[IrNode], i: usize) -> Option<(usize, Vec<IrNode>)> {
    // Unary literal fold: PUSH c; ISZERO/NOT.
    if i + 1 < block.len()
        && !window_has_boundary(block, i, 2)
        && let Some(value) = block[i].literal_value()
        && let IrKind::Op(op) = block[i + 1].kind
        && matches!(op, 0x15 | 0x19)
        && let Some(out) = eval_unary(op, value)
    {
        return Some((2, vec![minimal_push(out)]));
    }
    // Binary literal fold: PUSH a; PUSH b; OP -> PUSH (b OP a), matching EVM top-first order.
    if i + 2 < block.len()
        && !window_has_boundary(block, i, 3)
        && let (Some(a), Some(b)) = (block[i].literal_value(), block[i + 1].literal_value())
        && let IrKind::Op(op) = block[i + 2].kind
        && op_is_binary_value(op)
        && let Some(out) = eval_binary(op, b, a)
    {
        return Some((3, vec![minimal_push(out)]));
    }
    None
}

#[derive(Clone, Debug)]
enum AbsVal {
    Const(U256),
    Unknown,
}

fn sim_pop(stack: &mut Vec<AbsVal>) -> AbsVal {
    stack.pop().unwrap_or(AbsVal::Unknown)
}

fn sim_binary(stack: &mut Vec<AbsVal>, op: u8) {
    let top = sim_pop(stack);
    let second = sim_pop(stack);
    let out = match (top, second) {
        (AbsVal::Const(a), AbsVal::Const(b)) => match eval_binary(op, a, b) {
            Some(v) => AbsVal::Const(v),
            None => AbsVal::Unknown,
        },
        _ => AbsVal::Unknown,
    };
    stack.push(out);
}

fn sim_unary(stack: &mut Vec<AbsVal>, op: u8) {
    let value = sim_pop(stack);
    let out = match value {
        AbsVal::Const(v) => match eval_unary(op, v) {
            Some(out) => AbsVal::Const(out),
            None => AbsVal::Unknown,
        },
        AbsVal::Unknown => AbsVal::Unknown,
    };
    stack.push(out);
}

fn simulate_condition(block: &[IrNode]) -> AbsVal {
    let mut stack: Vec<AbsVal> = vec![AbsVal::Unknown; 64];
    for node in block {
        match &node.kind {
            IrKind::Push { value, target, .. } => {
                if target.is_none() {
                    stack.push(AbsVal::Const(*value));
                } else {
                    stack.push(AbsVal::Unknown);
                }
            }
            IrKind::Op(byte) => match *byte {
                0x80..=0x8f => {
                    let depth = (*byte - 0x80) as usize + 1;
                    let value = if stack.len() >= depth {
                        stack[stack.len() - depth].clone()
                    } else {
                        AbsVal::Unknown
                    };
                    stack.push(value);
                }
                0x90..=0x9f => {
                    let depth = (*byte - 0x90) as usize + 1;
                    let len = stack.len();
                    if len > depth {
                        stack.swap(len - 1, len - 1 - depth);
                    } else if let Some(last) = stack.last_mut() {
                        *last = AbsVal::Unknown;
                    }
                }
                0x08 | 0x09 => {
                    let a = sim_pop(&mut stack);
                    let b = sim_pop(&mut stack);
                    let m = sim_pop(&mut stack);
                    let out = match (a, b, m) {
                        (AbsVal::Const(x), AbsVal::Const(y), AbsVal::Const(z)) => {
                            if *byte == 0x08 {
                                AbsVal::Const(x.add_mod(y, z))
                            } else {
                                AbsVal::Const(x.mul_mod(y, z))
                            }
                        }
                        _ => AbsVal::Unknown,
                    };
                    stack.push(out);
                }
                op if op_is_binary_value(op) => sim_binary(&mut stack, op),
                0x15 | 0x19 | 0x1e => sim_unary(&mut stack, *byte),
                _ => {
                    let info = decode_opcode(*byte);
                    for _ in 0..info.inputs {
                        let _ = sim_pop(&mut stack);
                    }
                    for _ in 0..info.outputs {
                        stack.push(AbsVal::Unknown);
                    }
                }
            },
        }
    }
    stack.pop().unwrap_or(AbsVal::Unknown)
}

const STACK_LIMIT: i64 = 1024;
const DEPTH_UNSAFE: i64 = STACK_LIMIT + 1;

fn node_stack_effect(node: &IrNode) -> (i64, i64) {
    match &node.kind {
        IrKind::Push { .. } => (0, 1),
        IrKind::Op(byte) => {
            let info = decode_opcode(*byte);
            (info.inputs as i64, info.outputs as i64)
        }
    }
}

fn sequence_net_delta(nodes: &[IrNode]) -> i64 {
    nodes
        .iter()
        .map(|node| {
            let (inputs, outputs) = node_stack_effect(node);
            outputs - inputs
        })
        .sum()
}

fn sequence_peak_delta(nodes: &[IrNode]) -> i64 {
    let mut delta = 0i64;
    let mut peak = 0i64;
    for node in nodes {
        let (inputs, outputs) = node_stack_effect(node);
        delta += outputs - inputs;
        if delta > peak {
            peak = delta;
        }
    }
    peak
}

fn sequence_min_required(nodes: &[IrNode]) -> i64 {
    let mut delta = 0i64;
    let mut required = 0i64;
    for node in nodes {
        let (inputs, outputs) = node_stack_effect(node);
        let need = inputs - delta;
        if need > required {
            required = need;
        }
        delta += outputs - inputs;
    }
    required
}

/// A rewrite is only sound if it preserves both the minimum incoming stack depth (so underflow
/// behavior is unchanged) and the maximum stack depth reached (so 1024-item overflow behavior is
/// unchanged). `depth_bound` is an upper bound on the stack depth at the window start.
fn rewrite_stack_safe(depth_bound: i64, original: &[IrNode], replacement: &[IrNode]) -> bool {
    if !(0..=STACK_LIMIT).contains(&depth_bound) {
        return false;
    }
    if sequence_net_delta(original) != sequence_net_delta(replacement)
        || sequence_min_required(original) != sequence_min_required(replacement)
    {
        return false;
    }
    let max_peak = sequence_peak_delta(original).max(sequence_peak_delta(replacement));
    depth_bound
        .checked_add(max_peak)
        .is_some_and(|depth| depth <= STACK_LIMIT)
}

fn compute_block_entry_depth_bounds(nodes: &[IrNode], ranges: &[BlockRange]) -> Vec<i64> {
    let mut bounds = vec![-1i64; ranges.len()];
    if ranges.is_empty() {
        return bounds;
    }
    let mut label_to_block: HashMap<usize, usize> = HashMap::new();
    for (idx, range) in ranges.iter().enumerate() {
        if let Some(label) = range.label {
            label_to_block.insert(label, idx);
        }
    }
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); ranges.len()];
    for (idx, range) in ranges.iter().enumerate() {
        let Some(last) = nodes.get(range.end.saturating_sub(1)) else {
            return vec![DEPTH_UNSAFE; ranges.len()];
        };
        let fallthrough = if idx + 1 < ranges.len() {
            Some(idx + 1)
        } else {
            None
        };
        match &last.kind {
            IrKind::Op(0x56) | IrKind::Op(0x57) => {
                let Some(push) = range.end.checked_sub(2).and_then(|j| nodes.get(j)) else {
                    return vec![DEPTH_UNSAFE; ranges.len()];
                };
                let Some(target) = push.jump_target() else {
                    return vec![DEPTH_UNSAFE; ranges.len()];
                };
                let Some(&target_block) = label_to_block.get(&target) else {
                    return vec![DEPTH_UNSAFE; ranges.len()];
                };
                edges[idx].push(target_block);
                if last.is_op(0x57)
                    && let Some(fall) = fallthrough
                {
                    edges[idx].push(fall);
                }
            }
            IrKind::Op(byte) if is_halting_opcode(*byte) => {}
            _ => {
                if let Some(fall) = fallthrough {
                    edges[idx].push(fall);
                }
            }
        }
    }
    bounds[0] = 0;
    let mut queue = VecDeque::new();
    queue.push_back(0usize);
    let mut relaxations = 0usize;
    const MAX_RELAXATIONS: usize = 500_000;
    while let Some(idx) = queue.pop_front() {
        let net = sequence_net_delta(&nodes[ranges[idx].start..ranges[idx].end]);
        let cand = bounds[idx].saturating_add(net).min(DEPTH_UNSAFE);
        for &next in &edges[idx] {
            if cand > bounds[next] {
                relaxations += 1;
                if relaxations > MAX_RELAXATIONS {
                    return vec![DEPTH_UNSAFE; ranges.len()];
                }
                bounds[next] = cand;
                queue.push_back(next);
            }
        }
    }
    bounds
}

fn simplify_block_once(block: &mut Vec<IrNode>, entry_depth_bound: i64) -> (bool, usize) {
    let mut changed = false;
    let mut opaque = 0usize;
    let base_bound = if entry_depth_bound < 0 {
        DEPTH_UNSAFE
    } else {
        entry_depth_bound.min(DEPTH_UNSAFE)
    };

    // 1) Algebraic opaque predicates.
    let mut out = Vec::with_capacity(block.len());
    let mut i = 0;
    let mut delta = 0i64;
    while i < block.len() {
        let depth_here = base_bound.saturating_add(delta);
        if let Some((len, replacement)) = match_algebraic_pattern(block, i) {
            let original = &block[i..i + len];
            if rewrite_stack_safe(depth_here, original, &replacement) {
                let mut replacement = replacement;
                if block[i].label.is_some() && !replacement.is_empty() {
                    replacement[0].label = block[i].label;
                }
                out.extend(replacement);
                delta = delta.saturating_add(sequence_net_delta(original));
                i += len;
                changed = true;
                opaque += 1;
                continue;
            }
        }
        delta = delta.saturating_add(sequence_net_delta(&block[i..i + 1]));
        out.push(block[i].clone());
        i += 1;
    }
    *block = out;

    // 2) Literal constant folding and PUSH literal; POP cleanup.
    let mut out = Vec::with_capacity(block.len());
    let mut i = 0;
    let mut delta = 0i64;
    while i < block.len() {
        let depth_here = base_bound.saturating_add(delta);
        if i + 1 < block.len() && block[i].literal_value().is_some() && block[i + 1].is_op(0x50) {
            // PUSH literal; POP is only a no-op when it cannot overflow the 1024-slot stack.
            let original = &block[i..i + 2];
            let replacement: Vec<IrNode> = Vec::new();
            if rewrite_stack_safe(depth_here, original, &replacement) {
                delta = delta.saturating_add(sequence_net_delta(original));
                i += 2;
                changed = true;
                continue;
            }
        }
        if let Some((len, replacement)) = match_constant_fold(block, i) {
            let original = &block[i..i + len];
            if rewrite_stack_safe(depth_here, original, &replacement) {
                let mut replacement = replacement;
                if block[i].label.is_some() && !replacement.is_empty() {
                    replacement[0].label = block[i].label;
                }
                out.extend(replacement);
                delta = delta.saturating_add(sequence_net_delta(original));
                i += len;
                changed = true;
                continue;
            }
        }
        delta = delta.saturating_add(sequence_net_delta(&block[i..i + 1]));
        out.push(block[i].clone());
        i += 1;
    }
    *block = out;

    // 3) Constant-condition JUMPI at the end of the block.
    let len = block.len();
    if len >= 2
        && block[len - 1].is_op(0x57)
        && block[len - 2].jump_target().is_some()
        && let AbsVal::Const(value) = simulate_condition(&block[..len - 2])
    {
        let target_push = block[len - 2].clone();
        let replacement = if value.is_zero() {
            vec![IrNode::op(0x50)]
        } else {
            vec![IrNode::op(0x50), target_push, IrNode::op(0x56)]
        };
        let prefix = &block[..len - 2];
        let prefix_depth_bound = base_bound.saturating_add(sequence_net_delta(prefix));
        if rewrite_stack_safe(prefix_depth_bound, &block[len - 2..], &replacement) {
            block.truncate(len - 2);
            block.extend(replacement);
            changed = true;
            opaque += 1;
        }
    }

    (changed, opaque)
}
fn simplify_program(nodes: &mut Vec<IrNode>) -> (bool, usize) {
    let mut any_changed = false;
    let mut total_opaque = 0usize;
    for _ in 0..12 {
        let mut changed = false;
        let mut opaque = 0usize;
        let ranges = build_block_ranges(nodes);
        let depth_bounds = compute_block_entry_depth_bounds(nodes, &ranges);
        let mut rebuilt = Vec::with_capacity(nodes.len());
        let mut cursor = 0usize;
        for (range_idx, range) in ranges.iter().enumerate() {
            while cursor < range.start {
                rebuilt.push(nodes[cursor].clone());
                cursor += 1;
            }
            let mut block: Vec<IrNode> = nodes[range.start..range.end].to_vec();
            let (block_changed, block_opaque) =
                simplify_block_once(&mut block, depth_bounds[range_idx]);
            changed |= block_changed;
            opaque += block_opaque;
            rebuilt.extend(block);
            cursor = range.end;
        }
        while cursor < nodes.len() {
            rebuilt.push(nodes[cursor].clone());
            cursor += 1;
        }
        *nodes = rebuilt;
        any_changed |= changed;
        total_opaque += opaque;
        if !changed {
            break;
        }
    }
    (any_changed, total_opaque)
}

fn find_cycle_trampolines(tramp: &HashMap<usize, usize>) -> BTreeSet<usize> {
    let mut state: HashMap<usize, u8> = HashMap::new();
    let mut cycles = BTreeSet::new();
    for &start in tramp.keys() {
        if state.contains_key(&start) {
            continue;
        }
        let mut path = Vec::new();
        let mut cur = start;
        loop {
            match state.get(&cur).copied() {
                Some(1) => {
                    if let Some(pos) = path.iter().position(|&x| x == cur) {
                        for &n in &path[pos..] {
                            cycles.insert(n);
                        }
                    }
                    break;
                }
                Some(_) => break,
                None => {
                    if !tramp.contains_key(&cur) {
                        state.insert(cur, 2);
                        break;
                    }
                    state.insert(cur, 1);
                    path.push(cur);
                    cur = tramp[&cur];
                }
            }
        }
        for n in path {
            state.insert(n, 2);
        }
    }
    cycles
}

fn build_trampoline_map(nodes: &[IrNode], blocks: &[BlockRange]) -> HashMap<usize, usize> {
    let mut map = HashMap::new();
    for block in blocks {
        if block.end - block.start != 3 {
            continue;
        }
        let Some(label) = block.label else {
            continue;
        };
        let b = &nodes[block.start..block.end];
        if b[0].is_op(0x5b)
            && b[2].is_op(0x56)
            && matches!(
                b[1].kind,
                IrKind::Push {
                    target: Some(_),
                    ..
                }
            )
            && let Some(target) = b[1].jump_target()
        {
            map.insert(label, target);
        }
    }
    map
}

fn retarget_trampolines(nodes: &mut [IrNode], tramp: &HashMap<usize, usize>) -> bool {
    if tramp.is_empty() {
        return false;
    }
    let cycles = find_cycle_trampolines(tramp);
    let mut memo: HashMap<usize, usize> = HashMap::new();
    for &label in tramp.keys() {
        if cycles.contains(&label) {
            memo.insert(label, label);
        }
    }
    for &label in tramp.keys() {
        if memo.contains_key(&label) {
            continue;
        }
        let mut path = Vec::new();
        let mut cur = label;
        let final_target = loop {
            if let Some(&known) = memo.get(&cur) {
                break known;
            }
            if cycles.contains(&cur) {
                break cur;
            }
            match tramp.get(&cur) {
                None => break cur,
                Some(&next) => {
                    path.push(cur);
                    cur = next;
                }
            }
        };
        for n in path {
            memo.insert(n, final_target);
        }
    }
    let mut changed = false;
    for node in nodes.iter_mut() {
        if let IrKind::Push {
            target: Some(t), ..
        } = &mut node.kind
            && let Some(&final_target) = memo.get(t)
            && final_target != *t
        {
            *t = final_target;
            changed = true;
        }
    }
    changed
}

struct CfgView {
    blocks: Vec<BlockRange>,
    edges: Vec<Vec<usize>>,
}

fn build_cfg_view(nodes: &[IrNode]) -> Option<CfgView> {
    let blocks = build_block_ranges(nodes);
    let mut label_to_block = HashMap::new();
    for (idx, block) in blocks.iter().enumerate() {
        if let Some(label) = block.label {
            label_to_block.insert(label, idx);
        }
    }
    let mut edges = vec![Vec::new(); blocks.len()];
    for (idx, block) in blocks.iter().enumerate() {
        let last = nodes.get(block.end - 1)?;
        let fallthrough = if idx + 1 < blocks.len() {
            Some(idx + 1)
        } else {
            None
        };
        match &last.kind {
            IrKind::Op(0x56) => {
                let push = nodes.get(block.end.checked_sub(2)?)?;
                let target = push.jump_target()?;
                let target_block = *label_to_block.get(&target)?;
                edges[idx].push(target_block);
            }
            IrKind::Op(0x57) => {
                let push = nodes.get(block.end.checked_sub(2)?)?;
                let target = push.jump_target()?;
                let target_block = *label_to_block.get(&target)?;
                edges[idx].push(target_block);
                if let Some(fall) = fallthrough {
                    edges[idx].push(fall);
                }
            }
            IrKind::Op(byte) if is_halting_opcode(*byte) => {}
            _ => {
                if let Some(fall) = fallthrough {
                    edges[idx].push(fall);
                }
            }
        }
    }
    let _ = label_to_block;
    Some(CfgView { blocks, edges })
}

fn prune_dead_blocks(
    nodes: &mut Vec<IrNode>,
    tramp_labels: &BTreeSet<usize>,
) -> Option<(bool, usize, usize)> {
    let view = build_cfg_view(nodes)?;
    if view.blocks.is_empty() {
        return Some((false, 0, 0));
    }
    let mut reachable = vec![false; view.blocks.len()];
    let mut queue = VecDeque::new();
    reachable[0] = true;
    queue.push_back(0usize);
    while let Some(idx) = queue.pop_front() {
        for &next in &view.edges[idx] {
            if !reachable[next] {
                reachable[next] = true;
                queue.push_back(next);
            }
        }
    }
    let unreachable_count = reachable.iter().filter(|r| !**r).count();
    if unreachable_count == 0 {
        return Some((false, 0, 0));
    }
    let mut removed_trampolines = 0usize;
    for (idx, block) in view.blocks.iter().enumerate() {
        if !reachable[idx]
            && let Some(label) = block.label
            && tramp_labels.contains(&label)
        {
            removed_trampolines += 1;
        }
    }
    let mut keep = vec![false; nodes.len()];
    for (idx, block) in view.blocks.iter().enumerate() {
        if reachable[idx] {
            for slot in keep.iter_mut().take(block.end).skip(block.start) {
                *slot = true;
            }
        }
    }
    let mut out = Vec::with_capacity(nodes.len());
    for (node, kept) in nodes.iter().cloned().zip(keep) {
        if kept {
            out.push(node);
        }
    }
    *nodes = out;
    Some((true, unreachable_count, removed_trampolines))
}

#[derive(Clone)]
struct CoreOutput {
    code: Vec<u8>,
    opaque_predicates_removed: usize,
    dead_blocks_pruned: usize,
    trampolines_collapsed: usize,
    fallback_reason: Option<String>,
    cfg_blocks_before: usize,
    cfg_blocks_after: usize,
}

fn fallback_output(code: &[u8], reason: &str, cfg_before: usize) -> CoreOutput {
    CoreOutput {
        code: code.to_vec(),
        opaque_predicates_removed: 0,
        dead_blocks_pruned: 0,
        trampolines_collapsed: 0,
        fallback_reason: Some(reason.to_string()),
        cfg_blocks_before: cfg_before,
        cfg_blocks_after: cfg_before,
    }
}

fn cfg_block_count(code: &[u8]) -> usize {
    let insns = disassemble(code);
    ControlFlowGraph::build(&insns).blocks.len()
}

fn parse_and_validate(code: &[u8]) -> Result<Vec<IrNode>, &'static str> {
    let insns = disassemble(code);
    if insns.is_empty() {
        return Ok(Vec::new());
    }

    // Position/size-sensitive opcodes make code motion unsafe.
    for insn in &insns {
        if matches!(insn.opcode.byte, 0x38 | 0x39 | 0x3c | 0x3f | 0x58) {
            return Err("position_or_size_sensitive_opcode");
        }
    }

    // Truncated PUSH immediates are padded by the EVM; re-assembling would change layout.
    for insn in &insns {
        let imm_len = insn.opcode.immediate_len as usize;
        if insn.pc + 1 + imm_len > code.len() {
            return Err("truncated_push_immediate");
        }
    }

    let cfg = ControlFlowGraph::build(&insns);
    let valid_jumpdests: BTreeSet<usize> = insns
        .iter()
        .filter(|i| i.opcode.byte == 0x5b)
        .map(|i| i.pc)
        .collect();
    let leader_set: BTreeSet<usize> = cfg.blocks.keys().copied().collect();

    let mut target_indices: HashMap<usize, usize> = HashMap::new();
    for (idx, insn) in insns.iter().enumerate() {
        if !matches!(insn.opcode.byte, 0x56 | 0x57) {
            continue;
        }
        if idx == 0 {
            return Err("unresolved_dynamic_jump");
        }
        let prev = &insns[idx - 1];
        if !prev.opcode.is_push() {
            return Err("unresolved_dynamic_jump");
        }
        let value = if prev.opcode.byte == 0x5f {
            U256_ZERO
        } else {
            U256::from_be_slice(&prev.immediate)
        };
        let Some(target) = value.low_usize() else {
            return Err("invalid_static_jump_target");
        };
        if !valid_jumpdests.contains(&target) {
            return Err("invalid_static_jump_target");
        }
        target_indices.insert(idx - 1, target);
    }

    let mut nodes = Vec::with_capacity(insns.len());
    for (idx, insn) in insns.iter().enumerate() {
        let label = if leader_set.contains(&insn.pc) {
            Some(insn.pc)
        } else {
            None
        };
        let kind = if insn.opcode.is_push() {
            let width = insn.opcode.immediate_len;
            let value = if insn.opcode.byte == 0x5f {
                U256_ZERO
            } else {
                U256::from_be_slice(&insn.immediate)
            };
            if let Some(&target) = target_indices.get(&idx) {
                IrKind::Push {
                    width,
                    value,
                    target: Some(target),
                }
            } else {
                IrKind::Push {
                    width,
                    value,
                    target: None,
                }
            }
        } else {
            IrKind::Op(insn.opcode.byte)
        };
        nodes.push(IrNode { label, kind });
    }
    Ok(nodes)
}

fn assemble_relocated(nodes: &[IrNode]) -> Result<Vec<u8>, &'static str> {
    let mut label_pc: HashMap<usize, usize> = HashMap::new();
    let mut pc = 0usize;
    for node in nodes {
        if let Some(label) = node.label
            && label_pc.insert(label, pc).is_some()
        {
            return Err("duplicate_label");
        }
        match &node.kind {
            IrKind::Op(_) => pc += 1,
            IrKind::Push { width, .. } => pc += 1 + *width as usize,
        }
    }
    let mut out = Vec::with_capacity(pc);
    for node in nodes {
        match &node.kind {
            IrKind::Op(byte) => out.push(*byte),
            IrKind::Push {
                width,
                value,
                target,
            } => {
                if let Some(label) = target {
                    let Some(&new_pc) = label_pc.get(label) else {
                        return Err("relocation_target_missing");
                    };
                    let new_value = U256::from_u64(new_pc as u64);
                    if !new_value.fits_width(*width) {
                        return Err("relocation_widen_push");
                    }
                    out.push(0x5f + *width);
                    out.extend(new_value.to_be_bytes_width(*width));
                } else {
                    if *width == 0 {
                        out.push(0x5f);
                    } else {
                        out.push(0x5f + *width);
                        out.extend(value.to_be_bytes_width(*width));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn deobfuscate_core(code: &[u8]) -> CoreOutput {
    let cfg_before = cfg_block_count(code);
    let mut nodes = match parse_and_validate(code) {
        Ok(nodes) => nodes,
        Err(reason) => return fallback_output(code, reason, cfg_before),
    };
    if nodes.is_empty() {
        return CoreOutput {
            code: Vec::new(),
            opaque_predicates_removed: 0,
            dead_blocks_pruned: 0,
            trampolines_collapsed: 0,
            fallback_reason: None,
            cfg_blocks_before: 0,
            cfg_blocks_after: 0,
        };
    }

    let mut opaque_total = 0usize;
    let mut dead_total = 0usize;
    let mut tramp_total = 0usize;

    for _ in 0..16 {
        let (simplified, opaque) = simplify_program(&mut nodes);
        opaque_total += opaque;

        let blocks = build_block_ranges(&nodes);
        let tramp = build_trampoline_map(&nodes, &blocks);
        let tramp_labels: BTreeSet<usize> = tramp.keys().copied().collect();
        let retargeted = retarget_trampolines(&mut nodes, &tramp);

        let Some((pruned, dead, removed_tramp)) = prune_dead_blocks(&mut nodes, &tramp_labels)
        else {
            return fallback_output(code, "cfg_reconstruction_failed", cfg_before);
        };
        dead_total += dead;
        tramp_total += removed_tramp;

        if !simplified && !retargeted && !pruned {
            break;
        }
    }

    let deobfuscated = match assemble_relocated(&nodes) {
        Ok(bytes) => bytes,
        Err(reason) => return fallback_output(code, reason, cfg_before),
    };

    let cfg_after = cfg_block_count(&deobfuscated);
    CoreOutput {
        code: deobfuscated,
        opaque_predicates_removed: opaque_total,
        dead_blocks_pruned: dead_total,
        trampolines_collapsed: tramp_total,
        fallback_reason: None,
        cfg_blocks_before: cfg_before,
        cfg_blocks_after: cfg_after,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DeobfuscationReport {
    original_bytes: usize,
    deobfuscated_bytes: usize,
    bytes_saved: i64,
    opaque_predicates_removed: usize,
    dead_blocks_pruned: usize,
    trampolines_collapsed: usize,
    fallback_reason: Option<String>,
    equivalence_verified: bool,
    cfg_blocks_before: usize,
    cfg_blocks_after: usize,
}

#[derive(Debug, Clone)]
struct DeobfuscationOutput {
    code: Vec<u8>,
    report: DeobfuscationReport,
}

fn make_report(original_len: usize, core: CoreOutput, verified: bool) -> DeobfuscationReport {
    let deob_len = core.code.len();
    DeobfuscationReport {
        original_bytes: original_len,
        deobfuscated_bytes: deob_len,
        bytes_saved: original_len as i64 - deob_len as i64,
        opaque_predicates_removed: core.opaque_predicates_removed,
        dead_blocks_pruned: core.dead_blocks_pruned,
        trampolines_collapsed: core.trampolines_collapsed,
        fallback_reason: core.fallback_reason,
        equivalence_verified: verified,
        cfg_blocks_before: core.cfg_blocks_before,
        cfg_blocks_after: core.cfg_blocks_after,
    }
}

fn deobfuscate(code: &[u8]) -> DeobfuscationOutput {
    let core = deobfuscate_core(code);
    let verified = core.code == code;
    let report = make_report(code.len(), core.clone(), verified);
    DeobfuscationOutput {
        code: core.code,
        report,
    }
}

fn deobfuscate_and_verify(code: &[u8]) -> DeobfuscationOutput {
    let core = deobfuscate_core(code);
    let verified = verify_equivalence(code, &core.code);
    let report = make_report(code.len(), core.clone(), verified);
    DeobfuscationOutput {
        code: core.code,
        report,
    }
}

// ---------------------------------------------------------------------------
// Test assembly helper
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Part {
    Byte(u8),
    Push1(u8),
    Label(usize),
    PushLabel1(usize),
}

fn assemble(parts: &[Part]) -> Vec<u8> {
    let mut labels: HashMap<usize, usize> = HashMap::new();
    let mut pc = 0usize;
    for part in parts {
        match part {
            Part::Byte(_) => pc += 1,
            Part::Push1(_) => pc += 2,
            Part::Label(id) => {
                labels.insert(*id, pc);
            }
            Part::PushLabel1(_) => pc += 2,
        }
    }
    let mut out = Vec::with_capacity(pc);
    for part in parts {
        match *part {
            Part::Byte(b) => out.push(b),
            Part::Push1(v) => {
                out.push(0x60);
                out.push(v);
            }
            Part::Label(_) => {}
            Part::PushLabel1(id) => {
                let target = labels[&id];
                assert!(target <= 0xff, "label {id} out of PUSH1 range: {target}");
                out.push(0x60);
                out.push(target as u8);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn opaque_nonzero_jumpi_becomes_unconditional_jump_and_prunes_dead_fallthrough() {
    let code = assemble(&[
        Part::Push1(1),
        Part::PushLabel1(0),
        Part::Byte(0x57),
        Part::Byte(0xff),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Push1(0x2a),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    assert!(code.contains(&0xff));
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.fallback_reason.is_none());
    assert!(out.report.opaque_predicates_removed >= 1);
    assert!(out.report.dead_blocks_pruned >= 1);
    assert!(!out.code.contains(&0xff));
    assert!(out.code.len() < code.len());
}

#[test]
fn opaque_zero_jumpi_prunes_dead_taken_target() {
    let code = assemble(&[
        Part::Push1(0),
        Part::PushLabel1(0),
        Part::Byte(0x57),
        Part::Push1(0x2a),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0xff),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.dead_blocks_pruned >= 1);
    assert!(!out.code.contains(&0xff));
    assert!(out.code.len() < code.len());
}

#[test]
fn opaque_push0_jumpi_is_eliminated() {
    let code = assemble(&[
        Part::Byte(0x5f),
        Part::PushLabel1(0),
        Part::Byte(0x57),
        Part::Byte(0x00),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0xff),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(!out.code.contains(&0xff));
    assert!(out.code.len() < code.len());
}

#[test]
fn algebraic_dup_eq_is_tautology_one() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x14),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
    // Expected result is always 1.
    let input = default_input(U256::from_u64(123).to_be_bytes().to_vec(), U256_ZERO);
    let res = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(res.return_data, U256_ONE.to_be_bytes());
}

#[test]
fn algebraic_dup_xor_is_contradiction_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x18),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
    let input = default_input(U256_MAX.to_be_bytes().to_vec(), U256_ZERO);
    let res = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(res.return_data, U256_ZERO.to_be_bytes());
}

#[test]
fn algebraic_dup_sub_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x03),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn algebraic_dup_lt_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x10),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn algebraic_dup_gt_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x11),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn algebraic_dup_slt_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x12),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn algebraic_dup_sgt_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x13),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn algebraic_even_product_and_one_is_zero() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x80),
        Part::Push1(1),
        Part::Byte(0x01),
        Part::Byte(0x02),
        Part::Push1(1),
        Part::Byte(0x16),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(out.report.opaque_predicates_removed >= 1);
    assert!(out.report.bytes_saved > 0);
}

#[test]
fn dead_decoy_selfdestruct_block_is_completely_removed() {
    let code = assemble(&[
        Part::Byte(0x5f),
        Part::PushLabel1(0),
        Part::Byte(0x57),
        Part::Byte(0x00),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0xff),
    ]);
    assert!(code.contains(&0xff));
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(!out.code.contains(&0xff), "dead SELFDESTRUCT must be gone");
    assert!(out.report.dead_blocks_pruned >= 1);
}

#[test]
fn trampoline_chain_a_b_c_d_collapses_all_hops() {
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Byte(0x56),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(1),
        Part::Byte(0x56),
        Part::Label(1),
        Part::Byte(0x5b),
        Part::PushLabel1(2),
        Part::Byte(0x56),
        Part::Label(2),
        Part::Byte(0x5b),
        Part::PushLabel1(3),
        Part::Byte(0x56),
        Part::Label(3),
        Part::Byte(0x5b),
        Part::Push1(0x2a),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(
        out.report.trampolines_collapsed >= 3,
        "expected 3 collapsed trampolines, got {}",
        out.report.trampolines_collapsed
    );
    assert!(out.report.bytes_saved > 0);
}

#[test]
fn trampoline_self_loop_is_cycle_safe() {
    let code = assemble(&[
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(0),
        Part::Byte(0x56),
    ]);
    let out = deobfuscate(&code);
    assert!(out.report.fallback_reason.is_none());
    assert_eq!(out.code, code);
}

#[test]
fn trampoline_two_cycle_is_cycle_safe() {
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Byte(0x56),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(1),
        Part::Byte(0x56),
        Part::Label(1),
        Part::Byte(0x5b),
        Part::PushLabel1(0),
        Part::Byte(0x56),
    ]);
    let out = deobfuscate(&code);
    assert!(out.report.fallback_reason.is_none());
    assert_eq!(out.code, code);
}

#[test]
fn unsafe_pc_falls_back_unchanged() {
    let code = assemble(&[
        Part::Byte(0x58),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(
        out.report
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("position_or_size")
    );
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_codecopy_falls_back_unchanged() {
    let code = assemble(&[
        Part::Push1(0x01),
        Part::Push1(0x00),
        Part::Push1(0x00),
        Part::Byte(0x39),
        Part::Push1(0x01),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(
        out.report
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("position_or_size")
    );
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_codesize_falls_back_unchanged() {
    let code = assemble(&[
        Part::Byte(0x38),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(out.report.fallback_reason.is_some());
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_extcodecopy_falls_back_unchanged() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Push1(0x00),
        Part::Push1(0x00),
        Part::Push1(0x00),
        Part::Byte(0x3c),
        Part::Byte(0x00),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(out.report.fallback_reason.is_some());
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_extcodehash_falls_back_unchanged() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x3f),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(out.report.fallback_reason.is_some());
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_dynamic_jump_falls_back_unchanged() {
    let code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x56),
        Part::Byte(0x00),
        Part::Byte(0x5b),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(
        out.report
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("dynamic")
    );
    assert!(out.report.equivalence_verified);
}

#[test]
fn unsafe_indirect_jump_target_is_not_rewritten() {
    // Target value is computed then swapped into position before JUMP.
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Push1(0x00),
        Part::Byte(0x90),
        Part::Byte(0x56),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0x00),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(out.report.fallback_reason.is_some());
    assert!(out.report.equivalence_verified);
}

#[test]
fn stack_underflow_preserved_dup1_xor_on_empty_stack() {
    let code = assemble(&[Part::Byte(0x80), Part::Byte(0x18), Part::Byte(0x00)]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    let jumps_orig = valid_jumpdests(&code);
    let jumps_deob = valid_jumpdests(&out.code);
    let input = default_input(Vec::new(), U256_ZERO);
    let orig_res = exec_evm(&code, &input, &jumps_orig, MAX_EVM_STEPS);
    let deob_res = exec_evm(&out.code, &input, &jumps_deob, MAX_EVM_STEPS);
    assert_eq!(orig_res.halt_kind, HaltKind::StackUnderflow);
    assert_eq!(deob_res.halt_kind, HaltKind::StackUnderflow);
    assert_eq!(orig_res, deob_res);
}

#[test]
fn stack_underflow_preserved_dup1_eq_on_empty_stack() {
    let code = assemble(&[Part::Byte(0x80), Part::Byte(0x14), Part::Byte(0x00)]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    let input = default_input(Vec::new(), U256_ZERO);
    let orig_res = exec_evm(&code, &input, &valid_jumpdests(&code), MAX_EVM_STEPS);
    let deob_res = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(orig_res.halt_kind, HaltKind::StackUnderflow);
    assert_eq!(orig_res.halt_kind, deob_res.halt_kind);
}

#[test]
fn stack_underflow_preserved_even_product_on_empty_stack() {
    let code = assemble(&[
        Part::Byte(0x80),
        Part::Byte(0x80),
        Part::Push1(1),
        Part::Byte(0x01),
        Part::Byte(0x02),
        Part::Push1(1),
        Part::Byte(0x16),
        Part::Byte(0x00),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    let input = default_input(Vec::new(), U256_ZERO);
    let orig_res = exec_evm(&code, &input, &valid_jumpdests(&code), MAX_EVM_STEPS);
    let deob_res = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(orig_res.halt_kind, HaltKind::StackUnderflow);
    assert_eq!(orig_res.halt_kind, deob_res.halt_kind);
}

#[test]
fn widened_relocation_falls_back_to_original() {
    // 20 expanding opaque rewrites move the target past the PUSH1 0xff boundary.
    let mut code = vec![0x60, 0x00, 0x35]; // PUSH1 0; CALLDATALOAD => stack x
    for _ in 0..20 {
        // Each DUP1; EQ expands from 2 bytes to POP; PUSH1 1 (3 bytes); the following
        // CALLDATALOAD keeps the next replacement's POP from cancelling with the literal.
        code.extend([0x80, 0x14, 0x60, 0x00, 0x35]);
    }
    while code.len() < 247 {
        code.push(0x5b); // reachable JUMPDEST padding
    }
    assert_eq!(code.len(), 247);
    code.extend([0x60, 250, 0x56]); // PUSH1 target(250); JUMP
    assert_eq!(code.len(), 250);
    code.push(0x5b); // target JUMPDEST at pc 250
    code.push(0x00);
    let out = deobfuscate(&code);
    assert_eq!(out.code, code);
    assert_eq!(
        out.report.fallback_reason.as_deref(),
        Some("relocation_widen_push")
    );
}

#[test]
fn invalid_static_jump_target_falls_back_safely() {
    let code = assemble(&[Part::Push1(0x03), Part::Byte(0x56), Part::Byte(0x00)]);
    let out = deobfuscate(&code);
    assert_eq!(out.code, code);
    assert_eq!(
        out.report.fallback_reason.as_deref(),
        Some("invalid_static_jump_target")
    );
}

#[test]
fn truncated_push_falls_back_safely() {
    let code = vec![0x60]; // PUSH1 with missing immediate byte
    let out = deobfuscate(&code);
    assert_eq!(out.code, code);
    assert_eq!(
        out.report.fallback_reason.as_deref(),
        Some("truncated_push_immediate")
    );
}

#[test]
fn empty_bytecode_is_handled() {
    let out = deobfuscate_and_verify(&[]);
    assert!(out.code.is_empty());
    assert!(out.report.equivalence_verified);
    assert_eq!(out.report.original_bytes, 0);
    assert_eq!(out.report.deobfuscated_bytes, 0);
}

#[test]
fn telemetry_json_is_deterministic_and_contains_required_fields() {
    let code = assemble(&[
        Part::Push1(0),
        Part::PushLabel1(0),
        Part::Byte(0x57),
        Part::Push1(0x2a),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0xff),
    ]);
    let a = deobfuscate_and_verify(&code);
    let b = deobfuscate_and_verify(&code);
    assert_eq!(a.report, b.report);
    let json = serde_json::to_string(&a.report).unwrap();
    let json2 = serde_json::to_string(&b.report).unwrap();
    assert_eq!(json, json2);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    for key in [
        "original_bytes",
        "deobfuscated_bytes",
        "bytes_saved",
        "opaque_predicates_removed",
        "dead_blocks_pruned",
        "trampolines_collapsed",
        "fallback_reason",
        "equivalence_verified",
    ] {
        assert!(value.get(key).is_some(), "missing telemetry key {key}");
    }
    assert_eq!(value["equivalence_verified"], serde_json::Value::Bool(true));
}

#[test]
fn reference_evm_arithmetic_and_signed_corners_match_expected_words() {
    // Return (calldata[0] - 1) * 3 for a few corner values.
    let code = assemble(&[
        Part::Push1(1),
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x03),
        Part::Push1(3),
        Part::Byte(0x02),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    for x in [U256_ZERO, U256_ONE, U256_MAX, U256::min_int256()] {
        let input = default_input(x.to_be_bytes().to_vec(), U256_ZERO);
        let res = exec_evm(&code, &input, &valid_jumpdests(&code), MAX_EVM_STEPS);
        assert_eq!(res.halt_kind, HaltKind::Return);
        let expected = x.wrapping_sub(U256_ONE).wrapping_mul(U256::from_u64(3));
        assert_eq!(res.return_data, expected.to_be_bytes());
    }
}

#[test]
fn randomized_obfuscated_programs_have_differential_equivalence_128_plus() {
    let mut rng = 0x1234_5678_9abc_def0u64;
    for case in 0..160usize {
        let mut parts = vec![Part::Push1(0x00), Part::Byte(0x35)];
        let mut next_label = 100usize;
        let mut decoy_labels = Vec::new();
        let gadgets = (next_prng(&mut rng) % 6) as usize + 1;
        for g in 0..gadgets {
            match (next_prng(&mut rng) + g as u64) % 7 {
                0 => {
                    // Constant true JUMPI with inline dead SELFDESTRUCT fallthrough.
                    let merge = next_label;
                    next_label += 1;
                    parts.extend([
                        Part::Push1(1),
                        Part::PushLabel1(merge),
                        Part::Byte(0x57),
                        Part::Byte(0xff),
                        Part::Label(merge),
                        Part::Byte(0x5b),
                    ]);
                }
                1 => {
                    // Constant false JUMPI to a dead target appended at the end.
                    let decoy = next_label;
                    next_label += 1;
                    decoy_labels.push(decoy);
                    parts.extend([Part::Byte(0x5f), Part::PushLabel1(decoy), Part::Byte(0x57)]);
                }
                2 => {
                    let decoy = next_label;
                    next_label += 1;
                    decoy_labels.push(decoy);
                    parts.extend([
                        Part::Byte(0x80),
                        Part::Byte(0x18),
                        Part::PushLabel1(decoy),
                        Part::Byte(0x57),
                    ]);
                }
                3 => {
                    let decoy = next_label;
                    next_label += 1;
                    decoy_labels.push(decoy);
                    parts.extend([
                        Part::Byte(0x80),
                        Part::Byte(0x03),
                        Part::PushLabel1(decoy),
                        Part::Byte(0x57),
                    ]);
                }
                4 => {
                    let decoy = next_label;
                    next_label += 1;
                    decoy_labels.push(decoy);
                    parts.extend([
                        Part::Byte(0x80),
                        Part::Byte(0x10),
                        Part::PushLabel1(decoy),
                        Part::Byte(0x57),
                    ]);
                }
                _ => {
                    let decoy = next_label;
                    next_label += 1;
                    decoy_labels.push(decoy);
                    parts.extend([
                        Part::Byte(0x80),
                        Part::Byte(0x80),
                        Part::Push1(1),
                        Part::Byte(0x01),
                        Part::Byte(0x02),
                        Part::Push1(1),
                        Part::Byte(0x16),
                        Part::PushLabel1(decoy),
                        Part::Byte(0x57),
                    ]);
                }
            }
        }
        // Apply a random arithmetic operation with a random constant.
        let constant = (next_prng(&mut rng) % 251) as u8;
        match case % 4 {
            0 => parts.extend([Part::Push1(constant), Part::Byte(0x01)]),
            1 => parts.extend([Part::Push1(constant), Part::Byte(0x18)]),
            2 => parts.extend([Part::Push1(constant), Part::Byte(0x02)]),
            _ => parts.extend([Part::Push1(constant), Part::Byte(0x03)]),
        }
        parts.extend([
            Part::Push1(0x00),
            Part::Byte(0x52),
            Part::Push1(0x20),
            Part::Push1(0x00),
            Part::Byte(0xf3),
        ]);
        for decoy in decoy_labels {
            parts.extend([Part::Label(decoy), Part::Byte(0x5b), Part::Byte(0xff)]);
        }
        // Pad labels to PUSH1 range only (all generated programs are short).
        let code = assemble(&parts);
        let out = deobfuscate_and_verify(&code);
        assert!(
            out.report.equivalence_verified,
            "case {case} failed equivalence"
        );
        assert!(
            out.report.opaque_predicates_removed >= 1,
            "case {case} did not eliminate an opaque predicate"
        );
        assert!(out.code.len() <= code.len() + 4);
    }
}

#[test]
fn adversarial_24kib_bytecode_stays_under_one_second() {
    // Thousands of reachable blocks with constant-false JUMPI opaque branches pointing at a
    // single dead SELFDESTRUCT decoy at the end of the bytecode.
    let mut code = Vec::with_capacity(24 * 1024 + 8);
    let mut patch_positions = Vec::new();
    while code.len() < 24 * 1024 {
        code.push(0x5b); // JUMPDEST
        code.push(0x5f); // PUSH0 condition
        code.push(0x61); // PUSH2 <decoy target>
        patch_positions.push(code.len());
        code.extend([0x00, 0x00]);
        code.push(0x57); // JUMPI (never taken)
    }
    code.push(0x00); // STOP: chain terminates here
    let decoy_pc = code.len();
    assert!(decoy_pc <= 0xffff);
    code.push(0x5b); // JUMPDEST decoy target
    code.push(0xff); // SELFDESTRUCT decoy
    for pos in patch_positions {
        code[pos] = (decoy_pc >> 8) as u8;
        code[pos + 1] = decoy_pc as u8;
    }
    let len_before = code.len();
    assert!(len_before >= 24 * 1024);

    let start = std::time::Instant::now();
    let out = deobfuscate_core(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB deobfuscation took {elapsed:?}"
    );
    assert!(out.fallback_reason.is_none());
    assert!(out.opaque_predicates_removed > 1000);
    assert!(out.dead_blocks_pruned >= 1);
    assert!(out.code.len() < len_before);
    assert!(!out.code.contains(&0xff));
}

// ---------------------------------------------------------------------------
// Red-team soundness regressions: stack limits, relocation, cycles, fixpoint
// ---------------------------------------------------------------------------

fn run_with_word(code: &[u8], word: U256) -> ExecResult {
    let input = default_input(word.to_be_bytes().to_vec(), U256_ZERO);
    exec_evm(code, &input, &valid_jumpdests(code), MAX_EVM_STEPS)
}

fn stack_overflow_pair(code: &[u8]) -> (ExecResult, ExecResult, DeobfuscationOutput) {
    let out = deobfuscate_and_verify(code);
    let input = default_input(Vec::new(), U256_ZERO);
    let original = exec_evm(code, &input, &valid_jumpdests(code), MAX_EVM_STEPS);
    let transformed = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert!(
        out.report.equivalence_verified,
        "overflowing program must still be equivalent (fallback={:?})",
        out.report.fallback_reason
    );
    assert_eq!(
        original.halt_kind,
        HaltKind::StackOverflow,
        "test setup must overflow"
    );
    assert_eq!(
        original, transformed,
        "deobfuscation changed stack-overflow behavior"
    );
    (original, transformed, out)
}

#[test]
fn stack_overflow_preserved_dup1_xor_equal_at_1024() {
    let mut xor_code = vec![0x5f; 1024];
    xor_code.extend([0x80, 0x18, 0x00]);
    let (_, _, out_xor) = stack_overflow_pair(&xor_code);
    assert_eq!(out_xor.report.fallback_reason, None);
    assert!(
        out_xor.report.opaque_predicates_removed == 0,
        "unsafe depth rewrite must be suppressed"
    );

    let mut eq_code = vec![0x5f; 1024];
    eq_code.extend([0x80, 0x14, 0x00]);
    let (_, _, out_eq) = stack_overflow_pair(&eq_code);
    assert_eq!(out_eq.report.fallback_reason, None);
    assert_eq!(out_eq.report.opaque_predicates_removed, 0);
}

#[test]
fn stack_overflow_preserved_dup1_at_1023_succeeds_equivalently() {
    let mut code = vec![0x5f; 1023];
    code.extend([0x80, 0x18, 0x00]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    let input = default_input(Vec::new(), U256_ZERO);
    let original = exec_evm(
        code.as_slice(),
        &input,
        &valid_jumpdests(&code),
        MAX_EVM_STEPS,
    );
    let transformed = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(original.halt_kind, HaltKind::Stop);
    assert_eq!(original, transformed);
    assert!(out.report.opaque_predicates_removed >= 1);
}

#[test]
fn stack_overflow_preserved_even_product_at_1022() {
    let mut code = vec![0x5f; 1022];
    code.extend([0x80, 0x80, 0x60, 0x01, 0x01, 0x02, 0x60, 0x01, 0x16, 0x00]);
    let (_, _, out) = stack_overflow_pair(&code);
    assert_eq!(out.report.fallback_reason, None);
    assert_eq!(
        out.report.opaque_predicates_removed, 0,
        "near-limit product rewrite must be suppressed"
    );
}

#[test]
fn stack_overflow_preserved_binary_fold_and_push_pop_at_limit() {
    let mut binary = vec![0x5f; 1023];
    binary.extend([0x60, 0x01, 0x60, 0x01, 0x01, 0x00]);
    let (_, _, out_binary) = stack_overflow_pair(&binary);
    assert_eq!(out_binary.report.fallback_reason, None);

    let mut push_pop = vec![0x5f; 1024];
    push_pop.extend([0x60, 0x01, 0x50, 0x00]);
    let (_, _, out_push_pop) = stack_overflow_pair(&push_pop);
    assert_eq!(out_push_pop.report.fallback_reason, None);
    assert_eq!(out_push_pop.code, push_pop);
}

#[test]
fn stack_overflow_preserved_constant_jumpi_suffix_at_limit() {
    // 1023 PUSH0, then condition=1, then a valid jump target push that would overflow.
    let mut code = vec![0x5f; 1023];
    code.extend([0x60, 0x01]); // condition = 1
    // PUSH2 target; JUMPI; target JUMPDEST; STOP (target pc = 1029).
    let target = 1029usize;
    code.push(0x61);
    code.push((target >> 8) as u8);
    code.push(target as u8);
    code.push(0x57);
    assert_eq!(code.len(), target);
    code.push(0x5b);
    code.push(0x00);
    let (_, _, out) = stack_overflow_pair(&code);
    assert_eq!(out.report.fallback_reason, None);
    assert_eq!(
        out.report.opaque_predicates_removed, 0,
        "JUMPI rewrite must be suppressed when the suffix would overflow"
    );
}

#[test]
fn mid_window_jumpdest_blocks_opaque_folding() {
    // DUP1; JUMPDEST; XOR must not be folded as a two-instruction window, and the
    // JUMPDEST must remain present as a valid destination afterwards.
    let xor_code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x5b),
        Part::Byte(0x18),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&xor_code);
    assert!(out.report.equivalence_verified);
    assert_eq!(out.report.opaque_predicates_removed, 0);
    assert_eq!(
        disassemble(&out.code)
            .iter()
            .filter(|insn| insn.opcode.byte == 0x5b)
            .count(),
        1,
        "mid-window JUMPDEST must survive"
    );
    let res = run_with_word(&out.code, U256::from_u64(0xdead));
    assert_eq!(res.halt_kind, HaltKind::Return);
    assert_eq!(res.return_data, U256_ZERO.to_be_bytes());

    // Same check for the seven-instruction algebraic tautology window.
    let product_code = assemble(&[
        Part::Push1(0x00),
        Part::Byte(0x35),
        Part::Byte(0x80),
        Part::Byte(0x80),
        Part::Byte(0x5b),
        Part::Push1(1),
        Part::Byte(0x01),
        Part::Byte(0x02),
        Part::Push1(1),
        Part::Byte(0x16),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&product_code);
    assert!(out.report.equivalence_verified);
    assert_eq!(out.report.opaque_predicates_removed, 0);
    assert_eq!(
        disassemble(&out.code)
            .iter()
            .filter(|insn| insn.opcode.byte == 0x5b)
            .count(),
        1,
        "mid-window JUMPDEST in product window must survive"
    );
}

#[test]
fn invalid_dest_jumpi_untaken_succeeds_and_falls_back_unchanged() {
    let code = assemble(&[
        Part::Push1(0),    // condition false
        Part::Push1(0x99), // invalid destination (not a JUMPDEST)
        Part::Byte(0x57),  // JUMPI (not taken)
        Part::Push1(0x2a),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert_eq!(
        out.report.fallback_reason.as_deref(),
        Some("invalid_static_jump_target")
    );
    assert!(out.report.equivalence_verified);
    let input = default_input(Vec::new(), U256_ZERO);
    let res = exec_evm(&code, &input, &valid_jumpdests(&code), MAX_EVM_STEPS);
    assert_eq!(res.halt_kind, HaltKind::Return);
    let expected = U256::from_u64(0x2a);
    assert_eq!(res.return_data, expected.to_be_bytes());
}

#[test]
fn invalid_dest_jumpi_taken_still_halts_bad_jump_after_deobfuscation() {
    let code = assemble(&[
        Part::Push1(1),    // condition true
        Part::Push1(0x99), // invalid destination (not a JUMPDEST)
        Part::Byte(0x57),  // JUMPI (taken -> BadJump)
        Part::Byte(0x00),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert_eq!(
        out.report.fallback_reason.as_deref(),
        Some("invalid_static_jump_target")
    );
    assert!(out.report.equivalence_verified);
    let input = default_input(Vec::new(), U256_ZERO);
    let original = exec_evm(&code, &input, &valid_jumpdests(&code), MAX_EVM_STEPS);
    let transformed = exec_evm(
        &out.code,
        &input,
        &valid_jumpdests(&out.code),
        MAX_EVM_STEPS,
    );
    assert_eq!(original.halt_kind, HaltKind::BadJump);
    assert_eq!(original, transformed);
}

#[test]
fn non_jump_push_constant_not_corrupted_by_relocation() {
    // Original layout: entry folds away (5 bytes), a live JUMPDEST moves from pc 5 to pc 0,
    // and the later target moves from pc 16 to pc 12. The SSTORE constant 0x05 happens to
    // equal the original JUMPDEST pc and must NOT be rewritten to the relocated pc.
    let code = assemble(&[
        Part::Push1(0),
        Part::PushLabel1(5),
        Part::Byte(0x57),
        Part::Label(5),
        Part::Byte(0x5b),
        Part::Push1(0x05), // constant value, not a jump target
        Part::Push1(0x00),
        Part::Byte(0x55), // SSTORE key 0, value 5
        Part::Push1(1),
        Part::PushLabel1(16),
        Part::Byte(0x57),
        Part::Label(16),
        Part::Byte(0x5b),
        Part::Push1(0x00),
        Part::Byte(0x54),
        Part::Push1(0x00),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0x00),
        Part::Byte(0xf3),
    ]);
    assert_eq!(code[5], 0x5b);
    assert_eq!((code[6], code[7]), (0x60, 0x05));
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.fallback_reason.is_none());
    assert!(out.report.equivalence_verified);
    assert!(out.code.len() < code.len());
    assert!(
        out.code.windows(2).any(|w| w == [0x60, 0x05]),
        "constant PUSH1 0x05 must survive byte-for-byte"
    );
    let res = run_with_word(&out.code, U256_ZERO);
    assert_eq!(res.halt_kind, HaltKind::Return);
    assert_eq!(res.storage_writes.get(&U256_ZERO), Some(&U256::from_u64(5)));
    assert_eq!(res.return_data, U256::from_u64(5).to_be_bytes());
}

#[test]
fn trampoline_self_loop_hits_same_step_limit_without_hanging() {
    let code = assemble(&[
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(0),
        Part::Byte(0x56),
    ]);
    let start = std::time::Instant::now();
    let out = deobfuscate(&code);
    assert!(
        start.elapsed().as_millis() < 1000,
        "cycle deobfuscation must not hang"
    );
    assert!(out.report.fallback_reason.is_none());
    assert_eq!(out.code, code);
    let input = default_input(Vec::new(), U256_ZERO);
    let original = exec_evm(&code, &input, &valid_jumpdests(&code), 5_000);
    let transformed = exec_evm(&out.code, &input, &valid_jumpdests(&out.code), 5_000);
    assert_eq!(original.halt_kind, HaltKind::StepLimit);
    assert_eq!(original, transformed);
}

#[test]
fn trampoline_two_cycle_hits_same_step_limit_without_hanging() {
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Byte(0x56),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(1),
        Part::Byte(0x56),
        Part::Label(1),
        Part::Byte(0x5b),
        Part::PushLabel1(0),
        Part::Byte(0x56),
    ]);
    let start = std::time::Instant::now();
    let out = deobfuscate(&code);
    assert!(
        start.elapsed().as_millis() < 1000,
        "two-cycle deobfuscation must not hang"
    );
    assert!(out.report.fallback_reason.is_none());
    assert_eq!(out.code, code);
    let input = default_input(Vec::new(), U256_ZERO);
    let original = exec_evm(&code, &input, &valid_jumpdests(&code), 5_000);
    let transformed = exec_evm(&out.code, &input, &valid_jumpdests(&out.code), 5_000);
    assert_eq!(original.halt_kind, HaltKind::StepLimit);
    assert_eq!(original, transformed);
}

#[test]
fn side_effecting_jump_block_not_dropped_as_trampoline() {
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Byte(0x56),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::PushLabel1(1),
        Part::Byte(0x56), // pure trampoline A -> B
        Part::Label(1),
        Part::Byte(0x5b),
        Part::Push1(1),
        Part::Push1(0),
        Part::Byte(0x55), // SSTORE(0, 1): side effect before JUMP
        Part::PushLabel1(2),
        Part::Byte(0x56),
        Part::Label(2),
        Part::Byte(0x5b),
        Part::Push1(0),
        Part::Byte(0x54),
        Part::Push1(0),
        Part::Byte(0x52),
        Part::Push1(0x20),
        Part::Push1(0),
        Part::Byte(0xf3),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert!(out.report.equivalence_verified);
    assert!(
        out.report.trampolines_collapsed >= 1,
        "the pure trampoline should still collapse"
    );
    let res = run_with_word(&out.code, U256_ZERO);
    assert_eq!(res.halt_kind, HaltKind::Return);
    assert_eq!(
        res.storage_writes.get(&U256_ZERO),
        Some(&U256_ONE),
        "side-effect block must execute exactly once"
    );
    assert_eq!(res.return_data, U256_ONE.to_be_bytes());
    assert!(
        disassemble(&out.code)
            .iter()
            .any(|insn| insn.opcode.byte == 0x55),
        "SSTORE instruction must not be optimized away"
    );
}

#[test]
fn corner_values_for_all_opaque_predicates_match_expected() {
    let corners = [
        U256_ZERO,
        U256_ONE,
        U256::from_u64(2),
        U256::max_int256(),
        U256::min_int256(),
        U256_MAX,
    ];
    let gadgets: [(&[u8], U256); 8] = [
        (&[0x80, 0x14], U256_ONE),  // DUP1 EQ
        (&[0x80, 0x18], U256_ZERO), // DUP1 XOR
        (&[0x80, 0x03], U256_ZERO), // DUP1 SUB
        (&[0x80, 0x10], U256_ZERO), // DUP1 LT
        (&[0x80, 0x11], U256_ZERO), // DUP1 GT
        (&[0x80, 0x12], U256_ZERO), // DUP1 SLT
        (&[0x80, 0x13], U256_ZERO), // DUP1 SGT
        (
            &[0x80, 0x80, 0x60, 0x01, 0x01, 0x02, 0x60, 0x01, 0x16],
            U256_ZERO,
        ),
    ];
    for (gadget, expected) in gadgets {
        let mut code = vec![0x60, 0x00, 0x35];
        code.extend_from_slice(gadget);
        code.extend([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        let out = deobfuscate_and_verify(&code);
        assert!(out.report.equivalence_verified);
        assert!(out.report.opaque_predicates_removed >= 1);
        for x in corners {
            let original = run_with_word(&code, x);
            let transformed = run_with_word(&out.code, x);
            assert_eq!(original.halt_kind, HaltKind::Return);
            assert_eq!(original, transformed);
            assert_eq!(transformed.return_data, expected.to_be_bytes());
        }
    }
}

#[test]
fn dynamic_indirect_jumpi_falls_back_unchanged() {
    let code = assemble(&[
        Part::PushLabel1(0),
        Part::Push1(0x00),
        Part::Byte(0x90), // SWAP1: JUMPI destination is computed, not a preceding PUSH
        Part::Byte(0x57),
        Part::Label(0),
        Part::Byte(0x5b),
        Part::Byte(0x00),
    ]);
    let out = deobfuscate_and_verify(&code);
    assert_eq!(out.code, code);
    assert!(
        out.report
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("dynamic")
    );
    assert!(out.report.equivalence_verified);
}

#[test]
fn fixpoint_convergence_is_bounded_and_idempotent() {
    // A long chain of adjacent constant folds needs several fixpoint iterations.
    let mut code = vec![0x60, 0x01, 0x60, 0x01, 0x01]; // PUSH1 1; PUSH1 1; ADD
    for _ in 0..30 {
        code.extend([0x60, 0x01, 0x01]); // PUSH1 1; ADD
    }
    code.extend([
        0x60, 0x00, 0x52, // MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN 32 bytes
    ]);
    let start = std::time::Instant::now();
    let out = deobfuscate_and_verify(&code);
    assert!(
        start.elapsed().as_millis() < 1000,
        "fixpoint folding took too long"
    );
    assert!(out.report.equivalence_verified);
    assert!(out.report.fallback_reason.is_none());
    assert!(out.code.len() < code.len());
    let res = run_with_word(&out.code, U256_ZERO);
    assert_eq!(res.halt_kind, HaltKind::Return);
    assert_eq!(res.return_data, U256::from_u64(32).to_be_bytes());

    let again = deobfuscate(&out.code);
    assert_eq!(again.code, out.code, "deobfuscation must reach a fixpoint");
    assert_eq!(again.report.opaque_predicates_removed, 0);
    assert!(again.report.fallback_reason.is_none());
}
